//! 备份与快照可用性检查 / Backup and snapshot availability check
//!
//! P3 能力：解密之前先找更稳的还原路径，避免在可还原时白折腾甚至破坏现场
//!
//! 检查项：
//! - macOS：`tmutil listlocalsnapshots /` 枚举 Time Machine 本地快照（APFS）
//! - Windows：`Get-CimInstance Win32_ShadowCopy` 枚举卷影副本（「以前的版本」数据源）
//! - 云同步目录：iCloud Drive / OneDrive / Dropbox / 坚果云 / Google Drive
//!
//! 纪律：
//! - 只读检查，不创建、不删除、不修改任何快照
//! - 命令不可用或无权限时把原因写进报告，不静默当作「没有快照」
//! - 结论优先级：快照 → 云版本历史 → 外部备份；还原前不要在原盘写入新数据

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::model::backup::{BackupReport, CloudHint, SnapshotItem};
use crate::model::Shared;

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// 报告目录
pub fn report_dir() -> PathBuf {
    config_dir().join("backups")
}

/// 执行备份与快照检查（报告写入 `backups/report.json`）
pub fn check(dirs: &[String]) -> Result<BackupReport, String> {
    let (items, tool, probe_note) = local_snapshots();
    let clouds = cloud_hints();
    let mut report = BackupReport {
        platform: crate::platform::platform_name().to_string(),
        tool,
        probe_note,
        dirs: dirs.to_vec(),
        items,
        clouds,
        ..Default::default()
    };
    report.message = build_message(&report);
    report.report = Some(write_report(&report)?);
    Ok(report)
}

/// 带总线保护的检查（界面后台线程入口）
pub fn check_from_state(shared: &Arc<Mutex<Shared>>) -> Result<BackupReport, String> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次备份与快照检查仍在进行".to_string());
    }
    let dirs = shared
        .lock()
        .ok()
        .map(|s| s.settings.watch_dirs.clone())
        .unwrap_or_default();
    let result = check(&dirs);
    BUSY.store(false, Ordering::SeqCst);
    result
}

/// 把检查结果写入共享状态
pub fn publish(shared: &Arc<Mutex<Shared>>, report: &BackupReport) {
    if let Ok(mut s) = shared.lock() {
        s.backup_message = report.message.clone();
        s.backup_items = report.items.clone();
        s.backup_clouds = report.clouds.clone();
    }
}

fn write_report(report: &BackupReport) -> Result<PathBuf, String> {
    let dir = report_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建备份报告目录失败: {e}"))?;
    let path = dir.join("report.json");
    let text = serde_json::to_string_pretty(&report.to_json())
        .map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

fn build_message(r: &BackupReport) -> String {
    let probe = if r.probe_note.is_empty() {
        String::new()
    } else {
        format!("（{}）", r.probe_note)
    };
    if !r.items.is_empty() {
        let latest = r
            .items
            .iter()
            .map(|i| i.time.as_str())
            .filter(|t| !t.is_empty())
            .max()
            .unwrap_or("");
        let mut msg = format!("发现 {} 个可用本地快照", r.items.len());
        if !latest.is_empty() {
            msg.push_str(&format!("（最近 {}）", latest));
        }
        msg.push_str("：优先用「以前的版本 / tmutil restore」还原被加密文件，还原前不要在原盘写入新数据，也不要先跑解密");
        if !r.clouds.is_empty() {
            msg.push_str(&format!("；另有 {} 个云同步目录可查版本历史", r.clouds.len()));
        }
        msg
    } else if !r.clouds.is_empty() {
        let names = r
            .clouds
            .iter()
            .map(|c| c.service.clone())
            .collect::<Vec<_>>()
            .join("、");
        format!(
            "未发现本地快照{probe}；检测到云同步目录（{names}）：先查版本历史与回收站，再考虑解密"
        )
    } else {
        format!(
            "未发现本地快照或云同步目录{probe}；建议从外部备份恢复，并保留加密样本与勒索信供研判"
        )
    }
}

#[cfg(target_os = "macos")]
fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
    let tool = "tmutil listlocalsnapshots /".to_string();
    match Command::new("tmutil")
        .args(["listlocalsnapshots", "/"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            (parse_tmutil(&text), tool, String::new())
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            (
                Vec::new(),
                tool,
                format!(
                    "tmutil 退出码 {}：{}",
                    o.status.code().unwrap_or(-1),
                    if err.is_empty() { "无输出" } else { &err }
                ),
            )
        }
        Err(e) => (Vec::new(), tool, format!("无法执行 tmutil：{e}")),
    }
}

#[cfg(target_os = "windows")]
fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
    let script = "Get-CimInstance Win32_ShadowCopy | Select-Object DeviceObject,InstallDate | ConvertTo-Json -Depth 3";
    let tool = "powershell Get-CimInstance Win32_ShadowCopy".to_string();
    match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            (parse_vss_json(&text), tool, String::new())
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            (
                Vec::new(),
                tool,
                format!(
                    "PowerShell 退出码 {}：{}",
                    o.status.code().unwrap_or(-1),
                    if err.is_empty() { "无输出" } else { &err }
                ),
            )
        }
        Err(e) => (Vec::new(), tool, format!("无法执行 PowerShell：{e}")),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
    (
        Vec::new(),
        "当前平台未实现快照枚举".to_string(),
        "仅支持 macOS Time Machine 本地快照与 Windows 卷影副本".to_string(),
    )
}

/// 解析 `tmutil listlocalsnapshots` 输出
pub(crate) fn parse_tmutil(text: &str) -> Vec<SnapshotItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(pos) = line.find("com.apple.TimeMachine.") else {
            continue;
        };
        let name = line[pos..].trim().to_string();
        let stamp = name
            .trim_start_matches("com.apple.TimeMachine.")
            .trim_end_matches(".local")
            .to_string();
        out.push(SnapshotItem {
            source: "apfs_local".to_string(),
            kind: "本地快照".to_string(),
            time: stamp,
            detail: name,
        });
    }
    out
}

/// 解析 `Get-CimInstance Win32_ShadowCopy | ConvertTo-Json` 输出（兼容单对象与数组）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn parse_vss_json(text: &str) -> Vec<SnapshotItem> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|o| {
            let device = o
                .get("DeviceObject")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if device.is_empty() {
                return None;
            }
            let time = o
                .get("InstallDate")
                .map(|x| {
                    x.as_str()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| x.to_string())
                })
                .unwrap_or_default();
            Some(SnapshotItem {
                source: "vss".to_string(),
                kind: "卷影副本".to_string(),
                time: time.trim_matches('"').to_string(),
                detail: device,
            })
        })
        .collect()
}

/// 检测云同步目录（只提示版本历史入口，不上传任何数据）
pub fn cloud_hints() -> Vec<CloudHint> {
    cloud_hints_in(&home_dir())
}

fn home_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

#[cfg(target_os = "macos")]
fn cloud_hints_in(home: &Path) -> Vec<CloudHint> {
    let mut out = Vec::new();
    push_cloud(
        &mut out,
        &home.join("Library/Mobile Documents/com~apple~CloudDocs"),
        "iCloud Drive",
        "Finder 中右键文件 →「恢复」→「浏览所有版本」，或到 iCloud.com 查看最近删除",
    );
    push_cloud(
        &mut out,
        &home.join("OneDrive"),
        "OneDrive",
        "网页端或客户端「版本历史」可恢复（个人版保留 30 天）",
    );
    push_cloud(
        &mut out,
        &home.join("Dropbox"),
        "Dropbox",
        "网页端或客户端「版本历史」可恢复（免费版 30 天）",
    );
    push_cloud(
        &mut out,
        &home.join("Nutstore Files"),
        "坚果云",
        "网页端「历史版本」可恢复（免费版保留 1 个月）",
    );
    push_cloud(
        &mut out,
        &home.join("我的坚果云"),
        "坚果云",
        "网页端「历史版本」可恢复（免费版保留 1 个月）",
    );
    let cloud_storage = home.join("Library/CloudStorage");
    if let Ok(entries) = std::fs::read_dir(&cloud_storage) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for p in dirs {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if name.starts_with("OneDrive") {
                push_cloud(
                    &mut out,
                    &p,
                    "OneDrive",
                    "网页端或客户端「版本历史」可恢复（个人版保留 30 天）",
                );
            } else if name.starts_with("Google Drive") || name.starts_with("GoogleDrive") {
                push_cloud(
                    &mut out,
                    &p,
                    "Google Drive",
                    "云端「管理版本」可恢复（30 天或更久）",
                );
            }
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn cloud_hints_in(home: &Path) -> Vec<CloudHint> {
    let mut out = Vec::new();
    push_cloud(
        &mut out,
        &home.join("OneDrive"),
        "OneDrive",
        "文件右键「版本历史」或网页端回收站可恢复",
    );
    push_cloud(
        &mut out,
        &home.join("iCloudDrive"),
        "iCloud Drive",
        "右键「恢复以前的版本」，或到 iCloud.com 查看最近删除",
    );
    push_cloud(
        &mut out,
        &home.join("Dropbox"),
        "Dropbox",
        "网页端「版本历史」可恢复（免费版 30 天）",
    );
    push_cloud(
        &mut out,
        &home.join("Nutstore"),
        "坚果云",
        "网页端「历史版本」可恢复",
    );
    out
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn cloud_hints_in(_home: &Path) -> Vec<CloudHint> {
    Vec::new()
}

fn push_cloud(out: &mut Vec<CloudHint>, path: &Path, service: &str, hint: &str) {
    if !path.is_dir() {
        return;
    }
    let shown = path.display().to_string();
    if out.iter().any(|c| c.path == shown) {
        return;
    }
    out.push(CloudHint {
        service: service.to_string(),
        path: shown,
        hint: hint.to_string(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-backup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_tmutil_local_snapshots() {
        let text = "Snapshots for disk /:\n\
com.apple.TimeMachine.2026-12-01-120000.local\n\
com.apple.TimeMachine.2026-12-15-090000.local\n";
        let items = parse_tmutil(text);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].time, "2026-12-01-120000");
        assert_eq!(items[1].detail, "com.apple.TimeMachine.2026-12-15-090000.local");
        assert!(items[0].summary().contains("本地快照"));
    }

    #[test]
    fn parses_vss_json_array_and_single() {
        let arr = r#"[
            {"DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1","InstallDate":"20261201120000.000000-480"},
            {"DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy2","InstallDate":"20261202120000.000000-480"}
        ]"#;
        let items = parse_vss_json(arr);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].source, "vss");
        assert!(items[0].detail.contains("HarddiskVolumeShadowCopy1"));
        assert!(items[0].time.starts_with("20261201"));

        let single = r#"{"DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3","InstallDate":null}"#;
        let items = parse_vss_json(single);
        assert_eq!(items.len(), 1);
        assert!(parse_vss_json("").is_empty());
        assert!(parse_vss_json("not json").is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn detects_present_cloud_dirs_only() {
        let home = tmpdir("cloud");
        let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");
        std::fs::create_dir_all(&icloud).unwrap();
        std::fs::create_dir_all(home.join("Dropbox")).unwrap();
        let hints = cloud_hints_in(&home);
        assert!(hints.iter().any(|h| h.service == "iCloud Drive"));
        assert!(hints.iter().any(|h| h.service == "Dropbox"));
        assert!(!hints.iter().any(|h| h.service == "坚果云"));
        assert!(hints.iter().all(|h| !h.hint.is_empty()));
    }

    #[test]
    fn message_prioritizes_snapshots_then_cloud_then_backup() {
        let mut report = BackupReport::default();
        report.items.push(SnapshotItem {
            time: "2026-12-15-090000".into(),
            ..Default::default()
        });
        let msg = build_message(&report);
        assert!(msg.contains("本地快照"));
        assert!(msg.contains("不要先跑解密"));

        let mut report = BackupReport::default();
        report.clouds.push(CloudHint {
            service: "OneDrive".into(),
            hint: "版本历史".into(),
            ..Default::default()
        });
        let msg = build_message(&report);
        assert!(msg.contains("云同步目录"));
        assert!(msg.contains("OneDrive"));

        let report = BackupReport {
            probe_note: "tmutil 不可用".into(),
            ..Default::default()
        };
        let msg = build_message(&report);
        assert!(msg.contains("外部备份"));
        assert!(msg.contains("tmutil 不可用"));
    }
}

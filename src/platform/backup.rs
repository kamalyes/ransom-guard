//! 本地快照枚举与云同步目录探测 / Local snapshots & cloud-sync folders
//!
//! macOS 走 `tmutil listlocalsnapshots`，Windows 走 `Win32_ShadowCopy`；
//! 云同步目录按各平台默认安装位置探测。引擎层只拿结果，不关心平台差异。
#![allow(unused_imports)]

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::domain::backup::{CloudHint, SnapshotItem};

#[cfg(target_os = "macos")]
pub fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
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
pub fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
    let script = "Get-CimInstance Win32_ShadowCopy | Select-Object DeviceObject,InstallDate | ConvertTo-Json -Depth 3";
    let tool = "powershell Get-CimInstance Win32_ShadowCopy".to_string();
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    // 备份监控会定时调用：不能每次闪一下控制台窗口
    crate::platform::no_console_window(&mut cmd);
    match cmd.output() {
        // 权限不足时 Get-CimInstance 可能只往 stderr 写错误、退出码仍为 0：不能当成「一个快照都没有」
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stderr).trim().is_empty() => {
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

/// 系统盘剩余空间比例（快照全部消失时用来区分「系统为腾空间自动清理」）
pub fn system_disk_free_ratio() -> Option<f64> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/bin/df").args(["-k", "/System/Volumes/Data"]).output().ok()?;
        parse_df_free_ratio(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", "$d = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':')); $d.Free / ($d.Used + $d.Free)"]);
        crate::platform::no_console_window(&mut cmd);
        let out = cmd.output().ok()?;
        String::from_utf8_lossy(&out.stdout).trim().replace(',', ".").parse().ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    None
}

/// 解析 `df -k` 第二行：已用与可用块数
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_df_free_ratio(text: &str) -> Option<f64> {
    let cols: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    let used: f64 = cols.get(2)?.parse().ok()?;
    let avail: f64 = cols.get(3)?.parse().ok()?;
    (used + avail > 0.0).then(|| avail / (used + avail))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn local_snapshots() -> (Vec<SnapshotItem>, String, String) {
    (
        Vec::new(),
        "当前平台未实现快照枚举".to_string(),
        "仅支持 macOS Time Machine 本地快照与 Windows 卷影副本".to_string(),
    )
}

/// 解析 `tmutil listlocalsnapshots` 输出
pub fn parse_tmutil(text: &str) -> Vec<SnapshotItem> {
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
pub fn parse_vss_json(text: &str) -> Vec<SnapshotItem> {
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

#[cfg(target_os = "macos")]
pub fn cloud_hints_in(home: &Path) -> Vec<CloudHint> {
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
pub fn cloud_hints_in(home: &Path) -> Vec<CloudHint> {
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
pub fn cloud_hints_in(_home: &Path) -> Vec<CloudHint> {
    Vec::new()
}

pub fn push_cloud(out: &mut Vec<CloudHint>, path: &Path, service: &str, hint: &str) {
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
    #[test]
    fn parses_df_free_ratio() {
        let text = "Filesystem     1024-blocks      Used Available Capacity iused      ifree %iused  Mounted on\n/dev/disk3s5     482746452 384862620  37982628    92% 3325122 379826280    1%   /System/Volumes/Data\n";
        let r = super::parse_df_free_ratio(text).unwrap();
        assert!((r - 0.0898).abs() < 0.001, "{r}");
        assert!(super::parse_df_free_ratio("only header\n").is_none());
    }
}

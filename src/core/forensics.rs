//! 严重告警自动现场取证 / Automatic incident evidence capture
//!
//! 触发条件：检测引擎产生新的严重（Critical）告警时，在自动处置**之前**同步落盘：
//! 1. 现场快照（告警、进程、网络连接、服务摘要）；
//! 2. Windows：对涉事 PID 调用 `MiniDumpWriteDump` 采集完整进程内存（`.dmp`）；
//!    macOS：调用 `sample` 采集进程调用栈样本；其他平台仅保留现场快照
//!
//! 所有文件写入数据目录 `forensics/<时间戳>/`，并写入响应记录，便于事后内存取证

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::core::respond::policy::Action;
use crate::model::*;

/// 两次自动取证的最小间隔（秒），避免告警风暴反复占满磁盘
const MIN_INTERVAL_SECS: i64 = 120;
const MAX_DUMP_PIDS: usize = 3;

static LAST_CAPTURE: AtomicI64 = AtomicI64::new(0);

/// 在新告警处置前调用：采集现场快照与涉事进程内存
///
/// 触发范围：严重（Critical）告警，以及带勒索 / 注入 / 凭据类 ATT&CK 标签的高危告警
/// （对齐 Velociraptor / WinPmem 的「高危行为即采内存」实践，避免只盯 Critical 错过早期加密）
pub fn capture_on_critical(shared: &Arc<Mutex<Shared>>, snap: &Snapshot, actions: &[Action]) {
    let (enabled, demo, shield, pids, reason) = {
        let s = shared.lock().unwrap();
        let mut pids: Vec<(u32, String)> = Vec::new();
        let mut reason_ids: Vec<u64> = Vec::new();
        for a in actions {
            if !is_memory_capture_target(&s, a) {
                continue;
            }
            reason_ids.push(a.id);
            let Some(pid) = a.pid else { continue };
            if pid == std::process::id() || pids.iter().any(|(p, _)| *p == pid) {
                continue;
            }
            if pids.len() >= MAX_DUMP_PIDS {
                continue;
            }
            let exe = a.expected_exe.clone().unwrap_or_default();
            pids.push((pid, exe));
        }
        let reason = reason_ids
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        (
            s.settings.auto_forensics,
            s.settings.demo,
            s.settings.shield_enabled,
            pids,
            reason,
        )
    };
    if !enabled || demo || !shield {
        return;
    }
    if pids.is_empty() && reason.is_empty() {
        return;
    }

    let now = chrono::Local::now().timestamp();
    let last = LAST_CAPTURE.load(Ordering::Relaxed);
    if now - last < MIN_INTERVAL_SECS {
        return;
    }
    if LAST_CAPTURE
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    let dir = capture_dir();
    match capture_inner(shared, snap, &pids, &reason, &dir) {
        Ok((dumps, bytes, dump_paths)) => {
            let msg = if dumps == 0 {
                format!("已自动采集现场快照: {}", dir.display())
            } else {
                format!(
                    "已自动采集现场快照与 {} 个进程内存（{} 字节）: {}",
                    dumps,
                    bytes,
                    dir.display()
                )
            };
            if let Ok(mut s) = shared.lock() {
                s.log(msg);
            }
            // 内存密钥提取：AES 扩展计划 / 流密码常量 / RSA 私钥结构（对齐 aeskeyfind、CryKeX 思路）
            extract_keys(shared, &dir, &dump_paths);
        }
        Err(e) => {
            if let Ok(mut s) = shared.lock() {
                s.log(format!("自动现场取证失败: {e}"));
            }
        }
    }
    // 自动扫描刚落盘的取证转储（命中情报 IP / 勒索标记时告警）
    crate::core::memscan::scan_forensics_after_capture(shared, dir);
}

/// 判断某条处置动作是否需要触发内存取证：
/// Critical 一律采集；High 仅在命中勒索 / 注入 / 凭据类行为时采集
fn is_memory_capture_target(s: &Shared, a: &Action) -> bool {
    match a.sev {
        Severity::Critical => true,
        Severity::High => s
            .alerts
            .iter()
            .find(|x| x.id == a.id)
            .map(|al| {
                al.attack
                    .iter()
                    .any(|t| matches!(t.as_str(), "T1486" | "T1485" | "T1490" | "T1055" | "T1552"))
                    || ["加密", "勒索", "蜜罐", "批量改名", "批量删除", "注入", "凭据"]
                        .iter()
                        .any(|k| al.title.contains(k) || al.detail.contains(k))
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// 对刚落盘的内存转储做密钥提取，写 keys.json 并汇总到共享状态
fn extract_keys(shared: &Arc<Mutex<Shared>>, dir: &Path, dumps: &[PathBuf]) {
    if dumps.is_empty() {
        return;
    }
    let findings = crate::core::keyscan::scan_paths(dumps);
    if findings.is_empty() {
        if let Ok(mut s) = shared.lock() {
            s.key_message = "已扫描内存转储，未发现可识别的密钥结构".to_string();
        }
        return;
    }
    let _ = crate::core::keyscan::write_report(dir, &findings);
    let brief = findings
        .iter()
        .take(3)
        .map(|f| format!("{}@0x{:X}", f.algorithm, f.offset))
        .collect::<Vec<_>>()
        .join(" / ");
    if let Ok(mut s) = shared.lock() {
        s.push_key_findings(findings.clone());
        let msg = format!(
            "内存取证提取到 {} 个疑似密钥（{}），详见响应记录",
            findings.len(),
            brief
        );
        s.key_message = msg.clone();
        s.log(msg);
        s.raise(
            Severity::Medium,
            "内存取证",
            "内存中发现疑似加密密钥",
            &format!(
                "{}：{}（密钥默认打码，可在响应记录页查看与导出）",
                brief,
                dir.display()
            ),
            findings.first().and_then(|f| f.pid),
            None,
            format!("keyscan:{}", dir.display()),
        );
    }
    // 密钥到手后立即做一次「真实解密验证」：只有命中明文结构才认为恢复成功
    crate::core::cryptorecover::recover_from_state(shared, dir, &findings);
}

/// 按需对单个进程做内存转储并提取密钥（供「进程行为」页一键取证）
pub fn capture_pid_now(shared: &Arc<Mutex<Shared>>, pid: u32, exe: &str) -> Result<String, String> {
    let dir = capture_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建取证目录失败: {e}"))?;
    let (path, size) = capture_process(pid, exe, &dir)?;
    let _ = append_manifest(&dir, &format!("pid={pid} exe={exe} file={} bytes={size}", path.display()));
    let _ = write_case_json(&dir, "manual", &[(pid, exe.to_string())]);
    let findings = crate::core::keyscan::scan_paths(&[path.clone()]);
    if !findings.is_empty() {
        let _ = crate::core::keyscan::write_report(&dir, &findings);
    }
    if let Ok(mut s) = shared.lock() {
        s.push_key_findings(findings.clone());
        let msg = if findings.is_empty() {
            format!("已转储 PID {pid} 内存（{} 字节），未发现密钥结构", size)
        } else {
            format!(
                "已转储 PID {pid} 内存并提取到 {} 个疑似密钥",
                findings.len()
            )
        };
        s.key_message = msg.clone();
        s.log(format!("{msg}: {}", dir.display()));
    }
    // 手工取证同样尝试真实解密验证，命中明文结构才视为恢复成功
    crate::core::cryptorecover::recover_from_state(shared, &dir, &findings);
    Ok(dir.display().to_string())
}

/// 重新扫描数据目录下全部取证转储（重启后仍可追溯）
pub fn rescan_keys(shared: &Arc<Mutex<Shared>>) -> Result<usize, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次密钥扫描仍在进行".to_string());
    }
    let result = rescan_keys_inner(shared);
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn rescan_keys_inner(shared: &Arc<Mutex<Shared>>) -> Result<usize, String> {
    let root = config_dir().join("forensics");
    if !root.exists() {
        return Ok(0);
    }
    let findings = crate::core::keyscan::scan_forensics_root(&root);
    let count = findings.len();
    // 每条结果回写到其来源目录下的 keys.json
    let mut by_dir: std::collections::HashMap<PathBuf, Vec<crate::model::KeyFinding>> =
        std::collections::HashMap::new();
    for f in &findings {
        if let Some(dir) = find_source_dir(&root, &f.source) {
            by_dir.entry(dir).or_default().push(f.clone());
        }
    }
    for (dir, items) in by_dir {
        let _ = crate::core::keyscan::write_report(&dir, &items);
    }
    if let Ok(mut s) = shared.lock() {
        s.push_key_findings(findings);
        let msg = if count == 0 {
            "已重新扫描取证转储，未发现可识别的密钥结构".to_string()
        } else {
            format!("重新扫描取证转储完成，累计 {count} 个疑似密钥")
        };
        s.key_message = msg.clone();
        s.log(msg);
    }
    Ok(count)
}

/// 在 forensics 目录中查找某个转储文件名所在目录
fn find_source_dir(root: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let entries = std::fs::read_dir(root).ok()?;
    for e in entries.flatten() {
        let dir = e.path();
        if dir.is_dir() && dir.join(name).exists() {
            return Some(dir);
        }
    }
    None
}

fn capture_dir() -> PathBuf {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let base = config_dir().join("forensics");
    let candidate = base.join(stamp.to_string());
    if candidate.exists() {
        base.join(format!("{stamp}-{}", std::process::id()))
    } else {
        candidate
    }
}

fn capture_inner(
    shared: &Arc<Mutex<Shared>>,
    snap: &Snapshot,
    pids: &[(u32, String)],
    reason: &str,
    dir: &Path,
) -> Result<(usize, u64, Vec<PathBuf>), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("创建取证目录失败 {}: {e}", dir.display()))?;

    // 1) 现场摘要快照（即使后续转储失败也保留）
    let summary = build_summary(shared, snap, pids, reason);
    std::fs::write(dir.join("snapshot.txt"), summary)
        .map_err(|e| format!("写入现场快照失败: {e}"))?;

    // 2) 进程内存/堆转储
    let mut dumps = 0usize;
    let mut total_bytes = 0u64;
    let mut dump_paths: Vec<PathBuf> = Vec::new();
    for (pid, exe) in pids {
        let res = capture_process(*pid, exe, dir);
        match res {
            Ok((path, size)) => {
                dumps += 1;
                total_bytes += size;
                dump_paths.push(path.clone());
                let _ = append_manifest(dir, &format!("pid={pid} exe={exe} file={} bytes={size}", path.display()));
            }
            Err(e) => {
                let _ = append_manifest(dir, &format!("pid={pid} exe={exe} failed: {e}"));
            }
        }
    }
    // 3) 结构化案件清单（TheHive 风格 case.json）：记录告警 ID、目标进程与证据文件 SHA-256
    let _ = write_case_json(dir, reason, pids);
    Ok((dumps, total_bytes, dump_paths))
}

/// 写入结构化案件清单 case.json（含证据文件 SHA-256 指纹，便于案件归档与完整性校验）
fn write_case_json(dir: &Path, reason: &str, pids: &[(u32, String)]) -> Result<(), String> {
    let mut artifacts: Vec<serde_json::Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if name == "case.json" {
                continue;
            }
            let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let sha256 = crate::core::util::file::sha256_file(&path).unwrap_or_default();
            artifacts.push(serde_json::json!({
                "file": name,
                "bytes": bytes,
                "sha256": sha256,
            }));
        }
    }
    let case = serde_json::json!({
        "case_id": dir.file_name().and_then(|n| n.to_str()).unwrap_or("case"),
        "kind": "auto_forensics",
        "created_at": chrono::Local::now().to_rfc3339(),
        "host": std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "-".into()),
        "platform": crate::platform::platform_name(),
        "reason_alert_ids": reason,
        "targets": pids.iter().map(|(pid, exe)| serde_json::json!({
            "pid": pid,
            "exe": exe,
        })).collect::<Vec<_>>(),
        "artifacts": artifacts,
    });
    let text = serde_json::to_string_pretty(&case)
        .map_err(|e| format!("序列化案件清单失败: {e}"))?;
    std::fs::write(dir.join("case.json"), text)
        .map_err(|e| format!("写入 case.json 失败: {e}"))
}

fn append_manifest(dir: &Path, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("manifest.txt"))?;
    writeln!(f, "{line}")
}

fn build_summary(
    shared: &Arc<Mutex<Shared>>,
    snap: &Snapshot,
    pids: &[(u32, String)],
    reason: &str,
) -> String {
    let mut out = String::new();
    out.push_str("RansomGuard 自动应急取证 / Incident Evidence Snapshot\n");
    out.push_str(&format!(
        "time={}\nhost={}\nplatform={}\nreason_alert_ids={}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "-".into()),
        crate::platform::platform_name(),
        reason
    ));
    out.push_str("\n[Target PIDs]\n");
    for (pid, exe) in pids {
        out.push_str(&format!("pid={pid} exe={exe}\n"));
    }

    let s = shared.lock().unwrap();
    out.push_str("\n[Alerts (latest 50)]\n");
    for a in s.alerts.iter().take(50) {
        out.push_str(&format!(
            "[{}] {} | {} | {} | pid={:?} ip={:?} ack={}\n",
            a.severity.label(),
            a.time,
            a.title,
            a.detail,
            a.pid,
            a.ip,
            a.acknowledged
        ));
    }
    out.push_str("\n[Processes]\n");
    for p in &snap.procs {
        out.push_str(&format!(
            "pid={} ppid={} name={} exe={} cmd={}\n",
            p.process_id,
            p.parent_process_id,
            p.name,
            p.executable_path.as_deref().unwrap_or("-"),
            p.command_line.as_deref().unwrap_or("-")
        ));
    }
    out.push_str("\n[Connections]\n");
    for c in &snap.con {
        out.push_str(&format!(
            "pid={} {}:{} -> {}:{} ({})\n",
            c.owning_process,
            c.local_address,
            c.local_port,
            c.remote_address,
            c.remote_port,
            snap.procs
                .iter()
                .find(|p| p.process_id == c.owning_process)
                .map(|p| p.name.as_str())
                .unwrap_or("-")
        ));
    }
    out.push_str("\n[Services]\n");
    for svc in &snap.svc {
        out.push_str(&format!(
            "{} | {} | state={} start={} path={}\n",
            svc.name,
            svc.display_name,
            svc.state,
            svc.start_mode,
            svc.path_name.as_deref().unwrap_or("-")
        ));
    }
    out
}

#[cfg(windows)]
fn capture_process(pid: u32, exe: &str, dir: &Path) -> Result<(PathBuf, u64), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        MiniDumpWithFullMemory, MiniDumpWriteDump,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let safe_name: String = exe
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    let fname = if safe_name.is_empty() {
        format!("pid_{pid}.dmp")
    } else {
        format!("pid_{pid}_{safe_name}.dmp")
    };
    let path = dir.join(fname);

    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "OpenProcess({pid}) 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let file = std::fs::File::create(&path)
        .map_err(|e| format!("创建转储文件失败 {}: {e}", path.display()))?;
    let hfile: HANDLE = file.as_raw_handle() as HANDLE;
    let ok = unsafe {
        MiniDumpWriteDump(
            handle,
            pid,
            hfile,
            MiniDumpWithFullMemory,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        let _ = std::fs::remove_file(&path);
        return Err(format!(
            "MiniDumpWriteDump({pid}) 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((path, size))
}

#[cfg(target_os = "macos")]
fn capture_process(pid: u32, exe: &str, dir: &Path) -> Result<(PathBuf, u64), String> {
    let path = dir.join(format!("pid_{pid}_sample.txt"));
    let status = std::process::Command::new("/usr/bin/sample")
        .args([
            pid.to_string(),
            "1".to_string(),
            "-file".to_string(),
            path.to_string_lossy().into_owned(),
        ])
        .status()
        .map_err(|e| format!("启动 sample 失败: {e}"))?;
    if !status.success() || !path.exists() {
        return Err(format!("sample({pid}) 采集失败（exe={exe}）"));
    }
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok((path, size))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn capture_process(pid: u32, _exe: &str, _dir: &Path) -> Result<(PathBuf, u64), String> {
    Err(format!("当前平台不支持进程内存转储（pid={pid}）"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_json_records_artifact_hashes() {
        let dir = std::env::temp_dir().join(format!("rg-forensics-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("snapshot.txt"), "snapshot").unwrap();
        write_case_json(&dir, "1,2", &[(42, "evil.exe".into())]).unwrap();
        let text = std::fs::read_to_string(dir.join("case.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["reason_alert_ids"], "1,2");
        assert_eq!(v["targets"][0]["pid"], 42);
        let artifacts = v["artifacts"].as_array().unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0]["file"], "snapshot.txt");
        assert_eq!(artifacts[0]["sha256"].as_str().unwrap().len(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

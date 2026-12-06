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

/// 在新严重告警处置前调用：采集现场快照与涉事进程内存
pub fn capture_on_critical(shared: &Arc<Mutex<Shared>>, snap: &Snapshot, actions: &[Action]) {
    let critical: Vec<&Action> = actions
        .iter()
        .filter(|a| a.sev == Severity::Critical)
        .collect();
    if critical.is_empty() {
        return;
    }
    let (enabled, demo, shield) = {
        let s = shared.lock().unwrap();
        (s.settings.auto_forensics, s.settings.demo, s.settings.shield_enabled)
    };
    if !enabled || demo || !shield {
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

    let mut pids: Vec<(u32, String)> = Vec::new();
    for a in &critical {
        if let Some(pid) = a.pid {
            if pid == std::process::id() {
                continue;
            }
            if pids.iter().any(|(p, _)| *p == pid) {
                continue;
            }
            let exe = a.expected_exe.clone().unwrap_or_default();
            pids.push((pid, exe));
            if pids.len() >= MAX_DUMP_PIDS {
                break;
            }
        }
    }
    let reason = critical
        .iter()
        .map(|a| a.id.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let dir = capture_dir();
    match capture_inner(shared, snap, &pids, &reason, &dir) {
        Ok((dumps, bytes)) => {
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
) -> Result<(usize, u64), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("创建取证目录失败 {}: {e}", dir.display()))?;

    // 1) 现场摘要快照（即使后续转储失败也保留）
    let summary = build_summary(shared, snap, pids, reason);
    std::fs::write(dir.join("snapshot.txt"), summary)
        .map_err(|e| format!("写入现场快照失败: {e}"))?;

    // 2) 进程内存/堆转储
    let mut dumps = 0usize;
    let mut total_bytes = 0u64;
    for (pid, exe) in pids {
        let res = capture_process(*pid, exe, dir);
        match res {
            Ok((path, size)) => {
                dumps += 1;
                total_bytes += size;
                let _ = append_manifest(dir, &format!("pid={pid} exe={exe} file={} bytes={size}", path.display()));
            }
            Err(e) => {
                let _ = append_manifest(dir, &format!("pid={pid} exe={exe} failed: {e}"));
            }
        }
    }
    // 3) 结构化案件清单（TheHive 风格 case.json）：记录告警 ID、目标进程与证据文件 SHA-256
    let _ = write_case_json(dir, reason, pids);
    Ok((dumps, total_bytes))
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

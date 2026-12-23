//! 保护性卷快照 / Protective volume snapshot on suspected ransomware
//!
//! 行为引擎从「可疑」到「确认 + 挂起」之间仍会有少量文件被加密。主流 EDR 的回滚能力依赖
//! 在可疑行为出现时**立即**打一个卷快照。本模块在某主体首次达到可疑等级时异步创建：
//! - macOS：`/usr/bin/tmutil localsnapshot`（APFS 本地快照，秒级完成，可用 `tmutil restore` 或
//!   「时间机器」浏览还原）
//! - Windows：`Win32_ShadowCopy.Create`（卷影副本，可在文件属性「以前的版本」中还原）
//!
//! 全局节流 [`THROTTLE`]，避免持续可疑行为反复打快照；演示模式、暂停防护、体验期只读模式不执行。
//! 勒索软件通常会删除卷影：快照创建后若再出现删卷影命令，前兆规则会同时命中。

use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::core::util::text::truncate;
use crate::model::*;

/// 两次保护性快照的最小间隔
pub const THROTTLE: Duration = Duration::from_secs(30 * 60);

fn last_run() -> &'static Mutex<Option<Instant>> {
    static LAST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

/// 节流判定：到期则占用本次名额
fn take_slot(now: Instant) -> bool {
    let mut last = last_run().lock().unwrap();
    if last.is_some_and(|t| now.saturating_duration_since(t) < THROTTLE) {
        return false;
    }
    *last = Some(now);
    true
}

/// 从样例路径推断 Windows 卷（`C:\`）；只接受单个 ASCII 盘符，避免命令注入
pub fn windows_volume(sample: Option<&str>) -> String {
    let letter = sample
        .and_then(|p| {
            let b = p.as_bytes();
            (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| b[0].to_ascii_uppercase() as char)
        })
        .unwrap_or('C');
    format!("{letter}:\\")
}

/// 解析 `tmutil localsnapshot` 输出中的快照日期
pub fn parse_tmutil_created(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("Created local snapshot with date:"))
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
}

/// 同步创建快照，返回可读结果
pub fn create(sample: Option<&str>) -> Result<String, String> {
    if cfg!(target_os = "macos") {
        let out = Command::new("/usr/bin/tmutil")
            .arg("localsnapshot")
            .output()
            .map_err(|e| format!("无法执行 tmutil: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return match (out.status.success(), parse_tmutil_created(&text)) {
            (true, Some(date)) => Ok(format!(
                "已创建 APFS 本地快照 {date}（tmutil listlocalsnapshots / 查看，可用时间机器或 tmutil restore 还原）"
            )),
            _ => Err(format!("tmutil localsnapshot 失败: {}", truncate(text.trim(), 200))),
        };
    }
    if cfg!(target_os = "windows") {
        let volume = windows_volume(sample);
        let script = format!(
            "$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{{Volume='{volume}';Context='ClientAccessible'}}; \"$($r.ReturnValue)|$($r.ShadowID)\""
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .map_err(|e| format!("无法执行 PowerShell: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut parts = text.rsplit_once('|').map(|(a, b)| (a.trim(), b.trim())).unwrap_or(("", ""));
        if parts.0.is_empty() {
            parts.0 = text.as_str();
        }
        return if parts.0 == "0" && !parts.1.is_empty() {
            Ok(format!("已创建卷影副本 {}（{volume}，文件属性「以前的版本」可还原）", parts.1))
        } else {
            Err(format!(
                "卷影副本创建失败（返回 {}）: {}",
                parts.0,
                truncate(&String::from_utf8_lossy(&out.stderr), 200)
            ))
        };
    }
    Err("当前平台不支持保护性快照".into())
}

/// 首次可疑判定时异步创建保护性快照，并以告警记录结果；返回是否已安排创建
pub fn protect(shared: &Arc<Mutex<Shared>>, sample: Option<String>) -> bool {
    {
        let s = shared.lock().unwrap();
        if s.settings.demo || !s.settings.shield_enabled || crate::core::trial::restricted() {
            return false;
        }
    }
    if !take_slot(Instant::now()) {
        return false;
    }
    let shared = shared.clone();
    std::thread::spawn(move || {
        let res = create(sample.as_deref());
        let mut s = shared.lock().unwrap();
        let bucket = chrono::Local::now().format("%Y%m%d%H%M").to_string();
        match res {
            Ok(msg) => {
                s.raise_tagged(
                    Severity::Medium,
                    "恢复",
                    "已为疑似勒索行为创建保护性快照",
                    &format!("{msg} | 若确认被加密，先挂起 / 隔离进程，再从该快照还原，不要先运行解密工具"),
                    None,
                    None,
                    format!("rb:snapshot:ok:{bucket}"),
                    Vec::new(),
                );
                s.log(format!("保护性快照: {msg}"));
            }
            Err(e) => {
                s.raise_tagged(
                    Severity::Medium,
                    "恢复",
                    "保护性快照创建失败",
                    &format!("{e} | 请确认以管理员 / root 运行，并检查卷影服务（Windows）或磁盘空间"),
                    None,
                    None,
                    format!("rb:snapshot:err:{bucket}"),
                    Vec::new(),
                );
                s.log(format!("保护性快照失败: {e}"));
            }
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_volume_is_strictly_a_drive_letter() {
        assert_eq!(windows_volume(Some(r"d:\Data\a.docx")), "D:\\");
        assert_eq!(windows_volume(Some(r"\\server\share\a")), "C:\\");
        assert_eq!(windows_volume(Some("';calc;'")), "C:\\");
        assert_eq!(windows_volume(None), "C:\\");
    }

    #[test]
    fn parses_tmutil_output() {
        let text = "NOTE: local snapshots are considered purgeable...\nCreated local snapshot with date: 2026-12-23-085923\n";
        assert_eq!(parse_tmutil_created(text).as_deref(), Some("2026-12-23-085923"));
        assert!(parse_tmutil_created("Error: permission denied").is_none());
    }

    #[test]
    fn throttle_allows_one_snapshot_per_window() {
        let t0 = Instant::now() + Duration::from_secs(10 * 3600);
        assert!(take_slot(t0));
        assert!(!take_slot(t0 + Duration::from_secs(60)));
        assert!(take_slot(t0 + THROTTLE + Duration::from_secs(1)));
    }

    #[test]
    fn demo_mode_never_snapshots() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.demo = true;
        assert!(!protect(&shared, None));
    }
}

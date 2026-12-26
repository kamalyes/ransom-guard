//! 系统安全审计（登录 / 开机 / 失败登录）/ Host security audit
//!
//! macOS：`sysctl kern.boottime` 取开机时刻、`who` 取在线会话、`last -20` 取登录与开关机历史、
//! `log show --last 24h` 统计失败认证
//!
//! Windows：PowerShell 取 `LastBootUpTime`、`query user` 取在线会话、安全日志 4625 统计失败登录
//! （需管理员，权限不足时 failures 保持 null 并写原因）
//!
//! 纪律：只记录系统事实，命令失败写 `probe_note`，不编造登录记录

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::config_dir;
use crate::domain::sysaudit::SysAuditReport;

/// 失败登录统计窗口描述
const FAILURE_WINDOW: &str = "最近 24 小时";

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// 审计报告目录
pub fn audit_dir() -> PathBuf {
    config_dir().join("security-audit")
}

/// 执行一次审计并写报告（阻塞调用，界面需放在后台线程）
///
/// `deep` 为真时额外统计失败登录：macOS 的 `log show` 在日志量大时要跑数十秒，
/// 所以默认跳过，只给出「未统计」而不是假装 0 次
pub fn run_with(deep: bool) -> SysAuditReport {
    let mut r = SysAuditReport {
        platform: crate::platform::platform_name().to_string(),
        failure_window: FAILURE_WINDOW.to_string(),
        ..Default::default()
    };
    crate::platform::logins::collect(&mut r, deep);
    r.uptime = uptime_text(r.boot_epoch);
    r.message = build_message(&r);
    r.report = write_report(&r).ok();
    r
}

/// 快速审计：开机时刻、在线会话、登录与开关机记录
pub fn run() -> SysAuditReport {
    run_with(false)
}

/// 深度审计：在快速审计基础上统计失败登录
pub fn run_deep() -> SysAuditReport {
    run_with(true)
}

/// 界面入口：带全局忙标志，避免重复并发采集
///
/// 用 RAII 保证忙标志一定复位：即使外部命令或序列化 panic，也不会让下次点击永远返回「仍在进行」
pub fn run_from_ui(deep: bool) -> Result<SysAuditReport, String> {
    struct BusyGuard;
    impl Drop for BusyGuard {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::SeqCst);
        }
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次安全审计仍在进行".to_string());
    }
    let _guard = BusyGuard;
    Ok(run_with(deep))
}

fn uptime_text(boot: Option<i64>) -> String {
    let Some(b) = boot else {
        return "未知".to_string();
    };
    let secs = chrono::Local::now().timestamp().saturating_sub(b).max(0);
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} 天 {h} 小时 {m} 分")
    } else if h > 0 {
        format!("{h} 小时 {m} 分")
    } else {
        format!("{m} 分")
    }
}

fn build_message(r: &SysAuditReport) -> String {
    let boot = r.boot.clone().unwrap_or_else(|| "未知".to_string());
    let fail = match r.failures {
        Some(n) => format!("{n} 次"),
        None => "未统计".to_string(),
    };
    format!(
        "开机 {boot} · 已运行 {} · 在线 {} 人 · 失败登录 {fail}（{}）",
        r.uptime,
        r.current_users.len(),
        r.failure_window
    )
}

fn write_report(r: &SysAuditReport) -> Result<PathBuf, String> {
    let dir = audit_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建审计目录失败: {e}"))?;
    let path = dir.join("report.json");
    let text =
        serde_json::to_string_pretty(&r.to_json()).map_err(|e| format!("序列化审计结果失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::logins::{count_failures, parse_boottime_sec, parse_last, parse_who};

    #[test]
    fn parses_boottime_seconds() {
        let text = "{ sec = 1766600000, usec = 123456 } Sat Dec 20 09:00:00 2026";
        assert_eq!(parse_boottime_sec(text), Some(1766600000));
        assert_eq!(parse_boottime_sec("garbage"), None);
    }

    #[test]
    fn parses_last_records_with_status() {
        let text = "\
kamalyes  ttys000                  日 12月/20 16:30   still logged in
kamalyes  console                  日 12月/20 09:12 - 15:44  (06:32)
reboot    ~                        日 12月/20 09:10
shutdown  ~                        日 12月/19 23:40
wtmp begins 日 12月/19 10:00:00 2026
";
        let s = parse_last(text);
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].status, "在线");
        assert_eq!(s[1].status, "已退出");
        assert_eq!(s[2].status, "重启");
        assert_eq!(s[3].status, "关机");
        assert!(s[0].time.contains("still logged in"));
    }

    #[test]
    fn parses_who_and_failures() {
        assert_eq!(
            parse_who("kamalyes ttys000        Dec 20 16:30\n"),
            vec!["kamalyes@ttys000".to_string()]
        );
        let log = "2026-12-20 10:00 authd[1]: Failed to authenticate user a\n\
2026-12-20 10:01 sshd[2]: Failed password for invalid user b\n\
2026-12-20 10:02 kernel: ok\n";
        assert_eq!(count_failures(log), 2);
    }

    #[test]
    fn uptime_text_handles_unknown_boot() {
        assert_eq!(uptime_text(None), "未知");
        let now = chrono::Local::now().timestamp();
        assert!(uptime_text(Some(now - 90)).contains("分"));
    }
}

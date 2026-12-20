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

use chrono::TimeZone;

use crate::config::config_dir;
use crate::model::sysaudit::{AuditSession, SysAuditReport};

/// 会话记录上限
const MAX_SESSIONS: usize = 20;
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
    #[cfg(target_os = "macos")]
    collect_macos(&mut r, deep);
    #[cfg(target_os = "windows")]
    collect_windows(&mut r, deep);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = deep;
        r.probe_note
            .push_str("当前平台未实现登录与开机审计（仅 macOS / Windows）");
    }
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

#[cfg(target_os = "macos")]
fn collect_macos(r: &mut SysAuditReport, deep: bool) {
    match run_cmd("/usr/sbin/sysctl", &["-n", "kern.boottime"]) {
        Ok(out) => match parse_boottime_sec(&out) {
            Some(sec) => {
                r.boot_epoch = Some(sec);
                r.boot = chrono::Local
                    .timestamp_opt(sec, 0)
                    .single()
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
            }
            None => r.probe_note.push_str("kern.boottime 解析失败；"),
        },
        Err(e) => r.probe_note.push_str(&format!("读取开机时间失败: {e}；")),
    }
    match run_cmd("/usr/bin/who", &[]) {
        Ok(out) => r.current_users = parse_who(&out),
        Err(e) => r.probe_note.push_str(&format!("who 不可用: {e}；")),
    }
    match run_cmd("/usr/bin/last", &["-20"]) {
        Ok(out) => r.sessions = parse_last(&out),
        Err(e) => r.probe_note.push_str(&format!("读取登录记录失败: {e}；")),
    }
    if !deep {
        r.probe_note
            .push_str("失败登录未统计：精确统计需读取统一日志并可能耗时数十秒，可点「深度统计」；");
        return;
    }
    // 失败认证：log show 输出体量极大，交给 grep -c 只取行数，并限制超时长度
    // predicate 为常量，拼接进 sh -c 不含外部输入
    let script = format!(
        "/usr/bin/log show --last 24h --style compact --predicate '{}' | /usr/bin/grep -c .",
        "eventMessage CONTAINS[c] \"failed to authenticate\" OR eventMessage CONTAINS[c] \"authentication failure\""
    );
    match run_cmd_timeout("/bin/sh", &["-c", &script], 45) {
        Ok(out) => match out.trim().parse::<usize>() {
            Ok(n) => r.failures = Some(n),
            // 输出不可解析时不假装 0 次，如实写进说明
            Err(_) => r
                .probe_note
                .push_str("失败登录统计未返回可解析结果（log show 受限或为空）；"),
        },
        Err(e) => r
            .probe_note
            .push_str(&format!("读取失败登录失败: {e}；")),
    }
}

#[cfg(target_os = "windows")]
fn collect_windows(r: &mut SysAuditReport, deep: bool) {
    if let Ok(out) = run_cmd(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')",
        ],
    ) {
        if let Some(sec) = parse_iso_epoch(out.trim()) {
            r.boot_epoch = Some(sec);
            r.boot = chrono::Local
                .timestamp_opt(sec, 0)
                .single()
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
        } else {
            r.probe_note.push_str("LastBootUpTime 解析失败；");
        }
    } else {
        r.probe_note.push_str("读取开机时间失败（PowerShell 不可用）；");
    }
    match run_cmd("query", &["user"]) {
        Ok(out) => r.current_users = parse_query_user(&out),
        Err(e) => r.probe_note.push_str(&format!("query user 不可用: {e}；")),
    }
    if deep {
        // 失败登录：安全日志 4625，需要管理员权限
        let script = "try { (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)} -ErrorAction Stop | Measure-Object).Count } catch { 'DENIED' }";
        match run_cmd(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        ) {
            Ok(out) => {
                let text = out.trim();
                if text == "DENIED" {
                    r.probe_note
                        .push_str("读取安全日志 4625 需要管理员权限，失败登录未统计；");
                } else {
                    r.failures = text.parse::<usize>().ok();
                }
            }
            Err(e) => r.probe_note.push_str(&format!("读取失败登录失败: {e}；")),
        }
    } else {
        r.probe_note
            .push_str("失败登录未统计：精确统计需读取安全日志 4625（需管理员），可点「深度统计」；");
    }
    r.probe_note
        .push_str("Windows 历史登录明细需读取安全日志 4624，本版本仅统计在线会话与失败登录；");
}

/// 解析 macOS `sysctl -n kern.boottime` 输出中的秒数
pub fn parse_boottime_sec(text: &str) -> Option<i64> {
    let idx = text.find("sec =")? + "sec =".len();
    let digits: String = text[idx..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// 解析 `who` 输出为 `user@tty` 列表
pub fn parse_who(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let user = it.next()?;
            let tty = it.next().unwrap_or("-");
            Some(format!("{user}@{tty}"))
        })
        .collect()
}

/// 解析 `last` 输出：登录、仍在线、重启与关机记录
pub fn parse_last(text: &str) -> Vec<AuditSession> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("wtmp") || t.starts_with("btmp") {
            continue;
        }
        let mut it = t.split_whitespace();
        let Some(user) = it.next() else { continue };
        let tty = it.next().unwrap_or("—").to_string();
        let rest = it.collect::<Vec<_>>().join(" ");
        if rest.is_empty() {
            continue;
        }
        let status = if rest.contains("still logged in") {
            "在线"
        } else if user == "reboot" {
            "重启"
        } else if user == "shutdown" {
            "关机"
        } else {
            "已退出"
        };
        out.push(AuditSession {
            user: user.to_string(),
            tty,
            time: rest,
            status: status.to_string(),
        });
        if out.len() >= MAX_SESSIONS {
            break;
        }
    }
    out
}

/// 统计失败认证行数
pub fn count_failures(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("failed to authenticate")
                || l.contains("authentication failure")
                || l.contains("failed password")
        })
        .count()
}

#[cfg(target_os = "windows")]
fn parse_query_user(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let user = it.next()?;
            if user.starts_with('>') {
                return Some(format!("{user}（当前）"));
            }
            Some(user.to_string())
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn parse_iso_epoch(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|t| t.timestamp())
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
        None => "未取到".to_string(),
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

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn run_cmd(path: &str, args: &[&str]) -> Result<String, String> {
    use std::process::{Command, Stdio};
    let out = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{path}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("{path} 退出码 {:?}", out.status.code())
        } else {
            err
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 带超时的命令：超时直接结束子进程并返回错误，避免采集线程无限挂起
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn run_cmd_timeout(path: &str, args: &[&str], secs: u64) -> Result<String, String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{path}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{path} 超时 {secs} 秒未返回，已终止"));
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => return Err(format!("{path} 等待失败: {e}")),
        }
    }
    let mut buf = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut buf);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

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

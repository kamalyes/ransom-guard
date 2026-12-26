//! 系统安全审计（登录与开机）/ Host security audit
//!
//! 回答「谁在什么时间登录过这台机器、机器什么时候启动的、有没有失败登录」，
//! 数据全部来自系统事实源（`last` / `who` / `sysctl kern.boottime` / 安全日志），
//! 命令失败或权限不足时写进 `probe_note`，不猜测、不补零

use std::path::PathBuf;

/// 一条登录 / 开关机会话
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditSession {
    /// 用户名（reboot / shutdown 表示开关机记录）
    pub user: String,
    /// 终端（ttys000 / console / 网络来源等）
    pub tty: String,
    /// 原始时间与时长描述（保留系统格式，便于人工核对）
    pub time: String,
    /// 状态：在线 / 已退出 / 重启 / 关机
    pub status: String,
}

impl AuditSession {
    pub fn summary(&self) -> String {
        format!("{} {} · {} · {}", self.user, self.tty, self.time, self.status)
    }

    /// 界面显示用的终端说明：console → 本机桌面，ttys/pts → 命令行终端，其它视为远程来源
    pub fn display_tty(&self) -> String {
        let t = self.tty.trim();
        if self.user == "reboot" || self.user == "shutdown" || t == "~" {
            return "系统".into();
        }
        if t.eq_ignore_ascii_case("console") {
            return "本机桌面".into();
        }
        if t.starts_with("ttys") || t.starts_with("tty") || t.starts_with("pts/") {
            return "命令行终端".into();
        }
        if t.is_empty() || t == "-" || t == "—" {
            return "—".into();
        }
        format!("远程 {t}")
    }

    /// 界面显示用的时间：把 `last` 的原始格式转成「12-24 03:30 · 仍在线」这类中文描述；
    /// 识别不了的格式原样返回，原始值仍保留在报告里
    pub fn display_time(&self) -> String {
        humanize_last_time(&self.time).unwrap_or_else(|| self.time.clone())
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "user": self.user,
            "tty": self.tty,
            "time": self.time,
            "status": self.status,
        })
    }
}

fn month_num(m: &str) -> Option<u32> {
    const EN: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let l = m.to_ascii_lowercase();
    EN.iter().position(|x| *x == l).map(|i| i as u32 + 1)
}

fn is_clock(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 5 && b[2] == b':' && t[..2].chars().all(|c| c.is_ascii_digit()) && t[3..].chars().all(|c| c.is_ascii_digit())
}

/// `(00:40)` / `(1+02:03)` → 「40 分」「1 天 2 小时 3 分」
fn humanize_duration(d: &str) -> Option<String> {
    let d = d.trim_start_matches('(').trim_end_matches(')');
    let (days, hm) = match d.split_once('+') {
        Some((a, b)) => (a.parse::<u32>().ok()?, b),
        None => (0, d),
    };
    let (h, m) = hm.split_once(':')?;
    let (h, m) = (h.parse::<u32>().ok()?, m.parse::<u32>().ok()?);
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days} 天"));
    }
    if h > 0 {
        parts.push(format!("{h} 小时"));
    }
    if m > 0 || parts.is_empty() {
        parts.push(format!("{m} 分"));
    }
    Some(parts.join(" "))
}

fn humanize_last_time(raw: &str) -> Option<String> {
    let toks: Vec<&str> = raw.split_whitespace().collect();
    let mut i = 0;
    let mut date = None;
    // 跳过星期（英文缩写或单个中文字）
    if let Some(t) = toks.first() {
        let en_week = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
            .contains(&t.to_ascii_lowercase().as_str());
        if en_week || t.chars().count() == 1 {
            i += 1;
        }
    }
    // 英文：Dec 24；中文 locale：12月/20
    if let (Some(m), Some(day)) = (toks.get(i).and_then(|m| month_num(m)), toks.get(i + 1)) {
        let day: u32 = day.parse().ok()?;
        date = Some(format!("{m:02}-{day:02}"));
        i += 2;
    } else if let Some((m, day)) = toks.get(i).and_then(|t| t.split_once("月/")) {
        date = Some(format!("{:02}-{:02}", m.parse::<u32>().ok()?, day.parse::<u32>().ok()?));
        i += 1;
    }
    let clock = toks.get(i).filter(|t| is_clock(t))?;
    i += 1;
    let mut out = match date {
        Some(d) => format!("{d} {clock}"),
        None => clock.to_string(),
    };
    let rest = toks[i..].join(" ");
    let rest = rest.trim();
    if rest.is_empty() {
        return Some(out);
    }
    if rest.starts_with("still logged in") {
        out.push_str(" · 仍在线");
        return Some(out);
    }
    if rest.contains("still running") {
        out.push_str(" · 运行中");
        return Some(out);
    }
    let dur = toks[i..].iter().find(|t| t.starts_with('(')).and_then(|d| humanize_duration(d));
    if rest.starts_with("- crash") {
        out.push_str(" · 异常断开");
    } else if rest.starts_with("- shutdown") || rest.starts_with("- down") {
        out.push_str(" · 已关机");
    } else if rest.contains("gone") {
        out.push_str(" · 未正常退出");
    } else if let Some(end) = toks[i..].iter().skip(1).find(|t| is_clock(t)) {
        out.push_str(&format!(" 至 {end}"));
    } else {
        return None;
    }
    if let Some(d) = dur {
        out.push_str(&format!(" · {d}"));
    }
    Some(out)
}

/// 一次系统安全审计结果
#[derive(Clone, Debug, Default)]
pub struct SysAuditReport {
    pub platform: String,
    /// 开机时间（本地可读格式）
    pub boot: Option<String>,
    /// 开机时间（Unix 秒，便于排序与比对）
    pub boot_epoch: Option<i64>,
    /// 已运行时长
    pub uptime: String,
    /// 当前在线用户（user@tty）
    pub current_users: Vec<String>,
    /// 最近的登录 / 开关机会话（新→旧）
    pub sessions: Vec<AuditSession>,
    /// 时间窗口内失败登录次数（None 表示未取到）
    pub failures: Option<usize>,
    /// 失败登录统计窗口（如「最近 24 小时」）
    pub failure_window: String,
    /// 采集过程中的权限 / 命令失败说明
    pub probe_note: String,
    pub report: Option<PathBuf>,
    pub message: String,
}

impl SysAuditReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "host_security_audit",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": self.platform,
            "boot": self.boot,
            "boot_epoch": self.boot_epoch,
            "uptime": self.uptime,
            "current_users": self.current_users,
            "session_count": self.sessions.len(),
            "sessions": self.sessions.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
            "failures": self.failures,
            "failure_window": self.failure_window,
            "probe_note": self.probe_note,
            "report": self.report.as_ref().map(|p| p.display().to_string()),
            "message": self.message,
            "notice": "登录记录来自系统 wtmp / 安全日志；失败登录可能因隐私设置或权限不足不可见，此时 failures 为 null",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_summary_and_json() {
        let s = AuditSession {
            user: "kamalyes".into(),
            tty: "ttys000".into(),
            time: "日 12月/20 16:30 still logged in".into(),
            status: "在线".into(),
        };
        assert!(s.summary().contains("kamalyes"));
        let v = s.to_json();
        assert_eq!(v["user"], "kamalyes");
        assert_eq!(v["status"], "在线");
    }

    #[test]
    fn report_json_keeps_failures_null_when_unknown() {
        let r = SysAuditReport {
            platform: "macos".into(),
            boot: Some("2026-12-20 09:00:00".into()),
            failures: None,
            failure_window: "最近 24 小时".into(),
            ..Default::default()
        };
        let v = r.to_json();
        assert_eq!(v["kind"], "host_security_audit");
        assert!(v["failures"].is_null());
        assert_eq!(v["session_count"], 0);
    }
}

#[cfg(test)]
mod display_tests {
    use super::AuditSession;

    fn s(user: &str, tty: &str, time: &str) -> AuditSession {
        AuditSession { user: user.into(), tty: tty.into(), time: time.into(), status: String::new() }
    }

    #[test]
    fn last_time_becomes_readable() {
        assert_eq!(s("a", "ttys000", "Thu Dec 24 03:30   still logged in").display_time(), "12-24 03:30 · 仍在线");
        assert_eq!(s("a", "console", "日 12月/20 16:30   still logged in").display_time(), "12-20 16:30 · 仍在线");
        assert_eq!(s("a", "ttys001", "Wed Dec 23 21:05 - 22:45  (01:40)").display_time(), "12-23 21:05 至 22:45 · 1 小时 40 分");
        assert_eq!(s("a", "ttys001", "Mon Dec 21 09:00 - crash (2+03:00)").display_time(), "12-21 09:00 · 异常断开 · 2 天 3 小时");
        assert_eq!(s("a", "x", "something odd").display_time(), "something odd");
    }

    #[test]
    fn tty_becomes_readable() {
        assert_eq!(s("a", "console", "").display_tty(), "本机桌面");
        assert_eq!(s("a", "ttys003", "").display_tty(), "命令行终端");
        assert_eq!(s("reboot", "~", "").display_tty(), "系统");
        assert_eq!(s("a", "10.0.0.8", "").display_tty(), "远程 10.0.0.8");
    }
}

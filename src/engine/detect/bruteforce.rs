//! 远程登录爆破（对标火绒「远程登录防护」、Fail2ban、Windows RDP 防爆破）/ Remote logon brute force
//!
//! 勒索团伙最常见的入口是远程桌面 / SSH / SMB 弱口令爆破。按来源 IP 聚合最近的登录失败：
//! - 同一 IP 5 分钟内失败 ≥ 10 次：高危；≥ 30 次或换了 ≥ 5 个用户名（密码喷洒）：严重，可自动封禁
//! - 同一 IP 失败 ≥ 5 次后又登录成功：严重（可能已被爆破得手）
//!
//! 本机回环与空地址不计（本机程序、计划任务的登录）。

use std::collections::HashMap;

use crate::domain::Severity;

/// 统计窗口
pub const WINDOW_SECS: i64 = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogonEvent {
    pub at: i64,
    pub ip: String,
    pub user: String,
    pub success: bool,
    /// 远程桌面 / 网络共享 / SSH
    pub channel: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub ip: String,
    pub channel: &'static str,
    pub failures: usize,
    pub users: Vec<String>,
    /// 爆破后登录成功的账户
    pub breached_user: Option<String>,
    pub severity: Severity,
}

impl Finding {
    pub fn title(&self) -> &'static str {
        if self.breached_user.is_some() {
            "远程登录爆破后登录成功"
        } else if self.users.len() >= 5 {
            "远程登录密码喷洒"
        } else {
            "远程登录爆破"
        }
    }

    pub fn detail(&self) -> String {
        let users = self.users.iter().take(8).cloned().collect::<Vec<_>>().join("、");
        let mut s = format!("来源 {} 经{}在 5 分钟内登录失败 {} 次，尝试账户：{}", self.ip, self.channel, self.failures, users);
        if self.users.len() > 8 {
            s.push_str(&format!(" 等 {} 个", self.users.len()));
        }
        if let Some(u) = &self.breached_user {
            s.push_str(&format!("；随后以账户「{u}」登录成功，请立即修改该账户密码并检查是否已被远程控制"));
        }
        s
    }

    pub fn attack(&self) -> Vec<String> {
        let mut v = vec![if self.users.len() >= 5 { "T1110.003" } else { "T1110.001" }.to_string()];
        if self.breached_user.is_some() {
            v.push("T1078".into());
        }
        v
    }
}

fn countable_ip(ip: &str) -> bool {
    let ip = ip.trim();
    if ip.is_empty() || ip == "-" {
        return false;
    }
    match ip.parse::<std::net::IpAddr>() {
        Ok(a) => !a.is_loopback() && !a.is_unspecified(),
        Err(_) => false,
    }
}

/// 评估最近的登录事件（窗口为 `now - WINDOW_SECS` 到 `now`）
pub fn assess(events: &[LogonEvent], now: i64) -> Vec<Finding> {
    let recent = events.iter().filter(|e| e.at >= now - WINDOW_SECS && e.at <= now + 60 && countable_ip(&e.ip));
    let mut by_ip: HashMap<&str, Vec<&LogonEvent>> = HashMap::new();
    for e in recent {
        by_ip.entry(e.ip.as_str()).or_default().push(e);
    }
    let mut out = Vec::new();
    for (ip, mut evs) in by_ip {
        evs.sort_by_key(|e| e.at);
        let fails: Vec<&&LogonEvent> = evs.iter().filter(|e| !e.success).collect();
        if fails.is_empty() {
            continue;
        }
        let mut users: Vec<String> = Vec::new();
        for f in &fails {
            let u = f.user.trim().to_string();
            if !u.is_empty() && !users.contains(&u) {
                users.push(u);
            }
        }
        let first_fail = fails[0].at;
        let breached_user = (fails.len() >= 5)
            .then(|| evs.iter().find(|e| e.success && e.at >= first_fail).map(|e| e.user.clone()))
            .flatten();
        let severity = if breached_user.is_some() || fails.len() >= 30 || users.len() >= 5 && fails.len() >= 10 {
            Severity::Critical
        } else if fails.len() >= 10 {
            Severity::High
        } else {
            continue;
        };
        out.push(Finding { ip: ip.to_string(), channel: fails[0].channel, failures: fails.len(), users, breached_user, severity });
    }
    out.sort_by(|a, b| b.failures.cmp(&a.failures).then(a.ip.cmp(&b.ip)));
    out
}

/// 解析 Windows 采集脚本输出：每行「epoch\t事件ID\tIP\t用户\t登录类型」
pub fn parse_windows(text: &str) -> Vec<LogonEvent> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().split('\t').collect();
            if f.len() < 5 {
                return None;
            }
            let channel = match f[4].trim() {
                "10" => "远程桌面",
                "3" => "网络共享 / 远程管理",
                _ => return None,
            };
            Some(LogonEvent { at: f[0].trim().parse().ok()?, ip: f[2].trim().to_string(), user: f[3].trim().to_string(), success: f[1].trim() == "4624", channel })
        })
        .collect()
}

/// 解析 macOS `log show --style syslog` 中 sshd 的认证结果行
pub fn parse_sshd(text: &str) -> Vec<LogonEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(at) = line.get(..19).and_then(|t| chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S").ok()) else { continue };
        let at = at.and_local_timezone(chrono::Local).single().map(|t| t.timestamp()).unwrap_or(0);
        let (success, rest) = if let Some(i) = line.find("Failed password for ").or_else(|| line.find("Failed keyboard-interactive/pam for ")).or_else(|| line.find("Failed publickey for ")) {
            (false, &line[i..])
        } else if let Some(i) = line.find("Invalid user ") {
            (false, &line[i..])
        } else if let Some(i) = line.find("Accepted ") {
            (true, &line[i..])
        } else {
            continue;
        };
        let Some((head, tail)) = rest.split_once(" from ") else { continue };
        let ip = tail.split_whitespace().next().unwrap_or("").to_string();
        let user = head
            .trim_start_matches("Invalid user ")
            .rsplit(" for ")
            .next()
            .unwrap_or("")
            .trim_start_matches("invalid user ")
            .split_whitespace()
            .last()
            .unwrap_or("")
            .to_string();
        out.push(LogonEvent { at, ip, user, success, channel: "SSH" });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(at: i64, ip: &str, user: &str, success: bool) -> LogonEvent {
        LogonEvent { at, ip: ip.into(), user: user.into(), success, channel: "远程桌面" }
    }

    #[test]
    fn brute_force_spraying_and_breach_are_graded() {
        let now = 10_000;
        let mut evs = Vec::new();
        for i in 0..12 {
            evs.push(ev(now - 200 + i, "45.33.1.2", "administrator", false));
        }
        for (i, u) in ["admin", "test", "user", "sa", "backup", "scan"].iter().enumerate() {
            for k in 0..2 {
                evs.push(ev(now - 100 + i as i64 * 2 + k, "103.1.2.3", u, false));
            }
        }
        for i in 0..6 {
            evs.push(ev(now - 50 + i, "10.0.0.9", "bob", false));
        }
        evs.push(ev(now - 30, "10.0.0.9", "bob", true));
        // 本机与很久以前的失败不计
        for i in 0..40 {
            evs.push(ev(now - 10 + i % 5, "127.0.0.1", "svc", false));
            evs.push(ev(now - 4000, "8.8.8.8", "x", false));
        }
        let got = assess(&evs, now);
        let by = |ip: &str| got.iter().find(|f| f.ip == ip).cloned();
        assert_eq!(by("45.33.1.2").map(|f| f.severity), Some(Severity::High));
        let spray = by("103.1.2.3").unwrap();
        assert_eq!(spray.severity, Severity::Critical);
        assert_eq!(spray.title(), "远程登录密码喷洒");
        let breach = by("10.0.0.9").unwrap();
        assert_eq!(breach.breached_user.as_deref(), Some("bob"));
        assert_eq!(breach.severity, Severity::Critical);
        assert!(by("127.0.0.1").is_none() && by("8.8.8.8").is_none());
    }

    #[test]
    fn a_few_typos_are_not_brute_force() {
        let evs: Vec<_> = (0..4).map(|i| ev(100 + i, "192.168.1.20", "me", false)).chain([ev(110, "192.168.1.20", "me", true)]).collect();
        assert!(assess(&evs, 200).is_empty());
    }

    #[test]
    fn parses_windows_and_sshd_logs() {
        let win = "1766600000\t4625\t45.33.1.2\tAdministrator\t10\n1766600001\t4625\t-\tSYSTEM\t5\n1766600002\t4624\t10.0.0.3\tbob\t3\n";
        let w = parse_windows(win);
        assert_eq!(w.len(), 2);
        assert_eq!((w[0].channel, w[0].success, w[0].user.as_str()), ("远程桌面", false, "Administrator"));
        assert!(w[1].success);
        let mac = "2026-12-24 10:00:01.123456+0800  localhost sshd-session[812]: Failed password for root from 45.33.1.2 port 50122 ssh2\n\
2026-12-24 10:00:02.123456+0800  localhost sshd-session[813]: Invalid user oracle from 45.33.1.2 port 50124\n\
2026-12-24 10:00:03.123456+0800  localhost sshd-session[814]: Failed password for invalid user test from 45.33.1.2 port 50126 ssh2\n\
2026-12-24 10:00:09.123456+0800  localhost sshd-session[815]: Accepted publickey for bob from 192.168.1.5 port 50130 ssh2\n\
2026-12-24 10:00:10.123456+0800  localhost sshd-session[816]: Connection closed by 45.33.1.2 port 50132\n";
        let m = parse_sshd(mac);
        let users: Vec<_> = m.iter().map(|e| (e.user.as_str(), e.ip.as_str(), e.success)).collect();
        assert_eq!(users, vec![("root", "45.33.1.2", false), ("oracle", "45.33.1.2", false), ("test", "45.33.1.2", false), ("bob", "192.168.1.5", true)]);
    }
}

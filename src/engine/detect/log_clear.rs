//! 事件日志被清空（MITRE T1070.001，对标 Sysmon / Elastic「安全日志清除」规则）/ Event log cleared
//!
//! 入侵者得手后清日志掩盖痕迹，勒索软件常在加密前把所有日志清一遍。命令行规则只认得 `wevtutil cl`，
//! 换成 PowerShell `Clear-EventLog`、直接调 API 或改名工具就漏了；但无论用什么办法清，
//! 系统都会留下一条「日志已清除」事件：安全日志是 1102，其它日志在系统日志里记为 104。
//! - 安全日志被清空：严重；
//! - 其它日志（系统、PowerShell、Sysmon…）被清空：高危；
//! - 几分钟内清了 3 个以上日志：严重（成批清日志是勒索软件的典型动作）。

use crate::domain::Severity;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleared {
    pub time: i64,
    pub log: String,
    pub user: String,
}

/// 解析采集脚本输出：每行 `unix秒 \t 日志名 \t 操作账户`
pub fn parse(text: &str) -> Vec<Cleared> {
    text.lines()
        .filter_map(|l| {
            let mut c = l.trim_end_matches('\r').split('\t');
            let time = c.next()?.trim().parse().ok()?;
            let log = c.next()?.trim().to_string();
            let user = c.next().unwrap_or_default().trim().to_string();
            (!log.is_empty()).then_some(Cleared { time, log, user })
        })
        .collect()
}

/// 一批清除事件的告警：(级别, 标题, 详情)
pub fn judge(events: &[Cleared]) -> Option<(Severity, &'static str, String)> {
    if events.is_empty() {
        return None;
    }
    let mut logs: Vec<&str> = events.iter().map(|e| e.log.as_str()).collect();
    logs.sort();
    logs.dedup();
    let users: Vec<&str> = {
        let mut u: Vec<&str> = events.iter().map(|e| e.user.as_str()).filter(|u| !u.is_empty()).collect();
        u.sort();
        u.dedup();
        u
    };
    let who = if users.is_empty() { String::new() } else { format!("，操作账户 {}", users.join("、")) };
    let list = if logs.len() > 6 { format!("{} 等 {} 个日志", logs[..6].join("、"), logs.len()) } else { logs.join("、") };
    if logs.len() >= 3 {
        return Some((Severity::Critical, "成批清空事件日志", format!("{list} 在几分钟内被清空{who}；勒索软件常在加密前这样抹掉痕迹")));
    }
    if logs.iter().any(|l| l.eq_ignore_ascii_case("security")) {
        return Some((Severity::Critical, "安全日志被清空", format!("{list} 被清空{who}；登录、提权等入侵记录随之消失")));
    }
    Some((Severity::High, "事件日志被清空", format!("{list} 被清空{who}")))
}

pub fn attack() -> Vec<String> {
    vec!["T1070.001".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_grades() {
        let v = parse("1767000000\tSecurity\tadmin\r\n1767000001\tSystem\t\nbad line\n");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], Cleared { time: 1767000000, log: "Security".into(), user: "admin".into() });
        let (sev, title, detail) = judge(&v[..1]).unwrap();
        assert_eq!((sev, title), (Severity::Critical, "安全日志被清空"));
        assert!(detail.contains("admin"));
        assert_eq!(judge(&v[1..]).unwrap().0, Severity::High);
        assert!(judge(&[]).is_none());
    }

    #[test]
    fn mass_clearing_is_critical() {
        let logs = ["Application", "System", "Windows PowerShell", "Microsoft-Windows-Sysmon/Operational"];
        let v: Vec<Cleared> = logs.iter().map(|l| Cleared { time: 1, log: (*l).into(), user: "x".into() }).collect();
        let (sev, title, detail) = judge(&v).unwrap();
        assert_eq!((sev, title), (Severity::Critical, "成批清空事件日志"));
        assert!(detail.contains("Sysmon"));
    }
}

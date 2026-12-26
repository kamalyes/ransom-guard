//! 远程登录爆破防护（对标火绒「远程登录防护」、Fail2ban）/ Remote logon brute-force guard
//!
//! 每分钟读取最近 6 分钟的远程登录事件，交给 [`bruteforce::assess`]；
//! 发现爆破即告警（ATT&CK T1110），严重级（密码喷洒 / 大量失败 / 爆破后登录成功）
//! 在开启「自动封禁 IP」时由统一执行器按 TTL 封禁来源 IP。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::detect::bruteforce;
use crate::engine::respond::policy::Action;
use crate::engine::state::Shared;

const INTERVAL: Duration = Duration::from_secs(60);
const LOOKBACK_MINUTES: u32 = 6;

/// 处理一次评估结果：告警并对严重项触发自动处置。返回新产生的告警数
pub fn handle(shared: &Arc<Mutex<Shared>>, findings: &[bruteforce::Finding]) -> usize {
    let mut actions = Vec::new();
    {
        let mut s = shared.lock().unwrap();
        let bucket = chrono::Local::now().timestamp() / 600;
        for f in findings {
            let dedup = format!("brute:{}:{}:{bucket}", f.ip, f.breached_user.is_some());
            if let Some(id) = s.raise_tagged(f.severity, "网络", f.title(), &f.detail(), None, Some(f.ip.clone()), dedup, f.attack()) {
                actions.push(Action { id, pid: None, ip: Some(f.ip.clone()), sev: f.severity, expected_exe: None });
            }
        }
        if !actions.is_empty() {
            crate::domain::refresh_risk(&mut s);
        }
    }
    let n = actions.len();
    if n > 0 {
        let settings = shared.lock().unwrap().settings.clone();
        crate::engine::respond::executor::apply_actions(shared, &settings, actions);
    }
    n
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    let mut warn = super::periodic::WarnOnce::default();
    super::periodic::every(shared, "logon-guard", INTERVAL, move |shared| {
        match crate::platform::logins::recent_remote_logons(LOOKBACK_MINUTES) {
            Ok(events) => {
                let findings = bruteforce::assess(&events, chrono::Local::now().timestamp());
                handle(shared, &findings);
            }
            Err(e) => warn.warn(shared, || format!("远程登录爆破防护：读取登录日志失败（{e}），稍后重试")),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    #[test]
    fn findings_raise_deduplicated_alerts_with_attack_tags() {
        // 演示模式：不打开本机告警数据库、不写审计日志、执行器不做真实封禁，测试不碰任何真实数据
        let shared = Shared::armed_for_test();
        let f = bruteforce::Finding {
            ip: "203.0.113.7".into(),
            channel: "远程桌面",
            failures: 42,
            users: vec!["administrator".into(), "admin".into()],
            breached_user: None,
            severity: Severity::Critical,
        };
        assert_eq!(handle(&shared, &[f.clone()]), 1);
        assert_eq!(handle(&shared, &[f]), 0, "10 分钟内同一来源不重复告警");
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title == "远程登录爆破").expect("应产生告警");
        assert_eq!(a.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(a.severity, Severity::Critical);
        assert!(a.detail.contains("42 次"), "{}", a.detail);
    }
}

//! 事件日志清除监控（仅 Windows）/ Event log clear monitor
//!
//! 每分钟读一次最近 3 分钟的「日志已清除」事件，新出现的一批合在一起交给 [`log_clear::judge`]：
//! 成批清日志会合成一条「成批清空」告警，而不是刷出一串。需要管理员权限读安全日志（守护进程具备）。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::engine::detect::log_clear::{self, Cleared};
use crate::engine::state::Shared;

/// 上报一批新出现的清除事件，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, batch: &[Cleared]) -> bool {
    let Some((sev, title, detail)) = log_clear::judge(batch) else { return false };
    let mut s = shared.lock().unwrap();
    let first = batch.iter().map(|e| e.time).min().unwrap_or_default();
    let dedup = format!("logclear:{title}:{first}");
    s.raise_scored(sev, "防御规避", title, &detail, None, None, dedup, log_clear::attack()).is_some()
}

/// 启动后台线程（仅 Windows）
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "windows") {
        return;
    }
    let mut seen: HashSet<(i64, String)> = HashSet::new();
    super::periodic::every(shared, "log-clear-guard", std::time::Duration::from_secs(60), move |shared| {
        if let Ok(events) = crate::platform::logins::recent_log_clears(3) {
            let fresh: Vec<Cleared> = events.into_iter().filter(|e| seen.insert((e.time, e.log.clone()))).collect();
            if !fresh.is_empty() {
                report(shared, &fresh);
            }
            // 只记最近 10 分钟，避免集合无限增长
            let horizon = chrono::Utc::now().timestamp() - 600;
            seen.retain(|(t, _)| *t >= horizon);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    #[test]
    fn batch_becomes_one_alert() {
        let shared = Shared::armed_for_test();
        let batch: Vec<Cleared> = ["Security", "System", "Application"].iter().map(|l| Cleared { time: 100, log: (*l).into(), user: "evil".into() }).collect();
        assert!(report(&shared, &batch));
        assert!(!report(&shared, &batch), "同一批不重复报");
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].severity, Severity::Critical);
        assert_eq!(s.alerts[0].title, "成批清空事件日志");
    }
}

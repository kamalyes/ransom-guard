//! 隐私授权监控 / Privacy grant monitor
//!
//! 每分钟读一次隐私授权，按范围（当前用户 / 所有用户）各自与持久化基线对比：
//! 新增的可疑授权（临时目录里的程序、脚本解释器拿到高危权限）告警，正常授权只记日志。
//! 某个范围这次读不到（例如还没给「完全磁盘访问」）就跳过它，不会把它的授权当成删除再新增。
//! 运行在界面进程：要读当前登录用户的 TCC.db / HKCU。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::domain::Severity;
use crate::engine::detect::baseline::Baseline;
use crate::engine::detect::tcc::{self, Grant};
use crate::engine::state::Shared;

const INTERVAL: Duration = Duration::from_secs(60);

/// 处理一条新增授权，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, g: &Grant) -> bool {
    let mut s = shared.lock().unwrap();
    if !g.allowed {
        return false;
    }
    let risk = g.risk().filter(|(sev, _)| matches!(sev, Severity::Critical | Severity::High | Severity::Medium));
    let Some((sev, why)) = risk else {
        s.log(format!("隐私权限: 新授予「{}」给 {}（{}）", g.label(), g.client, g.scope));
        return false;
    };
    let dedup = format!("tcc:{}", g.key());
    s.raise_scored(sev, "隐私", &tcc::title(g), &tcc::detail(g, &why), None, None, dedup, tcc::attack(g)).is_some()
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    let dir = crate::config::paths::config_dir();
    let mut baselines: Vec<(String, Baseline)> = Vec::new();
    super::periodic::every(shared, "tcc-guard", INTERVAL, move |shared| {
        let r = crate::platform::tcc::read();
        for scope in &r.scopes {
            let idx = match baselines.iter().position(|(s, _)| s == scope) {
                Some(i) => i,
                None => {
                    let file = if scope == "所有用户" { "tcc_baseline_system.json" } else { "tcc_baseline_user.json" };
                    baselines.push((scope.clone(), Baseline::load(dir.join(file))));
                    baselines.len() - 1
                }
            };
            let current: Vec<Grant> = r.grants.iter().filter(|g| &g.scope == scope).cloned().collect();
            for g in baselines[idx].1.diff(&current) {
                report(shared, &g);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(service: &str, client: &str) -> Grant {
        Grant { service: service.into(), client: client.into(), is_path: client.starts_with('/'), scope: "所有用户".into(), allowed: true, name: String::new() }
    }

    #[test]
    fn alerts_risky_grants_and_logs_normal_ones() {
        let shared = Shared::armed_for_test();
        assert!(report(&shared, &g("kTCCServiceScreenCapture", "/private/tmp/.cache/agent")));
        assert!(!report(&shared, &g("kTCCServiceScreenCapture", "/private/tmp/.cache/agent")), "同一授权只报一次");
        assert!(!report(&shared, &g("kTCCServiceCamera", "us.zoom.xos")));
        // 已删除程序的残留授权只在页面提示，不告警
        assert!(!report(&shared, &g("kTCCServiceCamera", "/Applications/NoSuch-RG-Test.app/Contents/MacOS/x")));
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].title, "新授予「屏幕录制」权限：agent");
        assert_eq!(s.alerts[0].severity, Severity::High);
    }
}

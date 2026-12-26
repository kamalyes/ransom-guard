//! 动态库注入告警（macOS，由 ESF 进程启动事件驱动）/ DYLD injection alerts
//!
//! ESF helper 在进程启动时把 DYLD_* 环境变量回传（`esf_exec`），交给 [`dyld_inject::judge`] 定级后告警。
//! 没有 ESF entitlement 时这条链路不工作：新版 macOS 不再让普通程序读取别的进程的环境变量。

use std::sync::{Arc, Mutex};

use crate::engine::detect::dyld_inject::{self, Injection};
use crate::engine::state::Shared;

/// ESF 回传一次带 DYLD_* 变量的进程启动
pub fn on_exec(shared: &Arc<Mutex<Shared>>, pid: u32, exe: &str, env: &[String]) {
    for inj in dyld_inject::judge(env, |p| std::path::Path::new(p).exists()) {
        report(shared, pid, exe, &inj);
    }
}

/// 上报一次注入，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, pid: u32, exe: &str, inj: &Injection) -> bool {
    let mut s = shared.lock().unwrap();
    // 同一程序被同一个库注入只报一次（proxychains 这类工具每次运行都是新 PID）
    let dedup = format!("dyld:{}:{}", exe, inj.library);
    s.raise_scored(inj.severity, "进程", dyld_inject::title(inj), &dyld_inject::detail(pid, exe, inj), Some(pid), None, dedup, dyld_inject::attack(inj)).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    fn shared() -> Arc<Mutex<Shared>> {
        let shared = Shared::armed_for_test();
        shared
    }

    #[test]
    fn reports_once_per_program_and_library() {
        let shared = shared();
        let inj = Injection { variable: "DYLD_INSERT_LIBRARIES".into(), library: "/tmp/.k/hook.dylib".into(), severity: Severity::Critical, why: "x".into() };
        assert!(report(&shared, 100, "/Applications/Safari.app/Contents/MacOS/Safari", &inj));
        assert!(!report(&shared, 101, "/Applications/Safari.app/Contents/MacOS/Safari", &inj), "同一程序换了 PID 不重复报");
        assert!(report(&shared, 102, "/Applications/Slack.app/Contents/MacOS/Slack", &inj));
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 2);
        assert!(s.alerts.iter().any(|a| a.pid == Some(100)));
    }

    /// ESF helper 一行 esf_exec 从解析到告警的完整链路
    #[test]
    fn esf_exec_line_raises_alert() {
        let shared = shared();
        let line = r#"{"event":"esf_exec","pid":4321,"ppid":1,"path":"/Applications/Slack.app/Contents/MacOS/Slack","args":["Slack","--x"],"env":["DYLD_INSERT_LIBRARIES=/private/tmp/.k/hook.dylib"]}"#;
        let Some(crate::engine::sensors::esf_native::NativeEvent::Exec { pid, ppid, path, args, env }) = crate::engine::sensors::esf_native::parse_line(line).unwrap() else {
            panic!("esf_exec 未解析")
        };
        assert_eq!((ppid, args.join(" ").as_str()), (1, "Slack --x"));
        on_exec(&shared, pid, &path, &env);
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title.starts_with("动态库注入")).expect("应告警");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.pid, Some(4321));
        assert!(a.detail.contains("hook.dylib"));
    }
}

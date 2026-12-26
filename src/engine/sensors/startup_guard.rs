//! 启动项防护 / Startup guard
//!
//! 每 5 秒读一次 Run 注册表与启动文件夹，每 60 秒读一次计划任务，与持久化的基线对比，
//! 新增项交给 [`startup_watch::assess`] 定级告警。运行在界面进程：需要读取当前登录用户的 HKCU。
//!
//! macOS 的 LaunchAgents / LaunchDaemons 由文件监控实时覆盖，这里只盯冷门驻留点（登录钩子、emond 规则、
//! 旧式启动项）与 App 包内注册的后台登录项（BTM），在守护进程里以 root 每分钟比对一次，用独立基线文件：升级后首次运行只建基线，不把已有项当新增

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::domain::Severity;
use crate::engine::detect::baseline::Baseline;
use crate::engine::detect::startup_watch::{self, StartupItem};
use crate::engine::state::Shared;

const QUICK: Duration = Duration::from_secs(5);
const TASKS: Duration = Duration::from_secs(60);

/// 处理一个新增启动项，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, item: &StartupItem) -> bool {
    let mut s = shared.lock().unwrap();
    let Some((sev, why)) = startup_watch::assess(item) else {
        s.log(format!("启动项防护: 新增系统计划任务 {} => {}", item.name, item.command));
        return false;
    };
    let dedup = format!("startup:{}", item.key());
    if !s.settings.shield_enabled || s.already_raised(&dedup) {
        return false;
    }
    // 命令本身是攻击手法：按「发现病毒自动隔离」设置自动禁用（演示模式不动系统）
    let act = sev == Severity::Critical && s.settings.auto_quarantine && !s.settings.demo;
    let outcome = act.then(|| match crate::engine::respond::startup::disable(item, true) {
        Ok(()) => "已自动禁用，可在「安全工具 → 启动项」恢复".to_string(),
        Err(e) => format!("自动禁用失败：{e}"),
    });
    let detail = startup_watch::detail(item, &why, outcome.as_deref());
    s.raise_scored(sev, "持久化", &startup_watch::title(item, sev), &detail, None, None, dedup, startup_watch::attack(item)).is_some()
}

/// 启动后台线程（仅 Windows）
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "windows") {
        return;
    }
    std::thread::Builder::new()
        .name("startup-guard".into())
        .spawn(move || {
            let mut baseline = Baseline::load(crate::config::paths::config_dir().join("startup_baseline.json"));
            let mut tasks: Vec<StartupItem> = crate::platform::startup::task_items();
            let mut next_tasks = Instant::now() + TASKS;
            loop {
                if shared.lock().unwrap().settings.shield_enabled {
                    if Instant::now() >= next_tasks {
                        tasks = crate::platform::startup::task_items();
                        next_tasks = Instant::now() + TASKS;
                    }
                    let mut all = crate::platform::startup::quick_items();
                    all.extend(tasks.iter().cloned());
                    for item in baseline.diff(&all) {
                        report(&shared, &item);
                    }
                }
                std::thread::sleep(QUICK);
            }
        })
        .ok();
}

/// macOS：守护进程里比对冷门驻留点
pub fn start_root_items(shared: Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let mut baseline = Baseline::load(crate::config::paths::config_dir().join("startup_baseline_root.json"));
    super::periodic::every(shared, "startup-root-guard", TASKS, move |shared| {
        let rare: Vec<StartupItem> = crate::platform::startup::quick_items().into_iter().filter(startup_watch::is_root_item).collect();
        for item in baseline.diff(&rare) {
            report(shared, &item);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_by_severity_and_logs_system_tasks() {
        let shared = Shared::armed_for_test();
        let evil = StartupItem { location: "HKCU\\Run".into(), name: "upd".into(), command: "powershell -enc SQBFAFgA".into(), path: String::new() };
        let sys = StartupItem { location: "计划任务".into(), name: "\\Microsoft\\Windows\\X".into(), command: "%windir%\\system32\\x.exe".into(), path: String::new() };
        assert!(report(&shared, &evil));
        assert!(!report(&shared, &evil), "同一启动项不重复告警");
        assert!(!report(&shared, &sys));
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].severity, Severity::Critical);
        assert!(s.alerts[0].title.contains("新增可疑启动项"));
    }
}

//! 剪贴板劫持防护 / Clipboard hijack guard
//!
//! 运行在界面进程（登录用户会话）里：每 200 毫秒看一次剪贴板变化计数，变化时读取内容交给
//! [`clipboard::Watcher`]；发现钱包地址被调包，立即把剪贴板恢复成用户复制的地址并告警。
//! Windows 能取到写入剪贴板的进程，告警里可直接结束它。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::domain::Severity;
use crate::engine::detect::clipboard::{Swap, Watcher};
use crate::engine::state::Shared;

const POLL: Duration = Duration::from_millis(200);

/// 处理一次调包，返回是否产生新告警
pub fn handle(shared: &Arc<Mutex<Shared>>, swap: &Swap, restored: bool, pid: Option<u32>) -> bool {
    let mut s = shared.lock().unwrap();
    let who = pid
        .and_then(|p| s.procs.iter().find(|x| x.process_id == p).map(|x| format!("写入进程 {}（PID {p}） | ", x.name)))
        .unwrap_or_default();
    let detail = format!("{who}{}", swap.detail(restored));
    let dedup = format!("clip:{}:{}", swap.replaced, chrono::Local::now().timestamp() / 600);
    s.raise_scored(Severity::Critical, "隐私", swap.title(), &detail, pid, None, dedup, swap.attack()).is_some()
}

/// 启动后台线程（仅界面进程调用）
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    std::thread::Builder::new()
        .name("clipboard-guard".into())
        .spawn(move || {
            let mut w = Watcher::default();
            let mut seen = crate::platform::clipboard::change_count();
            // 自己恢复剪贴板产生的那次变化不再判定
            let mut ours: Option<i64> = None;
            loop {
                std::thread::sleep(POLL);
                let now = crate::platform::clipboard::change_count();
                if now == seen {
                    continue;
                }
                seen = now;
                if now.is_some() && now == ours {
                    continue;
                }
                if !shared.lock().unwrap().settings.shield_enabled {
                    continue;
                }
                let Some(text) = crate::platform::clipboard::read_text() else {
                    w.changed("", Instant::now());
                    continue;
                };
                let Some(swap) = w.changed(&text, Instant::now()) else { continue };
                let pid = crate::platform::clipboard::owner_pid().filter(|p| *p != std::process::id());
                let restored = crate::platform::clipboard::write_text(&swap.original);
                if restored {
                    ours = crate::platform::clipboard::change_count();
                    seen = ours;
                }
                handle(&shared, &swap, restored, pid);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::detect::clipboard::Coin;

    #[test]
    fn swap_raises_critical_alert_once() {
        let shared = Shared::armed_for_test();
        let swap = Swap {
            coin: Coin::Ethereum,
            original: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e".into(),
            replaced: "0x9999999999999999999999999999999999999999".into(),
            elapsed: Duration::from_millis(90),
        };
        assert!(handle(&shared, &swap, true, None));
        assert!(!handle(&shared, &swap, true, None), "同一攻击地址十分钟内不重复告警");
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title.contains("调包")).unwrap();
        assert_eq!(a.severity, Severity::Critical);
        assert!(a.detail.contains("0x742d…38f44e") && !a.detail.contains("0x742d35Cc6634C0532925a3b844Bc454e4438f44e"));
    }
}

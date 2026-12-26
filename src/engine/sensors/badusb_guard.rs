//! BadUSB 防护 / BadUSB guard
//!
//! 每 2 秒对比一次 USB 键盘列表；有新键盘插入后进入 [`badusb::WINDOW`] 观察窗口，
//! 窗口内每 0.5 秒看一次新进程，新键盘后紧跟着启动终端 / 脚本解释器即判定为键盘注入。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::domain::Severity;
use crate::engine::detect::attribution;
use crate::engine::detect::badusb::{self, Injection, Keyboard, Watcher};
use crate::engine::state::Shared;

const DEVICE_INTERVAL: Duration = Duration::from_secs(2);
const PROC_INTERVAL: Duration = Duration::from_millis(500);

/// 新插入的键盘：开发板厂商号告警，其余只记日志
pub fn on_new_keyboard(shared: &Arc<Mutex<Shared>>, kb: &Keyboard) -> bool {
    let mut s = shared.lock().unwrap();
    match badusb::dev_board_finding(kb) {
        Some((sev, title, detail)) => {
            let dedup = format!("badusb-dev:{}:{}", kb.key, chrono::Local::now().timestamp() / 3600);
            s.raise_scored(sev, "外设", &title, &detail, None, None, dedup, vec!["T1200".into()]).is_some()
        }
        None => {
            s.log(format!("外设防护: 新键盘接入 {}，{} 秒内若自动打开终端将判定为 BadUSB", kb.label(), badusb::WINDOW.as_secs()));
            false
        }
    }
}

/// 判定为键盘注入
pub fn on_injection(shared: &Arc<Mutex<Shared>>, hit: &Injection) -> bool {
    let mut s = shared.lock().unwrap();
    let dedup = format!("badusb:{}:{}", hit.keyboard.key, hit.pid);
    s.raise_scored(Severity::Critical, "外设", &hit.title(), &hit.detail(), Some(hit.pid), None, dedup, hit.attack()).is_some()
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    std::thread::Builder::new()
        .name("badusb-guard".into())
        .spawn(move || {
            let mut w = Watcher::default();
            let mut seen: HashSet<u32> = HashSet::new();
            let mut next_device = Instant::now();
            loop {
                let now = Instant::now();
                let enabled = shared.lock().unwrap().settings.shield_enabled;
                if enabled && now >= next_device {
                    next_device = now + DEVICE_INTERVAL;
                    if let Ok(list) = crate::platform::usb_hid::keyboards() {
                        let was_armed = w.armed(now);
                        let fresh = w.observe(&list, now);
                        if !fresh.is_empty() && !was_armed {
                            // 进入观察窗口：已在运行的进程不算
                            seen = attribution::list_procs().into_iter().map(|(p, _)| p).collect();
                        }
                        for kb in &fresh {
                            on_new_keyboard(&shared, kb);
                        }
                    }
                }
                if enabled && w.armed(now) {
                    for (pid, _) in attribution::list_procs() {
                        if seen.insert(pid) {
                            if let Some(hit) = attribution::exe_path(pid).and_then(|exe| w.suspect(&exe, pid, Instant::now())) {
                                on_injection(&shared, &hit);
                            }
                        }
                    }
                }
                std::thread::sleep(PROC_INTERVAL);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> Arc<Mutex<Shared>> {
        let shared = Shared::armed_for_test();
        shared
    }

    fn kb(vid: u16) -> Keyboard {
        Keyboard { key: format!("{vid:04x}:0001@1"), name: "Keyboard".into(), vendor_id: vid, product_id: 1 }
    }

    #[test]
    fn dev_board_keyboard_alerts_but_ordinary_only_logs() {
        let shared = shared();
        assert!(!on_new_keyboard(&shared, &kb(0x046d)), "罗技键盘只记日志");
        assert!(on_new_keyboard(&shared, &kb(0x2e8a)));
        assert!(!on_new_keyboard(&shared, &kb(0x2e8a)), "同一小时不重复");
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert!(s.alerts[0].detail.contains("Raspberry Pi Pico"));
    }

    #[test]
    fn injection_raises_critical_with_pid() {
        let shared = shared();
        let t0 = Instant::now();
        let mut w = Watcher::default();
        w.observe(&[], t0);
        w.observe(&[kb(0x046d)], t0);
        let hit = w.suspect(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 4321, t0 + Duration::from_secs(3)).unwrap();
        assert!(on_injection(&shared, &hit));
        let s = shared.lock().unwrap();
        let a = &s.alerts[0];
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.pid, Some(4321));
        assert!(a.detail.contains("powershell.exe") && a.detail.contains("拔掉"));
    }
}

//! 轮询型传感器的公共后台线程：防护开着才跑一轮，关着只等下一轮
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::state::Shared;

/// 起一个名为 `name` 的线程，每隔 `interval` 在实时防护开启时调用一次 `tick`
pub fn every<F>(shared: Arc<Mutex<Shared>>, name: &str, interval: Duration, mut tick: F)
where
    F: FnMut(&Arc<Mutex<Shared>>) + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || loop {
            if shield_on(&shared) {
                tick(&shared);
            }
            std::thread::sleep(interval);
        })
        .ok();
}

fn shield_on(shared: &Arc<Mutex<Shared>>) -> bool {
    shared.lock().unwrap().settings.shield_enabled
}

/// 数据源读取失败只记一次日志，之后静默重试
#[derive(Default)]
pub struct WarnOnce(bool);

impl WarnOnce {
    pub fn warn(&mut self, shared: &Arc<Mutex<Shared>>, msg: impl FnOnce() -> String) {
        if !self.0 {
            self.0 = true;
            shared.lock().unwrap().log(msg());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn ticks_only_while_shield_is_on() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.shield_enabled = false;
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        every(shared.clone(), "periodic-test", Duration::from_millis(10), move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(n.load(Ordering::SeqCst), 0);
        shared.lock().unwrap().settings.shield_enabled = true;
        std::thread::sleep(Duration::from_millis(120));
        assert!(n.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn warn_once_logs_a_single_line() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        let before = shared.lock().unwrap().auto_log.len();
        let mut w = WarnOnce::default();
        w.warn(&shared, || "读取失败".into());
        w.warn(&shared, || "读取失败".into());
        assert_eq!(shared.lock().unwrap().auto_log.len(), before + 1);
    }
}

//! 备份快照监控 / Backup snapshot monitor
//!
//! 定时列一次本地快照（macOS APFS 本地快照 / Windows 卷影副本），与上一轮比较，交给 [`snapshot_watch::judge`]。
//! Windows 列卷影副本要起 PowerShell，间隔放宽到 2 分钟；读取失败的一轮跳过，不当成「快照没了」。

use std::sync::{Arc, Mutex};

use crate::domain::backup::SnapshotItem;
use crate::engine::detect::snapshot_watch::{self, Vanished};
use crate::engine::state::Shared;

/// 上报一次快照消失，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, v: &Vanished) -> bool {
    let mut s = shared.lock().unwrap();
    let dedup = format!("snapshot:{}:{}", v.title, v.detail);
    s.raise_scored(v.severity, "备份", v.title, &v.detail, None, None, dedup, snapshot_watch::attack()).is_some()
}

/// 启动后台线程（macOS / Windows）
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    let interval = std::time::Duration::from_secs(if cfg!(target_os = "windows") { 120 } else { 60 });
    std::thread::Builder::new()
        .name("snapshot-guard".into())
        .spawn(move || {
            let mut prev: Option<Vec<SnapshotItem>> = None;
            loop {
                if shared.lock().unwrap().settings.shield_enabled {
                    let (cur, _tool, err) = crate::platform::backup::local_snapshots();
                    if err.is_empty() {
                        let mut cur = cur;
                        if let Some(old) = &prev {
                            if snapshot_watch::judge(old, &cur, || None).is_some() {
                                // 隔几秒再读一次确认：删除是永久的，一次读取异常不该触发告警
                                std::thread::sleep(std::time::Duration::from_secs(5));
                                let (again, _, err) = crate::platform::backup::local_snapshots();
                                if !err.is_empty() {
                                    std::thread::sleep(interval);
                                    continue;
                                }
                                if let Some(v) = snapshot_watch::judge(old, &again, crate::platform::backup::system_disk_free_ratio) {
                                    report(&shared, &v);
                                }
                                cur = again;
                            }
                        }
                        prev = Some(cur);
                    }
                }
                std::thread::sleep(interval);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    #[test]
    fn reports_once() {
        let shared = Shared::armed_for_test();
        let v = Vanished { severity: Severity::Critical, title: "备份快照被全部删除", detail: "4 个本地快照".into() };
        assert!(report(&shared, &v));
        assert!(!report(&shared, &v));
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].category, "备份");
    }
}

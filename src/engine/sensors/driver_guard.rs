//! 漏洞驱动防护 / Vulnerable driver guard
//!
//! 每 30 秒读取已加载驱动列表；新出现的驱动计算 SHA-256 后对照 LOLDrivers 名单，命中即告警。
//! 同一路径、大小、修改时间不变时不重复计算。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::engine::detect::byovd::Finding;
use crate::engine::state::Shared;

const INTERVAL: Duration = Duration::from_secs(30);

fn sha256_file(path: &str) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    Some(Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect())
}

/// 对比驱动列表，返回命中项；`cache` 记录已检查过的 (路径 → (大小, 修改时间))
pub fn check(paths: &[String], cache: &mut HashMap<String, (u64, Option<SystemTime>)>) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in paths {
        let Ok(meta) = std::fs::metadata(p) else { continue };
        let stamp = (meta.len(), meta.modified().ok());
        if cache.get(p) == Some(&stamp) {
            continue;
        }
        cache.insert(p.clone(), stamp);
        if let Some(f) = sha256_file(p).and_then(|h| Finding::check(p, &h)) {
            out.push(f);
        }
    }
    out
}

pub fn report(shared: &Arc<Mutex<Shared>>, f: &Finding) -> bool {
    let mut s = shared.lock().unwrap();
    let dedup = format!("byovd:{}", f.sha256);
    s.raise_scored(f.severity(), "进程", &f.loaded_title(), &f.loaded_detail(), None, None, dedup, f.attack()).is_some()
}

/// 启动后台线程（仅 Windows）
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "windows") {
        return;
    }
    let mut cache = HashMap::new();
    super::periodic::every(shared, "driver-guard", INTERVAL, move |shared| {
        for f in check(&crate::platform::drivers::loaded(), &mut cache) {
            report(shared, &f);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_skips_unchanged_and_report_dedups() {
        let dir = crate::util::testdir::TestDir::new("drv");
        let p = dir.join("ok.sys");
        std::fs::write(&p, b"MZ not a listed driver").unwrap();
        let paths = vec![p.display().to_string()];
        let mut cache = HashMap::new();
        assert!(check(&paths, &mut cache).is_empty());
        assert_eq!(cache.len(), 1, "检查过的驱动进入缓存");
        let _ = std::fs::remove_dir_all(&dir);

        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.notify_enabled = false;
        let f = Finding::check(r"C:\Windows\System32\drivers\RTCore64.sys", "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd").unwrap();
        assert!(report(&shared, &f));
        assert!(!report(&shared, &f));
        assert!(shared.lock().unwrap().alerts[0].title.contains("rtcore64.sys"));
    }
}

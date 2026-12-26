//! 局域网 ARP 欺骗防护 / ARP spoofing guard
//!
//! 每 15 秒读取默认网关与 ARP 表，交给 [`arp_spoof::Watcher`] 判定；发现有设备冒充网关即告警。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::detect::arp_spoof::{Observation, Watcher};
use crate::engine::state::Shared;

const INTERVAL: Duration = Duration::from_secs(15);

/// 处理一次观察结果，返回是否产生新告警
pub fn handle(shared: &Arc<Mutex<Shared>>, obs: Observation) -> bool {
    let mut s = shared.lock().unwrap();
    match obs {
        Observation::Steady => false,
        Observation::Rebased { gateway, old_mac, new_mac } => {
            s.log(format!("局域网防护: 网关 {gateway} 的 MAC 由 {old_mac} 变为 {new_mac}（换了网络或路由器），已更新基线"));
            false
        }
        Observation::Spoofed(f) => {
            let dedup = format!("arp:{}:{}:{}", f.gateway, f.new_mac, chrono::Local::now().timestamp() / 3600);
            s.raise_scored(f.severity(), "网络", f.title(), &f.detail(), None, None, dedup, f.attack()).is_some()
        }
    }
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    let mut w = Watcher::default();
    super::periodic::every(shared, "arp-guard", INTERVAL, move |shared| {
        if let (Some(gw), Ok(table)) = (crate::platform::arp::default_gateway(), crate::platform::arp::table()) {
            let obs = w.observe(&gw, &table);
            handle(shared, obs);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::detect::arp_spoof::ArpEntry;

    #[test]
    fn spoofing_raises_one_alert_per_hour() {
        let shared = Shared::armed_for_test();
        let e = |ip: &str, mac: &str| ArpEntry { ip: ip.into(), mac: mac.into() };
        let mut w = Watcher::default();
        w.observe("10.0.0.1", &[e("10.0.0.1", "aa:aa:aa:aa:aa:01"), e("10.0.0.66", "bb:bb:bb:bb:bb:66")]);
        let bad = [e("10.0.0.1", "bb:bb:bb:bb:bb:66"), e("10.0.0.66", "bb:bb:bb:bb:bb:66")];
        assert!(handle(&shared, w.observe("10.0.0.1", &bad)));
        assert!(!handle(&shared, w.observe("10.0.0.1", &bad)), "同一小时不重复告警");
        let s = shared.lock().unwrap();
        assert!(s.alerts.iter().any(|a| a.title.contains("ARP") && a.detail.contains("10.0.0.66")));
    }
}

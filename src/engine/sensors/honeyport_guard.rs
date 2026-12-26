//! 诱捕端口监听 / Honeypot port listener
//!
//! 设置里开启「诱捕端口」后，在 [`honeyport::PORTS`] 中本机空闲的端口上监听；
//! 有连接即记录来源并立刻断开（不收发任何数据），交给 [`honeyport::Tracker`] 判定。
//! 关闭设置后释放全部端口。界面进程与后台服务同时运行时，先绑定的一方负责监听。

use std::net::{IpAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::engine::detect::honeyport::{self, Finding, Tracker};
use crate::engine::state::Shared;

const POLL: Duration = Duration::from_millis(300);

/// 绑定诱捕端口（非阻塞）；被占用的端口跳过
pub fn bind(ports: &[u16], host: &str) -> Vec<(u16, TcpListener)> {
    ports
        .iter()
        .filter_map(|&p| {
            let l = TcpListener::bind((host, p)).ok()?;
            l.set_nonblocking(true).ok()?;
            let port = l.local_addr().ok()?.port();
            Some((port, l))
        })
        .collect()
}

/// 取走各端口上的全部待接受连接：(来源, 诱捕端口)
pub fn accept_all(listeners: &[(u16, TcpListener)]) -> Vec<(IpAddr, u16)> {
    let mut out = Vec::new();
    for (port, l) in listeners {
        while let Ok((stream, peer)) = l.accept() {
            drop(stream);
            out.push((peer.ip(), *port));
        }
    }
    out
}

/// 发出告警，返回是否新增
pub fn report(shared: &Arc<Mutex<Shared>>, f: &Finding) -> bool {
    let mut s = shared.lock().unwrap();
    let dedup = f.dedup(chrono::Local::now().timestamp());
    s.raise_scored(f.severity(), "网络", &f.title(), &f.detail(), None, Some(f.ip.to_string()), dedup, f.attack()).is_some()
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    std::thread::Builder::new()
        .name("honeyport".into())
        .spawn(move || {
            let ports: Vec<u16> = honeyport::PORTS.iter().map(|(p, _)| *p).collect();
            let mut listeners: Vec<(u16, TcpListener)> = Vec::new();
            let mut tracker = Tracker::default();
            let mut next_bind = Instant::now();
            loop {
                let on = {
                    let s = shared.lock().unwrap();
                    s.settings.honeyport && s.settings.shield_enabled && !s.settings.demo
                };
                if !on && !listeners.is_empty() {
                    listeners.clear();
                    shared.lock().unwrap().log("诱捕端口: 已关闭，释放全部监听端口".to_string());
                }
                if on && listeners.is_empty() && Instant::now() >= next_bind {
                    // 端口全被占用（如另一进程已在监听）时每分钟重试一次
                    next_bind = Instant::now() + Duration::from_secs(60);
                    listeners = bind(&ports, "0.0.0.0");
                    if !listeners.is_empty() {
                        let list: Vec<String> = listeners.iter().map(|(p, _)| format!("{p}（{}）", honeyport::service(*p))).collect();
                        shared.lock().unwrap().log(format!("诱捕端口: 已在 {} 上监听", list.join("、")));
                    }
                }
                for (ip, port) in accept_all(&listeners) {
                    if let Some(f) = tracker.hit(ip, port, Instant::now()) {
                        report(&shared, &f);
                    }
                }
                std::thread::sleep(POLL);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    fn real_listener_records_peer_and_skips_busy_port() {
        // 系统分配的空闲端口上真实监听、真实连接
        let ls = bind(&[0, 0], "127.0.0.1");
        assert_eq!(ls.len(), 2);
        let busy = ls[0].0;
        assert!(bind(&[busy], "127.0.0.1").is_empty(), "已被占用的端口跳过");
        TcpStream::connect(("127.0.0.1", ls[0].0)).unwrap();
        TcpStream::connect(("127.0.0.1", ls[1].0)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let got = accept_all(&ls);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got.iter().all(|(ip, _)| ip.is_loopback()));
        assert!(Tracker::default().hit(got[0].0, got[0].1, Instant::now()).is_none(), "本机回环不告警");
    }

    /// CI 专用：在 0.0.0.0 上真实监听，从本机局域网地址连接，必须判为远程来源并告警
    /// （本地运行可能触发系统防火墙询问，故只在 CI 环境变量存在时执行）
    #[test]
    fn real_lan_connection_raises_alert() {
        if std::env::var_os("CI").is_none() {
            return;
        }
        let Some(lan) = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|u| u.connect("192.0.2.1:9").map(|_| u)).and_then(|u| u.local_addr()).ok().map(|a| a.ip()) else {
            eprintln!("无局域网地址，跳过");
            return;
        };
        let ls = bind(&[0], "0.0.0.0");
        let port = ls[0].0;
        TcpStream::connect((lan, port)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let got = accept_all(&ls);
        assert_eq!(got, vec![(lan, port)]);
        let f = Tracker::default().hit(lan, port, Instant::now()).expect("局域网地址应判为远程来源");
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.notify_enabled = false;
        assert!(report(&shared, &f));
        eprintln!("诱捕端口真实连接: {lan} → {port}，告警: {}", shared.lock().unwrap().alerts[0].title);
    }

    #[test]
    fn report_alerts_with_source_ip_once() {
        let shared = Shared::armed_for_test();
        let f = Tracker::default().hit("192.168.1.50".parse().unwrap(), 6379, Instant::now()).unwrap();
        assert!(report(&shared, &f));
        assert!(!report(&shared, &f), "10 分钟内不重复");
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts[0].ip.as_deref(), Some("192.168.1.50"));
    }
}

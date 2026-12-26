//! 诱捕端口（对标 PortSentry、Thinkst OpenCanary、火绒「横向渗透防护」）/ Honeypot ports
//!
//! 在本机没有用到的几个「数据库 / 远程控制」常见端口上监听：正常设备不会连接这些端口，
//! 有人连接就说明局域网里有设备在扫描或尝试横向渗透（中毒电脑、蠕虫、入侵者）。
//! - 连接一个诱捕端口：高危
//! - 同一来源 [`SCAN_WINDOW`] 内连接 [`SCAN_PORTS`] 个以上不同端口：判定端口扫描，严重
//!
//! 本机回环地址的连接不算（本机自检、开发工具）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::domain::Severity;

/// 诱捕端口与冒充的服务；端口已被本机程序占用时自动跳过
pub const PORTS: [(u16, &str); 6] =
    [(1433, "SQL Server"), (2323, "Telnet"), (5900, "VNC 远程桌面"), (6379, "Redis"), (9200, "Elasticsearch"), (27017, "MongoDB")];

/// 端口扫描判定窗口
pub const SCAN_WINDOW: Duration = Duration::from_secs(120);
/// 窗口内连接多少个不同诱捕端口算扫描
pub const SCAN_PORTS: usize = 3;

pub fn service(port: u16) -> &'static str {
    PORTS.iter().find(|(p, _)| *p == port).map(|(_, s)| *s).unwrap_or("未知服务")
}

/// 是否需要关注的来源（排除本机回环与未指定地址）
pub fn is_remote(ip: &IpAddr) -> bool {
    !(ip.is_loopback() || ip.is_unspecified())
}

/// 一次判定结果
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub ip: IpAddr,
    /// 窗口内连接过的诱捕端口（按首次连接顺序）
    pub ports: Vec<u16>,
}

impl Finding {
    pub fn is_scan(&self) -> bool {
        self.ports.len() >= SCAN_PORTS
    }

    pub fn severity(&self) -> Severity {
        if self.is_scan() {
            Severity::Critical
        } else {
            Severity::High
        }
    }

    pub fn title(&self) -> String {
        if self.is_scan() { format!("局域网端口扫描：{}", self.ip) } else { format!("诱捕端口被连接：{}", self.ip) }
    }

    pub fn detail(&self) -> String {
        let list: Vec<String> = self.ports.iter().map(|p| format!("{p}（{}）", service(*p))).collect();
        let head = if self.is_scan() {
            format!("{} 在 {} 秒内连接了 {} 个诱捕端口：{}。", self.ip, SCAN_WINDOW.as_secs(), self.ports.len(), list.join("、"))
        } else {
            format!("{} 连接了诱捕端口 {}。", self.ip, list.join("、"))
        };
        format!("{head}本机并没有提供这些服务，正常设备不会访问；这通常是中毒电脑或入侵者在扫描、横向渗透。请排查该设备，必要时断开它的网络。")
    }

    pub fn attack(&self) -> Vec<String> {
        if self.is_scan() { vec!["T1046".into()] } else { vec!["T1046".into(), "T1021".into()] }
    }

    /// 告警去重键：同一来源同一级别 10 分钟一次
    pub fn dedup(&self, now_ts: i64) -> String {
        format!("honeyport:{}:{}:{}", self.ip, self.is_scan(), now_ts / 600)
    }
}

/// 按来源累计诱捕端口连接
#[derive(Default)]
pub struct Tracker {
    hits: HashMap<IpAddr, Vec<(u16, Instant)>>,
}

impl Tracker {
    /// 记录一次连接；回环来源返回 None
    pub fn hit(&mut self, ip: IpAddr, port: u16, now: Instant) -> Option<Finding> {
        if !is_remote(&ip) {
            return None;
        }
        self.hits.retain(|_, v| {
            v.retain(|(_, t)| now.duration_since(*t) < SCAN_WINDOW);
            !v.is_empty()
        });
        let v = self.hits.entry(ip).or_default();
        if !v.iter().any(|(p, _)| *p == port) {
            v.push((port, now));
        }
        Some(Finding { ip, ports: v.iter().map(|(p, _)| *p).collect() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_port_high_then_scan_critical() {
        let ip: IpAddr = "192.168.3.77".parse().unwrap();
        let t0 = Instant::now();
        let mut t = Tracker::default();
        let f = t.hit(ip, 6379, t0).unwrap();
        assert_eq!(f.severity(), Severity::High);
        assert!(f.detail().contains("6379（Redis）"));
        t.hit(ip, 6379, t0 + Duration::from_secs(1));
        assert_eq!(t.hit(ip, 1433, t0 + Duration::from_secs(2)).unwrap().ports, vec![6379, 1433], "同端口重复连接不重复计数");
        let scan = t.hit(ip, 27017, t0 + Duration::from_secs(3)).unwrap();
        assert!(scan.is_scan());
        assert_eq!(scan.severity(), Severity::Critical);
        assert!(scan.title().contains("端口扫描"));
        assert_ne!(f.dedup(0), scan.dedup(0), "升级为扫描时单独告警");
    }

    #[test]
    fn window_expiry_and_loopback() {
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        let t0 = Instant::now();
        let mut t = Tracker::default();
        t.hit(ip, 1433, t0);
        t.hit(ip, 2323, t0);
        let later = t.hit(ip, 5900, t0 + SCAN_WINDOW + Duration::from_secs(1)).unwrap();
        assert_eq!(later.ports, vec![5900], "窗口外的旧连接不累计");
        assert!(t.hit("127.0.0.1".parse().unwrap(), 1433, t0).is_none());
        assert!(t.hit("::1".parse().unwrap(), 1433, t0).is_none());
    }
}

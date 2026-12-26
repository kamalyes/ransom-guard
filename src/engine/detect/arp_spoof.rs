//! ARP 欺骗检测（对标 360 ARP 防火墙、腾讯电脑管家 / 火绒局域网攻击防护）/ ARP spoofing detection
//!
//! 局域网里的攻击者冒充网关，把本机发往外网的流量先引到自己那里（窃听、篡改下载、植入勒索程序）。
//! 典型痕迹：网关 IP 对应的 MAC 突然变成局域网里另一台机器的 MAC。
//! - 网关 MAC 变了，且新 MAC 同时属于另一个 IP：高危；
//! - 网关 MAC 变了但新 MAC 不属于其他 IP：多半是换了网络或换了路由器，重新记录基线、只记日志；
//! - 一开始就共用 MAC（无线中继 / 扩展器的地址转换）：作为基线，不报。

use std::collections::BTreeMap;

use crate::domain::Severity;

/// ARP 表中的一条
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
}

/// 统一为小写、两位一组、冒号分隔；广播 / 组播 / 不完整条目返回 None
fn norm_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (b, p) in bytes.iter_mut().zip(&parts) {
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    // 全 0 / 广播 / 组播（首字节最低位为 1）
    if bytes == [0; 6] || bytes[0] & 1 == 1 {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}

fn valid_ip(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

/// macOS `arp -an`：`? (192.168.3.1) at c8:bc:9c:3e:17:c3 on en0 ifscope [ethernet]`
pub fn parse_macos(text: &str) -> Vec<ArpEntry> {
    let mut out: Vec<ArpEntry> = Vec::new();
    for line in text.lines() {
        let Some(ip) = line.split_once('(').and_then(|(_, r)| r.split_once(')')).map(|x| x.0) else { continue };
        let Some(mac) = line.split_once(" at ").and_then(|(_, r)| r.split_whitespace().next()).and_then(norm_mac) else { continue };
        let e = ArpEntry { ip: ip.to_string(), mac };
        if valid_ip(&e.ip) && !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

/// Windows `arp -a`：`  192.168.1.1           c8-bc-9c-3e-17-c3     动态`（类型列随系统语言变化，不看）
pub fn parse_windows(text: &str) -> Vec<ArpEntry> {
    let mut out: Vec<ArpEntry> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(ip), Some(mac)) = (it.next(), it.next()) else { continue };
        let Some(mac) = norm_mac(mac) else { continue };
        let e = ArpEntry { ip: ip.to_string(), mac };
        if valid_ip(&e.ip) && !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

/// 一次发现
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub gateway: String,
    pub old_mac: String,
    pub new_mac: String,
    /// 同样使用新 MAC 的其他 IP（疑似攻击者）
    pub impostors: Vec<String>,
}

impl Finding {
    pub fn severity(&self) -> Severity {
        Severity::High
    }

    pub fn title(&self) -> &'static str {
        "局域网 ARP 欺骗：有设备冒充网关"
    }

    pub fn detail(&self) -> String {
        format!(
            "网关 {} 的 MAC 从 {} 变成 {}，与 {} 相同 | 你的上网流量可能正被这台设备截获、篡改；\
             先断开当前网络，不要在此网络登录账号或下载程序，并请网络管理员排查",
            self.gateway,
            self.old_mac,
            self.new_mac,
            self.impostors.join("、")
        )
    }

    pub fn attack(&self) -> Vec<String> {
        vec!["T1557.002".into()]
    }
}

/// 网关 MAC 基线：按网关 IP 记录
#[derive(Debug, Default)]
pub struct Watcher {
    baseline: BTreeMap<String, String>,
}

/// 观察结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// 首次记录或没有变化
    Steady,
    /// 网关 MAC 变了，但不像欺骗（换网络 / 换路由器），已更新基线
    Rebased { gateway: String, old_mac: String, new_mac: String },
    Spoofed(Finding),
}

impl Watcher {
    /// 用当前网关与 ARP 表更新基线并判定
    pub fn observe(&mut self, gateway: &str, table: &[ArpEntry]) -> Observation {
        let Some(now) = table.iter().find(|e| e.ip == gateway).map(|e| e.mac.clone()) else { return Observation::Steady };
        let Some(old) = self.baseline.insert(gateway.to_string(), now.clone()) else { return Observation::Steady };
        if old == now {
            return Observation::Steady;
        }
        let mut impostors: Vec<String> = table.iter().filter(|e| e.mac == now && e.ip != gateway).map(|e| e.ip.clone()).collect();
        impostors.dedup();
        if impostors.is_empty() {
            return Observation::Rebased { gateway: gateway.to_string(), old_mac: old, new_mac: now };
        }
        // 保留原基线：攻击停止后网关 MAC 恢复时不再当作「变化」
        self.baseline.insert(gateway.to_string(), old.clone());
        Observation::Spoofed(Finding { gateway: gateway.to_string(), old_mac: old, new_mac: now, impostors })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(ip: &str, mac: &str) -> ArpEntry {
        ArpEntry { ip: ip.into(), mac: mac.into() }
    }

    #[test]
    fn parses_macos_and_windows_tables() {
        let mac = "? (192.168.3.1) at c8:bc:9c:3e:17:c3 on en0 ifscope [ethernet]\n\
                   ? (192.168.3.17) at 0:e0:7d:2:1:d6 on en0 ifscope [ethernet]\n\
                   ? (192.168.3.1) at c8:bc:9c:3e:17:c3 on en1 ifscope [ethernet]\n\
                   ? (192.168.3.9) at (incomplete) on en0 ifscope [ethernet]\n\
                   ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]";
        assert_eq!(parse_macos(mac), vec![e("192.168.3.1", "c8:bc:9c:3e:17:c3"), e("192.168.3.17", "00:e0:7d:02:01:d6")]);
        let win = "\n接口: 192.168.1.5 --- 0xb\n  Internet 地址         物理地址              类型\n\
                   \x20 192.168.1.1           c8-bc-9c-3e-17-c3     动态\n\
                   \x20 192.168.1.255         ff-ff-ff-ff-ff-ff     静态\n\
                   \x20 224.0.0.22            01-00-5e-00-00-16     静态\n";
        assert_eq!(parse_windows(win), vec![e("192.168.1.1", "c8:bc:9c:3e:17:c3")]);
    }

    #[test]
    fn gateway_taking_another_hosts_mac_is_spoofing() {
        let mut w = Watcher::default();
        let before = [e("192.168.1.1", "aa:aa:aa:aa:aa:01"), e("192.168.1.66", "bb:bb:bb:bb:bb:66")];
        assert_eq!(w.observe("192.168.1.1", &before), Observation::Steady);
        let during = [e("192.168.1.1", "bb:bb:bb:bb:bb:66"), e("192.168.1.66", "bb:bb:bb:bb:bb:66")];
        let Observation::Spoofed(f) = w.observe("192.168.1.1", &during) else { panic!("应判为欺骗") };
        assert_eq!(f.impostors, ["192.168.1.66"]);
        assert!(f.detail().contains("aa:aa:aa:aa:aa:01"));
        // 攻击结束、网关恢复：不是新变化
        assert_eq!(w.observe("192.168.1.1", &before), Observation::Steady);
    }

    #[test]
    fn network_switch_and_repeater_are_not_spoofing() {
        let mut w = Watcher::default();
        // 中继器：一开始就共用 MAC
        let rep = [e("192.168.1.1", "cc:cc:cc:cc:cc:01"), e("192.168.1.20", "cc:cc:cc:cc:cc:01")];
        assert_eq!(w.observe("192.168.1.1", &rep), Observation::Steady);
        assert_eq!(w.observe("192.168.1.1", &rep), Observation::Steady);
        // 换到另一个同网段的网络：新 MAC 不属于其他 IP
        let other = [e("192.168.1.1", "dd:dd:dd:dd:dd:01"), e("192.168.1.30", "ee:ee:ee:ee:ee:30")];
        assert!(matches!(w.observe("192.168.1.1", &other), Observation::Rebased { .. }));
        assert_eq!(w.observe("192.168.1.1", &other), Observation::Steady);
    }
}

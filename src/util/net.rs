//! IP 地址归类 / IP address classification
//!
//! 「公网 / 内网」只有这一处定义：情报匹配、外联规则、hosts 与代理检查、网络页展示都用它。

use std::net::IpAddr;

/// 可路由的公网地址（排除本机、私有网段、链路本地、组播、广播、未指定、IPv6 ULA）
pub fn is_public(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_broadcast() || v4.is_unspecified() || v4.is_multicast()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(&IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let unique_local = (seg[0] & 0xfe00) == 0xfc00;
            let link_local = (seg[0] & 0xffc0) == 0xfe80;
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || unique_local || link_local)
        }
    }
}

/// 解析文本形式的地址：兼容 `[::1]` 方括号与首尾空白
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().trim_matches(|c| c == '[' || c == ']').parse().ok()
}

/// 文本地址是公网地址（解析不了的不算）
pub fn is_public_ip(s: &str) -> bool {
    parse_ip(s).is_some_and(|a| is_public(&a))
}

/// 文本地址是本机 / 内网 / 未指定（空串、`*`、`localhost` 也算）
pub fn is_internal_ip(s: &str) -> bool {
    matches!(s.trim(), "" | "*" | "localhost") || parse_ip(s).is_some_and(|a| !is_public(&a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        for ip in ["8.8.8.8", "45.61.0.10", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(is_public_ip(ip), "{ip}");
            assert!(!is_internal_ip(ip), "{ip}");
        }
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "::1", "[::1]", "fe80::1", "fd00::1", "::ffff:192.168.1.5", "", "*", "localhost", "224.0.0.251", "255.255.255.255"] {
            assert!(is_internal_ip(ip), "{ip}");
            assert!(!is_public_ip(ip), "{ip}");
        }
        assert!(is_public_ip("172.32.0.1"), "172.32 不在私有段");
        assert!(!is_internal_ip("example.com") && !is_public_ip("example.com"));
    }
}

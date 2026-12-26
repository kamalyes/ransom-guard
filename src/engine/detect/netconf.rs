//! 网络配置劫持（对标 360 断网急救箱、火绒「网络防护」、Objective-See DNSMonitor）/ Network settings hijack
//!
//! - 系统代理 / PAC 指向外部服务器：广告木马与盗号木马把全部网页流量导到自己手里
//! - DNS 被改成陌生公网服务器（DNSChanger 类）：域名可被任意解析到钓鱼站
//! - 私自信任的根证书：可对 HTTPS 做中间人解密
//!
//! 本机代理工具（127.0.0.1:7890 等）与局域网内的公司代理、路由器 DNS 不报。

/// 常见公共 DNS：国内外主流解析服务
const KNOWN_DNS: &[&str] = &[
    "114.114.114.114", "114.114.115.115", "223.5.5.5", "223.6.6.6", "119.29.29.29", "182.254.116.116",
    "180.76.76.76", "180.184.1.1", "180.184.2.2", "101.226.4.6", "218.30.118.6", "1.2.4.8", "210.2.4.8",
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
    "208.67.220.220", "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0", "185.222.222.222",
    "2400:3200::1", "2400:3200:baba::1", "2402:4e00::", "240c::6666", "2001:4860:4860::8888",
    "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe",
];

fn host_of(target: &str) -> String {
    let t = target.trim();
    let t = t.split("://").nth(1).unwrap_or(t);
    let t = t.split('/').next().unwrap_or(t);
    let t = t.rsplit('@').next().unwrap_or(t);
    if let Some(rest) = t.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_ascii_lowercase();
    }
    if t.matches(':').count() > 1 {
        return t.to_ascii_lowercase(); // 裸 IPv6
    }
    t.split(':').next().unwrap_or(t).to_ascii_lowercase()
}

/// 本机、局域网或内网域名
fn is_internal(host: &str) -> bool {
    if host.is_empty() || host == "localhost" {
        return true;
    }
    if let Some(addr) = crate::util::net::parse_ip(host) {
        return !crate::util::net::is_public(&addr);
    }
    !host.contains('.')
        || [".local", ".lan", ".corp", ".internal", ".intranet", ".home", ".localdomain", ".home.arpa"]
            .iter()
            .any(|s| host.ends_with(s))
}

/// 代理设置条目统一写成「类型=目标」：http / https / socks / pac；Windows 的 ProxyServer 原样放在 http= 后
pub fn external_proxies(entries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for e in entries {
        let (kind, target) = e.split_once('=').unwrap_or(("http", e.as_str()));
        // Windows 的「http=a:1;https=b:2」与 bypass 列表
        let external = target
            .split(';')
            .map(|p| p.rsplit('=').next().unwrap_or(p))
            .filter(|p| !p.trim().is_empty())
            .any(|p| !is_internal(&host_of(p)));
        if external {
            let label = if kind == "pac" { "自动代理脚本" } else { "代理" };
            out.push(format!("{label} {}", crate::util::text::truncate(target, 100)));
        }
    }
    out
}

/// 不在常见公共 DNS 列表里的公网 DNS 服务器
pub fn unknown_dns(servers: &[String]) -> Vec<String> {
    servers
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !is_internal(s) && !KNOWN_DNS.contains(&s.as_str()))
        .collect()
}

/// 解析 macOS `scutil --proxy` 输出为「类型=目标」
pub fn parse_scutil_proxy(text: &str) -> Vec<String> {
    let kv: std::collections::HashMap<&str, &str> = text
        .lines()
        .filter_map(|l| l.split_once(" : "))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let on = |k: &str| kv.get(k).map(|v| *v == "1").unwrap_or(false);
    let mut out = Vec::new();
    for (kind, en, host, port) in [
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ] {
        if on(en) {
            if let Some(h) = kv.get(host) {
                out.push(format!("{kind}={h}:{}", kv.get(port).unwrap_or(&"")));
            }
        }
    }
    if on("ProxyAutoConfigEnable") {
        if let Some(u) = kv.get("ProxyAutoConfigURLString") {
            out.push(format!("pac={u}"));
        }
    }
    out
}

/// 解析 macOS `scutil --dns` 的默认解析器：跳过按接口的 scoped 部分与只管特定域名的解析器，去重
pub fn parse_scutil_dns(text: &str) -> Vec<String> {
    let main = text.split("DNS configuration (for scoped queries)").next().unwrap_or(text);
    let mut out: Vec<String> = Vec::new();
    for block in main.split("resolver #").skip(1) {
        let mut servers = Vec::new();
        let mut scoped_domain = false;
        for (k, v) in block.lines().filter_map(|l| l.split_once(" : ")) {
            let k = k.trim();
            if k == "domain" {
                scoped_domain = true;
            } else if k.starts_with("nameserver[") {
                servers.push(v.trim().to_string());
            }
        }
        if !scoped_domain {
            for sv in servers {
                if !out.contains(&sv) {
                    out.push(sv);
                }
            }
        }
    }
    out
}

/// 解析 `security dump-trust-settings` 输出中的证书名
pub fn parse_trust_settings(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Cert ") {
            if let Some((_, name)) = rest.split_once(": ") {
                let n = name.trim().to_string();
                if !n.is_empty() && !out.contains(&n) {
                    out.push(n);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn local_and_lan_proxies_are_fine() {
        let ok = v(&["http=127.0.0.1:7890", "socks=localhost:1080", "pac=http://127.0.0.1:33331/proxy.pac", "http=10.0.0.8:3128", "pac=http://wpad.corp/wpad.dat", "http=proxy:8080", "http=[::1]:8888"]);
        assert!(external_proxies(&ok).is_empty(), "{:?}", external_proxies(&ok));
    }

    #[test]
    fn external_proxy_and_pac_are_flagged() {
        let bad = v(&["http=http=45.33.1.2:8080;https=127.0.0.1:1", "pac=http://cdn-update.top/a.pac", "socks=103.1.2.3:1080"]);
        assert_eq!(external_proxies(&bad).len(), 3);
        assert!(external_proxies(&v(&["http=127.0.0.1:7890;<local>"])).is_empty());
    }

    #[test]
    fn dns_unknown_public_only() {
        let s = v(&["192.168.1.1", "114.114.114.114", "fe80::1%en0", "fd00::1", "85.255.112.10", "1.1.1.1"]);
        assert_eq!(unknown_dns(&s), v(&["85.255.112.10"]));
    }

    #[test]
    fn parses_scutil_output() {
        let proxy = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 45.33.1.2\n  HTTPSEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://x.top/a.pac\n  SOCKSEnable : 0\n}";
        assert_eq!(parse_scutil_proxy(proxy), v(&["http=45.33.1.2:8080", "pac=http://x.top/a.pac"]));
        let dns = "DNS configuration\n\nresolver #1\n  nameserver[0] : 114.114.114.114\n  nameserver[1] : 223.5.5.5\n\nresolver #2\n  domain   : corp.example\n  nameserver[0] : 10.1.1.1\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 8.8.8.8\n";
        assert_eq!(parse_scutil_dns(dns), v(&["114.114.114.114", "223.5.5.5"]));
        let trust = "Number of trusted certs = 2\nCert 0: go-stress Record CA\n   Number of trust settings : 0\nCert 1: go-stress Record CA\n";
        assert_eq!(parse_trust_settings(trust), v(&["go-stress Record CA"]));
    }
}

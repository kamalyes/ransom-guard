//! hosts 劫持检测（对标火绒「系统防御 · hosts 防护」、360 系统急救箱）/ Hosts file hijack detection
//!
//! 木马改 hosts 常见两种目的：
//! - 屏蔽安全软件与系统安全更新的域名，让杀软拿不到新特征（Defender、XProtect、各家杀软）
//! - 把银行、支付、账号登录域名解析到自己的服务器做钓鱼（Pharming）
//!
//! 用户自己写的条目（本地开发域名、广告屏蔽、GitHub 加速、屏蔽 macOS 系统更新提示）不报或只给中危提示。

use crate::domain::HostsEntry;

/// 安全软件与安全特征更新：任何改写都视为对抗杀软
const SECURITY: &[&str] = &[
    "kaspersky.com", "kaspersky-labs.com", "eset.com", "avast.com", "avg.com", "mcafee.com", "norton.com",
    "symantec.com", "malwarebytes.com", "sophos.com", "bitdefender.com", "trendmicro.com", "f-secure.com",
    "huorong.cn", "360.cn", "360safe.com", "guanjia.qq.com", "pcmgr.qq.com", "rising.com.cn", "jiangmin.com",
    "virustotal.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com", "definitionupdates.microsoft.com",
    "smartscreen.microsoft.com", "xp.apple.com",
];

/// 系统更新：屏蔽后补丁装不上
const OS_UPDATE: &[&str] = &[
    "windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com", "mesu.apple.com",
    "swscan.apple.com", "swdist.apple.com", "swcdn.apple.com", "gdmf.apple.com", "updates.cdn-apple.com",
];

/// 银行、支付与账号登录：解析到公网陌生地址就是钓鱼
const SENSITIVE: &[&str] = &[
    "alipay.com", "tenpay.com", "unionpay.com", "95516.com", "icbc.com.cn", "ccb.com", "abchina.com", "boc.cn",
    "bankcomm.com", "cmbchina.com", "psbc.com", "spdb.com.cn", "cib.com.cn", "citicbank.com", "paypal.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "hsbc.com", "login.microsoftonline.com",
    "login.live.com", "accounts.google.com", "appleid.apple.com", "idmsa.apple.com", "icloud.com",
];

fn in_list(domain: &str, list: &[&str]) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|s| d == *s || d.ends_with(&format!(".{s}")))
}

/// 指向本机或空地址：等于屏蔽
fn is_sinkhole(ip: &str) -> bool {
    matches!(ip, "0.0.0.0" | "::" | "::1" | "0:0:0:0:0:0:0:0") || ip.starts_with("127.")
}

/// 解析 hosts 文本（忽略注释与非法行，最多 5000 条）
pub fn parse(text: &str) -> Vec<HostsEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        if ip.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        for domain in parts {
            out.push(HostsEntry { ip: ip.to_string(), domain: domain.to_ascii_lowercase() });
            if out.len() >= 5000 {
                return out;
            }
        }
    }
    out
}

fn describe(e: &HostsEntry) -> String {
    if is_sinkhole(&e.ip) {
        format!("{} 被屏蔽（→ {}）", e.domain, e.ip)
    } else {
        format!("{} 被指向 {}", e.domain, e.ip)
    }
}

/// 安全软件 / 安全特征更新域名被改写
pub fn security_tampered(entries: &[HostsEntry]) -> Vec<String> {
    entries.iter().filter(|e| in_list(&e.domain, SECURITY)).map(describe).collect()
}

/// 系统更新域名被屏蔽
pub fn update_blocked(entries: &[HostsEntry]) -> Vec<String> {
    entries.iter().filter(|e| in_list(&e.domain, OS_UPDATE) && !in_list(&e.domain, SECURITY)).map(describe).collect()
}

/// 银行 / 支付 / 登录域名被解析到公网陌生地址
pub fn pharming(entries: &[HostsEntry]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| in_list(&e.domain, SENSITIVE) && !crate::util::net::is_internal_ip(&e.ip))
        .map(describe)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: &str = "\
##
# Host Database
127.0.0.1\tlocalhost
255.255.255.255\tbroadcasthost
::1             localhost
127.0.0.1 myapp.local api.myapp.local   # 本地开发
0.0.0.0 ads.example.com doubleclick.net
140.82.113.4 github.com                 # GitHub 加速
10.0.3.8 login.microsoftonline.com      # 公司内网代理
";

    #[test]
    fn normal_user_hosts_is_clean() {
        let e = parse(HOSTS);
        assert!(e.iter().any(|x| x.domain == "github.com"));
        assert!(security_tampered(&e).is_empty());
        assert!(update_blocked(&e).is_empty());
        assert!(pharming(&e).is_empty(), "{:?}", pharming(&e));
    }

    #[test]
    fn malware_hosts_tampering_is_found() {
        let evil = "127.0.0.1 definitionupdates.microsoft.com\n0.0.0.0 www.huorong.cn update.huorong.cn\n127.0.0.1 xp.apple.com\n45.9.1.2 www.alipay.com\n45.9.1.2 ebank.icbc.com.cn\n127.0.0.1 mesu.apple.com\n";
        let e = parse(evil);
        let sec = security_tampered(&e);
        assert_eq!(sec.len(), 4, "{sec:?}");
        assert!(sec[0].contains("被屏蔽"));
        assert_eq!(update_blocked(&e), vec!["mesu.apple.com 被屏蔽（→ 127.0.0.1）"]);
        let ph = pharming(&e);
        assert_eq!(ph.len(), 2);
        assert!(ph[0].contains("www.alipay.com 被指向 45.9.1.2"));
    }

    #[test]
    fn lookalike_domains_do_not_match() {
        let e = parse("45.9.1.2 notalipay.com\n45.9.1.2 alipay.com.evil.cn\n");
        assert!(pharming(&e).is_empty());
    }
}

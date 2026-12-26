//! 恶意域名行为检测：DGA 域名生成与 DNS 隧道（对标 Defender 网络保护、火绒恶意网址拦截）
//! / DNS threat detection: DGA and DNS tunneling
//!
//! 只看域名形态与数量，不依赖黑名单：
//! - **DGA**：僵尸网络 / 勒索软件用算法批量生成随机域名寻找 C2，大多数解析失败（NXDOMAIN）。
//!   同一进程（或匿名来源）短时间内出现 ≥ 6 个随机形态的主域名且 ≥ 3 个解析失败，或 ≥ 12 个随机主域名，才判定；
//!   单个随机域名（CDN、追踪链接）不报。
//! - **DNS 隧道**：把数据编码进子域名外传（iodine、dnscat2、Cobalt Strike DNS 信标）。
//!   同一主域名下 ≥ 8 个不同的长随机子域名才判定。
//!
//! 常见 CDN / 云厂商的哈希子域名与主域名在白名单内，不参与判定。

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::Severity;

/// 一条 DNS 查询
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub name: String,
    /// 解析失败（NXDOMAIN 等）
    pub failed: bool,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dga,
    Tunnel,
}

/// 一次判定
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub pid: Option<u32>,
    /// DGA：随机主域名数；隧道：长随机子域名数
    pub count: usize,
    /// DGA：解析失败的随机主域名数
    pub failed: usize,
    /// 隧道：承载数据的主域名
    pub parent: Option<String>,
    pub samples: Vec<String>,
    pub severity: Severity,
}

impl Finding {
    pub fn title(&self) -> &'static str {
        match self.kind {
            Kind::Dga => "疑似 DGA 域名生成（恶意软件寻找控制服务器）",
            Kind::Tunnel => "疑似 DNS 隧道外传数据",
        }
    }

    pub fn attack(&self) -> Vec<String> {
        match self.kind {
            Kind::Dga => vec!["T1568.002".into()],
            Kind::Tunnel => vec!["T1071.004".into(), "T1048".into()],
        }
    }

    pub fn detail(&self) -> String {
        let who = self.pid.map(|p| format!("PID {p}")).unwrap_or_else(|| "来源进程未知".into());
        let samples = self.samples.join("、");
        match self.kind {
            Kind::Dga => format!(
                "{who} 短时间内查询 {} 个随机形态的域名，其中 {} 个不存在 | 样例：{samples} | 建议结束该进程并做全盘查杀",
                self.count, self.failed
            ),
            Kind::Tunnel => format!(
                "{who} 向 {} 查询 {} 个编码形态的长子域名，可能在经 DNS 外传数据 | 样例：{samples} | 建议结束该进程并在防火墙拦截该域名",
                self.parent.as_deref().unwrap_or("?"),
                self.count
            ),
        }
    }
}

const DGA_MIN: usize = 6;
const DGA_MIN_FAILED: usize = 3;
const DGA_STRONG: usize = 12;
const TUNNEL_MIN: usize = 8;
const TUNNEL_LABEL_MIN: usize = 25;
const SAMPLES: usize = 3;

/// CDN / 云厂商 / 系统服务：子域名大量哈希串属正常
const BENIGN_SUFFIXES: &[&str] = &[
    "arpa", "local", "localhost", "lan", "internal", "home.arpa",
    "akamai.net", "akamaiedge.net", "akamaihd.net", "edgekey.net", "edgesuite.net",
    "cloudfront.net", "amazonaws.com", "awsdns.com", "azureedge.net", "azurefd.net",
    "trafficmanager.net", "windows.net", "msedge.net", "microsoft.com", "office.com",
    "office.net", "live.com", "windowsupdate.com", "msftncsi.com", "digicert.com",
    "googleusercontent.com", "googleapis.com", "gvt1.com", "gvt2.com", "1e100.net",
    "google.com", "gstatic.com", "apple.com", "icloud.com", "aaplimg.com", "apple-dns.net",
    "cloudflare.net", "cloudflare.com", "fastly.net", "fastlylb.net", "cdn77.org",
    "github.com", "githubusercontent.com", "spotify.com", "dropbox.com", "qq.com",
    "alicdn.com", "aliyuncs.com", "myqcloud.com", "bdstatic.com", "kunlunaq.com",
    "sophosxl.net", "mcafee.com", "trendmicro.com", "spamhaus.org", "spamcop.net",
];

/// 两级公共后缀里常见的第二级（`co.uk`、`com.cn`…）
const SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"];

fn normalize(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || !n.contains('.') || n.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_') {
        return None;
    }
    Some(n)
}

/// 拆成（子域名标签、主域名，主域名中的注册标签）
fn split(name: &str) -> Option<(Vec<&str>, String, &str)> {
    let labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let n = labels.len();
    let suffix_len = if n >= 3 && labels[n - 1].len() == 2 && SECOND_LEVEL.contains(&labels[n - 2]) { 2 } else { 1 };
    if n <= suffix_len {
        return None;
    }
    let reg = n - suffix_len - 1;
    Some((labels[..reg].to_vec(), labels[reg..].join("."), labels[reg]))
}

fn benign(domain: &str) -> bool {
    BENIGN_SUFFIXES.iter().any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / len;
        -p * p.log2()
    }).sum()
}

/// 注册标签是否像算法生成：够长、字符分布散、且元音过少 / 长辅音串 / 字母数字频繁交替
pub fn dga_like(label: &str) -> bool {
    let len = label.len();
    if !(10..=40).contains(&len) || label.starts_with("xn--") || !label.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    if entropy(label) < 3.0 {
        return false;
    }
    let letters: Vec<u8> = label.bytes().filter(|b| b.is_ascii_alphabetic()).collect();
    if letters.is_empty() {
        return false;
    }
    let is_vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    let vowel_ratio = letters.iter().filter(|&&b| is_vowel(b)).count() as f64 / letters.len() as f64;
    let mut run = 0usize;
    let mut max_run = 0usize;
    for b in label.bytes() {
        if b.is_ascii_alphabetic() && !is_vowel(b) {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let bytes = label.as_bytes();
    let transitions = bytes.windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count();
    vowel_ratio < 0.22 || max_run >= 6 || transitions >= 5
}

/// 子域名标签是否像编码数据（base32 / base64url / 十六进制）
fn encoded_label(label: &str) -> bool {
    label.len() >= TUNNEL_LABEL_MIN
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && entropy(label) >= 3.5
}

/// 评估一批查询（通常是最近几分钟），按进程分组判定
pub fn assess(queries: &[DnsQuery]) -> Vec<Finding> {
    // 进程 → 随机主域名 → 是否出现过「域名不存在」
    // 同一域名的 A / AAAA 查询会各记一条，其中一条状态可能是 0，「不存在」是权威结论，以它为准
    let mut dga: BTreeMap<Option<u32>, BTreeMap<String, bool>> = BTreeMap::new();
    // （进程，主域名）→ 长随机子域名全名
    let mut tunnel: BTreeMap<(Option<u32>, String), BTreeSet<String>> = BTreeMap::new();
    for q in queries {
        let Some(name) = normalize(&q.name) else { continue };
        let Some((subs, domain, reg)) = split(&name) else { continue };
        if benign(&domain) {
            continue;
        }
        if dga_like(reg) {
            let nx = dga.entry(q.pid).or_default().entry(domain.clone()).or_insert(false);
            *nx |= q.failed;
        }
        if subs.iter().any(|l| encoded_label(l)) {
            tunnel.entry((q.pid, domain)).or_default().insert(name.clone());
        }
    }
    let mut out = Vec::new();
    for (pid, domains) in dga {
        let count = domains.len();
        let failed = domains.values().filter(|nx| **nx).count();
        if count >= DGA_STRONG || (count >= DGA_MIN && failed >= DGA_MIN_FAILED) {
            out.push(Finding {
                kind: Kind::Dga,
                pid,
                count,
                failed,
                parent: None,
                samples: domains.keys().take(SAMPLES).cloned().collect(),
                severity: Severity::High,
            });
        }
    }
    for ((pid, parent), names) in tunnel {
        if names.len() >= TUNNEL_MIN {
            out.push(Finding {
                kind: Kind::Tunnel,
                pid,
                count: names.len(),
                failed: 0,
                parent: Some(parent),
                samples: names.iter().take(SAMPLES).cloned().collect(),
                severity: Severity::High,
            });
        }
    }
    out
}

/// 解析 Windows DNS 客户端事件 3008 的采集输出：每行「进程号\t状态码\t域名」。
/// 状态码 9003（域名不存在）/ 9002（服务器失败）记为解析失败；0 与 9501（无该类型记录）记为成功
pub fn parse_windows(text: &str) -> Vec<DnsQuery> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.trim().split('\t');
            let pid = it.next()?.trim().parse::<u32>().ok().filter(|p| *p > 4);
            let status = it.next()?.trim().parse::<u32>().ok()?;
            let name = it.next()?.trim();
            (!name.is_empty()).then(|| DnsQuery { name: name.to_string(), failed: matches!(status, 9002 | 9003), pid })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(name: &str, failed: bool, pid: u32) -> DnsQuery {
        DnsQuery { name: name.into(), failed, pid: Some(pid) }
    }

    #[test]
    fn random_labels_are_dga_like_and_words_are_not() {
        for s in ["qzxkvbtrplmwnj", "xjw8k2m9q4z7pr", "bcvhbjsdlkfjsd", "k3j9x0m2n8b7v1"] {
            assert!(dga_like(s), "{s}");
        }
        for s in ["googleapis", "microsoftonline", "stackoverflow", "wikipedia", "translate", "amazon", "facebook",
            "cloudflareinsights", "doubleclick", "bilibili", "zhihu", "taobao", "xn--fiqs8s", "speedtest", "hcaptcha",
            "msftconnecttest", "scorecardresearch", "rubiconproject", "smartadserver", "casalemedia", "doubleverify",
            "everesttech", "chinanetcenter", "crashlytics", "googlevideo", "steamstatic", "salesforce", "pinduoduo",
            "instagram", "jetbrains", "appsflyer", "optimizely", "googlesyndication", "googletagmanager",
            "adsafeprotected", "kuaishouzt", "douyinstatic", "bytedance", "toutiaocloud", "wechatpay", "alibabacloud",
            "xiaohongshu", "baidubce", "yximgs", "mmstat", "hdslb", "huaweicloud", "vivoglobal", "heytapmobi",
            "sentry-cdn", "datadoghq", "browser-intake-datadoghq", "githubassets", "visualstudio", "vscode-cdn",
            "nvidiagrid", "windowsupdate", "playstation", "nintendo", "battlenet", "epicgames", "unrealengine"] {
            assert!(!dga_like(s), "{s}");
        }
    }

    #[test]
    fn many_failing_random_domains_from_one_process_is_dga() {
        let mut v: Vec<DnsQuery> = ["qzxkvbtrplmwnj.com", "xjw8k2m9q4z7pr.net", "bcvhbjsdlkfjsd.org", "k3j9x0m2n8b7v1.info",
            "pqwrtzxcvbnmkl.biz", "mnbvcxzlkjhgfd.ru"]
            .iter().map(|d| q(d, true, 42)).collect();
        v.push(q("www.google.com", false, 42));
        // 真机上同一域名的 AAAA 查询可能记为状态 0：不应抵消「不存在」
        v.push(q("qzxkvbtrplmwnj.com", false, 42));
        let f = assess(&v);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, Kind::Dga);
        assert_eq!((f[0].pid, f[0].count, f[0].failed), (Some(42), 6, 6));
        assert!(f[0].detail().contains("PID 42"), "{}", f[0].detail());
        // 分散在不同进程、各自不到阈值：不报
        let spread: Vec<DnsQuery> = v.iter().enumerate().map(|(i, x)| DnsQuery { pid: Some(i as u32), ..x.clone() }).collect();
        assert!(assess(&spread).is_empty());
        // 都能解析（CDN 风格）且数量不多：不报
        let ok: Vec<DnsQuery> = v.iter().map(|x| DnsQuery { failed: false, ..x.clone() }).collect();
        assert!(assess(&ok).is_empty());
    }

    #[test]
    fn long_encoded_subdomains_under_one_domain_is_tunnel() {
        let v: Vec<DnsQuery> = (0..10)
            .map(|i| q(&format!("{}x{i}9f3a1c0e7b2d.t.exfil-test.com", "a8f3k2m9q7z1x4c6v0b5n"), false, 7))
            .collect();
        let f = assess(&v);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::Tunnel);
        assert_eq!(f[0].parent.as_deref(), Some("exfil-test.com"));
        assert_eq!(f[0].count, 10);
    }

    #[test]
    fn cdn_hash_subdomains_and_system_names_are_ignored() {
        let mut v = Vec::new();
        for i in 0..20 {
            v.push(q(&format!("d3k9x2m8q7z1x4c6v0b5n{i}a8f3k2m9q.cloudfront.net"), false, 1));
            v.push(q(&format!("e{i}x9k2m8q7z1x4c6v0b5na8f3k2m9q7.dsce9.akamaiedge.net"), false, 1));
            v.push(q(&format!("{i}.168.192.in-addr.arpa"), true, 1));
            v.push(q(&format!("qzxkvbtrplm{i}nj.local"), true, 1));
        }
        v.push(q("10.0.0.1", true, 1));
        v.push(q("printer", true, 1));
        assert!(assess(&v).is_empty());
    }

    #[test]
    fn parses_windows_dns_client_events() {
        let v = parse_windows("1234\t9003\tqzxkvbtrplmwnj.com\r\n4\t0\twpad.lan\r\nbad line\r\n88\t0\twww.bing.com.\r\n");
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], DnsQuery { name: "qzxkvbtrplmwnj.com".into(), failed: true, pid: Some(1234) });
        assert_eq!(v[1].pid, None, "System 进程号不作归因");
        assert!(!v[2].failed);
    }

    #[test]
    fn registrable_domain_handles_two_level_suffixes() {
        assert_eq!(split("a.b.example.co.uk").map(|x| x.1), Some("example.co.uk".to_string()));
        assert_eq!(split("www.qzxkvbtrplmwnj.com.cn").map(|x| x.2.to_string()), Some("qzxkvbtrplmwnj".to_string()));
        assert_eq!(split("cn"), None);
    }
}

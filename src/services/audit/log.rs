//! 审计日志 / Audit log
//!
//! 追加写入带时间戳的记录，并为每行生成 SHA-256 哈希链（`#<hash>`），
//! 哈希覆盖“上一行哈希 + 当前行正文”，可检出内容篡改、删除与重排；
//! 单文件超过上限后轮转为 `audit.log.1`，轮转后新文件重新起链

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::config::audit_path;
use crate::domain::constants::storage::AUDIT_MAX_BYTES;
use crate::util::time::now_str;

/// 哈希链创世值（64 个 0）
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// 追加审计日志
pub fn append_audit(line: &str) {
    append_audit_at(&audit_path(), line, &now_str());
}

fn append_audit_at(path: &Path, line: &str, ts: &str) {
    append_audit_with_limit(path, line, ts, AUDIT_MAX_BYTES);
}

fn append_audit_with_limit(path: &Path, line: &str, ts: &str, max_bytes: u64) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut prev = GENESIS.to_string();
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > max_bytes {
            let old = path.with_extension("log.1");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(path, &old);
        } else if meta.len() > 0 {
            prev = read_last_hash(path).unwrap_or_else(|| GENESIS.to_string());
        }
    }
    let body = format!("{ts} {line}");
    let hash = hash_line(&prev, &body);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{body} #{hash}");
    }
}

fn hash_line(prev: &str, body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(b"|");
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_line_hash(line: &str) -> Option<String> {
    let (_, hash) = line.rsplit_once(" #")?;
    let hash = hash.trim();
    if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hash.to_ascii_lowercase())
    } else {
        None
    }
}

fn read_last_hash(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(8192);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let last = text.lines().rev().find(|l| !l.trim().is_empty())?;
    parse_line_hash(last)
}

/// 校验审计日志哈希链，返回已校验的记录数
pub fn verify_audit_at(path: &Path) -> Result<usize, String> {
    if !path.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("读取审计日志失败 {}: {e}", path.display()))?;
    let mut prev = GENESIS.to_string();
    let mut count = 0usize;
    let mut started = false;
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        // 兼容未启用哈希链前的旧格式行：首个带哈希行之前的历史行跳过，链从首个哈希行起校验
        let (body, hash) = match line.rsplit_once(" #") {
            Some(pair) => pair,
            None => {
                if started {
                    return Err(format!("第 {} 行缺少哈希链标记", idx + 1));
                }
                continue;
            }
        };
        let hash = hash.trim();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("第 {} 行哈希格式非法", idx + 1));
        }
        let expected = hash_line(&prev, body);
        if !expected.eq_ignore_ascii_case(hash) {
            return Err(format!(
                "第 {} 行哈希校验失败（内容被篡改或记录被删除/重排）",
                idx + 1
            ));
        }
        prev = hash.to_ascii_lowercase();
        started = true;
        count += 1;
    }
    Ok(count)
}

/// 校验默认审计日志的哈希链
pub fn verify_audit_log() -> Result<usize, String> {
    verify_audit_at(&audit_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rg-audit-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("audit.log")
    }

    #[test]
    fn append_writes_timestamped_line() {
        let path = temp_path("append");
        append_audit_at(&path, "测试日志", "2026-01-01 00:00:00");
        append_audit_at(&path, "第二条", "2026-01-01 00:00:01");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("2026-01-01 00:00:00 测试日志"));
        assert!(text.contains("2026-01-01 00:00:01 第二条"));
        assert!(text.contains(" #"));
        assert_eq!(verify_audit_at(&path).unwrap(), 2);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn tampering_and_deletion_are_detected() {
        let path = temp_path("tamper");
        append_audit_at(&path, "第一条", "2026-01-01 00:00:00");
        append_audit_at(&path, "第二条", "2026-01-01 00:00:01");
        append_audit_at(&path, "第三条", "2026-01-01 00:00:02");
        assert_eq!(verify_audit_at(&path).unwrap(), 3);

        let original = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = original.lines().collect();

        // 篡改第二条内容
        let tampered = original.replacen("第二条", "被篡改", 1);
        std::fs::write(&path, tampered).unwrap();
        let err = verify_audit_at(&path).unwrap_err();
        assert!(err.contains("第 2 行"));

        // 删除中间一条
        let deleted = format!("{}\n{}\n", lines[0], lines[2]);
        std::fs::write(&path, deleted).unwrap();
        let err = verify_audit_at(&path).unwrap_err();
        assert!(err.contains("第 2 行"));

        // 链中缺少哈希标记
        let no_hash_tail = format!("{}\n2026-01-01 00:00:00 无哈希\n", lines[0]);
        std::fs::write(&path, no_hash_tail).unwrap();
        assert!(verify_audit_at(&path).is_err());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn legacy_prefix_lines_are_tolerated_before_chain_starts() {
        let path = temp_path("legacy");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, "2026-01-01 00:00:00 旧格式行\n").unwrap();
        append_audit_at(&path, "新格式行", "2026-01-01 00:00:01");
        assert_eq!(verify_audit_at(&path).unwrap(), 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("旧格式行"));
        assert!(text.contains("新格式行"));
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn rotation_starts_a_fresh_chain() {
        let path = temp_path("rotate");
        append_audit_with_limit(&path, "第一条记录内容较长用于触发轮转", "2026-01-01 00:00:00", 10);
        append_audit_with_limit(&path, "第二条", "2026-01-01 00:00:01", 10);
        assert!(path.exists());
        let rotated = path.with_extension("log.1");
        assert!(rotated.exists());
        assert_eq!(verify_audit_at(&path).unwrap(), 1);
        assert_eq!(verify_audit_at(&rotated).unwrap(), 1);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

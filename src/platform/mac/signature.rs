//! macOS 代码签名提取与缓存 / macOS code signature inspection
//!
//! 使用被 SIP 保护的 `/usr/bin/codesign` 读取可执行文件的 Identifier、TeamIdentifier、
//! CDHash 与证书链，按「路径 + mtime + 文件大小」缓存，避免每轮扫描重复拉起进程。

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::core::util::file::{sha256_bytes, sha256_file};
use crate::model::CodeSignature;

type CacheEntry = (u64, u64, Option<CodeSignature>);

static SIG_CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
static HASH_CACHE: OnceLock<Mutex<HashMap<String, (u64, u64, Option<String>)>>> = OnceLock::new();
static CERT_CACHE: OnceLock<Mutex<HashMap<String, (u64, u64, Option<String>)>>> = OnceLock::new();
static CERT_SEQ: AtomicU64 = AtomicU64::new(0);

fn sig_cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    SIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn hash_cache() -> &'static Mutex<HashMap<String, (u64, u64, Option<String>)>> {
    HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cert_cache() -> &'static Mutex<HashMap<String, (u64, u64, Option<String>)>> {
    CERT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn file_stamp(path: &Path) -> Option<(u64, u64)> {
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

/// 解析 `codesign -dv --verbose=4` 输出（纯函数，便于单元测试）
pub fn parse_codesign_output(text: &str) -> CodeSignature {
    let mut identifier = String::new();
    let mut team_id: Option<String> = None;
    let mut cd_hash: Option<String> = None;
    let mut authorities: Vec<String> = Vec::new();
    let mut is_platform = false;
    let mut is_adhoc = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Identifier=") {
            identifier = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("TeamIdentifier=") {
            let v = v.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("not set") {
                team_id = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("CDHash=") {
            let v = v.trim();
            if !v.is_empty() {
                cd_hash = Some(v.to_ascii_lowercase());
            }
        } else if let Some(v) = line.strip_prefix("Authority=") {
            let v = v.trim();
            if !v.is_empty() {
                authorities.push(v.to_string());
            }
        } else if line.starts_with("Platform identifier=") {
            is_platform = true;
        } else if let Some(v) = line.strip_prefix("Signature=") {
            if v.trim().eq_ignore_ascii_case("adhoc") {
                is_adhoc = true;
            }
        }
    }
    let signing_id = if let Some(team) = &team_id {
        format!("{team}:{identifier}")
    } else if is_platform {
        format!("platform:{identifier}")
    } else {
        identifier.clone()
    };
    CodeSignature {
        identifier,
        team_id,
        signing_id,
        cd_hash,
        authorities,
        is_platform,
        is_adhoc,
    }
}

/// 读取可执行文件签名（带缓存）；未签名或无法读取返回 None
pub fn inspect(path: &Path) -> Option<CodeSignature> {
    let stamp = file_stamp(path)?;
    let key = path.to_string_lossy().to_string();
    if let Ok(cache) = sig_cache().lock() {
        if let Some((mtime, len, sig)) = cache.get(&key) {
            if (*mtime, *len) == stamp {
                return sig.clone();
            }
        }
    }
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=4"])
        .arg(path)
        .output()
        .ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let sig = if output.status.success() || text.contains("Identifier=") || text.contains("CDHash=")
    {
        let parsed = parse_codesign_output(&text);
        if parsed.identifier.is_empty() && parsed.cd_hash.is_none() {
            None
        } else {
            Some(parsed)
        }
    } else {
        None
    };
    if let Ok(mut cache) = sig_cache().lock() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, (stamp.0, stamp.1, sig.clone()));
    }
    sig
}

/// 提取叶子签名证书 SHA-256（带缓存，仅签名策略包含 certificate 规则时调用）
///
/// 通过 `codesign -d --extract-certificates=<prefix>` 将证书链导出为 DER 文件，
/// `cert0` 即叶子（签名）证书，计算其 SHA-256 后清理临时目录。
pub fn leaf_cert_sha256(path: &Path) -> Option<String> {
    let stamp = file_stamp(path)?;
    let key = path.to_string_lossy().to_string();
    if let Ok(cache) = cert_cache().lock() {
        if let Some((mtime, len, hash)) = cache.get(&key) {
            if (*mtime, *len) == stamp {
                return hash.clone();
            }
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "rg-cert-{}-{}",
        std::process::id(),
        CERT_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let hash = if std::fs::create_dir_all(&dir).is_ok() {
        let prefix = dir.join("cert");
        let extract_arg = format!("--extract-certificates={}", prefix.to_string_lossy());
        let output = std::process::Command::new("/usr/bin/codesign")
            .args(["-d", "--verbose=2", &extract_arg])
            .arg(path)
            .output();
        let leaf = dir.join("cert0");
        let result = match output {
            Ok(_) if leaf.exists() => {
                std::fs::read(&leaf).ok().map(|bytes| sha256_bytes(&bytes))
            }
            _ => None,
        };
        let _ = std::fs::remove_dir_all(&dir);
        result
    } else {
        None
    };
    if let Ok(mut cache) = cert_cache().lock() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, (stamp.0, stamp.1, hash.clone()));
    }
    hash
}

/// 计算可执行文件 SHA-256（带缓存，仅签名策略包含 binary 规则时调用）
pub fn binary_sha256(path: &Path) -> Option<String> {
    let stamp = file_stamp(path)?;
    let key = path.to_string_lossy().to_string();
    if let Ok(cache) = hash_cache().lock() {
        if let Some((mtime, len, hash)) = cache.get(&key) {
            if (*mtime, *len) == stamp {
                return hash.clone();
            }
        }
    }
    let hash = sha256_file(path).ok();
    if let Ok(mut cache) = hash_cache().lock() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, (stamp.0, stamp.1, hash.clone()));
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_platform_binary_output() {
        let text = r#"Executable=/bin/ls
Identifier=com.apple.ls
Format=Mach-O universal (x86_64 arm64e)
Platform identifier=26
CDHash=45d1613a435c6cb05794cbb585587a5245989943
Authority=macOS Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
"#;
        let sig = parse_codesign_output(text);
        assert_eq!(sig.identifier, "com.apple.ls");
        assert!(sig.team_id.is_none());
        assert_eq!(sig.signing_id, "platform:com.apple.ls");
        assert_eq!(
            sig.cd_hash.as_deref(),
            Some("45d1613a435c6cb05794cbb585587a5245989943")
        );
        assert!(sig.is_platform);
        assert_eq!(sig.authorities.len(), 3);
    }

    #[test]
    fn parses_team_id_and_adhoc_output() {
        let text = "Identifier=com.example.app\nTeamIdentifier=TEAM123456\nCDHash=AABBCC\nSignature size=123\nAuthority=Developer ID Application: Example\n";
        let sig = parse_codesign_output(text);
        assert_eq!(sig.team_id.as_deref(), Some("TEAM123456"));
        assert_eq!(sig.signing_id, "TEAM123456:com.example.app");
        assert_eq!(sig.cd_hash.as_deref(), Some("aabbcc"));

        let adhoc = parse_codesign_output("Identifier=com.example.adhoc\nTeamIdentifier=not set\nSignature=adhoc\nCDHash=DEADBEEF\n");
        assert!(adhoc.is_adhoc);
        assert!(adhoc.team_id.is_none());
        assert_eq!(adhoc.signing_id, "com.example.adhoc");
    }

    #[test]
    fn inspects_system_binary_and_caches_result() {
        let path = Path::new("/bin/ls");
        let sig = inspect(path).expect("系统二进制应能读取签名");
        assert_eq!(sig.identifier, "com.apple.ls");
        assert!(sig.cd_hash.is_some());
        let cached = inspect(path).unwrap();
        assert_eq!(cached, sig);
    }

    #[test]
    fn extracts_leaf_certificate_hash() {
        let path = Path::new("/bin/ls");
        let hash = leaf_cert_sha256(path).expect("系统二进制应能提取叶子证书");
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(leaf_cert_sha256(path).unwrap(), hash);
    }
}

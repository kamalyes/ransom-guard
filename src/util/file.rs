//! 文件哈希与熵值工具 / File hashing and entropy utilities
//!
//! 借鉴 HoneyWire / Elastic DCART 的诱饵完整性校验与加密熵检测思路：
//! - SHA-256 用于诱饵文件内容指纹与篡改确认
//! - Shannon 熵值用于量化文件内容随机性（加密后接近 8.0）

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

/// 计算字节串的 SHA-256 十六进制摘要
pub fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// 计算文件的 SHA-256 十六进制摘要（流式读取，避免大文件占用内存）
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件失败 {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取文件失败 {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// 计算字节串的 Shannon 熵值（0.0–8.0）
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// 采样读取文件前 `max_bytes` 字节并计算熵值；读取失败返回 None
pub fn sample_file_entropy(path: &Path, max_bytes: usize) -> Option<f64> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(shannon_entropy(&buf))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 正常软件不会从这些位置运行、申请权限或加载库：临时目录、公共共享目录、下载目录
const SHADY_DIRS: &[&str] = &[
    "/tmp/", "/private/tmp/", "/var/tmp/", "/users/shared/", "/private/var/folders/", "/downloads/",
    "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\",
];

/// 路径是否落在木马常见的落脚点：临时 / 共享 / 下载目录，或路径中有以 . 开头的隐藏目录（文件名本身不算）
pub fn shady_location(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    if SHADY_DIRS.iter().any(|d| low.contains(d)) {
        return true;
    }
    let norm = low.replace('\\', "/");
    let mut parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    parts.pop();
    parts.iter().any(|p| p.starts_with('.') && *p != "." && *p != "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn entropy_distinguishes_low_and_high_randomness() {
        let low = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(shannon_entropy(low) < 0.1);
        let high: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&high) - 8.0).abs() < 1e-6);
        assert_eq!(shannon_entropy(b""), 0.0);
    }

    #[test]
    fn file_hash_and_entropy_can_be_sampled() {
        let path = std::env::temp_dir().join(format!("rg-util-file-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(sha256_file(&path).unwrap(), sha256_bytes(b"abc"));
        let e = sample_file_entropy(&path, 1024).unwrap();
        assert!((0.0..=8.0).contains(&e));
        let _ = std::fs::remove_file(&path);
    }
}

//! C3RB3R 副本布局检查与严格解密 / Copy inspection & strict decryption
//!
//! 对应 c3rb3r-rescue 的 inspect_footer.py / decrypt_copy.py：
//! - 布局检查只读尾部元数据，不输出密钥记录与文件内容
//! - 解密只接受独立副本（拒绝符号链接、硬链接、根目录之外路径与已有输出）
//! - 输出文件独占创建，流式解密并逐字节计算 SHA-256，失败时只清理本次新建的输出
//! - 提供已知原文 SHA-256 时做完整比对；否则诚实标注「仅密钥记录校验，需独立验证整文件内容」
//!
//! 业界参考：soimy/c3rb3r-rescue（decrypt_copy.py）

use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::core::keyscan::hex;
use crate::core::rescue::chacha;
use crate::core::rescue::footer::{self, marker_hex, ParsedFooter, FOOTER_SIZE};
use crate::core::rescue::keys;
use crate::model::{EncryptedRange, RescueDecryptReport, RescueFooterReport};

/// 解密请求参数
pub struct DecryptRequest<'a> {
    /// 仅包含恢复副本的目录（防止误选原盘或任意路径）
    pub copy_root: &'a Path,
    /// 待解密副本路径（必须在 copy_root 之内）
    pub input_copy: &'a Path,
    /// 48 字节主材料文件（IV16 + AES-key32）
    pub master_file: &'a Path,
    /// 新输出路径，必须不存在
    pub output: &'a Path,
    /// 期望的会话标记（必须显式绑定）
    pub expected_marker: [u8; 4],
    /// 可选：已知同版本原件的 SHA-256，用于完整内容验证
    pub expected_sha256: Option<&'a str>,
}

/// 文件身份：用于发现复制 / 解密期间输入被修改或截断
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

fn file_identity(meta: &Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            size: meta.len(),
            mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
            ctime_ns: meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128,
        }
    }
    #[cfg(not(unix))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        FileIdentity {
            size: meta.len(),
            mtime_ns,
            ctime_ns,
        }
    }
}

/// 校验期望 SHA-256 为 64 位十六进制并返回小写字符串
fn normalize_sha256(value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("期望 SHA-256 必须是 64 位十六进制字符".to_string());
    }
    Ok(v.to_ascii_lowercase())
}

/// 拒绝符号链接、非普通文件与硬链接输入
fn open_regular_nofollow(path: &Path, refuse_hardlink: bool) -> Result<(File, Metadata), String> {
    let before = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取 {} 元数据: {e}", path.display()))?;
    if before.file_type().is_symlink() {
        return Err("输入不能是符号链接".to_string());
    }
    if !before.is_file() {
        return Err("输入必须是常规文件".to_string());
    }
    #[cfg(unix)]
    if refuse_hardlink {
        use std::os::unix::fs::MetadataExt;
        if before.nlink() != 1 {
            return Err("恢复副本不能是硬链接（nlink 必须为 1）".to_string());
        }
    }
    #[cfg(not(unix))]
    let _ = refuse_hardlink;
    let file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取 {} 元数据失败: {e}", path.display()))?;
    if !meta.is_file() {
        return Err("输入必须是已被保存的常规密文副本".to_string());
    }
    if file_identity(&meta) != file_identity(&before) {
        return Err("输入在打开期间发生变化".to_string());
    }
    Ok((file, meta))
}

/// 只读检查单份密文副本的 588 字节 EOF 尾部布局
///
/// 不读取密钥记录内容、不输出文件路径以外的敏感信息，也不代表密钥可用或加密已完成
pub fn inspect_copy(path: &Path) -> Result<RescueFooterReport, String> {
    let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let before = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取 {} 元数据: {e}", path.display()))?;
    if before.file_type().is_symlink() {
        return Err("输入不能是符号链接".to_string());
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("读取 {} 元数据失败: {e}", path.display()))?;
    if !meta.is_file() {
        return Err("输入必须是已保存的常规密文副本".to_string());
    }
    let id_before = file_identity(&meta);
    if meta.len() < FOOTER_SIZE {
        return Err(format!(
            "输入仅 {} 字节，不足 588 字节尾部",
            meta.len()
        ));
    }
    file.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))
        .map_err(|e| format!("定位尾部失败: {e}"))?;
    let mut footer_bytes = vec![0u8; FOOTER_SIZE as usize];
    file.read_exact(&mut footer_bytes)
        .map_err(|_| "读取尾部失败：输入被截断".to_string())?;
    let parsed = footer::parse_footer(&footer_bytes, meta.len(), None)?;
    let after = file
        .metadata()
        .map_err(|e| format!("读取 {} 元数据失败: {e}", path.display()))?;
    if file_identity(&after) != id_before {
        return Err("输入在检查期间发生变化".to_string());
    }
    let footer_sha = hex(&Sha256::digest(&parsed.footer));
    let expected_encrypted_bytes = parsed.segments.iter().map(|s| s.length).sum();
    Ok(RescueFooterReport {
        path: path.to_path_buf(),
        marker: marker_hex(parsed.marker),
        footer_sha256: footer_sha,
        original_size: parsed.original_size,
        mode: format!("0x{:02x}", parsed.mode),
        percent_parameter: parsed.percent,
        crypto_mode: format!("0x{:02x}", parsed.crypto_mode),
        encrypted_ranges: parsed.segments,
        expected_encrypted_bytes,
        validation: "仅布局检查；不代表密钥可用、加密已完成或可恢复".to_string(),
    })
}

struct DecryptStream {
    src: File,
    out: File,
    hasher: Sha256,
    head: Vec<u8>,
    key: [u8; 32],
    nonce: [u8; 8],
    counter: u64,
}

impl DecryptStream {
    fn emit(&mut self, data: &[u8]) -> Result<(), String> {
        self.out
            .write_all(data)
            .map_err(|e| format!("写入输出失败: {e}"))?;
        self.hasher.update(data);
        if self.head.len() < 64 {
            let need = (64 - self.head.len()).min(data.len());
            self.head.extend_from_slice(&data[..need]);
        }
        Ok(())
    }

    /// 传输一段字节：加密段按 5 MiB 调用上限切分，未加密间隙不推进 counter
    fn transfer(&mut self, length: u64, encrypted: bool) -> Result<(), String> {
        let cap = if encrypted {
            chacha::CALL_LIMIT
        } else {
            1024 * 1024
        };
        let mut buf = vec![0u8; cap];
        let mut remaining = length;
        while remaining > 0 {
            let n = remaining.min(cap as u64) as usize;
            self.src
                .read_exact(&mut buf[..n])
                .map_err(|_| "输入在恢复过程中被截断或发生变化".to_string())?;
            if encrypted {
                let (plain, next) = chacha::xor_call(&buf[..n], &self.key, &self.nonce, self.counter)?;
                self.counter = next;
                self.emit(&plain)?;
            } else {
                self.emit(&buf[..n])?;
            }
            remaining -= n as u64;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn created_identity(file: &File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn created_identity(_file: &File) -> Option<(u64, u64)> {
    None
}

/// 只清理本次新建且仍指向同一 inode 的输出，避免误删被替换的文件
fn cleanup_output(path: &Path, identity: Option<(u64, u64)>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some((dev, ino)) = identity {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.dev() == dev && meta.ino() == ino {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = identity;
        let _ = std::fs::remove_file(path);
    }
}

/// 严格解密单份副本：独占输出、流式 SHA-256、失败自动清理
pub fn decrypt_copy(req: &DecryptRequest<'_>) -> Result<RescueDecryptReport, String> {
    let expected_marker = req.expected_marker;
    // 1) 输出必须不存在，提前确认避免读完整文件后才发现
    if std::fs::symlink_metadata(req.output).is_ok() {
        return Err(format!(
            "输出路径已存在，拒绝覆盖：{}",
            req.output.display()
        ));
    }
    if let Some(parent) = req.output.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!("输出目录不存在：{}", parent.display()));
        }
    }
    let expected_sha = match req.expected_sha256 {
        Some(v) if !v.trim().is_empty() => Some(normalize_sha256(v)?),
        _ => None,
    };

    // 2) 副本根目录与输入路径约束
    let root = std::fs::canonicalize(req.copy_root)
        .map_err(|e| format!("副本根目录无效 {}: {e}", req.copy_root.display()))?;
    if !root.is_dir() {
        return Err("副本根目录必须是目录".to_string());
    }
    let input_link = std::fs::symlink_metadata(req.input_copy)
        .map_err(|e| format!("无法读取 {} 元数据: {e}", req.input_copy.display()))?;
    if input_link.file_type().is_symlink() {
        return Err("输入副本不能是符号链接".to_string());
    }
    let input = std::fs::canonicalize(req.input_copy)
        .map_err(|e| format!("解析输入副本失败: {e}"))?;
    if !input.starts_with(&root) {
        return Err(format!(
            "输入必须位于显式指定的副本根目录内：{}",
            req.copy_root.display()
        ));
    }

    // 3) 主材料文件：必须为独立常规文件且恰好 48 字节
    let (master_file, master_meta) = open_regular_nofollow(req.master_file, false)?;
    if master_meta.len() != keys::MASTER_LEN as u64 {
        return Err(format!(
            "主材料文件必须恰好 48 字节，实际 {} 字节",
            master_meta.len()
        ));
    }
    let mut master = Vec::with_capacity(keys::MASTER_LEN);
    master_file
        .take((keys::MASTER_LEN + 1) as u64)
        .read_to_end(&mut master)
        .map_err(|e| format!("读取主材料失败: {e}"))?;
    if master.len() != keys::MASTER_LEN {
        return Err("主材料文件长度不是 48 字节".to_string());
    }

    // 4) 输入副本：拒绝符号链接与硬链接
    let (mut source, source_meta) = open_regular_nofollow(&input, true)?;
    let id_before = file_identity(&source_meta);
    if source_meta.len() < FOOTER_SIZE {
        return Err("输入文件长度不足，缺少完整尾部".to_string());
    }
    source
        .seek(SeekFrom::End(-(FOOTER_SIZE as i64)))
        .map_err(|e| format!("定位尾部失败: {e}"))?;
    let mut footer_bytes = vec![0u8; FOOTER_SIZE as usize];
    source
        .read_exact(&mut footer_bytes)
        .map_err(|_| "读取尾部失败：输入被截断".to_string())?;
    let parsed: ParsedFooter =
        footer::parse_footer(&footer_bytes, source_meta.len(), Some(expected_marker))?;
    let (key, nonce) = keys::unwrap_record(&parsed.footer[..keys::RECORD_LEN], &master)?;

    // 5) 输出独占创建（0600），失败时只删除本次新建的输出
    let mut out_opts = OpenOptions::new();
    out_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        out_opts.mode(0o600);
    }
    let out = out_opts
        .open(req.output)
        .map_err(|e| format!("独占创建输出失败 {}: {e}", req.output.display()))?;
    let out_id = created_identity(&out);

    let result = (|| -> Result<RescueDecryptReport, String> {
        source
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("定位输入头部失败: {e}"))?;
        let mut stream = DecryptStream {
            src: source,
            out,
            hasher: Sha256::new(),
            head: Vec::with_capacity(64),
            key,
            nonce,
            counter: 0,
        };
        let mut position = 0u64;
        for EncryptedRange { offset, length } in &parsed.segments {
            if *offset < position {
                return Err("加密区间顺序异常".to_string());
            }
            stream.transfer(*offset - position, false)?;
            stream.transfer(*length, true)?;
            position = offset + length;
        }
        stream.transfer(parsed.original_size - position, false)?;

        let after = stream
            .src
            .metadata()
            .map_err(|e| format!("读取输入元数据失败: {e}"))?;
        if file_identity(&after) != id_before {
            return Err("输入在恢复过程中发生变化或元数据被修改".to_string());
        }
        let digest = hex(&stream.hasher.clone().finalize());
        if let Some(expected) = expected_sha.as_deref() {
            if digest != expected {
                return Err("恢复内容与已知原件 SHA-256 不一致，已移除本次输出".to_string());
            }
        }
        stream
            .out
            .flush()
            .map_err(|e| format!("刷新输出失败: {e}"))?;
        stream
            .out
            .sync_all()
            .map_err(|e| format!("同步输出失败: {e}"))?;
        let format_hint = crate::core::cryptorecover::decode_verdict(&stream.head)
            .map(|(format, confidence, basis)| format!("{format}（置信度 {confidence}%，{basis}）"))
            .unwrap_or_default();
        let head_hex = hex(&stream.head[..stream.head.len().min(32)]);
        Ok(RescueDecryptReport {
            input: input.clone(),
            output: req.output.to_path_buf(),
            bytes: parsed.original_size,
            sha256: digest,
            mode: format!("0x{:02x}", parsed.mode),
            percent_parameter: parsed.percent,
            cipher_blocks_consumed: stream.counter,
            expected_marker: marker_hex(expected_marker),
            observed_marker: marker_hex(parsed.marker),
            verification: if expected_sha.is_some() {
                "known-original-sha256".to_string()
            } else {
                "key-record-only; independently validate full file contents".to_string()
            },
            format_hint,
            head_hex,
        })
    })();

    if result.is_err() {
        cleanup_output(req.output, out_id);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes256;
    use crate::core::rescue::footer::{DEFAULT_MARKER, MODE_FULL, MODE_PARTIAL, CRYPTO_MODE, FOOTER_SIZE};

    /// 测试用：按已复核的 ChaCha8 与 AES-256-CBC 打包一份 c3rb3r 格式密文副本
    fn build_fixture(
        plain: &[u8],
        mode: u8,
        percent: u8,
        marker: [u8; 4],
        crypto: u8,
        master: &[u8; 48],
    ) -> Vec<u8> {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 8];
        for i in 0..32 {
            key[i] = i as u8;
        }
        for i in 0..8 {
            nonce[i] = (i + 8) as u8;
        }
        let segments = footer::encrypted_segments(plain.len() as u64, mode, percent).unwrap();
        let mut data = plain.to_vec();
        let mut ctr = 0u64;
        for seg in &segments {
            let start = seg.offset as usize;
            let end = start + seg.length as usize;
            let (enc, next) = chacha::xor_call(&data[start..end], &key, &nonce, ctr).unwrap();
            data[start..end].copy_from_slice(&enc);
            ctr = next;
        }
        let mut record = [0u8; 48];
        record[..32].copy_from_slice(&key);
        record[32..40].copy_from_slice(&nonce);
        record[40..48].copy_from_slice(&nonce);
        let cipher = Aes256::new_from_slice(&master[16..48]).unwrap();
        let mut prev = [0u8; 16];
        prev.copy_from_slice(&master[..16]);
        let mut wrapped = [0u8; 48];
        for idx in 0..3 {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = record[idx * 16 + i] ^ prev[i];
            }
            let mut enc = aes::Block::from(block);
            cipher.encrypt_block(&mut enc);
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&enc);
            wrapped[idx * 16..(idx + 1) * 16].copy_from_slice(&bytes);
            prev = bytes;
        }
        let mut out = data;
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(&vec![0u8; 520]);
        out.extend_from_slice(&marker);
        out.push(mode);
        out.push(percent);
        out.push(crypto);
        out.push(0);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&(plain.len() as u64).to_le_bytes());
        assert_eq!(out.len(), plain.len() + FOOTER_SIZE as usize);
        out
    }

    #[test]
    fn full_decrypt_roundtrip_and_safety_guards() {
        let base = std::env::temp_dir().join(format!("rg-rescue-decrypt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("copies");
        std::fs::create_dir_all(&root).unwrap();
        let plain: Vec<u8> = b"PK\x03\x04"
            .iter()
            .copied()
            .chain((0..996u32).map(|i| (i % 251) as u8))
            .collect::<Vec<u8>>();
        let mut master = [0u8; 48];
        for i in 0..16 {
            master[i] = 0x11;
        }
        for i in 16..48 {
            master[i] = 0x22;
        }
        let cipher = build_fixture(&plain, MODE_PARTIAL, 10, DEFAULT_MARKER, CRYPTO_MODE, &master);
        let copy = root.join("doc.bin.L0CK3D");
        std::fs::write(&copy, &cipher).unwrap();
        let master_path = base.join("master.bin");
        std::fs::write(&master_path, &master).unwrap();
        let expected_sha = hex(&Sha256::digest(&plain));

        // 布局检查
        let inspected = inspect_copy(&copy).unwrap();
        assert_eq!(inspected.original_size, plain.len() as u64);
        assert_eq!(inspected.mode, "0x25");
        assert_eq!(inspected.percent_parameter, 10);
        assert_eq!(inspected.encrypted_ranges.len(), 3);

        // 成功解密 + 已知原件 SHA 验证
        let output = base.join("restored.bin");
        let report = decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &copy,
            master_file: &master_path,
            output: &output,
            expected_marker: DEFAULT_MARKER,
            expected_sha256: Some(&expected_sha),
        })
        .unwrap();
        assert!(report.verified());
        assert_eq!(report.bytes, plain.len() as u64);
        assert_eq!(report.sha256, expected_sha);
        assert_eq!(std::fs::read(&output).unwrap(), plain);
        assert_eq!(report.observed_marker, "ce35a593");

        // 已存在输出必须拒绝覆盖
        let err = decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &copy,
            master_file: &master_path,
            output: &output,
            expected_marker: DEFAULT_MARKER,
            expected_sha256: Some(&expected_sha),
        })
        .err()
        .unwrap();
        assert!(err.contains("已存在"));

        // 已知 SHA 不一致必须失败且清理本次新建输出
        let out2 = base.join("restored-bad.bin");
        let bad_sha = "0".repeat(64);
        assert!(decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &copy,
            master_file: &master_path,
            output: &out2,
            expected_marker: DEFAULT_MARKER,
            expected_sha256: Some(&bad_sha),
        })
        .is_err());
        assert!(!out2.exists());

        // 错误会话标记必须拒绝
        let out3 = base.join("restored-marker.bin");
        assert!(decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &copy,
            master_file: &master_path,
            output: &out3,
            expected_marker: [0, 0, 0, 0],
            expected_sha256: None,
        })
        .is_err());
        assert!(!out3.exists());

        // 副本根目录外的输入必须拒绝
        let outside = base.join("outside.bin");
        std::fs::write(&outside, &cipher).unwrap();
        let out4 = base.join("restored-outside.bin");
        assert!(decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &outside,
            master_file: &master_path,
            output: &out4,
            expected_marker: DEFAULT_MARKER,
            expected_sha256: None,
        })
        .is_err());

        // 诱饵模式 0x21 必须拒绝
        let decoy = build_fixture(&plain, MODE_FULL, 0, DEFAULT_MARKER, footer::DECOY_MODE, &master);
        let decoy_copy = root.join("decoy.L0CK3D");
        std::fs::write(&decoy_copy, &decoy).unwrap();
        let out5 = base.join("restored-decoy.bin");
        assert!(decrypt_copy(&DecryptRequest {
            copy_root: &root,
            input_copy: &decoy_copy,
            master_file: &master_path,
            output: &out5,
            expected_marker: DEFAULT_MARKER,
            expected_sha256: None,
        })
        .is_err());
        assert!(!out5.exists());

        #[cfg(unix)]
        {
            // 符号链接输入必须拒绝
            let link = root.join("link.bin");
            std::os::unix::fs::symlink(&copy, &link).unwrap();
            let out6 = base.join("restored-link.bin");
            assert!(decrypt_copy(&DecryptRequest {
                copy_root: &root,
                input_copy: &link,
                master_file: &master_path,
                output: &out6,
                expected_marker: DEFAULT_MARKER,
                expected_sha256: None,
            })
            .is_err());
            // 硬链接输入必须拒绝
            let hard = root.join("hard.bin");
            std::fs::hard_link(&copy, &hard).unwrap();
            let out7 = base.join("restored-hard.bin");
            assert!(decrypt_copy(&DecryptRequest {
                copy_root: &root,
                input_copy: &hard,
                master_file: &master_path,
                output: &out7,
                expected_marker: DEFAULT_MARKER,
                expected_sha256: None,
            })
            .is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn normalize_sha256_requires_64_hex() {
        let good = "A".repeat(64);
        assert_eq!(normalize_sha256(&good).unwrap(), "a".repeat(64));
        assert!(normalize_sha256("abc").is_err());
        assert!(normalize_sha256(&"g".repeat(64)).is_err());
    }

    #[test]
    fn inspect_rejects_short_and_tail_changed_files() {
        let dir = std::env::temp_dir().join(format!("rg-rescue-inspect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let short = dir.join("short.bin");
        std::fs::write(&short, b"abc").unwrap();
        assert!(inspect_copy(&short).unwrap_err().contains("不足"));

        let mut data = vec![0u8; 1024];
        let mut footer = vec![0u8; FOOTER_SIZE as usize];
        footer[568..572].copy_from_slice(&footer::DEFAULT_MARKER);
        footer[572] = footer::MODE_FULL;
        footer[574] = footer::CRYPTO_MODE;
        footer[580..588].copy_from_slice(&1024u64.to_le_bytes());
        data.extend_from_slice(&footer);
        let good = dir.join("good.L0CK3D");
        std::fs::write(&good, &data).unwrap();
        let report = inspect_copy(&good).unwrap();
        assert_eq!(report.marker, "ce35a593");
        assert_eq!(report.mode, "0x24");
        assert_eq!(report.expected_encrypted_bytes, 1024);

        data.extend_from_slice(b"appended");
        let bad = dir.join("bad.L0CK3D");
        std::fs::write(&bad, &data).unwrap();
        assert!(inspect_copy(&bad).unwrap_err().contains("原大小"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

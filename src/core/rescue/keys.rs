//! C3RB3R 密钥记录解包与内存候选提取 / Key record unwrap & memory candidate scan
//!
//! 两件事：
//! 1. 用 48 字节主材料（IV16 + AES-key32）解开尾部 48 字节记录，得到
//!    `file-key32 + nonce8 + nonce8`；重复 nonce 只是候选过滤条件，不是认证，
//!    错误 IV 可能只破坏首个分组，因此必须再验证完整文件
//! 2. 从已保存的内存转储 / RAM 副本里提取两类候选：
//!    - master：AES-256 密钥扩展命中，取紧邻其前的 16 字节组成 48 字节主材料
//!    - chacha8-state：`expand 32-byte k` 后出现双份 key / nonce 的 ChaCha8 状态结构
//!
//! 纪律：候选不等于可用密钥；原始密钥字节只写 0600/0400 私有文件，报告与终端只展示打码值
//!
//! 业界参考：soimy/c3rb3r-rescue（decrypt_copy.py::unwrap_record、recover_ram_keys.py）

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes256;
use sha2::{Digest, Sha256};

use crate::config::config_dir;
use crate::core::keyscan::{self, hex};
use crate::model::{RescueKeyCandidate, RescueKeyScanReport};

/// 主材料长度（IV16 + AES-256 key32）
pub const MASTER_LEN: usize = 48;
/// 密钥记录长度
pub const RECORD_LEN: usize = 48;
/// 单次扫描最大字节数（与 keyscan 保持一致，避免拖垮主流程）
const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 流式扫描块大小
const CHUNK: usize = 1024 * 1024;
/// 流式扫描重叠长度（覆盖 sigma + 104 字节状态）
const OVERLAP: usize = 256;
/// 候选数量上限
const MAX_CANDIDATES: usize = 512;
/// ChaCha sigma 常量
const SIGMA: &[u8] = b"expand 32-byte k";
/// ChaCha8 状态窗口长度（sigma 16 + 后续 88 字节）
const STATE_WINDOW: usize = 104;

/// 常量时间比较，避免 nonce 校验泄露中间字节
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 用 48 字节主材料解开尾部前 48 字节密钥记录
///
/// 记录明文布局：`file-key(32) + nonce(8) + nonce副本(8)`；两份 nonce 必须一致
pub fn unwrap_record(footer: &[u8], master: &[u8]) -> Result<([u8; 32], [u8; 8]), String> {
    if master.len() != MASTER_LEN {
        return Err(format!(
            "主材料必须为 48 字节（IV16 + AES-key32），实际 {} 字节",
            master.len()
        ));
    }
    if footer.len() < RECORD_LEN {
        return Err("尾部不足 48 字节，缺少密钥记录".to_string());
    }
    let cipher = Aes256::new_from_slice(&master[16..48])
        .map_err(|_| "主材料 AES-256 密钥非法".to_string())?;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&master[..16]);
    let mut record = [0u8; RECORD_LEN];
    for idx in 0..3 {
        let mut block = [0u8; 16];
        block.copy_from_slice(&footer[idx * 16..(idx + 1) * 16]);
        let mut decrypted = aes::Block::from(block);
        cipher.decrypt_block(&mut decrypted);
        let mut plain = [0u8; 16];
        plain.copy_from_slice(&decrypted);
        for i in 0..16 {
            record[idx * 16 + i] = plain[i] ^ prev[i];
        }
        prev = block;
    }
    if !ct_eq(&record[32..40], &record[40..48]) {
        return Err("密钥记录 nonce 校验失败，未创建输出（错误主材料或错误会话）".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&record[..32]);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&record[32..40]);
    Ok((key, nonce))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for i in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(&text[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// 在已打开文件中查找 sigma 常量起点
fn find_subslice(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= hay.len() {
        return None;
    }
    hay[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + start)
}

/// 创建本次扫描的私有输出目录（新目录，不复用旧结果）
fn new_scan_dir(base: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(base).map_err(|e| format!("创建候选目录失败 {}: {e}", base.display()))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    for attempt in 0..100u32 {
        let name = if attempt == 0 {
            format!("keys-{stamp}-{}", std::process::id())
        } else {
            format!("keys-{stamp}-{}-{attempt}", std::process::id())
        };
        let dir = base.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建候选目录失败 {}: {e}", dir.display())),
        }
    }
    Err("无法创建唯一的候选输出目录".to_string())
}

/// 写入 0400 私有候选文件（独占创建，不覆盖已有文件）
fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("创建候选文件失败 {}: {e}", path.display()))?;
    file.write_all(data)
        .map_err(|e| format!("写入候选文件失败 {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("同步候选文件失败 {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400));
    }
    Ok(())
}

fn source_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("-")
        .to_string()
}

/// 校验输入为已保存的常规文件（拒绝符号链接）
fn ensure_saved_regular(path: &Path) -> Result<std::fs::Metadata, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取 {} 元数据: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err("输入不能是符号链接".to_string());
    }
    if !meta.is_file() {
        return Err("输入必须是已保存的常规文件".to_string());
    }
    Ok(meta)
}

/// 扫描已保存的内存转储 / RAM 副本，提取 C3RB3R master 与 ChaCha8 状态候选
///
/// `out_base` 为空时写入 `<配置目录>/rescue` 下的新子目录；
/// 候选 master 以 0400 私有文件落盘，可直接作为 `--master-file` 使用
pub fn scan_saved_file(path: &Path, out_base: Option<&Path>) -> Result<RescueKeyScanReport, String> {
    let meta = ensure_saved_regular(path)?;
    let total_size = meta.len();
    let bytes_scanned = total_size.min(MAX_SCAN_BYTES);
    let source = source_name(path);
    let base = out_base
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| config_dir().join("rescue"));
    let key_dir = new_scan_dir(&base)?;

    let mut candidates: Vec<RescueKeyCandidate> = Vec::new();
    let mut seen_masters: HashSet<String> = HashSet::new();
    let mut seen_states: HashSet<(u64, String)> = HashSet::new();

    // 1) master 候选：复用通用 keyscan 的 AES-256 密钥扩展命中，向前取 16 字节作为 IV
    if let Ok(findings) = keyscan::scan_file(path) {
        let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
        for f in findings {
            if f.algorithm != "AES-256" || f.confidence < 100 || f.key_len != 32 {
                continue;
            }
            if candidates.len() >= MAX_CANDIDATES {
                break;
            }
            let Some(key) = decode_hex(&f.key_hex) else {
                continue;
            };
            if f.offset < 16 {
                continue;
            }
            let mut iv = [0u8; 16];
            if file.seek(SeekFrom::Start(f.offset - 16)).is_err()
                || file.read_exact(&mut iv).is_err()
            {
                continue;
            }
            let mut master = Vec::with_capacity(MASTER_LEN);
            master.extend_from_slice(&iv);
            master.extend_from_slice(&key);
            let digest = sha256_hex(&master);
            if !seen_masters.insert(digest.clone()) {
                continue;
            }
            let offset = f.offset - 16;
            let file_name = format!("master-{offset:x}.bin");
            let out_path = key_dir.join(&file_name);
            if write_private_file(&out_path, &master).is_err() {
                continue;
            }
            candidates.push(RescueKeyCandidate {
                kind: "master".to_string(),
                algorithm: "AES-256-CBC master (IV16 + AES-key32)".to_string(),
                key_hex: hex(&master),
                key_len: MASTER_LEN,
                nonce_hex: String::new(),
                offset,
                sha256: digest,
                source: source.clone(),
                confidence: 95,
                note: "AES-256 密钥扩展逐字节命中，取前 16 字节作为 IV 组成主材料候选（需 footer 绑定与整文件验证）".to_string(),
                file: out_path.display().to_string(),
            });
        }
    }

    // 2) ChaCha8 状态候选：sigma 常量后出现双份 key（16..48 == 72..104）与双份 nonce（56..64 == 64..72）
    let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut buf = vec![0u8; CHUNK + OVERLAP];
    let mut carry = 0usize;
    let mut stream_pos: u64 = 0;
    let mut capped = false;
    loop {
        if stream_pos >= MAX_SCAN_BYTES {
            break;
        }
        let n = match file.read(&mut buf[carry..]) {
            Ok(n) => n,
            Err(e) => return Err(format!("读取 {} 失败: {e}", path.display())),
        };
        if n == 0 {
            break;
        }
        let total = carry + n;
        let base = stream_pos.saturating_sub(carry as u64);
        let mut search = 0usize;
        while let Some(pos) = find_subslice(&buf[..total], SIGMA, search) {
            if pos + STATE_WINDOW <= total && candidates.len() < MAX_CANDIDATES {
                let state = &buf[pos..pos + STATE_WINDOW];
                if state[16..48] == state[72..104]
                    && state[56..64] == state[64..72]
                    && state[16..48].iter().any(|b| *b != 0)
                {
                    let abs = base + pos as u64;
                    let key = state[16..48].to_vec();
                    let nonce = state[56..64].to_vec();
                    let key_hex = hex(&key);
                    if seen_states.insert((abs, key_hex.clone())) {
                        let object_start = abs.saturating_sub(24);
                        candidates.push(RescueKeyCandidate {
                            kind: "chacha8-state".to_string(),
                            algorithm: "ChaCha8 state (key32 + nonce8)".to_string(),
                            key_hex,
                            key_len: 32,
                            nonce_hex: hex(&nonce),
                            offset: abs,
                            sha256: sha256_hex(&key),
                            source: source.clone(),
                            confidence: 85,
                            note: format!(
                                "sigma 常量后双份 key/nonce 结构命中（对象起点约 0x{object_start:X}，过期内存仍需关联文件与 footer）"
                            ),
                            file: String::new(),
                        });
                    }
                }
            }
            search = pos + 1;
            if candidates.len() >= MAX_CANDIDATES {
                capped = true;
                break;
            }
        }
        stream_pos += n as u64;
        if capped {
            break;
        }
        if total > OVERLAP {
            let tail = total - OVERLAP;
            buf.copy_within(tail..total, 0);
            carry = OVERLAP;
        } else {
            carry = total;
        }
    }

    let masters = candidates.iter().filter(|c| c.kind == "master").count();
    let states = candidates.len() - masters;
    let report_path = key_dir.join("scan-report.json");
    let report_doc = serde_json::json!({
        "schema": 1,
        "source": path.display().to_string(),
        "bytes_scanned": bytes_scanned,
        "file_bytes": total_size,
        "created_at": chrono::Local::now().to_rfc3339(),
        "master_candidates": candidates.iter().filter(|c| c.kind == "master").map(|c| serde_json::json!({
            "offset": c.offset,
            "sha256": c.sha256,
            "file": c.file,
            "note": c.note,
        })).collect::<Vec<_>>(),
        "chacha8_state_candidates": candidates.iter().filter(|c| c.kind != "master").map(|c| serde_json::json!({
            "offset": c.offset,
            "key_masked": c.masked_key(),
            "nonce_masked": c.masked_nonce(),
            "sha256": c.sha256,
            "note": c.note,
        })).collect::<Vec<_>>(),
        "limits": "Live memory or RAM copies may contain stale mappings; candidates require footer binding and full-content validation",
        "truncated": capped || total_size > MAX_SCAN_BYTES,
    });
    let report_text = serde_json::to_vec_pretty(&report_doc)
        .map_err(|e| format!("序列化密钥候选报告失败: {e}"))?;
    write_private_file(&report_path, &report_text)?;

    let message = format!(
        "扫描 {}（上限 {} 字节）：master 候选 {} 个，ChaCha8 状态候选 {} 个；私有候选目录 {}",
        path.display(),
        bytes_scanned,
        masters,
        states,
        key_dir.display()
    );
    Ok(RescueKeyScanReport {
        source: path.to_path_buf(),
        bytes_scanned,
        candidates,
        report_path: Some(report_path),
        key_dir: Some(key_dir),
        message,
    })
}

/// 把 48 字节主材料写入新的私有文件（供扫描候选与 CLI 复用）
pub fn write_master_file(path: &Path, master: &[u8]) -> Result<(), String> {
    if master.len() != MASTER_LEN {
        return Err("主材料必须为 48 字节".to_string());
    }
    write_private_file(path, master)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwraps_reference_record_and_rejects_wrong_master() {
        // 参考向量由 openssl aes-256-cbc 生成：master = iv(0..16) + key(100..132)
        let iv: Vec<u8> = (0..16u8).collect();
        let master_key: Vec<u8> = (100..132u8).collect();
        let mut master = iv.clone();
        master.extend_from_slice(&master_key);
        let record_hex = "48fa9cea241cce68e3973294fc114bc90447d87da3577096e0f3b11ecff697b21155974d224e34f07522079c35a24538";
        let record = hex_decode(record_hex);
        let (key, nonce) = unwrap_record(&record, &master).unwrap();
        assert_eq!(key, (10..42u8).collect::<Vec<u8>>().as_slice());
        assert_eq!(nonce, (50..58u8).collect::<Vec<u8>>().as_slice());
        // 错误 IV 只会破坏首个分组（file key），nonce 重复检查仍然通过：
        // 这正是「重复 nonce 只是候选过滤，不是认证」的原因
        let mut bad_iv = master.clone();
        bad_iv[0] ^= 0xff;
        let (wrong_key, same_nonce) = unwrap_record(&record, &bad_iv).unwrap();
        assert_ne!(wrong_key, key);
        assert_eq!(same_nonce, nonce);
        // 错误 AES 密钥会破坏后续分组，nonce 校验失败
        let mut bad_key = master.clone();
        bad_key[16] ^= 0xff;
        assert!(unwrap_record(&record, &bad_key).is_err());
        assert!(unwrap_record(&record, &master[..47]).is_err());
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        decode_hex(text).unwrap()
    }

    #[test]
    fn scans_master_and_chacha_state_from_dump() {
        let dir = std::env::temp_dir().join(format!("rg-rescue-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 构造 dump：IV16 + AES-256 key + 240 字节密钥扩展
        let iv: Vec<u8> = (0..16u8).collect();
        let key: Vec<u8> = (100..132u8).collect();
        let schedule = keyscan::expand_aes_key(&key).unwrap();
        let mut dump = vec![0u8; 64];
        dump.extend_from_slice(&iv);
        dump.extend_from_slice(&schedule);
        // 构造 ChaCha8 状态：对象 24 字节前缀 + sigma + key + counter + nonce + nonce + key
        dump.extend_from_slice(&[0u8; 24]);
        dump.extend_from_slice(SIGMA);
        let state_key: Vec<u8> = (200..232u8).collect();
        let state_nonce: Vec<u8> = (240..248u8).collect();
        dump.extend_from_slice(&state_key);
        dump.extend_from_slice(&[0u8; 8]);
        dump.extend_from_slice(&state_nonce);
        dump.extend_from_slice(&state_nonce);
        dump.extend_from_slice(&state_key);
        let dump_path = dir.join("dump.bin");
        std::fs::write(&dump_path, &dump).unwrap();

        let report = scan_saved_file(&dump_path, Some(&dir)).unwrap();
        assert!(report.masters() >= 1, "应提取到 master 候选");
        assert!(report.states() >= 1, "应提取到 ChaCha8 状态候选");
        for c in &report.candidates {
            assert!(!c.sha256.is_empty());
            if c.kind == "master" {
                assert!(Path::new(&c.file).exists());
                let bytes = std::fs::read(&c.file).unwrap();
                assert_eq!(bytes.len(), 48);
            }
        }
        let report_json = report.to_json();
        // 报告不得泄漏原始密钥字节
        let text = serde_json::to_string(&report_json).unwrap();
        assert!(!text.contains(&hex(&key)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

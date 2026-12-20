//! 已知明文与 keystream 复用检测 / Known-plaintext keystream reuse
//!
//! P1 能力：用户提供「同一文件的历史明文 + 当前密文」，推导
//! `keystream = 明文 XOR 密文`，再检查同目录其它密文是否复用同一 keystream
//!
//! 适用算法（实现有缺陷或模式选择错误时）：
//! - CTR / OFB：计数器或 IV 复用会导致 keystream 完全重复
//! - RC4 等流密码：同类问题
//! - 重复密钥 XOR：keystream 按短密钥周期重复（自动识别周期并循环应用）
//!
//! 同时给出两类弱实现线索：
//! - ECB：16 字节块重复率异常（结构化明文如表格、图片会暴露出重复块）
//! - CBC：多个文件首块（IV）完全相同，说明 IV 未随机化
//!
//! 业界参考：Hive 家族 keystream 重复（arXiv 2202.08477）、已知明文攻击与
//! 加密模式误用检测；输出报告 `keystream/report.json`
//!
//! 能力边界（诚实说明）：
//! - 认证加密（GCM / Poly1305）nonce 不复用时不泄漏 keystream，本模块无解
//! - keystream 只覆盖已知明文长度；周期型 XOR 才能恢复全长
//! - ECB 重复块只说明「疑似 ECB」，不能直接还原明文（需配合已知明文或频率分析）

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::core::cryptorecover;
use crate::core::util::file::shannon_entropy;
use crate::model::keystream::{EcbHit, EcbStat, IvHit, KnownPlainAnalysis, ReuseHit};
use crate::model::Shared;

/// 可推导 keystream 的最短重叠长度
pub const MIN_KS: usize = 64;
/// 判定候选密文时读取的头部字节数
const HEAD: usize = 4096;
/// 推导 keystream 的最大字节数（避免一次读入超大文件）
const MAX_KS: usize = 64 * 1024 * 1024;
/// 单一文件整文件解密上限
const MAX_XOR: u64 = 512 * 1024 * 1024;
/// 扫描候选文件数量上限
const MAX_FILES: usize = 512;
/// 目录递归深度上限
const MAX_DEPTH: usize = 4;
/// 候选密文的最小熵值（随机 / 加密数据接近 8.0）
const MIN_CIPHER_ENTROPY: f64 = 7.0;
/// ECB 统计读取的头部字节数
const ECB_HEAD: usize = 64 * 1024;
/// ECB 判定：至少完整块数
const ECB_MIN_BLOCKS: usize = 16;
/// ECB 判定：至少重复块数
const ECB_MIN_REPEATED: usize = 2;
/// IV 复用：至少相同首块的文件数
const IV_MIN_FILES: usize = 2;

/// 推导出的 keystream
#[derive(Clone, Debug, Default)]
pub struct DerivedKeystream {
    /// keystream 字节（长度 = 明文与密文可重叠长度）
    pub bytes: Vec<u8>,
    /// 重复密钥 XOR 的周期；None 表示一次性 keystream（CTR / OFB / RC4）
    pub period: Option<usize>,
}

impl DerivedKeystream {
    /// 用 keystream 解密（`offset` 为密文头部需要跳过的字节数，如 16 字节 IV）
    ///
    /// 周期型 keystream 会循环应用，覆盖整段数据；一次性 keystream 只覆盖其长度
    pub fn apply(&self, data: &[u8], offset: usize) -> Vec<u8> {
        let mut out = data.to_vec();
        if self.bytes.is_empty() || offset >= out.len() {
            return out;
        }
        let len = self.period.unwrap_or(self.bytes.len());
        if len == 0 {
            return out;
        }
        for i in offset..out.len() {
            out[i] ^= self.bytes[(i - offset) % len];
        }
        out
    }

    /// 该 keystream 能覆盖多少明文字节
    pub fn coverage(&self, size: u64, offset: usize) -> u64 {
        let rest = size.saturating_sub(offset as u64);
        if self.period.is_some() {
            rest
        } else {
            (self.bytes.len() as u64).min(rest)
        }
    }

    /// 展示用描述：长度与周期
    pub fn describe(&self) -> String {
        match self.period {
            Some(p) => format!("{} 字节（重复密钥周期 {}）", self.bytes.len(), p),
            None => format!("{} 字节", self.bytes.len()),
        }
    }
}

/// 明文 XOR 密文 = keystream
///
/// `offset` 表示密文头部被跳过的字节数（常见「头 16 字节放 IV」布局）
pub fn derive_keystream(
    plain: &[u8],
    cipher: &[u8],
    offset: usize,
) -> Result<DerivedKeystream, String> {
    if offset >= cipher.len() {
        return Err(format!(
            "密文仅 {} 字节，不足跳过 {} 字节头部",
            cipher.len(),
            offset
        ));
    }
    let n = plain.len().min(cipher.len() - offset);
    if n < MIN_KS {
        return Err(format!(
            "明文与密文可重叠长度仅 {n} 字节，少于 {MIN_KS} 字节下限"
        ));
    }
    let mut bytes = Vec::with_capacity(n);
    for i in 0..n {
        bytes.push(plain[i] ^ cipher[offset + i]);
    }
    if bytes.iter().all(|b| *b == 0) {
        return Err("明文与密文完全相同，无法推导 keystream".to_string());
    }
    let period = detect_period(&bytes);
    Ok(DerivedKeystream { bytes, period })
}

/// 识别重复密钥 XOR 的周期：要求至少 2 个完整周期逐字节一致
fn detect_period(ks: &[u8]) -> Option<usize> {
    let max = (ks.len() / 2).min(256);
    for p in 1..=max {
        if ks.iter().enumerate().all(|(i, b)| *b == ks[i % p]) {
            return Some(p);
        }
    }
    None
}

/// 用 keystream 解密候选头部并做明文结构校验
///
/// 返回（明文格式, 置信度, 判定依据, 明文预览）；未通过校验返回 None
pub fn match_reuse(
    head: &[u8],
    ks: &DerivedKeystream,
    offset: usize,
) -> Option<(String, u8, String, String)> {
    if head.len() <= offset + 24 {
        return None;
    }
    let plain = ks.apply(head, offset);
    let (format, confidence, basis) = cryptorecover::decode_verdict(&plain[offset..])?;
    Some((format, confidence, basis, preview_text(&plain[offset..])))
}

/// 16 字节块重复统计
pub fn ecb_stat(data: &[u8]) -> EcbStat {
    let blocks = data.len() / 16;
    let mut map: HashMap<[u8; 16], usize> = HashMap::new();
    for chunk in data.chunks_exact(16) {
        let mut b = [0u8; 16];
        b.copy_from_slice(chunk);
        *map.entry(b).or_insert(0) += 1;
    }
    let unique = map.len();
    let repeated = blocks.saturating_sub(unique);
    EcbStat {
        blocks,
        unique,
        repeated,
        ratio: if blocks > 0 {
            repeated as f64 / blocks as f64
        } else {
            0.0
        },
    }
}

/// 扫描目录中的 ECB 重复块（只对高熵密文判定）
pub fn scan_ecb(dir: &Path) -> Vec<EcbHit> {
    let files = collect_candidates(dir, &[]);
    let mut out: Vec<EcbHit> = Vec::new();
    for p in files {
        let Ok(head) = read_head(&p, ECB_HEAD) else {
            continue;
        };
        if head.len() < ECB_MIN_BLOCKS * 16 || shannon_entropy(&head) < MIN_CIPHER_ENTROPY {
            continue;
        }
        if cryptorecover::decode_verdict(&head[..head.len().min(256)]).is_some() {
            continue;
        }
        let stat = ecb_stat(&head);
        if stat.repeated < ECB_MIN_REPEATED {
            continue;
        }
        out.push(EcbHit {
            file: file_name(&p),
            path: p,
            stat,
        });
    }
    out.sort_by(|a, b| b.stat.repeated.cmp(&a.stat.repeated));
    out.truncate(16);
    out
}

/// 扫描目录中首块（IV）复用的文件组（只对高熵密文判定）
pub fn scan_iv_reuse(dir: &Path) -> Vec<IvHit> {
    let files = collect_candidates(dir, &[]);
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    for p in files {
        let Ok(head) = read_head(&p, 4096) else {
            continue;
        };
        if head.len() < 64 || shannon_entropy(&head) < MIN_CIPHER_ENTROPY {
            continue;
        }
        // 明文文件不参与（否则同格式文件的共同魔数会被误判为 IV 复用）
        if cryptorecover::decode_verdict(&head[..head.len().min(256)]).is_some() {
            continue;
        }
        if head[..16].iter().all(|b| *b == 0) {
            continue;
        }
        groups
            .entry(crate::core::keyscan::hex(&head[..16]))
            .or_default()
            .push(file_name(&p));
    }
    let mut out: Vec<IvHit> = groups
        .into_iter()
        .filter(|(_, files)| files.len() >= IV_MIN_FILES)
        .map(|(prefix_hex, mut files)| {
            files.sort();
            IvHit { prefix_hex, files }
        })
        .collect();
    out.sort_by(|a, b| b.files.len().cmp(&a.files.len()));
    out.truncate(8);
    out
}

/// 推导 keystream 并扫描复用（不写解密文件）
pub fn analyze(
    plain: &Path,
    cipher: &Path,
    dir: &Path,
    skip: Option<usize>,
) -> Result<KnownPlainAnalysis, String> {
    analyze_in(plain, cipher, dir, skip, &case_dir(), false)
}

/// 推导 keystream、扫描复用并解出命中文件（界面 / 命令行入口）
pub fn analyze_and_recover(
    plain: &Path,
    cipher: &Path,
    dir: &Path,
    skip: Option<usize>,
) -> Result<KnownPlainAnalysis, String> {
    analyze_in(plain, cipher, dir, skip, &case_dir(), true)
}

/// 已知明文分析目录
pub fn case_dir() -> PathBuf {
    config_dir().join("keystream")
}

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// 带总线保护的自动分析（供界面后台线程使用，避免重复点击叠加 IO）
pub fn analyze_from_paths(
    plain: &str,
    cipher: &str,
    skip: Option<usize>,
) -> Result<KnownPlainAnalysis, String> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次已知明文分析仍在进行".to_string());
    }
    let cipher_path = PathBuf::from(cipher);
    let dir = cipher_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let result = analyze_and_recover(&PathBuf::from(plain), &cipher_path, &dir, skip);
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn analyze_in(
    plain: &Path,
    cipher: &Path,
    dir: &Path,
    skip: Option<usize>,
    case: &Path,
    recover: bool,
) -> Result<KnownPlainAnalysis, String> {
    let plain_data = read_head(plain, MAX_KS)?;
    let cipher_data = read_head(cipher, MAX_KS + 64)?;
    if plain_data.len() < MIN_KS {
        return Err(format!(
            "明文仅 {} 字节，少于 {} 字节下限",
            plain_data.len(),
            MIN_KS
        ));
    }
    if !dir.is_dir() {
        return Err(format!("扫描目录不存在: {}", dir.display()));
    }
    let offsets: Vec<usize> = match skip {
        Some(s) => vec![s],
        // 自动尝试常见布局：无前缀、头 16 字节 IV、8/12/24/32 字节 nonce
        None => vec![0, 16, 12, 8, 24, 32],
    };
    let files = collect_candidates(dir, &[plain, cipher]);

    let mut chosen: Option<(usize, DerivedKeystream, Vec<ReuseHit>, (usize, u8))> = None;
    let mut fallback: Option<(usize, DerivedKeystream)> = None;
    let mut last_err: Option<String> = None;
    for off in &offsets {
        match derive_keystream(&plain_data, &cipher_data, *off) {
            Ok(ks) => {
                if fallback.is_none() {
                    fallback = Some((*off, ks.clone()));
                }
                let hits = scan_reuse_files(&files, &ks, *off);
                let score = (
                    hits.len(),
                    hits.iter().map(|h| h.confidence).max().unwrap_or(0),
                );
                let better = chosen.as_ref().map(|c| score > c.3).unwrap_or(true);
                if better {
                    chosen = Some((*off, ks, hits, score));
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    let (offset, ks, hits) = match chosen {
        Some((o, k, h, _)) if !h.is_empty() => (o, k, h),
        _ => {
            let (o, k) = fallback
                .ok_or_else(|| last_err.unwrap_or_else(|| "无法推导 keystream".to_string()))?;
            (o, k, Vec::new())
        }
    };

    let mut analysis = KnownPlainAnalysis {
        plain: plain.to_path_buf(),
        cipher: cipher.to_path_buf(),
        keystream_len: ks.bytes.len(),
        period: ks.period,
        offset,
        tried_offsets: offsets,
        scanned: files.len(),
        hits,
        ecb_hits: scan_ecb(dir),
        iv_hits: scan_iv_reuse(dir),
        out_dir: case.join("recovered"),
        ..Default::default()
    };
    if recover && !analysis.hits.is_empty() {
        analysis.recovered = recover_hits(&analysis.hits, &ks, offset, &analysis.out_dir);
    }
    analysis.message = build_message(&analysis);

    std::fs::create_dir_all(case).map_err(|e| format!("创建报告目录失败: {e}"))?;
    let path = case.join("report.json");
    let text = serde_json::to_string_pretty(&analysis.to_json())
        .map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    analysis.report = Some(path);
    Ok(analysis)
}

/// 用 keystream 解出全部命中文件（输出到单独目录，绝不覆盖原始密文）
fn recover_hits(hits: &[ReuseHit], ks: &DerivedKeystream, offset: usize, out_dir: &Path) -> usize {
    let _ = std::fs::create_dir_all(out_dir);
    let mut ok = 0usize;
    for h in hits {
        let Ok(meta) = std::fs::metadata(&h.path) else {
            continue;
        };
        if meta.len() > MAX_XOR {
            continue;
        }
        let Ok(data) = std::fs::read(&h.path) else {
            continue;
        };
        let plain = ks.apply(&data, offset);
        if std::fs::write(out_dir.join(format!("{}.recovered", h.file)), &plain).is_ok() {
            ok += 1;
        }
    }
    ok
}

fn build_message(a: &KnownPlainAnalysis) -> String {
    let tried = a
        .tried_offsets
        .iter()
        .map(|o| o.to_string())
        .collect::<Vec<_>>()
        .join("/");
    let mut msg = if a.hits.is_empty() {
        format!(
            "未发现 keystream 复用：已尝试偏移 {tried}，扫描 {} 个文件（keystream {} 字节）",
            a.scanned,
            a.keystream_len
        )
    } else {
        let ks_desc = match a.period {
            Some(p) => format!("{} 字节（重复密钥周期 {}）", a.keystream_len, p),
            None => format!("{} 字节", a.keystream_len),
        };
        format!(
            "已知明文复用命中 {} 个文件（偏移 {}，keystream {}）",
            a.hits.len(),
            a.offset,
            ks_desc
        )
    };
    if a.recovered > 0 {
        msg.push_str(&format!(
            "，已解出 {} 个到 {}",
            a.recovered,
            a.out_dir.display()
        ));
    }
    if !a.ecb_hits.is_empty() {
        msg.push_str(&format!("；ECB 重复块 {} 个文件", a.ecb_hits.len()));
    }
    if !a.iv_hits.is_empty() {
        msg.push_str(&format!(
            "；首块复用（IV 未随机化或 keystream 复用）{} 组",
            a.iv_hits.len()
        ));
    }
    msg
}

/// 扫描候选文件：头部用 keystream 解密后必须通过明文结构校验
fn scan_reuse_files(files: &[PathBuf], ks: &DerivedKeystream, offset: usize) -> Vec<ReuseHit> {
    let mut out: Vec<ReuseHit> = Vec::new();
    for path in files {
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.len() < (offset + MIN_KS) as u64 {
            continue;
        }
        let Ok(head) = read_head(path, offset + HEAD) else {
            continue;
        };
        if head.len() < offset + MIN_KS || shannon_entropy(&head) < MIN_CIPHER_ENTROPY {
            continue;
        }
        // 已经是明文（含压缩格式）的文件不参与复用判定
        if cryptorecover::decode_verdict(&head[..head.len().min(256)]).is_some() {
            continue;
        }
        let Some((format, confidence, basis, preview)) = match_reuse(&head, ks, offset) else {
            continue;
        };
        out.push(ReuseHit {
            file: file_name(path),
            path: path.clone(),
            format,
            confidence,
            basis: format!("{basis}；keystream 解密后结构校验通过"),
            preview,
            size: meta.len(),
            recovered: ks.coverage(meta.len(), offset),
        });
    }
    out.sort_by(|a, b| b.confidence.cmp(&a.confidence));
    out
}

fn collect_candidates(dir: &Path, exclude: &[&Path]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk(dir, &mut out, 0, exclude);
    out.sort();
    out.dedup();
    out
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, exclude: &[&Path]) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if out.len() >= MAX_FILES {
            return;
        }
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if matches!(name, "keystream" | "recovered" | "forensics") {
                continue;
            }
            walk(&p, out, depth + 1, exclude);
        } else if p.is_file() {
            if exclude.iter().any(|e| *e == p.as_path()) {
                continue;
            }
            if p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.ends_with(".recovered"))
                .unwrap_or(false)
            {
                continue;
            }
            out.push(p);
        }
    }
}

fn read_head(path: &Path, want: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(want as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    Ok(buf)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cipher.bin")
        .to_string()
}

fn preview_text(data: &[u8]) -> String {
    data.iter()
        .take(96)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// 供界面把分析结果写入共享状态
pub fn publish(shared: &Arc<Mutex<Shared>>, analysis: &KnownPlainAnalysis) {
    if let Ok(mut s) = shared.lock() {
        s.set_keystream_analysis(analysis);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::cryptorecover::apply_op;
    use crate::model::CipherOp;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-keystream-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn xorshift(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push(x as u8);
        }
        out
    }

    /// 结构自洽的 ZIP 头 + 随机正文
    fn zip_like(len: usize, seed: u64) -> Vec<u8> {
        let mut v = vec![
            0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x21, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x08, 0x00,
            0x00, 0x00,
        ];
        v.extend_from_slice(b"data.txt");
        v.extend_from_slice(&xorshift(seed, len - v.len()));
        v.truncate(len);
        v
    }

    fn ctr_keystream(len: usize) -> Vec<u8> {
        let op = CipherOp {
            algorithm: "AES-256".into(),
            mode: "CTR".into(),
            key: vec![0x5A; 32],
            ..Default::default()
        };
        apply_op(&op, &vec![0u8; len], false).unwrap()
    }

    fn xor_with(data: &[u8], ks: &[u8]) -> Vec<u8> {
        data.iter()
            .enumerate()
            .map(|(i, b)| b ^ ks[i % ks.len()])
            .collect()
    }

    #[test]
    fn derives_keystream_from_known_pair() {
        let ks = ctr_keystream(4096);
        let plain = zip_like(4096, 3);
        let cipher = xor_with(&plain, &ks);
        let derived = derive_keystream(&plain, &cipher, 0).unwrap();
        assert_eq!(derived.bytes, ks);
        assert!(derived.period.is_none());
    }

    #[test]
    fn recovers_other_file_reusing_keystream() {
        let dir = tmpdir("reuse");
        let case = dir.join("case");
        let ks = ctr_keystream(8192);
        let known = zip_like(8192, 11);
        let other = zip_like(6000, 13);
        let plain_path = dir.join("2026-11-version.xlsx");
        let cipher_path = dir.join("2026-12-version.xlsx.locked");
        std::fs::write(&plain_path, &known).unwrap();
        std::fs::write(&cipher_path, xor_with(&known, &ks)).unwrap();
        std::fs::write(dir.join("board.docx.locked"), xor_with(&other, &ks)).unwrap();

        let analysis = analyze_in(&plain_path, &cipher_path, &dir, Some(0), &case, true).unwrap();
        assert_eq!(analysis.offset, 0);
        assert_eq!(analysis.hits.len(), 1, "应命中 1 个复用文件");
        let hit = &analysis.hits[0];
        assert_eq!(hit.file, "board.docx.locked");
        assert!(hit.format.contains("ZIP"), "format={}", hit.format);
        assert_eq!(hit.recovered, 6000);
        assert_eq!(analysis.recovered, 1);
        let restored = std::fs::read(case.join("recovered/board.docx.locked.recovered")).unwrap();
        assert_eq!(restored, other, "解出的明文必须与原文逐字节一致");
        assert!(analysis.message.contains("命中 1 个文件"));
        let report = std::fs::read_to_string(case.join("report.json")).unwrap();
        assert!(report.contains("known_plaintext_keystream"));
    }

    #[test]
    fn detects_repeating_xor_key_period() {
        let dir = tmpdir("xor");
        let case = dir.join("case");
        let key = [0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
        let known = zip_like(4096, 17);
        let other = zip_like(20000, 19);
        let plain_path = dir.join("known.bin");
        let cipher_path = dir.join("a.locked");
        std::fs::write(&plain_path, &known).unwrap();
        std::fs::write(&cipher_path, xor_with(&known, &key)).unwrap();
        std::fs::write(dir.join("b.locked"), xor_with(&other, &key)).unwrap();

        let analysis = analyze_in(&plain_path, &cipher_path, &dir, Some(0), &case, true).unwrap();
        assert_eq!(analysis.period, Some(8));
        assert_eq!(analysis.hits.len(), 1);
        assert_eq!(analysis.hits[0].recovered, 20000, "周期型 keystream 应覆盖全长");
        let restored = std::fs::read(case.join("recovered/b.locked.recovered")).unwrap();
        assert_eq!(restored, other);
        assert!(analysis.message.contains("重复密钥周期 8"));
    }

    #[test]
    fn ecb_stat_counts_repeated_blocks() {
        let mut data = Vec::new();
        for _ in 0..64 {
            data.extend_from_slice(&[0xAB; 16]);
        }
        let stat = ecb_stat(&data);
        assert_eq!(stat.blocks, 64);
        assert_eq!(stat.unique, 1);
        assert_eq!(stat.repeated, 63);
        assert!((stat.ratio - 63.0 / 64.0).abs() < 1e-9);
    }

    #[test]
    fn flags_ecb_like_ciphertext() {
        let dir = tmpdir("ecb");
        let mut data = xorshift(23, 64 * 16);
        // 把后 4 块改成与首块相同：模拟 ECB 下重复明文块
        let first = data[0..16].to_vec();
        for i in 60..64 {
            data[i * 16..(i + 1) * 16].copy_from_slice(&first);
        }
        std::fs::write(dir.join("db.dat.locked"), &data).unwrap();
        let hits = scan_ecb(&dir);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].stat.repeated >= 4);
    }

    #[test]
    fn flags_iv_reuse_across_files() {
        let dir = tmpdir("iv");
        let prefix = [0x5Au8; 16];
        for i in 0..2 {
            let mut data = prefix.to_vec();
            data.extend_from_slice(&xorshift(31 + i, 4096));
            std::fs::write(dir.join(format!("doc{i}.locked")), &data).unwrap();
        }
        let hits = scan_iv_reuse(&dir);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].files.len(), 2);
    }

    #[test]
    fn rejects_identical_or_short_inputs() {
        let same = vec![0x11u8; 4096];
        assert!(derive_keystream(&same, &same, 0).is_err());
        assert!(derive_keystream(&[0u8; 16], &[1u8; 4096], 0).is_err());
        assert!(derive_keystream(&[0u8; 4096], &[1u8; 8], 0).is_err());
    }
}

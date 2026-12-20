//! 密钥试解与多轮解密验证 / Verified multi-layer decryption
//!
//! 与 `keyscan` 的分工：`keyscan` 负责「从内存里把密钥挖出来」，本模块负责
//! 「拿密钥真实解密并证明它有效」——不靠文件名、后缀或熵值猜算法
//!
//! 验证依据（必须至少命中一条，否则不输出结果）：
//! 1. 解密后头部命中已知文件魔数（ZIP/PDF/PNG/SQLite/OLE2/TAR/MP4 ...）
//! 2. 解密后是合法 UTF-8 文本，或可打印字符占比 ≥ 90% 且不含 NUL
//! 3. 同时记录熵值变化，作为报告里的量化证据
//!
//! 多轮加密：迭代加深 + 深度优先枚举「密钥 × 算法 × 模式 × IV 布局」组合，
//! 每一层都重新做结构校验，命中即输出完整层链（如 AES-256-CBC → AES-128-CTR）
//! 层数按「越深越收敛」控制分支：第 1 层全量、第 2 层瘦身、3 层以上只留最常见布局，
//! 因此 1 把密钥可以穷尽到 7 层，2 把约 5 层，更多密钥会按预算截断并显式标注
//!
//! 业界参考：
//! - aeskeyfind / CryKeX：反推 AES 密钥扩展后直接验解
//! - rsakeyfind：按 ASN.1 结构定位私钥
//! - Cisco Talos、Kaspersky 解密器：先定位算法与 IV 布局，再用明文头验证
//! - bulk_extractor：结构特征定位；PhotoRec：魔数表
//! - Volatility / AVML / WinPmem：先采集内存镜像，再离线批量扫描
//!
//! 能力边界（诚实说明）：
//! - 认证加密（AES-GCM 等）需要 nonce + tag，本模块按 CTR 流尝试，tag 不校验
//! - 无结构自定义流密码（自研 XOR 变体、白盒算法）无法静态识别，只能穷举后验明文
//! - 密钥不在内存（会话密钥用完即清零、RSA/ECIES 封装）时无法恢复
//! - 组合空间有上限：密钥多、层数深时搜索会到预算上限，报告里会写明「未穷尽」

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};

use crate::core::keyscan::hex;
use crate::core::util::file::shannon_entropy;
use crate::model::{CipherOp, KeyFinding, RecoveryLayer, RecoveryResult, Shared, Severity};

/// 搜索时每个候选样本读取的字节数
const SAMPLE: usize = 4096;
/// 命中后写出的明文预览大小
const PREVIEW: usize = 64 * 1024;
/// 整文件解密上限（避免一次读入超大文件）
const MAX_FULL: u64 = 512 * 1024 * 1024;
/// 参与搜索的密钥上限
const MAX_KEYS: usize = 12;
/// 参与试解的候选文件上限
const MAX_FILES: usize = 24;
/// 默认搜索层数（快速路径：单层 / 双层为主）
const DEFAULT_DEPTH: u8 = 3;
/// 深度试解层数（5–7 层场景，逐层加宽直到预算用尽）
const MAX_DEPTH: u8 = 7;
/// 快速路径单次试解的解密次数上限
const OP_BUDGET: usize = 400_000;
/// 层数每加一层，分支数按「算法 × 模式 × IV 布局」膨胀；深度试解的总预算
const DEEP_BUDGET: usize = 2_500_000;
/// 一次自动试解（含快速 + 深度回退）的总预算，避免拖垮主流程
const AUTO_TOTAL_BUDGET: usize = 6_000_000;
/// 深度回退阶段最多重试的候选文件数
const AUTO_DEEP_FILES: usize = 4;
/// 候选密文的最小熵值（加密后应接近 8.0）
const MIN_CIPHER_ENTROPY: f64 = 7.2;
/// 候选密文的修改时间窗口（秒）
const MAX_AGE_SECS: u64 = 7 * 24 * 3600;
/// 候选密文大小上下限
const MIN_CIPHER_BYTES: u64 = 64;
const MAX_CIPHER_BYTES: u64 = 256 * 1024 * 1024;

/// 常见勒索后缀兜底（病毒库未同步时也能定位候选密文）
const SUSPECT_EXTS: &[&str] = &[
    ".locked", ".encrypted", ".crypt", ".crypto", ".enc", ".locky", ".wncry", ".ryuk", ".conti",
    ".lockbit", ".blackcat", ".phobos", ".djvu", ".zepto", ".cerber", ".sage", ".mailto",
];

/// 已识别文件格式的魔数表（偏移, 魔数, 格式名）
///
/// 只收录长度 ≥ 3 的魔数：2 字节魔数在随机数据上的误判率过高
/// （4KiB 样本 × 十余万次试解会出现假阳性）
static MAGICS: &[(usize, &[u8], &str)] = &[
    (0, b"PK\x03\x04", "ZIP / OOXML（docx/xlsx/pptx）"),
    (0, b"PK\x05\x06", "ZIP（空归档）"),
    (0, b"PK\x07\x08", "ZIP（流式归档）"),
    (0, b"%PDF", "PDF"),
    (0, b"\xFF\xD8\xFF", "JPEG"),
    (0, b"\x89PNG\r\n\x1A\n", "PNG"),
    (0, b"GIF87a", "GIF"),
    (0, b"GIF89a", "GIF"),
    (0, b"SQLite format 3\0", "SQLite"),
    (0, b"7z\xBC\xAF\x27\x1C", "7z"),
    (0, b"Rar!\x1A\x07", "RAR"),
    (0, b"BZh", "bzip2"),
    (0, b"\xFD7zXZ\0", "xz"),
    (0, b"\x28\xB5\x2F\xFD", "Zstandard"),
    (0, b"\x04\x22\x4D\x18", "LZ4"),
    (0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "OLE2（旧 Office / MSI）"),
    (0, b"{\\rtf", "RTF"),
    (0, b"RIFF", "RIFF（WAV/AVI/WEBP）"),
    (0, b"II*\0", "TIFF"),
    (0, b"MM\0*", "TIFF"),
    (0, b"OggS", "Ogg"),
    (0, b"fLaC", "FLAC"),
    (0, b"\x7FELF", "ELF 可执行文件"),
    (0, b"\x1A\x45\xDF\xA3", "Matroska / WebM"),
    (0, b"PAR1", "Parquet"),
    (0, b"-----BEGIN", "PEM 文本"),
    (4, b"ftyp", "MP4 / MOV"),
    (257, b"ustar", "TAR"),
];

/// AES 分组密码（128/192/256 统一封装）
enum BlockCipher {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl BlockCipher {
    fn new(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key).ok().map(Self::A128),
            24 => Aes192::new_from_slice(key).ok().map(Self::A192),
            32 => Aes256::new_from_slice(key).ok().map(Self::A256),
            _ => None,
        }
    }

    fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut b = aes::Block::from(block);
        match self {
            Self::A128(c) => c.encrypt_block(&mut b),
            Self::A192(c) => c.encrypt_block(&mut b),
            Self::A256(c) => c.encrypt_block(&mut b),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&b);
        out
    }

    fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut b = aes::Block::from(block);
        match self {
            Self::A128(c) => c.decrypt_block(&mut b),
            Self::A192(c) => c.decrypt_block(&mut b),
            Self::A256(c) => c.decrypt_block(&mut b),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&b);
        out
    }
}

fn iv_block(iv: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = iv.len().min(16);
    out[..n].copy_from_slice(&iv[..n]);
    out
}

fn bump_counter(block: &mut [u8; 16], little_endian: bool) {
    if little_endian {
        for b in block.iter_mut().take(8) {
            let (v, carry) = b.overflowing_add(1);
            *b = v;
            if !carry {
                return;
            }
        }
    } else {
        for b in block.iter_mut().rev().take(8) {
            let (v, carry) = b.overflowing_add(1);
            *b = v;
            if !carry {
                return;
            }
        }
    }
}

/// 分组模式（ECB/CBC/CTR/CFB/OFB）统一实现，`decrypt=false` 时用于加密（测试与自校验）
fn apply_block_mode(
    cipher: &BlockCipher,
    mode: &str,
    data: &[u8],
    iv: &[u8],
    decrypt: bool,
    counter_le: bool,
) -> Vec<u8> {
    let mut out = data.to_vec();
    match mode {
        "ECB" => {
            for chunk in out.chunks_exact_mut(16) {
                let mut b = [0u8; 16];
                b.copy_from_slice(chunk);
                let r = if decrypt {
                    cipher.decrypt_block(b)
                } else {
                    cipher.encrypt_block(b)
                };
                chunk.copy_from_slice(&r);
            }
        }
        "CBC" => {
            let mut prev = iv_block(iv);
            let mut off = 0usize;
            while off + 16 <= out.len() {
                let mut b = [0u8; 16];
                b.copy_from_slice(&out[off..off + 16]);
                if decrypt {
                    let plain = cipher.decrypt_block(b);
                    for i in 0..16 {
                        out[off + i] = plain[i] ^ prev[i];
                    }
                    prev = b;
                } else {
                    for i in 0..16 {
                        b[i] ^= prev[i];
                    }
                    let enc = cipher.encrypt_block(b);
                    out[off..off + 16].copy_from_slice(&enc);
                    prev = enc;
                }
                off += 16;
            }
        }
        "CTR" => {
            let mut ctr = iv_block(iv);
            let mut off = 0usize;
            while off < out.len() {
                let ks = cipher.encrypt_block(ctr);
                let n = (out.len() - off).min(16);
                for i in 0..n {
                    out[off + i] ^= ks[i];
                }
                bump_counter(&mut ctr, counter_le);
                off += 16;
            }
        }
        "CFB" => {
            let mut prev = iv_block(iv);
            let mut off = 0usize;
            while off < out.len() {
                let ks = cipher.encrypt_block(prev);
                let n = (out.len() - off).min(16);
                let mut block = [0u8; 16];
                block[..n].copy_from_slice(&out[off..off + n]);
                for i in 0..n {
                    out[off + i] = block[i] ^ ks[i];
                }
                if decrypt {
                    prev = block;
                } else {
                    prev = [0u8; 16];
                    prev[..n].copy_from_slice(&out[off..off + n]);
                }
                off += 16;
            }
        }
        "OFB" => {
            let mut prev = iv_block(iv);
            let mut off = 0usize;
            while off < out.len() {
                prev = cipher.encrypt_block(prev);
                let n = (out.len() - off).min(16);
                for i in 0..n {
                    out[off + i] ^= prev[i];
                }
                off += 16;
            }
        }
        _ => {}
    }
    out
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(state: &[u32; 16]) -> [u8; 64] {
    let mut x = *state;
    for _ in 0..10 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 加解密（同函数）：支持 12 字节 nonce（RFC 8439）与 8 字节 nonce（原始实现）
fn chacha20_xor(key: &[u8], nonce: &[u8], counter: u32, data: &[u8]) -> Vec<u8> {
    if key.len() != 32 || !(nonce.len() == 8 || nonce.len() == 12) {
        return data.to_vec();
    }
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    for i in 0..nonce.len() / 4 {
        state[state.len() - nonce.len() / 4 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    state[12] = counter;

    let mut out = data.to_vec();
    let mut off = 0usize;
    while off < out.len() {
        let ks = chacha20_block(&state);
        let n = (out.len() - off).min(64);
        for i in 0..n {
            out[off + i] ^= ks[i];
        }
        state[12] = state[12].wrapping_add(1);
        if nonce.len() == 8 && state[12] == 0 {
            state[13] = state[13].wrapping_add(1);
        }
        off += 64;
    }
    out
}

/// RC4 加解密（同函数），`skip` 为预热丢弃字节数
fn rc4_xor(key: &[u8], skip: usize, data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s = [0u8; 256];
    for (i, v) in s.iter_mut().enumerate() {
        *v = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    let mut warm = 0usize;
    while warm < skip {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        let _ = s[(s[i] as usize + s[j] as usize) & 0xFF];
        warm += 1;
    }
    let mut out = data.to_vec();
    for b in out.iter_mut() {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        *b ^= s[(s[i] as usize + s[j] as usize) & 0xFF];
    }
    out
}

fn xor_repeat(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// 按参数重放一层解密（`decrypt=false` 为加密，供测试与自校验）
pub fn apply_op(op: &CipherOp, data: &[u8], decrypt: bool) -> Option<Vec<u8>> {
    if data.len() <= op.strip_head {
        return None;
    }
    let body = &data[op.strip_head..];
    let mut iv = op.iv.clone();
    if op.iv_from_head {
        let need = match op.algorithm.as_str() {
            "ChaCha20" => 12,
            _ => 16,
        };
        if data.len() < need {
            return None;
        }
        iv = data[..need].to_vec();
    }
    match op.algorithm.as_str() {
        "AES-128" | "AES-192" | "AES-256" => {
            let cipher = BlockCipher::new(&op.key)?;
            Some(apply_block_mode(
                &cipher,
                &op.mode,
                body,
                &iv,
                decrypt,
                op.counter_le,
            ))
        }
        "ChaCha20" => {
            let nonce = if iv.is_empty() {
                vec![0u8; 12]
            } else if iv.len() == 8 || iv.len() == 12 {
                iv
            } else {
                return None;
            };
            Some(chacha20_xor(&op.key, &nonce, op.counter, body))
        }
        "RC4" => Some(rc4_xor(&op.key, op.skip, body)),
        "XOR" => Some(xor_repeat(&op.key, body)),
        _ => None,
    }
}

/// 一次试解命中的明文判定
struct Verdict {
    confidence: u8,
    format: String,
    basis: String,
}

fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let n = data
        .iter()
        .filter(|b| matches!(**b, 0x20..=0x7E | b'\n' | b'\r' | b'\t'))
        .count();
    n as f64 / data.len() as f64
}

fn le_u16(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]) as usize)
}

fn be_u16(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]) as usize)
}

fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

fn all_printable(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|x| matches!(*x, 0x20..=0x7E))
}

/// 结构校验：魔数命中后还要关键字段自洽
///
/// 这一步是防假阳性的关键：多层搜索里「只解对第一个分组」的假链也能凑出魔数，
/// 但首块之后的长度 / 方法 / 文件名 / 版本字段是随机字节，必然对不上
fn format_verdict(head: &[u8]) -> Option<(String, u8, String)> {
    // ZIP 本地文件头：方法、文件名长度与文件名字节都要合理
    if head.starts_with(b"PK\x03\x04") {
        if head.len() < 30 {
            return None;
        }
        let method = le_u16(head, 8)?;
        let name_len = le_u16(head, 26)?;
        let extra_len = le_u16(head, 28)?;
        let method_ok = matches!(
            method,
            0 | 1 | 2 | 6 | 8 | 9 | 12 | 14 | 18 | 19 | 93 | 95 | 98 | 99
        );
        let name_ok = (1..=512).contains(&name_len)
            && head.len() >= 30 + name_len
            && all_printable(&head[30..30 + name_len]);
        if method_ok && name_ok && extra_len <= 512 {
            return Some((
                "ZIP / OOXML（docx/xlsx/pptx）".to_string(),
                99,
                format!("文件头字段自洽（method={method}，文件名 {name_len} 字节）"),
            ));
        }
        return None;
    }
    // PDF：版本行 + 换行 + 对象标记 + 字典起始符（后者位于首个分组之后，能挡住假链）
    if head.starts_with(b"%PDF-") {
        let window = &head[..head.len().min(512)];
        if head.len() < 12
            || !head[5].is_ascii_digit()
            || head[6] != b'.'
            || !head[7].is_ascii_digit()
            || !matches!(head[8], b'\n' | b'\r')
            || !window.windows(3).any(|w| w == b"obj")
            || !head[..head.len().min(256)].windows(2).any(|w| w == b"<<")
        {
            return None;
        }
        return Some((
            "PDF".to_string(),
            99,
            "版本行 / 对象标记 / 字典起始符自洽".to_string(),
        ));
    }
    // PNG：IHDR 长度、类型与宽高
    if head.starts_with(b"\x89PNG\r\n\x1A\n") {
        if head.len() < 33 || &head[8..12] != [0, 0, 0, 13] || &head[12..16] != b"IHDR" {
            return None;
        }
        let w = be_u32(head, 16).unwrap_or(0);
        let h = be_u32(head, 20).unwrap_or(0);
        if !(1..=1_000_000).contains(&w) || !(1..=1_000_000).contains(&h) {
            return None;
        }
        return Some((
            "PNG".to_string(),
            99,
            format!("IHDR 自洽（{w}×{h}）"),
        ));
    }
    // SQLite：魔数 + 合法页大小
    if head.starts_with(b"SQLite format 3\0") {
        let page = be_u16(head, 16).map(|v| if v == 1 { 65536 } else { v });
        if !matches!(page, Some(512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536)) {
            return None;
        }
        return Some((
            "SQLite".to_string(),
            99,
            format!("页大小 {}", page.unwrap_or(0)),
        ));
    }
    // OLE2（旧 Office / MSI）：扇区位移字段
    if head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let shift = le_u16(head, 30)?;
        if shift != 9 && shift != 12 {
            return None;
        }
        return Some((
            "OLE2（旧 Office / MSI）".to_string(),
            99,
            format!("扇区位移 {shift}"),
        ));
    }
    // JPEG：SOI + 常见标记
    if head.starts_with(b"\xFF\xD8\xFF") {
        let marker = *head.get(3)?;
        if !(marker == 0xFE
            || marker == 0xDB
            || (0xC0..=0xCF).contains(&marker)
            || (0xE0..=0xEF).contains(&marker))
        {
            return None;
        }
        return Some(("JPEG".to_string(), 97, "SOI 与段标记自洽".to_string()));
    }
    // MP4 / MOV：ftyp + 可打印 major brand
    if head.len() >= 12 && &head[4..8] == b"ftyp" && all_printable(&head[8..12]) {
        return Some((
            "MP4 / MOV".to_string(),
            97,
            format!("ftyp 品牌 {}", String::from_utf8_lossy(&head[8..12])),
        ));
    }
    // RIFF 容器：WAVE / AVI / WEBP
    if head.len() >= 12 && head.starts_with(b"RIFF") {
        let kind = &head[8..12];
        if !matches!(kind, b"WAVE" | b"AVI " | b"WEBP") {
            return None;
        }
        return Some((
            "RIFF（WAV/AVI/WEBP）".to_string(),
            97,
            format!("容器类型 {}", String::from_utf8_lossy(kind)),
        ));
    }
    // TAR：+257 偏移的 ustar 标记
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(("TAR".to_string(), 97, "+257 偏移 ustar 标记".to_string()));
    }
    // 其余格式：魔数足够长才接受
    for (off, magic, name) in MAGICS {
        if magic.len() >= 4 && head.len() >= off + magic.len() && &head[*off..*off + magic.len()] == *magic {
            let where_ = if *off == 0 {
                "头部".to_string()
            } else {
                format!("头部 +{off} 字节")
            };
            return Some((
                (*name).to_string(),
                if magic.len() >= 6 { 99 } else { 96 },
                format!("{where_}命中 {} 魔数", hex(magic)),
            ));
        }
    }
    None
}

/// 判定解密结果是否真的是明文：魔数 / 合法 UTF-8 / 高可打印率
fn inspect(data: &[u8], in_entropy: f64) -> Option<Verdict> {    if data.len() < 24 {
        return None;
    }
    let head = &data[..data.len().min(SAMPLE)];
    if let Some((format, confidence, extra)) = format_verdict(head) {
        let entropy = shannon_entropy(head);
        return Some(Verdict {
            confidence,
            format,
            basis: format!("{extra}，熵 {in_entropy:.2} → {entropy:.2}/8.0"),
        });
    }
    if let Ok(text) = std::str::from_utf8(head) {
        let chars = text.chars().count().max(1);
        let bad = text
            .chars()
            .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            .count();
        if bad * 20 <= chars {
            let entropy = shannon_entropy(head);
            return Some(Verdict {
                confidence: 86,
                format: "文本 / 结构化文本".to_string(),
                basis: format!(
                    "解密后为合法 UTF-8（控制字符 {bad} 个），熵 {in_entropy:.2} → {entropy:.2}/8.0"
                ),
            });
        }
    }
    let ratio = printable_ratio(head);
    let nuls = head.iter().filter(|b| **b == 0).count();
    if ratio >= 0.90 && nuls == 0 {
        let entropy = shannon_entropy(head);
        return Some(Verdict {
            confidence: 78,
            format: "文本 / 日志".to_string(),
            basis: format!(
                "解密后可打印率 {:.1}% 且无 NUL 字节，熵 {in_entropy:.2} → {entropy:.2}/8.0",
                ratio * 100.0
            ),
        });
    }
    None
}

/// 供已知明文 / keystream 复用检测复用的明文判定入口
pub(crate) fn decode_verdict(head: &[u8]) -> Option<(String, u8, String)> {
    let entropy = shannon_entropy(head);
    inspect(head, entropy).map(|v| (v.format, v.confidence, v.basis))
}

/// 候选参数集合：层数越深，组合越收敛（否则分支数指数爆炸）
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpSet {
    /// 外层：全部算法 / 模式 / IV 布局
    Full,
    /// 第二层：去掉少见布局，保留 AES 五种模式与流密码
    Slim,
    /// 三层及以上：只保留最常见的 ECB / CBC(头/零 IV) / CTR / ChaCha，否则 5–7 层无法穷举
    Basic,
}

/// 为单个密钥枚举候选解密参数，按「实际出现概率」排序（先试头 IV + CBC/CTR）
fn ops_for_key(key: &[u8], set: OpSet) -> Vec<CipherOp> {
    let mut ops: Vec<CipherOp> = Vec::new();
    let key = key.to_vec();
    if matches!(key.len(), 16 | 24 | 32) {
        let algorithm = format!("AES-{}", key.len() * 8);
        let mk = |mode: &str, from_head: bool, strip: usize, le: bool| CipherOp {
            algorithm: algorithm.clone(),
            mode: mode.to_string(),
            key: key.clone(),
            iv: Vec::new(),
            iv_from_head: from_head,
            counter: 0,
            counter_le: le,
            strip_head: strip,
            skip: 0,
        };
        ops.push(mk("CBC", true, 16, false));
        ops.push(mk("CBC", false, 0, false));
        ops.push(mk("CTR", false, 0, false));
        ops.push(mk("CTR", true, 16, false));
        ops.push(mk("ECB", false, 0, false));
        if set == OpSet::Full {
            ops.push(mk("CTR", false, 0, true));
            ops.push(mk("CFB", true, 16, false));
            ops.push(mk("CFB", false, 0, false));
            ops.push(mk("OFB", true, 16, false));
            ops.push(mk("OFB", false, 0, false));
        }
    }
    if key.len() == 32 {
        let mk = |counter: u32, from_head: bool, strip: usize| CipherOp {
            algorithm: "ChaCha20".to_string(),
            mode: "KEYSTREAM".to_string(),
            key: key.clone(),
            iv: Vec::new(),
            iv_from_head: from_head,
            counter,
            counter_le: false,
            strip_head: strip,
            skip: 0,
        };
        ops.push(mk(0, false, 0));
        if set == OpSet::Full {
            ops.push(mk(1, false, 0));
            ops.push(mk(1, true, 12));
            ops.push(mk(0, true, 12));
        }
    }
    if set != OpSet::Basic {
        ops.push(CipherOp {
            algorithm: "RC4".to_string(),
            mode: "KEYSTREAM".to_string(),
            key: key.clone(),
            skip: 0,
            ..Default::default()
        });
        if set == OpSet::Full {
            ops.push(CipherOp {
                algorithm: "RC4".to_string(),
                mode: "KEYSTREAM".to_string(),
                key: key.clone(),
                skip: 768,
                ..Default::default()
            });
        }
    }
    // XOR 只在前两层尝试：三层以上的真实链几乎不会用重复密钥 XOR，留在深搜会挤爆预算
    if set != OpSet::Basic {
        ops.push(CipherOp {
            algorithm: "XOR".to_string(),
            mode: String::new(),
            key,
            ..Default::default()
        });
    }
    ops
}

/// 每层使用的候选集合：第 1 层最宽，第 3 层起收敛，保证 5–7 层可穷举
fn ops_for_level(keys: &[Vec<u8>], level: u8) -> Vec<CipherOp> {
    let set = match level {
        1 => OpSet::Full,
        2 => OpSet::Slim,
        _ => OpSet::Basic,
    };
    let mut out = Vec::new();
    for key in keys {
        out.extend(ops_for_key(key, set));
    }
    out
}

/// 每层用于校验的样本长度：越深越短，控制总开销（最短 384 字节仍覆盖 TAR +257 偏移）
fn level_sample(level: u8) -> usize {
    match level {
        1 => SAMPLE,
        2 => 1024,
        3 => 768,
        _ => 384,
    }
}

/// 搜索统计：已展开到第几层、是否因预算中断（未穷尽）
#[derive(Debug, Default, Clone, Copy)]
struct SearchStats {
    depth_reached: u8,
    exhausted: bool,
}

/// 记录「IV 取自密文头」的实际字节，便于报告复现（解密仍按 iv_from_head 重读头部）
fn record_iv(mut op: CipherOp, input: &[u8]) -> CipherOp {
    if op.iv_from_head {
        let need = if op.algorithm == "ChaCha20" { 12 } else { 16 };
        if input.len() >= need {
            op.iv = input[..need].to_vec();
        }
    }
    op
}

/// 迭代加深搜索：先试 1 层、2 层……直到 max_depth
///
/// 采用深度优先（不再保存每层全部中间状态），层数加深时只按预算展开，
/// 因此 5–7 层也能在可控开销内穷举「常见模式集合」的组合
fn search(
    sample: &[u8],
    keys: &[Vec<u8>],
    max_depth: u8,
    budget: &mut usize,
    stats: &mut SearchStats,
) -> Option<(Vec<RecoveryLayer>, Verdict)> {
    let in_entropy = shannon_entropy(sample);
    for limit in 1..=max_depth {
        let levels: Vec<Vec<CipherOp>> = (1..=limit).map(|l| ops_for_level(keys, l)).collect();
        let mut chain: Vec<RecoveryLayer> = Vec::new();
        if let Some(v) = dfs(
            sample,
            &levels,
            1,
            limit,
            in_entropy,
            budget,
            &mut chain,
        ) {
            stats.depth_reached = stats.depth_reached.max(limit);
            return Some((chain, v));
        }
        if *budget == 0 {
            stats.exhausted = true;
            break;
        }
    }
    None
}

/// 单个节点的深度优先展开：每层都做明文结构校验，命中即回溯出完整层链
fn dfs(
    buf: &[u8],
    levels: &[Vec<CipherOp>],
    level: u8,
    limit: u8,
    in_entropy: f64,
    budget: &mut usize,
    chain: &mut Vec<RecoveryLayer>,
) -> Option<Verdict> {
    let ops = &levels[(level - 1) as usize];
    for op in ops {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;
        let take = level_sample(level).min(buf.len());
        if take < 24 {
            continue;
        }
        let input = &buf[..take];
        let Some(out) = apply_op(op, input, true) else {
            continue;
        };
        if let Some(v) = inspect(&out, in_entropy) {
            if v.confidence >= 70 {
                chain.push(RecoveryLayer {
                    op: record_iv(op.clone(), input),
                    confidence: v.confidence,
                    basis: v.basis.clone(),
                });
                return Some(v);
            }
        }
        if level < limit {
            chain.push(RecoveryLayer {
                op: record_iv(op.clone(), input),
                confidence: 40,
                basis: "中间层（继续解下一层）".to_string(),
            });
            if let Some(v) = dfs(&out, levels, level + 1, limit, in_entropy, budget, chain) {
                return Some(v);
            }
            chain.pop();
        }
    }
    None
}

/// 从内存密钥发现中提取可试解的对称密钥（去重、限长）
pub fn candidates_from_findings(findings: &[KeyFinding]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for f in findings {
        let Some(bytes) = decode_hex(&f.key_hex) else {
            continue;
        };
        if bytes.len() < 5 || bytes.len() > 64 {
            continue;
        }
        if out.iter().any(|k| k == &bytes) {
            continue;
        }
        out.push(bytes);
        if out.len() >= MAX_KEYS {
            break;
        }
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| {
            if matches!(*b, 0x20..=0x7E) {
                *b as char
            } else {
                '·'
            }
        })
        .collect()
}

fn decrypt_prefix(path: &Path, layers: &[RecoveryLayer], want: usize) -> Result<Vec<u8>, String> {
    let strip: usize = layers.iter().map(|l| l.op.strip_head).sum();
    let file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((want + strip + 64) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    for l in layers {
        buf = apply_op(&l.op, &buf, true)
            .ok_or_else(|| format!("解密层 {} 参数无效", l.label()))?;
    }
    buf.truncate(want);
    Ok(buf)
}

/// 用一个候选文件尝试恢复（默认 3 层，速度优先）
pub fn probe_file(path: &Path, keys: &[Vec<u8>], out_dir: &Path) -> Option<RecoveryResult> {
    let mut budget = OP_BUDGET;
    let mut stats = SearchStats::default();
    probe_file_budget(path, keys, out_dir, DEFAULT_DEPTH, &mut budget, &mut stats)
}

/// 深度试解：最多 7 层，用更大的组合预算
pub fn probe_file_deep(path: &Path, keys: &[Vec<u8>], out_dir: &Path) -> Option<RecoveryResult> {
    let mut budget = DEEP_BUDGET;
    let mut stats = SearchStats::default();
    probe_file_budget(path, keys, out_dir, MAX_DEPTH, &mut budget, &mut stats)
}

/// 带共享预算的试解（供自动流程把总开销限制在一次事件内）
fn probe_file_budget(
    path: &Path,
    keys: &[Vec<u8>],
    out_dir: &Path,
    max_depth: u8,
    budget: &mut usize,
    stats: &mut SearchStats,
) -> Option<RecoveryResult> {
    if keys.is_empty() || *budget == 0 {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() < MIN_CIPHER_BYTES {
        return None;
    }
    let mut sample = Vec::new();
    File::open(path).ok()?.take(SAMPLE as u64).read_to_end(&mut sample).ok()?;
    if sample.len() < MIN_CIPHER_BYTES as usize {
        return None;
    }
    let (layers, verdict) = search(&sample, keys, max_depth, budget, stats)?;
    let head = decrypt_prefix(path, &layers, PREVIEW).ok()?;
    if head.is_empty() {
        return None;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cipher.bin")
        .to_string();
    std::fs::create_dir_all(out_dir).ok()?;
    let out_path = out_dir.join(format!("{name}.head"));
    let _ = std::fs::write(&out_path, &head);
    Some(RecoveryResult {
        file: name,
        path: path.to_path_buf(),
        layers,
        format: verdict.format,
        head_hex: hex(&head[..head.len().min(32)]),
        head_preview: preview(&head[..head.len().min(96)]),
        confidence: verdict.confidence,
        out_path: out_path.display().to_string(),
        note: format!(
            "{}；共验证 {} 层解密；边界：认证加密（GCM 等）不校验 tag，自定义无结构流密码无法识别，密钥未驻留内存时不可恢复",
            verdict.basis,
            stats.depth_reached
        ),
    })
}

/// 整文件解密到指定路径，返回写出字节数
pub fn decrypt_file(src: &Path, layers: &[RecoveryLayer], dest: &Path) -> Result<u64, String> {
    let file = File::open(src).map_err(|e| format!("打开 {} 失败: {e}", src.display()))?;
    let mut data = Vec::new();
    file.take(MAX_FULL)
        .read_to_end(&mut data)
        .map_err(|e| format!("读取 {} 失败: {e}", src.display()))?;
    for l in layers {
        data = apply_op(&l.op, &data, true)
            .ok_or_else(|| format!("解密层 {} 参数无效", l.label()))?;
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    let mut out = File::create(dest).map_err(|e| format!("创建 {} 失败: {e}", dest.display()))?;
    out.write_all(&data)
        .map_err(|e| format!("写入 {} 失败: {e}", dest.display()))?;
    Ok(data.len() as u64)
}

/// 整文件解密到默认恢复目录 `forensics/recovered/<文件名>.recovered`
pub fn decrypt_default(result: &RecoveryResult) -> Result<String, String> {
    let dir = crate::config::config_dir().join("forensics").join("recovered");
    let dest = dir.join(format!("{}.recovered", result.file));
    decrypt_file(&result.path, &result.layers, &dest)?;
    Ok(dest.display().to_string())
}

/// 批量解密的线程数上限
const MAX_BATCH_THREADS: usize = 8;

/// 批量解密统计（写入 `batch.json` 并回显到界面）
#[derive(Clone, Debug, Default)]
pub struct BatchStats {
    pub total: usize,
    pub ok: usize,
    pub failed: usize,
    /// 成功写出的明文字节数
    pub bytes: u64,
    pub threads: usize,
    /// 复用的解密层链，如 `AES-256-CBC → AES-128-CTR`
    pub chain: String,
    pub dir: PathBuf,
    pub errors: Vec<String>,
}

impl BatchStats {
    pub fn summary(&self) -> String {
        let mut msg = format!(
            "批量解密完成：成功 {} / 失败 {}，共 {} 字节，{} 线程 → {}",
            self.ok,
            self.failed,
            self.bytes,
            self.threads,
            self.dir.display()
        );
        if let Some(first) = self.errors.first() {
            msg.push_str(&format!("；首个失败：{first}"));
        }
        msg
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "batch_decryption",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": crate::platform::platform_name(),
            "chain": self.chain,
            "threads": self.threads,
            "total": self.total,
            "ok": self.ok,
            "failed": self.failed,
            "bytes": self.bytes,
            "errors": self.errors,
            "notice": "复用已验证解密链，跳过再次搜索；明文仅保留在本地取证目录",
        })
    }
}

/// 批量解密：同批次文件复用一条已验证解密链，按文件并行
///
/// 线程数 = CPU 并行度，上限 [`MAX_BATCH_THREADS`]；单文件失败不中断整批，
/// 输出名带序号前缀以保证同目录重名文件不互相覆盖
pub fn decrypt_batch(
    paths: &[PathBuf],
    layers: &[RecoveryLayer],
    out_dir: &Path,
) -> Result<BatchStats, String> {
    if paths.is_empty() {
        return Err("没有待解密的候选文件".to_string());
    }
    if layers.is_empty() {
        return Err("缺少已验证的解密层链".to_string());
    }
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("创建输出目录 {} 失败: {e}", out_dir.display()))?;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(MAX_BATCH_THREADS)
        .min(paths.len())
        .max(1);

    // 按文件 round-robin 分片：大文件与小文件混合时比连续切分更均衡
    let mut shards: Vec<Vec<(usize, PathBuf)>> = (0..threads).map(|_| Vec::new()).collect();
    for (i, p) in paths.iter().enumerate() {
        shards[i % threads].push((i, p.clone()));
    }

    let mut handles = Vec::with_capacity(threads);
    for shard in shards {
        let layers = layers.to_vec();
        let out_dir = out_dir.to_path_buf();
        handles.push(std::thread::spawn(move || {
            let mut ok = 0usize;
            let mut failed = 0usize;
            let mut bytes = 0u64;
            let mut errors: Vec<String> = Vec::new();
            for (idx, path) in shard {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("cipher.bin");
                let dest = out_dir.join(format!("{idx:04}_{name}.recovered"));
                match decrypt_file(&path, &layers, &dest) {
                    Ok(n) => {
                        ok += 1;
                        bytes += n;
                    }
                    Err(e) => {
                        failed += 1;
                        errors.push(format!("{name}: {e}"));
                    }
                }
            }
            (ok, failed, bytes, errors)
        }));
    }

    let mut stats = BatchStats {
        total: paths.len(),
        threads,
        chain: layers
            .iter()
            .map(|l| l.label())
            .collect::<Vec<_>>()
            .join(" → "),
        dir: out_dir.to_path_buf(),
        ..Default::default()
    };
    for h in handles {
        let (ok, failed, bytes, mut errors) = h.join().map_err(|_| "解密线程异常退出".to_string())?;
        stats.ok += ok;
        stats.failed += failed;
        stats.bytes += bytes;
        stats.errors.append(&mut errors);
    }
    stats.errors.sort();
    let path = out_dir.join("batch.json");
    let text = serde_json::to_string_pretty(&stats.to_json())
        .map_err(|e| format!("序列化批量结果失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(stats)
}

/// 用最近一次验证成功的解密链批量解密候选密文（界面按钮入口）
pub fn decrypt_batch_from_state(shared: &Arc<Mutex<Shared>>) -> Result<BatchStats, String> {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次批量解密仍在进行".to_string());
    }
    let result = batch_from_state_inner(shared);
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn batch_from_state_inner(shared: &Arc<Mutex<Shared>>) -> Result<BatchStats, String> {
    let layers = {
        let s = shared.lock().map_err(|_| "共享状态锁定失败".to_string())?;
        s.recoveries
            .first()
            .map(|r| r.layers.clone())
            .ok_or_else(|| "尚无可复用的已验证解密链，请先完成一次试解".to_string())?
    };
    let files = collect_candidates(shared);
    if files.is_empty() {
        return Err("未发现待解密的候选密文（检查监控目录与后缀配置）".to_string());
    }
    let dir = crate::config::config_dir()
        .join("forensics")
        .join("batch");
    if let Ok(mut s) = shared.lock() {
        let msg = format!(
            "批量解密开始：{} 个文件，复用已验证链 {}",
            files.len(),
            layers
                .iter()
                .map(|l| l.label())
                .collect::<Vec<_>>()
                .join(" → ")
        );
        s.recovery_message = msg.clone();
        s.log(format!("{msg}，输出 {}", dir.display()));
    }
    let stats = decrypt_batch(&files, &layers, &dir)?;
    let msg = stats.summary();
    if let Ok(mut s) = shared.lock() {
        s.recovery_message = msg.clone();
        s.log(msg);
    }
    Ok(stats)
}

fn push_ext(list: &mut Vec<String>, raw: &str) {
    let ext = raw.trim().to_ascii_lowercase();
    if ext.is_empty() {
        return;
    }
    let ext = if ext.starts_with('.') {
        ext
    } else {
        format!(".{ext}")
    };
    if !list.contains(&ext) {
        list.push(ext);
    }
}

fn has_suspect_ext(path: &Path, exts: &[String]) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    exts.iter().any(|e| name.ends_with(e.as_str()))
}

fn is_recent(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() <= MAX_AGE_SECS)
        .unwrap_or(false)
}

fn looks_encrypted(path: &Path) -> bool {
    let Some(entropy) = crate::core::util::file::sample_file_entropy(path, 64 * 1024) else {
        return false;
    };
    entropy >= MIN_CIPHER_ENTROPY
}

fn walk_candidates(dir: &Path, exts: &[String], out: &mut Vec<PathBuf>, visited: &mut usize, depth: usize) {
    if depth > 3 || *visited > 3000 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *visited > 3000 || out.len() >= MAX_FILES {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if name.starts_with('.') || name == "node_modules" || name == "target" {
                continue;
            }
            walk_candidates(&path, exts, out, visited, depth + 1);
            continue;
        }
        *visited += 1;
        if !ft.is_file() || !has_suspect_ext(&path, exts) || !is_recent(&path) {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if !(MIN_CIPHER_BYTES..=MAX_CIPHER_BYTES).contains(&size) {
            continue;
        }
        if !looks_encrypted(&path) {
            continue;
        }
        if !out.iter().any(|p| p == &path) {
            out.push(path);
        }
    }
}

/// 收集候选密文：勒索后缀 + 监控目录 + 蜜罐目录 + 最近命中文件，且熵值像密文
pub fn collect_candidates(shared: &Arc<Mutex<Shared>>) -> Vec<PathBuf> {
    let (dirs, exts, direct) = {
        let s = shared.lock().unwrap();
        let mut exts: Vec<String> = Vec::new();
        for e in &s.settings.watch_exts {
            push_ext(&mut exts, e);
        }
        for e in &s.virus.ransom_exts {
            push_ext(&mut exts, e);
        }
        for e in SUSPECT_EXTS {
            push_ext(&mut exts, e);
        }
        let mut dirs: Vec<PathBuf> = s
            .settings
            .watch_dirs
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .collect();
        let mut direct: Vec<PathBuf> = Vec::new();
        if !s.last_file_hit.is_empty() {
            direct.push(PathBuf::from(&s.last_file_hit));
        }
        for c in &s.canaries {
            let p = PathBuf::from(&c.path);
            if let Some(parent) = p.parent() {
                dirs.push(parent.to_path_buf());
            }
            direct.push(p);
        }
        dirs.sort();
        dirs.dedup();
        (dirs, exts, direct)
    };

    let mut out: Vec<PathBuf> = Vec::new();
    for p in direct {
        if out.len() >= MAX_FILES {
            break;
        }
        let ok = p.is_file()
            && std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) >= MIN_CIPHER_BYTES
            && looks_encrypted(&p);
        if ok && !out.iter().any(|x| x == &p) {
            out.push(p);
        }
    }
    let mut visited = 0usize;
    for dir in dirs {
        if out.len() >= MAX_FILES {
            break;
        }
        walk_candidates(&dir, &exts, &mut out, &mut visited, 0);
    }
    out
}

/// 把试解结果写入 `recovery.json`
pub fn write_report(dir: &Path, results: &[RecoveryResult]) -> Result<PathBuf, String> {
    let path = dir.join("recovery.json");
    let doc = serde_json::json!({
        "kind": "verified_decryption_recovery",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "count": results.len(),
        "results": results.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
        "notice": "明文预览仅保留在本地取证目录，请勿外传",
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

/// 用已提取的密钥试解候选密文，并把结果推送到共享状态
pub fn recover_from_state(
    shared: &Arc<Mutex<Shared>>,
    case_dir: &Path,
    findings: &[KeyFinding],
) -> Vec<RecoveryResult> {
    let keys = candidates_from_findings(findings);
    if keys.is_empty() {
        return Vec::new();
    }
    let files = collect_candidates(shared);
    if files.is_empty() {
        if let Ok(mut s) = shared.lock() {
            s.recovery_message = format!(
                "已提取 {} 个密钥，但未发现高熵可疑密文（目录/后缀未命中）",
                keys.len()
            );
        }
        return Vec::new();
    }
    let out_dir = case_dir.join("recovered");
    let mut results: Vec<RecoveryResult> = Vec::new();
    let mut budget = AUTO_TOTAL_BUDGET;
    let mut stats = SearchStats::default();
    // 第一轮：3 层快速路径，覆盖绝大多数单层 / 双层样本且开销极低
    for path in files.iter().take(MAX_FILES) {
        if budget == 0 {
            stats.exhausted = true;
            break;
        }
        if let Some(r) = probe_file_budget(path, &keys, &out_dir, DEFAULT_DEPTH, &mut budget, &mut stats) {
            results.push(r);
        }
    }
    // 第二轮：快速路径全部落空时，对少量候选展开 5–7 层深度试解
    if results.is_empty() && budget > 0 {
        for path in files.iter().take(AUTO_DEEP_FILES) {
            if budget == 0 {
                stats.exhausted = true;
                break;
            }
            if let Some(r) =
                probe_file_budget(path, &keys, &out_dir, MAX_DEPTH, &mut budget, &mut stats)
            {
                results.push(r);
            }
        }
    }
    if results.is_empty() {
        if let Ok(mut s) = shared.lock() {
            s.recovery_message = format!(
                "已用 {} 个密钥试解 {} 个可疑文件，最深展开 {} 层{}，明文校验未通过（可能算法/布局不在支持范围）",
                keys.len(),
                files.len(),
                stats.depth_reached,
                if stats.exhausted { "（预算用尽，未穷尽）" } else { "" }
            );
        }
        return results;
    }
    let _ = write_report(case_dir, &results);
    if let Ok(mut s) = shared.lock() {
        s.push_recoveries(results.clone());
        let first = &results[0];
        let msg = format!(
            "密钥试解成功 {} 个文件：{}（{}，明文格式 {}）",
            results.len(),
            first.file,
            first.chain(),
            first.format
        );
        s.recovery_message = msg.clone();
        s.log(msg);
        for r in &results {
            s.raise(
                Severity::High,
                "数据恢复",
                "提取的密钥可解密被加密文件",
                &format!(
                    "{} | {} | 明文格式 {} | 证据 {} | 预览 {}",
                    r.file,
                    r.chain(),
                    r.format,
                    r.note,
                    r.out_path
                ),
                None,
                None,
                format!("recover:{}", r.path.display()),
            );
        }
    }
    results
}

/// 手动重新试解（响应记录页按钮）：使用共享状态里已有的密钥
pub fn rescan(shared: &Arc<Mutex<Shared>>) -> Result<usize, String> {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次试解仍在进行".to_string());
    }
    let result = rescan_inner(shared);
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn rescan_inner(shared: &Arc<Mutex<Shared>>) -> Result<usize, String> {
    let findings = {
        let s = shared.lock().unwrap();
        s.key_findings.clone()
    };
    if findings.is_empty() {
        return Err("尚未提取到可用密钥，请先做内存取证".to_string());
    }
    let dir = crate::config::config_dir().join("forensics");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建取证目录失败: {e}"))?;
    let results = recover_from_state(shared, &dir, &findings);
    Ok(results.len())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn aes_op(key: &[u8], mode: &str, from_head: bool, strip: usize) -> CipherOp {
        CipherOp {
            algorithm: format!("AES-{}", key.len() * 8),
            mode: mode.to_string(),
            key: key.to_vec(),
            iv_from_head: from_head,
            strip_head: strip,
            ..Default::default()
        }
    }

    fn encrypt(op: &CipherOp, data: &[u8]) -> Vec<u8> {
        apply_op(op, data, false).unwrap()
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-recover-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 结构自洽的 ZIP 本地文件头 + 随机正文（模拟真实 docx/xlsx 密文测试样本）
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

    /// 结构自洽的 PDF 头（版本行 + 对象标记）+ 随机正文
    fn pdf_like(len: usize, seed: u64) -> Vec<u8> {
        let mut v = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
        v.extend_from_slice(&xorshift(seed, len - v.len()));
        v.truncate(len);
        v
    }

    /// 结构自洽的 PNG（IHDR 长度 / 类型 / 宽高）+ 随机正文
    fn png_like(len: usize, seed: u64) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1A\n".to_vec();
        v.extend_from_slice(&[0, 0, 0, 13]);
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&1024u32.to_be_bytes());
        v.extend_from_slice(&768u32.to_be_bytes());
        v.extend_from_slice(&[8, 6, 0, 0, 0]);
        v.extend_from_slice(&xorshift(seed, len - v.len()));
        v.truncate(len);
        v
    }

    /// 结构自洽的 SQLite 头（魔数 + 页大小）+ 随机正文
    fn sqlite_like(len: usize, seed: u64) -> Vec<u8> {
        let mut v = b"SQLite format 3\0".to_vec();
        v.extend_from_slice(&4096u16.to_be_bytes());
        v.extend_from_slice(&[1, 1, 0, 64, 32, 32]);
        v.extend_from_slice(&xorshift(seed, len - v.len()));
        v.truncate(len);
        v
    }

    #[test]
    fn aes256_ecb_matches_nist_vector() {
        // NIST SP 800-38A F.1.5 AES-256 ECB
        let key = [
            0x60u8, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let block = [
            0xf3u8, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c, 0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1,
            0x81, 0xf8,
        ];
        let out = apply_op(&aes_op(&key, "ECB", false, 0), &block, true).unwrap();
        assert_eq!(hex(&out[..16]), "6bc1bee22e409f96e93d7e117393172a");
    }

    #[test]
    fn chacha20_matches_rfc8439_vector() {
        // RFC 8439 §2.4.2
        let key: Vec<u8> = (0u8..32).collect();
        let nonce = [0u8, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let out = chacha20_xor(&key, &nonce, 1, plain);
        assert_eq!(
            hex(&out[..32]),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        );
        assert_eq!(out.len(), plain.len());
    }

    #[test]
    fn rc4_matches_rfc6229_keystream() {
        let zeros = vec![0u8; 10];
        let out = rc4_xor(b"Key", 0, &zeros);
        assert_eq!(hex(&out), "eb9f7781b734ca72a719");
    }

    #[test]
    fn detects_magic_and_text_and_rejects_random() {
        let zip = zip_like(64, 3);
        let v = inspect(&zip, 7.9).unwrap();
        assert!(v.format.contains("ZIP"));
        assert!(v.confidence >= 96);

        // 只解对第一个分组、凑出 PK\x03\x04 的假链必须被拒（文件名长度对不上）
        let mut broken = zip_like(64, 5);
        broken[26] = 0xFF;
        broken[27] = 0x7F;
        assert!(format_verdict(&broken).is_none());

        let text = b"{\"event\":\"login\",\"user\":\"alice\",\"ok\":true}\n".to_vec();
        let v = inspect(&text, 7.9).unwrap();
        assert!(v.format.contains("文本"));

        let random = xorshift(0xDEAD_BEEF, 4096);
        assert!(inspect(&random, 7.9).is_none());
    }

    #[test]
    fn recovers_single_layer_cbc_with_header_iv() {
        let dir = tmpdir("cbc");
        let key = xorshift(7, 32);
        let plain = png_like(4096, 11);
        let iv = xorshift(13, 16);
        let op = aes_op(&key, "CBC", true, 16);
        // 布局：密文 = IV(16B) || CBC(明文)
        let mut payload = iv.clone();
        payload.extend_from_slice(&plain);
        let mut cipher = iv.clone();
        cipher.extend_from_slice(&encrypt(&op, &payload));
        let path = dir.join("evidence.png.locked");
        std::fs::write(&path, &cipher).unwrap();

        let result = probe_file(&path, &[key], &dir.join("recovered")).expect("应命中单层 AES-256-CBC");
        assert_eq!(result.layers.len(), 1);
        assert_eq!(result.layers[0].label(), "AES-256-CBC");
        assert!(result.format.contains("PNG"));
        assert!(Path::new(&result.out_path).exists());
        let head = std::fs::read(&result.out_path).unwrap();
        assert_eq!(&head[..1024], &plain[..1024]);
    }

    #[test]
    fn recovers_two_layer_chain() {
        let dir = tmpdir("two");
        let inner_key = xorshift(21, 32);
        let outer_key = xorshift(29, 16);
        let plain = pdf_like(4096, 31);

        // 内层：AES-256-CBC，IV 放在密文头
        let inner = aes_op(&inner_key, "CBC", true, 16);
        let inner_iv = xorshift(37, 16);
        let mut payload = inner_iv.clone();
        payload.extend_from_slice(&plain);
        let mut cipher = inner_iv.clone();
        cipher.extend_from_slice(&encrypt(&inner, &payload));

        // 外层：AES-128-CTR，全零 IV
        let outer = aes_op(&outer_key, "CTR", false, 0);
        let cipher = encrypt(&outer, &cipher);

        let path = dir.join("contract.pdf.locked");
        std::fs::write(&path, &cipher).unwrap();

        let keys = vec![outer_key.clone(), inner_key.clone()];
        let result = probe_file(&path, &keys, &dir.join("recovered")).expect("应命中双层链");
        assert_eq!(result.layers.len(), 2);
        assert_eq!(result.chain(), "AES-128-CTR → AES-256-CBC");
        assert!(result.format.contains("PDF"));
        let head = std::fs::read(&result.out_path).unwrap();
        assert_eq!(&head[..1024], &plain[..1024]);
    }

    #[test]
    fn recovers_xor_keystream() {
        let dir = tmpdir("xor");
        let key = b"RANSOM42".to_vec();
        let plain = zip_like(2048, 41);
        let cipher = xor_repeat(&key, &plain);
        let path = dir.join("sheet.xlsx.locked");
        std::fs::write(&path, &cipher).unwrap();

        let result = probe_file(&path, &[key], &dir.join("recovered")).expect("应命中重复密钥 XOR");
        assert_eq!(result.layers[0].label(), "XOR");
        let head = std::fs::read(&result.out_path).unwrap();
        assert_eq!(&head[..512], &plain[..512]);
    }

    #[test]
    fn random_ciphertext_is_rejected() {
        let dir = tmpdir("rand");
        let path = dir.join("blob.locked");
        std::fs::write(&path, xorshift(101, 8192)).unwrap();
        assert!(probe_file(&path, &[xorshift(103, 32)], &dir.join("recovered")).is_none());
    }

    #[test]
    fn decrypt_file_restores_whole_plaintext() {
        let dir = tmpdir("full");
        let key = xorshift(53, 32);
        let plain = sqlite_like(4096, 59);
        let op = aes_op(&key, "CTR", false, 0);
        let cipher = encrypt(&op, &plain);
        let path = dir.join("mail.db.locked");
        std::fs::write(&path, &cipher).unwrap();
        let result = probe_file(&path, &[key], &dir.join("recovered")).expect("应命中 SQLite");
        let dest = dir.join("mail.db");
        let n = decrypt_file(&path, &result.layers, &dest).unwrap();
        assert_eq!(n as usize, plain.len());
        assert_eq!(std::fs::read(&dest).unwrap(), plain);
    }

    #[test]
    fn end_to_end_auto_recovery_from_watch_dir() {
        // 端到端：把密文样本放进监控目录，用提取到的密钥自动完成「定位 → 试解 → 验证 → 落盘」
        let dir = tmpdir("e2e");
        let vault = dir.join("watch");
        std::fs::create_dir_all(&vault).unwrap();
        let key = xorshift(71, 32);
        let plain = zip_like(4096, 73);
        let iv = xorshift(79, 16);
        let op = aes_op(&key, "CBC", true, 16);
        let mut payload = iv.clone();
        payload.extend_from_slice(&plain);
        let mut cipher = iv.clone();
        cipher.extend_from_slice(&encrypt(&op, &payload));
        std::fs::write(vault.join("2026-Q4-forecast.xlsx.locked"), &cipher).unwrap();

        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.watch_dirs = vec![vault.display().to_string()];
        let findings = vec![KeyFinding {
            algorithm: "AES-256".into(),
            key_hex: hex(&key),
            key_len: 32,
            confidence: 100,
            ..Default::default()
        }];
        let case = dir.join("case");
        std::fs::create_dir_all(&case).unwrap();
        let results = recover_from_state(&shared, &case, &findings);
        println!("e2e case dir: {}", case.display());
        assert_eq!(results.len(), 1, "应自动定位并解出监控目录里的样本");
        assert_eq!(results[0].chain(), "AES-256-CBC");
        assert!(results[0].format.contains("ZIP"));
        let head = std::fs::read(&results[0].out_path).unwrap();
        assert_eq!(&head[..1024], &plain[..1024]);
        let report = std::fs::read_to_string(case.join("recovery.json")).unwrap();
        assert!(report.contains("verified_decryption_recovery"));
        assert_eq!(shared.lock().unwrap().recoveries.len(), 1);
    }

    fn encrypt_layer(op: &CipherOp, data: Vec<u8>, seed: u64) -> Vec<u8> {
        if op.iv_from_head {
            let iv = xorshift(seed, op.strip_head.max(16));
            let mut payload = iv.clone();
            payload.extend_from_slice(&data);
            let mut out = iv;
            out.extend_from_slice(&encrypt(op, &payload));
            out
        } else {
            encrypt(op, &data)
        }
    }

    #[test]
    fn recovers_five_layer_chain() {
        let dir = tmpdir("layer5");
        let key = xorshift(91, 32);
        let plain = zip_like(4096, 93);
        let cbc = aes_op(&key, "CBC", true, 16);
        let ctr = aes_op(&key, "CTR", false, 0);
        let ecb = aes_op(&key, "ECB", false, 0);
        // 加密顺序（内 → 外）：ECB → CTR → CBC → CTR → CBC
        let data = encrypt(&ecb, &plain);
        let data = encrypt(&ctr, &data);
        let data = encrypt_layer(&cbc, data, 101);
        let data = encrypt(&ctr, &data);
        let data = encrypt_layer(&cbc, data, 103);
        let path = dir.join("board.xlsx.locked");
        std::fs::write(&path, &data).unwrap();

        let result = probe_file_deep(&path, &[key], &dir.join("recovered")).expect("应命中 5 层链");
        println!("layer5 path={} preview={}", path.display(), result.out_path);
        let head = std::fs::read(&result.out_path).unwrap();
        assert_eq!(&head[..1024], &plain[..1024]);
        assert_eq!(result.layers.len(), 5);
        assert_eq!(
            result.chain(),
            "AES-256-CBC → AES-256-CTR → AES-256-CBC → AES-256-CTR → AES-256-ECB"
        );
        assert!(result.format.contains("ZIP"));
    }

    #[test]
    fn recovers_seven_layer_chain() {
        let dir = tmpdir("layer7");
        let key = xorshift(111, 16);
        let plain = pdf_like(2048, 113);
        let cbc = aes_op(&key, "CBC", true, 16);
        let ctr = aes_op(&key, "CTR", false, 0);
        let ecb = aes_op(&key, "ECB", false, 0);
        // 加密顺序（内 → 外）：ECB → CTR → CBC → CTR → CBC → CTR → CBC
        let mut data = encrypt(&ecb, &plain);
        data = encrypt(&ctr, &data);
        data = encrypt_layer(&cbc, data, 121);
        data = encrypt(&ctr, &data);
        data = encrypt_layer(&cbc, data, 123);
        data = encrypt(&ctr, &data);
        data = encrypt_layer(&cbc, data, 125);
        let path = dir.join("contract.pdf.locked");
        std::fs::write(&path, &data).unwrap();

        let result = probe_file_deep(&path, &[key], &dir.join("recovered")).expect("应命中 7 层链");
        println!("layer7 path={} preview={}", path.display(), result.out_path);
        assert_eq!(result.layers.len(), 7);
        assert_eq!(
            result.chain(),
            "AES-128-CBC → AES-128-CTR → AES-128-CBC → AES-128-CTR → AES-128-CBC → AES-128-CTR → AES-128-ECB"
        );
        assert!(result.format.contains("PDF"));
        let head = std::fs::read(&result.out_path).unwrap();
        assert_eq!(&head[..1024], &plain[..1024]);
    }

    #[test]
    fn budget_exhaustion_is_reported_not_silent() {
        // 多把密钥 + 7 层会超出预算：必须标记「未穷尽」而不是假装扫完
        let dir = tmpdir("budget");
        let path = dir.join("blob.locked");
        std::fs::write(&path, xorshift(131, 8192)).unwrap();
        let keys: Vec<Vec<u8>> = (0..3).map(|i| xorshift(200 + i, 32)).collect();
        let mut budget = 50_000usize;
        let mut stats = SearchStats::default();
        let hit = probe_file_budget(&path, &keys, &dir.join("recovered"), MAX_DEPTH, &mut budget, &mut stats);
        assert!(hit.is_none());
        assert!(stats.exhausted, "预算用尽必须显式标记");
    }

    #[test]
    fn candidate_keys_are_deduped_and_limited() {
        let mut findings = Vec::new();
        for _ in 0..3 {
            findings.push(KeyFinding {
                algorithm: "AES-256".into(),
                key_hex: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
                key_len: 32,
                ..Default::default()
            });
        }
        findings.push(KeyFinding {
            algorithm: "RSA-2048".into(),
            key_hex: "30".into(),
            ..Default::default()
        });
        findings.push(KeyFinding {
            algorithm: "AES-128".into(),
            key_hex: "ffeeddccbbaa99887766554433221100".into(),
            key_len: 16,
            ..Default::default()
        });
        let keys = candidates_from_findings(&findings);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].len(), 32);
        assert_eq!(keys[1].len(), 16);
    }

    #[test]
    fn suspect_extension_matching_is_case_insensitive() {
        let exts = vec![".locked".to_string(), ".encrypted".to_string()];
        assert!(has_suspect_ext(Path::new("C:/a/Report.XLSX.LOCKED"), &exts));
        assert!(!has_suspect_ext(Path::new("C:/a/Report.xlsx"), &exts));
    }

    #[test]
    fn batch_decrypt_reuses_chain_for_all_files() {
        let dir = tmpdir("batch");
        let out = dir.join("out");
        let key = xorshift(141, 32);
        let op = aes_op(&key, "CTR", false, 0);
        let layer = RecoveryLayer {
            op: op.clone(),
            confidence: 99,
            basis: "批量测试".into(),
        };
        let mut paths = Vec::new();
        let mut plains = Vec::new();
        for i in 0..6u64 {
            let plain = zip_like(2048 + i as usize * 16, 150 + i);
            let cipher = encrypt(&op, &plain);
            let p = dir.join(format!("doc{i}.xlsx.locked"));
            std::fs::write(&p, &cipher).unwrap();
            paths.push(p);
            plains.push(plain);
        }
        // 混入一个不存在的文件：单个失败不能中断整批
        paths.push(dir.join("missing.locked"));
        let stats = decrypt_batch(&paths, &[layer], &out).unwrap();
        assert_eq!(stats.total, 7);
        assert_eq!(stats.ok, 6);
        assert_eq!(stats.failed, 1);
        assert!(stats.threads >= 1);
        assert!(stats.bytes > 0);
        assert_eq!(stats.chain, "AES-256-CTR");
        assert!(!stats.errors.is_empty());
        let report = std::fs::read_to_string(out.join("batch.json")).unwrap();
        assert!(report.contains("batch_decryption"));
        for (i, plain) in plains.iter().enumerate() {
            let dest = out.join(format!("{i:04}_doc{i}.xlsx.locked.recovered"));
            let got = std::fs::read(&dest).unwrap();
            assert_eq!(&got[..], &plain[..], "第 {i} 个文件明文应完全一致");
        }
    }

    #[test]
    fn batch_rejects_empty_inputs() {
        let dir = tmpdir("batch-empty");
        let layer = RecoveryLayer {
            op: aes_op(&[0u8; 16], "ECB", false, 0),
            ..Default::default()
        };
        assert!(decrypt_batch(&[], &[layer.clone()], &dir).is_err());
        assert!(decrypt_batch(&[dir.join("a.locked")], &[], &dir).is_err());
    }
}

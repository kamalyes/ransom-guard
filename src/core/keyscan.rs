//! 内存密钥提取与加密算法判定 / In-memory crypto key recovery
//!
//! 勒索软件在加密前会把密钥（或密钥扩展计划）驻留在进程内存里，行业开源做法：
//! - **aeskeyfind / CryKeX**：AES 的 11/13/15 轮密钥扩展有强结构，逐字节校验即可反推原始密钥
//! - **rsakeyfind / KeyFinder**：按 ASN.1 DER / PEM 结构定位 RSA 私钥，再结合上下文判断算法
//! - **bulk_extractor / Volatility**：用已知常量（ChaCha/Salsa sigma、SM4 FK）定位算法状态
//! - **AVML / WinPmem / MiniDump**：先采集内存镜像，再离线扫描（见 `core::forensics`）
//!
//! 本模块只做**本机自救**：密钥默认打码，复制与导出都由用户显式触发，
//! 扫描结果写入 `forensics/<时间戳>/keys.json` 便于事后复盘。

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::model::KeyFinding;

/// 单次最多返回的发现数
const MAX_FINDINGS: usize = 32;
/// 单个文件最多扫描的字节数（避免超大转储拖垮界面）
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CHUNK: usize = 4 * 1024 * 1024;
/// 分块重叠：覆盖 AES-256 扩展计划（240 字节）与 RSA 头
const OVERLAP: usize = 4096;

/// 扫描可执行转储的扩展名
const DUMP_EXTS: &[&str] = &["dmp", "raw", "bin", "mem", "vmem"];

fn sbox() -> &'static [u8; 256] {
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for i in 0..256usize {
            let inv = if i == 0 { 0 } else { gf_pow(i as u8, 254) };
            let mut s = inv;
            let mut x = inv;
            for _ in 0..4 {
                x = x.rotate_left(1);
                s ^= x;
            }
            t[i] = s ^ 0x63;
        }
        t
    })
}

fn gf_pow(mut a: u8, mut n: u32) -> u8 {
    let mut r = 1u8;
    while n > 0 {
        if n & 1 == 1 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        n >>= 1;
    }
    r
}

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut p = 0u8;
    let mut x = a;
    let mut y = b;
    for _ in 0..8 {
        if y & 1 == 1 {
            p ^= x;
        }
        let hi = x & 0x80;
        x <<= 1;
        if hi != 0 {
            x ^= 0x1b;
        }
        y >>= 1;
    }
    p
}

/// AES 标准密钥扩展（FIPS-197），输入 16/24/32 字节，输出 176/208/240 字节
pub(crate) fn expand_aes_key(key: &[u8]) -> Option<Vec<u8>> {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => return None,
    };
    let total_words = 4 * (nk + 7);
    let mut w = vec![0u8; total_words * 4];
    w[..key.len()].copy_from_slice(key);
    let sb = sbox();
    let mut rcon = 1u8;
    for i in nk..total_words {
        let prev = &w[(i - 1) * 4..i * 4];
        let mut t = [prev[0], prev[1], prev[2], prev[3]];
        if i % nk == 0 {
            t.rotate_left(1);
            for b in t.iter_mut() {
                *b = sb[*b as usize];
            }
            t[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if nk > 6 && i % nk == 4 {
            for b in t.iter_mut() {
                *b = sb[*b as usize];
            }
        }
        for j in 0..4 {
            w[i * 4 + j] = w[(i - nk) * 4 + j] ^ t[j];
        }
    }
    Some(w)
}

/// 各密钥长度的扩展计划长度
fn schedule_len(key_len: usize) -> usize {
    match key_len {
        16 => 176,
        24 => 208,
        32 => 240,
        _ => 0,
    }
}

/// 扫描一段内存：返回命中的密钥 / 算法线索
pub fn scan_bytes(data: &[u8], base: u64) -> Vec<KeyFinding> {
    let mut out = Vec::new();
    scan_aes_schedules(data, base, &mut out);
    scan_stream_ciphers(data, base, &mut out);
    scan_rsa_keys(data, base, &mut out);
    scan_sm4(data, base, &mut out);
    out.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(a.offset.cmp(&b.offset))
    });
    dedup(&mut out);
    out.truncate(MAX_FINDINGS);
    out
}

/// AES 扩展计划识别：先做一轮密钥扩展的快速预判，再整表逐字节校验
fn scan_aes_schedules(data: &[u8], base: u64, out: &mut Vec<KeyFinding>) {
    if data.len() < 32 {
        return;
    }
    let sb = sbox();
    let mut i = 0usize;
    while i + 32 <= data.len() {
        let w0 = [data[i], data[i + 1], data[i + 2], data[i + 3]];
        let w3 = [data[i + 12], data[i + 13], data[i + 14], data[i + 15]];
        // AES-128：w4 = w0 ^ SubWord(RotWord(w3)) ^ rcon(1)
        let g = |w: [u8; 4]| -> [u8; 4] {
            let r = [w[1], w[2], w[3], w[0]];
            [
                sb[r[0] as usize],
                sb[r[1] as usize],
                sb[r[2] as usize],
                sb[r[3] as usize],
            ]
        };
        let mut ok128 = false;
        if i + 20 <= data.len() {
            let g3 = g(w3);
            ok128 = data[i + 16] == (w0[0] ^ g3[0] ^ 1)
                && data[i + 17] == (w0[1] ^ g3[1])
                && data[i + 18] == (w0[2] ^ g3[2])
                && data[i + 19] == (w0[3] ^ g3[3]);
        }
        // AES-256：w8 = w0 ^ SubWord(RotWord(w7)) ^ rcon(1)，w7 位于 i+28
        let mut ok256 = false;
        if i + 36 <= data.len() {
            let w7 = [
                data[i + 28],
                data[i + 29],
                data[i + 30],
                data[i + 31],
            ];
            let g7 = g(w7);
            ok256 = data[i + 32] == (w0[0] ^ g7[0] ^ 1)
                && data[i + 33] == (w0[1] ^ g7[1])
                && data[i + 34] == (w0[2] ^ g7[2])
                && data[i + 35] == (w0[3] ^ g7[3]);
        }
        // AES-192：w6 = w2 ^ SubWord(RotWord(w5)) ^ rcon(1)，w5 位于 i+20
        let mut ok192 = false;
        if i + 28 <= data.len() {
            let w5 = [data[i + 20], data[i + 21], data[i + 22], data[i + 23]];
            let g5 = g(w5);
            ok192 = data[i + 24] == (data[i + 8] ^ g5[0] ^ 1)
                && data[i + 25] == (data[i + 9] ^ g5[1])
                && data[i + 26] == (data[i + 10] ^ g5[2])
                && data[i + 27] == (data[i + 11] ^ g5[3]);
        }
        for (key_len, hit) in [(16usize, ok128), (24, ok192), (32, ok256)] {
            if !hit {
                continue;
            }
            let sched = schedule_len(key_len);
            if i + sched > data.len() {
                continue;
            }
            let key = &data[i..i + key_len];
            let Some(expanded) = expand_aes_key(key) else {
                continue;
            };
            // 整表逐字节校验：命中即说明这就是该 AES 实例的原始密钥
            if expanded.as_slice() == &data[i..i + sched] {
                out.push(KeyFinding {
                    algorithm: format!("AES-{}", key_len * 8),
                    key_hex: hex(key),
                    key_len,
                    offset: base + i as u64,
                    confidence: 100,
                    note: format!(
                        "AES-{} 密钥扩展 {} 轮逐字节匹配（FIPS-197）",
                        key_len * 8,
                        key_len / 4 + 6
                    ),
                    pid: None,
                    source: String::new(),
                });
                i += sched;
                break;
            }
        }
        i += 4;
    }
}

/// ChaCha20 / Salsa20：sigma 常量后紧跟的 32 字节通常就是会话密钥
fn scan_stream_ciphers(data: &[u8], base: u64, out: &mut Vec<KeyFinding>) {
    for sigma in [b"expand 32-byte k".as_slice(), b"expand 16-byte k".as_slice()] {
        let key_len = if sigma == b"expand 16-byte k" { 16 } else { 32 };
        let mut start = 0usize;
        while let Some(pos) = find(data, sigma, start) {
            let key_off = pos + sigma.len();
            if key_off + key_len <= data.len() && out.len() < MAX_FINDINGS {
                out.push(KeyFinding {
                    algorithm: "ChaCha20 / Salsa20".to_string(),
                    key_hex: hex(&data[key_off..key_off + key_len]),
                    key_len,
                    offset: base + key_off as u64,
                    confidence: 70,
                    note: "检测到流密码 sigma 常量，紧随其后的字节按密钥候选处理".to_string(),
                    pid: None,
                    source: String::new(),
                });
            }
            start = pos + 1;
        }
    }
}

/// RSA 私钥：ASN.1 DER（RSAPrivateKey）与 PEM 头
fn scan_rsa_keys(data: &[u8], base: u64, out: &mut Vec<KeyFinding>) {
    // DER: 30 82 <len> <len> 02 01 00 02 82 <modlen> <modlen>
    let mut i = 0usize;
    while i + 12 <= data.len() {
        if data[i] == 0x30 && data[i + 1] == 0x82 {
            if data[i + 4] == 0x02
                && data[i + 5] == 0x01
                && data[i + 6] == 0x00
                && data[i + 7] == 0x02
                && data[i + 8] == 0x82
            {
                let bits = ((data[i + 9] as usize) << 8 | data[i + 10] as usize) * 8;
                if (1024..=8192).contains(&bits) && out.len() < MAX_FINDINGS {
                    let end = (i + 16).min(data.len());
                    out.push(KeyFinding {
                        algorithm: format!("RSA-{bits} 私钥（DER）"),
                        key_hex: hex(&data[i..end]),
                        key_len: end - i,
                        offset: base + i as u64,
                        confidence: 90,
                        note: "ASN.1 RSAPrivateKey 结构（version=0），可直接用 openssl 解析".to_string(),
                        pid: None,
                        source: String::new(),
                    });
                }
            }
        }
        i += 1;
    }
    for marker in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    ] {
        let mut start = 0usize;
        while let Some(pos) = find(data, marker.as_bytes(), start) {
            if out.len() < MAX_FINDINGS {
                out.push(KeyFinding {
                    algorithm: "RSA / PKCS#8 私钥（PEM）".to_string(),
                    key_hex: String::new(),
                    key_len: 0,
                    offset: base + pos as u64,
                    confidence: 80,
                    note: format!("命中 PEM 头 {marker}"),
                    pid: None,
                    source: String::new(),
                });
            }
            start = pos + 1;
        }
    }
}

/// SM4：FK 轮常量（大端/小端两种存放）
fn scan_sm4(data: &[u8], base: u64, out: &mut Vec<KeyFinding>) {
    const FK_BE: [u8; 16] = [
        0xA3, 0xB1, 0xBA, 0xC6, 0x56, 0xAA, 0x33, 0x50, 0x67, 0x7D, 0x91, 0x97, 0xB2, 0x70, 0x22,
        0xDC,
    ];
    const FK_LE: [u8; 16] = [
        0xC6, 0xBA, 0xB1, 0xA3, 0x50, 0x33, 0xAA, 0x56, 0x97, 0x91, 0x7D, 0x67, 0xDC, 0x22, 0x70,
        0xB2,
    ];
    for fk in [FK_BE, FK_LE] {
        let mut start = 0usize;
        while let Some(pos) = find(data, &fk, start) {
            if out.len() < MAX_FINDINGS {
                out.push(KeyFinding {
                    algorithm: "SM4（算法线索）".to_string(),
                    key_hex: String::new(),
                    key_len: 0,
                    offset: base + pos as u64,
                    confidence: 60,
                    note: "命中 SM4 系统参数 FK，说明进程内存在国密 SM4 实现".to_string(),
                    pid: None,
                    source: String::new(),
                });
            }
            start = pos + 1;
        }
    }
}

fn dedup(items: &mut Vec<KeyFinding>) {
    let mut seen = Vec::new();
    items.retain(|f| {
        let key = (f.algorithm.clone(), f.key_hex.clone(), f.offset);
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
}

fn find(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || start >= hay.len() {
        return None;
    }
    let first = needle[0];
    let mut i = start;
    while i + needle.len() <= hay.len() {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 字节串转小写十六进制（供密钥展示与其他取证模块复用）
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 扫描单个转储文件（流式分块，带重叠）
pub fn scan_file(path: &Path) -> Result<Vec<KeyFinding>, String> {
    let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut buf = vec![0u8; CHUNK + OVERLAP];
    let mut carry = 0usize;
    let mut stream_pos: u64 = 0;
    let mut findings: Vec<KeyFinding> = Vec::new();
    loop {
        let n = file
            .read(&mut buf[carry..])
            .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let total = carry + n;
        let base = stream_pos.saturating_sub(carry as u64);
        let mut got = scan_bytes(&buf[..total], base);
        for f in got.iter_mut() {
            f.source = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            f.pid = pid_from_name(&f.source);
        }
        findings.extend(got);
        if findings.len() > MAX_FINDINGS * 4 {
            dedup(&mut findings);
            findings.truncate(MAX_FINDINGS * 4);
        }
        stream_pos += n as u64;
        if stream_pos >= MAX_FILE_BYTES {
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
    dedup(&mut findings);
    findings.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(a.offset.cmp(&b.offset))
    });
    findings.truncate(MAX_FINDINGS);
    Ok(findings)
}

/// 从 `pid_1234_evil.exe.dmp` 形式的文件名解析 PID
fn pid_from_name(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("pid_")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// 扫描一批转储文件
pub fn scan_paths(paths: &[PathBuf]) -> Vec<KeyFinding> {
    let mut out = Vec::new();
    for p in paths {
        if let Ok(mut items) = scan_file(p) {
            out.append(&mut items);
        }
    }
    dedup(&mut out);
    out
}

/// 扫描取证目录下所有转储（供「重新提取」按钮使用）
pub fn scan_forensics_root(root: &Path) -> Vec<KeyFinding> {
    let mut files = Vec::new();
    collect_dumps(root, &mut files, 0);
    scan_paths(&files)
}

fn collect_dumps(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 3 || out.len() >= 64 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_dumps(&p, out, depth + 1);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| DUMP_EXTS.contains(&s.to_ascii_lowercase().as_str()))
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
}

/// 把提取结果写入 `keys.json`（含算法、密钥、偏移与置信度）
pub fn write_report(dir: &Path, findings: &[KeyFinding]) -> Result<PathBuf, String> {
    let path = dir.join("keys.json");
    let doc = serde_json::json!({
        "kind": "memory_key_recovery",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "count": findings.len(),
        "findings": findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "notice": "密钥材料仅用于本机数据自救；请勿外传",
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_sbox_matches_fips197() {
        let sb = sbox();
        assert_eq!(sb[0x00], 0x63);
        assert_eq!(sb[0x01], 0x7c);
        assert_eq!(sb[0x53], 0xed);
        assert_eq!(sb[0xff], 0x16);
    }

    #[test]
    fn detects_aes128_key_schedule() {
        // FIPS-197 附录 A.1 测试密钥
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let sched = expand_aes_key(&key).unwrap();
        assert_eq!(sched.len(), 176);
        assert_eq!(&sched[16..20], &[0xa0, 0xfa, 0xfe, 0x17]);
        let findings = scan_bytes(&sched, 0x1000);
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.algorithm, "AES-128");
        assert_eq!(f.key_hex, "2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(f.confidence, 100);
        assert_eq!(f.offset, 0x1000);
    }

    #[test]
    fn detects_aes256_key_schedule() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let sched = expand_aes_key(&key).unwrap();
        assert_eq!(sched.len(), 240);
        let findings = scan_bytes(&sched, 0);
        assert!(findings.iter().any(|f| f.algorithm == "AES-256"
            && f.key_hex.starts_with("603deb10")
            && f.confidence == 100));
    }

    #[test]
    fn skips_unaligned_false_positive() {
        // 只破坏扩展计划中的一个字节，就不应再命中
        let key = [0x11u8; 16];
        let mut sched = expand_aes_key(&key).unwrap();
        sched[40] ^= 0x01;
        let findings = scan_bytes(&sched, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_chacha_sigma_and_rsa_der() {
        let mut data = Vec::new();
        data.extend_from_slice(b"expand 32-byte k");
        data.extend_from_slice(&[0x42u8; 32]);
        data.extend_from_slice(&[
            0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x00, 0x11, 0x22,
        ]);
        let findings = scan_bytes(&data, 0);
        assert!(findings.iter().any(|f| f.algorithm.contains("ChaCha")));
        assert!(findings.iter().any(|f| f.algorithm.contains("RSA-2048")));
    }

    #[test]
    fn random_buffer_has_no_findings() {
        let mut data = vec![0u8; 128 * 1024];
        let mut x = 0x1234_5678u32;
        for b in data.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        assert!(scan_bytes(&data, 0).is_empty());
    }

    #[test]
    fn pid_parsed_from_dump_name() {
        assert_eq!(pid_from_name("pid_4321_evil.exe.dmp"), Some(4321));
        assert_eq!(pid_from_name("snapshot.txt"), None);
    }

    #[test]
    fn scans_dump_file_and_writes_report() {
        let dir = std::env::temp_dir().join(format!("rg-keyscan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = [0x77u8; 32];
        let sched = expand_aes_key(&key).unwrap();
        let path = dir.join("pid_999_test.dmp");
        std::fs::write(&path, &sched).unwrap();
        let findings = scan_file(&path).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].pid, Some(999));
        assert_eq!(findings[0].source, "pid_999_test.dmp");
        let report = write_report(&dir, &findings).unwrap();
        let text = std::fs::read_to_string(report).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["findings"][0]["algorithm"], "AES-256");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! C3RB3R 588 字节 EOF 尾部布局解析 / Reviewed 588-byte EOF layout parser
//!
//! 对应 c3rb3r-rescue 的尾部格式：末尾 588 字节里保存 48 字节 AES-256-CBC 包裹记录、
//! 524 字节公钥包裹区、4 字节会话标记、处理模式、分段参数、加密模式与原文件大小
//!
//! 纪律：
//! - 标记只是会话线索，不是通用签名；解密时必须显式绑定期望标记
//! - 0x21 是诱饵随机材料，绝不按 0x20 流程解密
//! - 追加/截断、未知模式、保留字节非 0 一律拒绝，不通过删校验绕过
//!
//! 业界参考：soimy/c3rb3r-rescue（file_layout.py / inspect_footer.py / decrypt_copy.py）

use crate::domain::EncryptedRange;

/// 尾部总长度
pub const FOOTER_SIZE: u64 = 588;
/// 前 1 MiB 模式（0x26）的固定加密长度
pub const FIRST_LIMIT: u64 = 1024 * 1024;
/// 本次事件样本观察到的 4 字节会话标记，仅作为默认示例而非通用签名
pub const DEFAULT_MARKER: [u8; 4] = [0xce, 0x35, 0xa5, 0x93];
/// 唯一接受的加密模式
pub const CRYPTO_MODE: u8 = 0x20;
/// 诱饵模式（随机材料，拒绝解密）
pub const DECOY_MODE: u8 = 0x21;
/// 全文件模式
pub const MODE_FULL: u8 = 0x24;
/// 分段模式
pub const MODE_PARTIAL: u8 = 0x25;
/// 前 1 MiB 模式
pub const MODE_FIRST_MIB: u8 = 0x26;

/// 分段模式参数 → 每段长度百分比因子（仅这些取值有效）
pub const PARTIAL_FACTORS: &[(u8, u64)] = &[
    (10, 4),
    (15, 5),
    (20, 7),
    (25, 9),
    (30, 10),
    (35, 12),
    (40, 14),
    (50, 10),
    (60, 20),
    (70, 23),
    (80, 27),
];

/// 解析完成的尾部布局
#[derive(Clone, Debug)]
pub struct ParsedFooter {
    /// 完整 588 字节尾部原始数据
    pub footer: Vec<u8>,
    /// 会话标记
    pub marker: [u8; 4],
    /// 原文件大小（不含 588 字节尾部）
    pub original_size: u64,
    /// 文件处理模式
    pub mode: u8,
    /// 分段参数
    pub percent: u8,
    /// 加密模式（仅 0x20）
    pub crypto_mode: u8,
    /// 被加密的区间列表（按偏移升序）
    pub segments: Vec<EncryptedRange>,
}

/// 解析 8 位十六进制会话标记
pub fn parse_marker(value: &str) -> Result<[u8; 4], String> {
    let trimmed = value.trim();
    if trimmed.len() != 8 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("会话标记必须是 8 位十六进制字符".to_string());
    }
    let mut out = [0u8; 4];
    for i in 0..4 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| "会话标记包含非法十六进制字符".to_string())?;
    }
    Ok(out)
}

/// 标记字节转小写十六进制
pub fn marker_hex(marker: [u8; 4]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        marker[0], marker[1], marker[2], marker[3]
    )
}

/// 按模式与分段参数计算预期被加密的字节区间
pub fn encrypted_segments(size: u64, mode: u8, percent: u8) -> Result<Vec<EncryptedRange>, String> {
    match mode {
        MODE_FULL => {
            if percent != 0 {
                return Err("全文件模式不应携带分段参数".to_string());
            }
            Ok(vec![EncryptedRange {
                offset: 0,
                length: size,
            }])
        }
        MODE_FIRST_MIB => {
            if percent != 0 {
                return Err("前 1 MiB 模式不应携带分段参数".to_string());
            }
            Ok(vec![EncryptedRange {
                offset: 0,
                length: size.min(FIRST_LIMIT),
            }])
        }
        MODE_PARTIAL => {
            let factor = PARTIAL_FACTORS
                .iter()
                .find(|(p, _)| *p == percent)
                .map(|(_, f)| *f)
                .ok_or_else(|| "不支持的分段参数".to_string())?;
            let length = (size / 100) * factor;
            let count: u64 = if percent == 50 { 5 } else { 3 };
            let span = 3u64
                .checked_mul(length)
                .ok_or_else(|| "分段长度溢出".to_string())?;
            if span > size {
                return Err("分段长度超出原文件大小".to_string());
            }
            let gap = if percent == 50 {
                length
            } else {
                (size - span) / 2
            };
            let step = length
                .checked_add(gap)
                .ok_or_else(|| "分段步长溢出".to_string())?;
            let mut out = Vec::with_capacity(count as usize);
            for index in 0..count {
                let offset = index
                    .checked_mul(step)
                    .ok_or_else(|| "分段偏移溢出".to_string())?;
                let end = offset
                    .checked_add(length)
                    .ok_or_else(|| "分段结束位置溢出".to_string())?;
                if end > size {
                    return Err("分段区间超出原文件大小".to_string());
                }
                out.push(EncryptedRange { offset, length });
            }
            Ok(out)
        }
        _ => Err(format!("不支持的文件处理模式 0x{mode:02x}")),
    }
}

/// 解析尾部 588 字节并做严格一致性校验
///
/// `size` 为输入文件总字节数（含尾部）；`expected_marker` 为 `None` 时仅用于布局检查，
/// 解密流程必须传入期望标记
pub fn parse_footer(
    footer: &[u8],
    size: u64,
    expected_marker: Option<[u8; 4]>,
) -> Result<ParsedFooter, String> {
    if footer.len() != FOOTER_SIZE as usize {
        return Err("尾部长度不是完整的 588 字节".to_string());
    }
    if size < FOOTER_SIZE {
        return Err("输入文件长度不足，缺少完整尾部".to_string());
    }
    let mut marker = [0u8; 4];
    marker.copy_from_slice(&footer[568..572]);
    if let Some(expected) = expected_marker {
        if marker != expected {
            return Err(format!(
                "尾部会话标记 {} 与期望 {} 不一致（会话错误或存在追加数据）",
                marker_hex(marker),
                marker_hex(expected)
            ));
        }
    }
    let mode = footer[572];
    let percent = footer[573];
    let crypto_mode = footer[574];
    let reserved = footer[575];
    let original_size = u64::from_le_bytes([
        footer[580], footer[581], footer[582], footer[583], footer[584], footer[585], footer[586],
        footer[587],
    ]);
    if original_size != size - FOOTER_SIZE {
        return Err(
            "尾部记录的原大小与文件长度不一致；不支持追加或截断的数据".to_string(),
        );
    }
    if crypto_mode == DECOY_MODE {
        return Err("加密模式 0x21 为诱饵随机材料，拒绝按 0x20 解密".to_string());
    }
    if crypto_mode != CRYPTO_MODE {
        return Err(format!(
            "仅支持加密模式 0x20，拒绝未知模式 0x{crypto_mode:02x}"
        ));
    }
    if reserved != 0 {
        return Err(format!("尾部保留字节为 0x{reserved:02x}，布局未知"));
    }
    let segments = encrypted_segments(original_size, mode, percent)?;
    let mut last_end = 0u64;
    for seg in &segments {
        let end = seg
            .offset
            .checked_add(seg.length)
            .ok_or_else(|| "加密区间溢出".to_string())?;
        if end > original_size {
            return Err("加密区间超出原文件大小".to_string());
        }
        if seg.offset < last_end {
            return Err("加密区间存在重叠或顺序异常".to_string());
        }
        last_end = end;
    }
    Ok(ParsedFooter {
        footer: footer.to_vec(),
        marker,
        original_size,
        mode,
        percent,
        crypto_mode,
        segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_footer(
        marker: [u8; 4],
        mode: u8,
        percent: u8,
        crypto: u8,
        reserved: u8,
        original_size: u64,
    ) -> Vec<u8> {
        let mut footer = vec![0u8; FOOTER_SIZE as usize];
        footer[568..572].copy_from_slice(&marker);
        footer[572] = mode;
        footer[573] = percent;
        footer[574] = crypto;
        footer[575] = reserved;
        footer[580..588].copy_from_slice(&original_size.to_le_bytes());
        footer
    }

    #[test]
    fn parses_marker_hex() {
        assert_eq!(parse_marker("ce35a593").unwrap(), DEFAULT_MARKER);
        assert_eq!(marker_hex(DEFAULT_MARKER), "ce35a593");
        assert!(parse_marker("ce35a59").is_err());
        assert!(parse_marker("zzzzzzzz").is_err());
    }

    #[test]
    fn full_and_first_mib_segments() {
        let full = encrypted_segments(1000, MODE_FULL, 0).unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0], EncryptedRange { offset: 0, length: 1000 });
        let first = encrypted_segments(2 * 1024 * 1024, MODE_FIRST_MIB, 0).unwrap();
        assert_eq!(first[0].length, FIRST_LIMIT);
        assert!(encrypted_segments(10, MODE_FULL, 10).is_err());
        assert!(encrypted_segments(10, MODE_PARTIAL, 11).is_err());
    }

    #[test]
    fn partial_segments_match_reference_formula() {
        // size=1000, percent=10 -> factor=4, length=40, gap=(1000-120)/2=440
        let segs = encrypted_segments(1000, MODE_PARTIAL, 10).unwrap();
        assert_eq!(segs, vec![
            EncryptedRange { offset: 0, length: 40 },
            EncryptedRange { offset: 480, length: 40 },
            EncryptedRange { offset: 960, length: 40 },
        ]);
        // percent=50 -> 5 段，gap=length=100（size=999 -> length=90）
        let half = encrypted_segments(999, MODE_PARTIAL, 50).unwrap();
        assert_eq!(half.len(), 5);
        assert_eq!(half[0], EncryptedRange { offset: 0, length: 90 });
        assert_eq!(half[1], EncryptedRange { offset: 180, length: 90 });
        assert_eq!(half[4], EncryptedRange { offset: 720, length: 90 });
    }

    #[test]
    fn rejects_decoy_unknown_and_tail_changes() {
        let size = 588 + 1024;
        let ok = build_footer(DEFAULT_MARKER, MODE_FULL, 0, CRYPTO_MODE, 0, 1024);
        let parsed = parse_footer(&ok, size, Some(DEFAULT_MARKER)).unwrap();
        assert_eq!(parsed.original_size, 1024);
        assert_eq!(parsed.segments[0].length, 1024);

        let decoy = build_footer(DEFAULT_MARKER, MODE_FULL, 0, DECOY_MODE, 0, 1024);
        assert!(parse_footer(&decoy, size, None).unwrap_err().contains("诱饵"));
        let unknown = build_footer(DEFAULT_MARKER, MODE_FULL, 0, 0x22, 0, 1024);
        assert!(parse_footer(&unknown, size, None).is_err());
        let bad_reserved = build_footer(DEFAULT_MARKER, MODE_FULL, 0, CRYPTO_MODE, 1, 1024);
        assert!(parse_footer(&bad_reserved, size, None).is_err());
        let appended = build_footer(DEFAULT_MARKER, MODE_FULL, 0, CRYPTO_MODE, 0, 1024);
        assert!(parse_footer(&appended, size + 5, None).is_err());
        let wrong_marker = build_footer(DEFAULT_MARKER, MODE_FULL, 0, CRYPTO_MODE, 0, 1024);
        assert!(parse_footer(&wrong_marker, size, Some([0, 0, 0, 0]))
            .unwrap_err()
            .contains("期望"));
    }
}

//! 内存密钥提取结果 / Extracted in-memory key material

/// 一条疑似密钥（或算法状态）发现
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyFinding {
    /// 判定出的算法：AES-128 / AES-256 / ChaCha20 / RSA 私钥 / SM4 线索等
    pub algorithm: String,
    /// 密钥或密钥材料（十六进制；非密钥类线索为空）
    pub key_hex: String,
    /// 密钥字节数（非密钥类线索为 0）
    pub key_len: usize,
    /// 在转储 / 内存中的偏移
    pub offset: u64,
    /// 置信度：100 = 密钥扩展逐字节匹配，60~90 = 常量或结构命中
    pub confidence: u8,
    /// 判定依据说明
    pub note: String,
    /// 关联进程 PID（来自转储文件名或实时扫描）
    pub pid: Option<u32>,
    /// 证据来源（转储文件名）
    pub source: String,
}

impl KeyFinding {
    /// 打码后的密钥展示：保留首尾各 2 字节，中间用省略号
    pub fn masked_key(&self) -> String {
        if self.key_hex.is_empty() {
            return "—".to_string();
        }
        let raw = &self.key_hex;
        if raw.len() <= 16 {
            return format!("{raw}…");
        }
        format!("{}…{}", &raw[..8], &raw[raw.len() - 8..])
    }

    /// 列表用的一句话摘要
    pub fn summary(&self) -> String {
        let key = if self.key_hex.is_empty() {
            "无密钥材料".to_string()
        } else {
            format!("{} 字节 · {}", self.key_len, self.masked_key())
        };
        format!("{} · 0x{:X} · {key}", self.algorithm, self.offset)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "algorithm": self.algorithm,
            "key_hex": self.key_hex,
            "key_len": self.key_len,
            "offset": self.offset,
            "confidence": self.confidence,
            "note": self.note,
            "pid": self.pid,
            "source": self.source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_key_hides_middle() {
        let mut f = KeyFinding {
            key_hex: "00112233445566778899aabbccddeeff".into(),
            key_len: 16,
            ..Default::default()
        };
        assert_eq!(f.masked_key(), "00112233…ccddeeff");
        f.key_hex.clear();
        assert_eq!(f.masked_key(), "—");
    }
}

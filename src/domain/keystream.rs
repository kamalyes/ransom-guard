//! 已知明文与 keystream 复用检测结果 / Known-plaintext keystream reuse
//!
//! P1 能力：给定「明文 + 对应密文」，推导 `keystream = 明文 XOR 密文`，
//! 再检查同目录其它密文是否复用同一 keystream（CTR / OFB / RC4 / 重复密钥 XOR），
//! 同时给出 ECB 重复块与 CBC 首块（IV）复用的弱实现线索

use std::path::PathBuf;

/// 16 字节块重复统计（ECB 识别依据）
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EcbStat {
    /// 完整 16 字节块数
    pub blocks: usize,
    /// 去重后的块数
    pub unique: usize,
    /// 重复出现的块数（blocks - unique）
    pub repeated: usize,
    /// 重复块占比
    pub ratio: f64,
}

impl EcbStat {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "blocks": self.blocks,
            "unique": self.unique,
            "repeated": self.repeated,
            "ratio": self.ratio,
        })
    }
}

/// 一个复用同一 keystream 的候选文件
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReuseHit {
    pub file: String,
    pub path: PathBuf,
    /// 解密后识别出的明文格式
    pub format: String,
    pub confidence: u8,
    /// 判定依据
    pub basis: String,
    /// 解密后的明文头部预览
    pub preview: String,
    /// 密文体积
    pub size: u64,
    /// 本次实际恢复出的明文字节数
    pub recovered: u64,
}

impl ReuseHit {
    pub fn summary(&self) -> String {
        format!(
            "{} · {} · {}% · 已恢复 {}/{} 字节",
            self.file, self.format, self.confidence, self.recovered, self.size
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file,
            "path": self.path.display().to_string(),
            "format": self.format,
            "confidence": self.confidence,
            "basis": self.basis,
            "preview": self.preview,
            "size": self.size,
            "recovered": self.recovered,
        })
    }
}

/// ECB 重复块命中（加密实现用了 ECB 或未加随机 IV 的弱模式）
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EcbHit {
    pub file: String,
    pub path: PathBuf,
    pub stat: EcbStat,
}

impl EcbHit {
    pub fn summary(&self) -> String {
        format!(
            "{} · {} 块中重复 {} 块（{:.1}%）",
            self.file,
            self.stat.blocks,
            self.stat.repeated,
            self.stat.ratio * 100.0
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file,
            "path": self.path.display().to_string(),
            "stat": self.stat.to_json(),
        })
    }
}

/// 首块（IV）复用线索：多个文件头 16 字节完全相同
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IvHit {
    /// 复用的首块十六进制
    pub prefix_hex: String,
    /// 复用该首块的文件名
    pub files: Vec<String>,
}

impl IvHit {
    pub fn summary(&self) -> String {
        format!("首块 {} 被 {} 个文件复用", self.prefix_hex, self.files.len())
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "prefix_hex": self.prefix_hex,
            "files": self.files,
        })
    }
}

/// 一次已知明文分析的结果
#[derive(Clone, Debug, Default)]
pub struct KnownPlainAnalysis {
    pub plain: PathBuf,
    pub cipher: PathBuf,
    /// 推导出的 keystream 字节数
    pub keystream_len: usize,
    /// 重复密钥 XOR 的周期（None 表示一次性 keystream）
    pub period: Option<usize>,
    /// 实际采用的头部偏移（16 表示密文头 16 字节为 IV）
    pub offset: usize,
    /// 自动尝试过的偏移
    pub tried_offsets: Vec<usize>,
    /// 扫描的候选文件数
    pub scanned: usize,
    pub hits: Vec<ReuseHit>,
    pub ecb_hits: Vec<EcbHit>,
    pub iv_hits: Vec<IvHit>,
    /// 实际解出并写盘的复用文件数
    pub recovered: usize,
    /// 解密输出目录
    pub out_dir: PathBuf,
    pub report: Option<PathBuf>,
    pub message: String,
}

impl KnownPlainAnalysis {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "known_plaintext_keystream",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": crate::platform::platform_name(),
            "plain": self.plain.display().to_string(),
            "cipher": self.cipher.display().to_string(),
            "keystream_len": self.keystream_len,
            "period": self.period,
            "offset": self.offset,
            "tried_offsets": self.tried_offsets,
            "scanned": self.scanned,
            "hit_count": self.hits.len(),
            "hits": self.hits.iter().map(|h| h.to_json()).collect::<Vec<_>>(),
            "ecb_count": self.ecb_hits.len(),
            "ecb_hits": self.ecb_hits.iter().map(|h| h.to_json()).collect::<Vec<_>>(),
            "iv_count": self.iv_hits.len(),
            "iv_hits": self.iv_hits.iter().map(|h| h.to_json()).collect::<Vec<_>>(),
            "recovered": self.recovered,
            "out_dir": self.out_dir.display().to_string(),
            "message": self.message,
            "notice": "keystream 来自本机历史版本明文，仅用于本机数据自救；请勿外传",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries_are_human_readable() {
        let hit = ReuseHit {
            file: "a.xlsx.locked".into(),
            format: "ZIP / OOXML（docx/xlsx/pptx）".into(),
            confidence: 99,
            size: 4096,
            recovered: 4096,
            ..Default::default()
        };
        assert!(hit.summary().contains("99%"));
        assert!(hit.summary().contains("4096/4096"));
        let ecb = EcbHit {
            file: "b.bin".into(),
            path: PathBuf::from("/tmp/b.bin"),
            stat: EcbStat {
                blocks: 100,
                unique: 90,
                repeated: 10,
                ratio: 0.1,
            },
        };
        assert!(ecb.summary().contains("10.0%"));
        let iv = IvHit {
            prefix_hex: "00112233445566778899aabbccddeeff".into(),
            files: vec!["a".into(), "b".into()],
        };
        assert!(iv.summary().contains("2 个文件"));
    }

    #[test]
    fn json_contains_core_fields() {
        let a = KnownPlainAnalysis {
            keystream_len: 4096,
            period: Some(16),
            offset: 16,
            recovered: 1,
            ..Default::default()
        };
        let v = a.to_json();
        assert_eq!(v["kind"], "known_plaintext_keystream");
        assert_eq!(v["keystream_len"], 4096);
        assert_eq!(v["period"], 16);
        assert_eq!(v["offset"], 16);
    }
}

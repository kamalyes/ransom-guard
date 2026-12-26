//! 密钥试解与密文恢复结果 / Verified decryption recovery
//!
//! 与 `KeyFinding`（内存里挖到的密钥）配套：本文件描述「拿密钥真实解开一层」的
//! 可重放参数与验证证据，供界面展示、整文件解密与 JSON 归档使用

use std::path::PathBuf;

use crate::engine::scan::keyscan::hex;

/// 单个可重放解密步骤（算法 + 模式 + 密钥 + IV 布局）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CipherOp {
    /// AES-128 / AES-192 / AES-256 / ChaCha20 / RC4 / XOR
    pub algorithm: String,
    /// ECB / CBC / CTR / CFB / OFB / KEYSTREAM / XOR
    pub mode: String,
    /// 密钥字节
    pub key: Vec<u8>,
    /// 固定 IV / nonce（空表示全零）
    pub iv: Vec<u8>,
    /// IV / nonce 取自密文头部（常见「头 16 字节放 IV」布局）
    pub iv_from_head: bool,
    /// 流密码初始计数器（ChaCha20 常见 0 或 1）
    pub counter: u32,
    /// CTR 计数器按小端递增（少数实现）
    pub counter_le: bool,
    /// 解密前从密文头部剥离的字节数（IV / nonce 长度）
    pub strip_head: usize,
    /// 流密码预热丢弃字节数（RC4 drop）
    pub skip: usize,
}

impl CipherOp {
    pub fn key_hex(&self) -> String {
        hex(&self.key)
    }

    pub fn iv_hex(&self) -> String {
        if self.iv.is_empty() {
            String::new()
        } else {
            hex(&self.iv)
        }
    }

    /// 展示名，如 `AES-256-CBC`
    pub fn label(&self) -> String {
        if self.mode.is_empty() {
            self.algorithm.clone()
        } else {
            format!("{}-{}", self.algorithm, self.mode)
        }
    }

    /// 参数说明（IV 来源 / 计数器 / 剥离长度），用于界面与报告
    pub fn detail(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.strip_head > 0 {
            parts.push(format!("密文头 {} 字节为 IV", self.strip_head));
        }
        if self.iv_from_head {
            parts.push("IV 取自密文头".to_string());
        } else if !self.iv.is_empty() {
            let hex = self.iv_hex();
            parts.push(format!("IV {}", &hex[..hex.len().min(16)]));
        }
        if self.counter > 0 {
            parts.push(format!("计数器 {}", self.counter));
        }
        if self.counter_le {
            parts.push("小端计数".to_string());
        }
        if self.skip > 0 {
            parts.push(format!("RC4 丢弃 {} 字节", self.skip));
        }
        if parts.is_empty() {
            "-".to_string()
        } else {
            parts.join(" · ")
        }
    }
}

/// 一层成功解密的记录（含验证证据）
#[derive(Clone, Debug, Default)]
pub struct RecoveryLayer {
    pub op: CipherOp,
    /// 该层参数的可信度：命中魔数 96+，文本结构 75+
    pub confidence: u8,
    /// 验证依据（魔数 / 可打印率 / 熵值变化）
    pub basis: String,
}

impl RecoveryLayer {
    pub fn label(&self) -> String {
        self.op.label()
    }
}

/// 一个文件的完整试解结果（可能包含多层解密链）
#[derive(Clone, Debug, Default)]
pub struct RecoveryResult {
    /// 密文文件名
    pub file: String,
    /// 密文绝对路径
    pub path: PathBuf,
    /// 解密层链（按解密顺序）
    pub layers: Vec<RecoveryLayer>,
    /// 验证出的明文格式（ZIP / PDF / SQLite / 文本 ...）
    pub format: String,
    /// 明文头部前 32 字节十六进制
    pub head_hex: String,
    /// 明文头部可读预览
    pub head_preview: String,
    /// 整体可信度
    pub confidence: u8,
    /// 已写出的明文预览路径
    pub out_path: String,
    /// 验证依据与边界说明
    pub note: String,
}

impl RecoveryResult {
    /// 解密链展示，如 `AES-256-CBC → AES-128-CTR`
    pub fn chain(&self) -> String {
        if self.layers.is_empty() {
            return "-".to_string();
        }
        self.layers
            .iter()
            .map(|l| l.label())
            .collect::<Vec<_>>()
            .join(" → ")
    }

    /// 列表用一句话摘要
    pub fn summary(&self) -> String {
        format!(
            "{} · {} · {} · {}%",
            self.file,
            self.chain(),
            self.format,
            self.confidence
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file,
            "path": self.path.display().to_string(),
            "chain": self.chain(),
            "format": self.format,
            "confidence": self.confidence,
            "head_hex": self.head_hex,
            "head_preview": self.head_preview,
            "out_path": self.out_path,
            "note": self.note,
            "layers": self.layers.iter().map(|l| serde_json::json!({
                "algorithm": l.op.algorithm,
                "mode": l.op.mode,
                "key_hex": l.op.key_hex(),
                "iv_hex": l.op.iv_hex(),
                "iv_from_head": l.op.iv_from_head,
                "strip_head": l.op.strip_head,
                "counter": l.op.counter,
                "confidence": l.confidence,
                "basis": l.basis,
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(algorithm: &str, mode: &str) -> CipherOp {
        CipherOp {
            algorithm: algorithm.into(),
            mode: mode.into(),
            key: vec![0xAB; 32],
            ..Default::default()
        }
    }

    #[test]
    fn chain_label_follows_decrypt_order() {
        let r = RecoveryResult {
            file: "a.xlsx.locked".into(),
            layers: vec![
                RecoveryLayer {
                    op: op("AES-256", "CBC"),
                    confidence: 99,
                    basis: "头部命中 ZIP".into(),
                },
                RecoveryLayer {
                    op: op("AES-128", "CTR"),
                    confidence: 55,
                    basis: String::new(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(r.chain(), "AES-256-CBC → AES-128-CTR");
        assert!(r.summary().contains("AES-256-CBC → AES-128-CTR"));
    }

    #[test]
    fn detail_describes_iv_layout() {
        let mut o = op("AES-256", "CBC");
        o.iv_from_head = true;
        o.strip_head = 16;
        assert!(o.detail().contains("密文头 16 字节为 IV"));
        assert_eq!(op("RC4", "KEYSTREAM").detail(), "-");
    }

    #[test]
    fn json_contains_layer_keys() {
        let r = RecoveryResult {
            file: "a.pdf.locked".into(),
            layers: vec![RecoveryLayer {
                op: op("AES-256", "CBC"),
                confidence: 99,
                basis: "头部命中 PDF".into(),
            }],
            confidence: 99,
            ..Default::default()
        };
        let v = r.to_json();
        assert_eq!(v["layers"][0]["key_hex"].as_str().unwrap().len(), 64);
        assert_eq!(v["chain"], "AES-256-CBC");
    }
}

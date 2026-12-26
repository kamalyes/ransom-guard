//! C3RB3R / .L0CK3D 应急恢复结果 / C3RB3R rescue reports
//!
//! 对应 c3rb3r-rescue 的现场恢复流程：尾部布局检查、内存密钥候选、严格副本解密、
//! 证据封存与固定指示器扫描；结果只区分「已验证」与「候选」，不夸大恢复程度

use std::path::PathBuf;

/// 被加密的字节区间（相对原文件偏移）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncryptedRange {
    pub offset: u64,
    pub length: u64,
}

impl EncryptedRange {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "offset": self.offset, "length": self.length })
    }
}

/// 单份副本的 588 字节 EOF 尾部布局检查结果（不含密钥记录与文件内容）
#[derive(Clone, Debug, Default)]
pub struct RescueFooterReport {
    pub path: PathBuf,
    /// 会话标记（4 字节十六进制），仅作会话线索，不是通用签名
    pub marker: String,
    /// 尾部 588 字节的 SHA-256
    pub footer_sha256: String,
    /// 尾部记录的原文件大小
    pub original_size: u64,
    /// 文件处理模式：0x24 全文件 / 0x25 分段 / 0x26 前 1 MiB
    pub mode: String,
    /// 分段参数（仅 0x25 有意义）
    pub percent_parameter: u8,
    /// 加密模式：仅接受 0x20，0x21 为诱饵
    pub crypto_mode: String,
    /// 预期被加密的区间
    pub encrypted_ranges: Vec<EncryptedRange>,
    /// 预期被加密的总字节数
    pub expected_encrypted_bytes: u64,
    /// 验证口径说明
    pub validation: String,
}

impl RescueFooterReport {
    pub fn mode_label(&self) -> &'static str {
        match self.mode.as_str() {
            "0x24" => "全文件",
            "0x25" => "分段",
            "0x26" => "前 1 MiB",
            _ => "未知",
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "{} · 标记 {} · 模式 {}({}) · 原大小 {} · 加密 {} 字节 · {} 段",
            self.path.display(),
            self.marker,
            self.mode_label(),
            self.mode,
            self.original_size,
            self.expected_encrypted_bytes,
            self.encrypted_ranges.len()
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": 1,
            "layout": "reviewed-588-byte-EOF",
            "path": self.path.display().to_string(),
            "marker": self.marker,
            "footer_sha256": self.footer_sha256,
            "original_size": self.original_size,
            "mode": self.mode,
            "percent_parameter": self.percent_parameter,
            "crypto_mode": self.crypto_mode,
            "encrypted_ranges": self.encrypted_ranges.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "expected_encrypted_bytes": self.expected_encrypted_bytes,
            "validation": self.validation,
        })
    }
}

/// 严格副本解密结果（输出文件独占创建、失败自动清理）
#[derive(Clone, Debug, Default)]
pub struct RescueDecryptReport {
    pub input: PathBuf,
    pub output: PathBuf,
    pub bytes: u64,
    /// 恢复结果的完整 SHA-256
    pub sha256: String,
    pub mode: String,
    pub percent_parameter: u8,
    /// ChaCha8 计数器消耗的 64 字节块数
    pub cipher_blocks_consumed: u64,
    pub expected_marker: String,
    pub observed_marker: String,
    /// known-original-sha256 / key-record-only; independently validate full file contents
    pub verification: String,
    /// 明文头部的格式提示（仅作线索，不替代完整校验）
    pub format_hint: String,
    /// 明文头部前 32 字节十六进制
    pub head_hex: String,
}

impl RescueDecryptReport {
    pub fn verified(&self) -> bool {
        self.verification.starts_with("known-original-sha256")
    }

    pub fn summary(&self) -> String {
        format!(
            "{} → {} · {} 字节 · SHA-256 {} · {} · {}",
            self.input
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("-"),
            self.output.display(),
            self.bytes,
            &self.sha256[..self.sha256.len().min(16)],
            self.verification,
            if self.format_hint.is_empty() {
                "格式未识别"
            } else {
                &self.format_hint
            }
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "input": self.input.display().to_string(),
            "output": self.output.display().to_string(),
            "bytes": self.bytes,
            "sha256": self.sha256,
            "mode": self.mode,
            "percent_parameter": self.percent_parameter,
            "cipher_blocks_consumed": self.cipher_blocks_consumed,
            "expected_marker": self.expected_marker,
            "observed_marker": self.observed_marker,
            "verification": self.verification,
            "format_hint": self.format_hint,
            "head_hex": self.head_hex,
        })
    }
}

/// 内存候选密钥（master 48 字节或 ChaCha8 状态里的 file key/nonce）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RescueKeyCandidate {
    /// master / chacha8-state
    pub kind: String,
    pub algorithm: String,
    /// 密钥材料十六进制（master 为 48 字节，state 为 32 字节 file key）
    pub key_hex: String,
    pub key_len: usize,
    /// ChaCha8 状态的 8 字节 nonce；master 候选为空
    pub nonce_hex: String,
    /// 在转储文件中的偏移
    pub offset: u64,
    /// 密钥材料 SHA-256（用于报告核对，不泄漏密钥字节）
    pub sha256: String,
    pub source: String,
    pub confidence: u8,
    pub note: String,
    /// master 候选落盘后的私有文件路径（可直接作为 --master-file）
    pub file: String,
}

impl RescueKeyCandidate {
    pub fn masked_key(&self) -> String {
        if self.key_hex.len() <= 16 {
            return format!("{}…", self.key_hex);
        }
        format!(
            "{}…{}",
            &self.key_hex[..8],
            &self.key_hex[self.key_hex.len() - 8..]
        )
    }

    pub fn summary(&self) -> String {
        if self.nonce_hex.is_empty() {
            format!(
                "[{}] {} · 0x{:X} · {} 字节 · {}",
                self.kind,
                self.algorithm,
                self.offset,
                self.key_len,
                self.masked_key()
            )
        } else {
            format!(
                "[{}] {} · 0x{:X} · key {} · nonce {}…",
                self.kind,
                self.algorithm,
                self.offset,
                self.masked_key(),
                &self.nonce_hex[..self.nonce_hex.len().min(8)]
            )
        }
    }

    pub fn masked_nonce(&self) -> String {
        if self.nonce_hex.is_empty() {
            return String::new();
        }
        if self.nonce_hex.len() <= 8 {
            return format!("{}…", self.nonce_hex);
        }
        format!(
            "{}…{}",
            &self.nonce_hex[..4],
            &self.nonce_hex[self.nonce_hex.len() - 4..]
        )
    }

    /// 报告只输出打码后的密钥与摘要，原始密钥字节只写入 0600/0400 私有文件
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": self.kind,
            "algorithm": self.algorithm,
            "key_masked": self.masked_key(),
            "key_len": self.key_len,
            "nonce_masked": self.masked_nonce(),
            "sha256": self.sha256,
            "offset": self.offset,
            "source": self.source,
            "confidence": self.confidence,
            "note": self.note,
            "file": self.file,
        })
    }
}

/// 内存 / 转储密钥候选扫描结果
#[derive(Clone, Debug, Default)]
pub struct RescueKeyScanReport {
    pub source: PathBuf,
    pub bytes_scanned: u64,
    pub candidates: Vec<RescueKeyCandidate>,
    /// 候选报告落盘路径（0600 私有文件，含完整密钥材料）
    pub report_path: Option<PathBuf>,
    /// 候选 master 落盘目录
    pub key_dir: Option<PathBuf>,
    pub message: String,
}

impl RescueKeyScanReport {
    pub fn masters(&self) -> usize {
        self.candidates.iter().filter(|c| c.kind == "master").count()
    }

    pub fn states(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.kind != "master")
            .count()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "source": self.source.display().to_string(),
            "bytes_scanned": self.bytes_scanned,
            "masters": self.masters(),
            "chacha8_states": self.states(),
            "candidates": self.candidates.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
            "report": self.report_path.as_ref().map(|p| p.display().to_string()),
            "key_dir": self.key_dir.as_ref().map(|p| p.display().to_string()),
            "limits": "Live memory or RAM copies may contain stale mappings; candidates require footer binding and full-content validation",
            "message": self.message,
        })
    }
}

/// 证据封存结果（逐文件 SHA-256 + 读回校验）
#[derive(Clone, Debug, Default)]
pub struct SealReport {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub files: usize,
    pub bytes: u64,
    pub skipped: usize,
    /// SEAL.json 的 SHA-256
    pub manifest_sha256: String,
    pub message: String,
}

impl SealReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "source": self.source.display().to_string(),
            "destination": self.destination.display().to_string(),
            "files": self.files,
            "bytes": self.bytes,
            "skipped_non_regular": self.skipped,
            "manifest_sha256": self.manifest_sha256,
            "message": self.message,
        })
    }
}

/// 证据封存校验结果
#[derive(Clone, Debug, Default)]
pub struct SealVerifyReport {
    pub directory: PathBuf,
    pub verified_files: usize,
    pub skipped: usize,
    pub manifest_sha256: String,
    pub message: String,
}

impl SealVerifyReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "directory": self.directory.display().to_string(),
            "verified_files": self.verified_files,
            "skipped_non_regular": self.skipped,
            "manifest_sha256": self.manifest_sha256,
            "message": self.message,
        })
    }
}

/// 单个固定指示器命中
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndicatorHit {
    pub marker: String,
    pub offset: u64,
    pub context: String,
    pub truncated: bool,
}

impl IndicatorHit {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "marker": self.marker,
            "offset": self.offset,
            "context": self.context,
            "truncated": self.truncated,
        })
    }
}

/// 固定指示器扫描结果
#[derive(Clone, Debug, Default)]
pub struct IndicatorReport {
    pub file: PathBuf,
    pub bytes: u64,
    pub hits: Vec<IndicatorHit>,
    pub report_path: Option<PathBuf>,
}

impl IndicatorReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file.display().to_string(),
            "bytes": self.bytes,
            "hits": self.hits.iter().map(|h| h.to_json()).collect::<Vec<_>>(),
            "report": self.report_path.as_ref().map(|p| p.display().to_string()),
            "limits": "Saved memory hits may be constants or stale data; they do not prove exploitation",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn footer_summary_and_json() {
        let r = RescueFooterReport {
            path: PathBuf::from("/tmp/a.jpg.L0CK3D"),
            marker: "ce35a593".into(),
            mode: "0x25".into(),
            percent_parameter: 10,
            original_size: 4096,
            expected_encrypted_bytes: 1200,
            encrypted_ranges: vec![
                EncryptedRange { offset: 0, length: 400 },
                EncryptedRange { offset: 800, length: 400 },
                EncryptedRange { offset: 1600, length: 400 },
            ],
            ..Default::default()
        };
        assert_eq!(r.mode_label(), "分段");
        assert!(r.summary().contains("加密 1200 字节"));
        let v = r.to_json();
        assert_eq!(v["layout"], "reviewed-588-byte-EOF");
        assert_eq!(v["encrypted_ranges"][1]["offset"], 800);
    }

    #[test]
    fn candidate_masks_key_material() {
        let c = RescueKeyCandidate {
            kind: "master".into(),
            key_hex: "00112233445566778899aabbccddeeff".into(),
            key_len: 16,
            ..Default::default()
        };
        assert_eq!(c.masked_key(), "00112233…ccddeeff");
        assert!(c.summary().contains("master"));
    }
}

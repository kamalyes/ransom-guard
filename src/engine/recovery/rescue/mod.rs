//! C3RB3R / .L0CK3D 应急恢复 / C3RB3R ransomware rescue toolkit
//!
//! 依据 soimy/c3rb3r-rescue 的现场恢复方法实现，覆盖：
//! - 588 字节 EOF 尾部布局解析（拒绝诱饵 0x21、追加 / 截断与未知模式）
//! - ChaCha8 分段流式解密（8 字节 nonce、64 位 counter、5 MiB 调用上限与尾部丢弃语义）
//! - 48 字节主材料（IV16 + AES-key32）解包尾部密钥记录
//! - 已保存内存 / 转储里的 master 与 ChaCha8 状态密钥候选提取（私有落盘）
//! - 证据封存与逐文件读回校验（SEAL.json + SEAL.sha256）
//! - 固定攻击指示器扫描（有界命中与上下文，私有报告）
//!
//! 能力边界（诚实说明）：
//! - 无可用密钥时本模块不做 Btrfs 旧块 / 快照重建，仅保留密文并给出检查结论
//! - 内存候选可能是过期数据，必须绑定会话标记并用已知原件完整 SHA-256 验证
//! - 解密成功不代表受灾系统可信，恢复后仍需在干净环境重建与更换凭据

pub mod chacha;
pub mod decrypt;
pub mod footer;
pub mod indicators;
pub mod keys;
pub mod seal;

pub use decrypt::{decrypt_copy, inspect_copy, DecryptRequest};
pub use keys::{scan_saved_file, unwrap_record, write_master_file, MASTER_LEN};
pub use seal::{seal_evidence, verify_seal};

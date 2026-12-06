//! macOS 代码签名信息 / macOS code signature metadata
//!
//! 对齐 Santa 的二进制授权标识模型：Identifier、Team ID、Signing ID、CDHash 与证书链。

use serde::{Deserialize, Serialize};

/// 可执行文件的代码签名摘要
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CodeSignature {
    /// codesign Identifier（如 com.apple.ls）
    pub identifier: String,
    /// Apple Developer Team ID（未设置时为 None）
    pub team_id: Option<String>,
    /// Santa 风格 Signing ID：`<TeamID>:<Identifier>` / `platform:<Identifier>` / `<Identifier>`
    pub signing_id: String,
    /// 代码目录哈希（CDHash，小写十六进制）
    pub cd_hash: Option<String>,
    /// 证书链 Authority 列表
    pub authorities: Vec<String>,
    /// 是否为 Apple 平台内置二进制
    pub is_platform: bool,
    /// 是否为 ad-hoc 签名
    pub is_adhoc: bool,
}

//! 服务/持久化快照 / Service snapshot

use serde::{Deserialize, Serialize};

/// Windows 服务快照（macOS 复用于 launchd 持久化项）
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_mode: String,
    pub path_name: Option<String>,
}

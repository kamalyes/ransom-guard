//! TCP 连接快照 / TCP connection snapshot

use serde::{Deserialize, Serialize};

/// TCP 连接快照
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct ConnInfo {
    pub local_address: String,
    pub local_port: u32,
    pub remote_address: String,
    pub remote_port: u32,
    pub owning_process: u32,
}

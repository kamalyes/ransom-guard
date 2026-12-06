//! 系统事件快照 / System event snapshot

use serde::{Deserialize, Serialize};

/// System 日志 7045（服务安装）事件
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
pub struct EventInfo {
    #[serde(rename = "t", default)]
    pub time: String,
    #[serde(rename = "Message", default)]
    pub message: String,
}

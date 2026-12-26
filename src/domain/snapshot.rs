//! 采集快照 / Collection snapshot

use serde::{Deserialize, Serialize};

use crate::domain::{ConnInfo, EventInfo, ProcActivity, ProcInfo, ServiceInfo, SystemPosture};

/// 一次采集的完整快照
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
pub struct Snapshot {
    #[serde(default)]
    pub procs: Vec<ProcInfo>,
    /// 按进程采集的活动指标（CPU / 内存 / 线程 / 磁盘 / 网络 / 能耗 / GPU）
    #[serde(default)]
    pub act: Vec<ProcActivity>,
    #[serde(default)]
    pub con: Vec<ConnInfo>,
    #[serde(default)]
    pub svc: Vec<ServiceInfo>,
    #[serde(default)]
    pub evt: Vec<EventInfo>,
    /// 主机安全基线信息（补丁/暴露面/防护状态），由采集服务低频刷新后附加
    #[serde(default)]
    pub posture: SystemPosture,
    /// 部分采集失败的告警信息（快照仍可用）
    #[serde(default)]
    pub warnings: Vec<String>,
}

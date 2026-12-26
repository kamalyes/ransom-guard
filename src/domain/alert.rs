//! 告警实体 / Alert entity

use crate::domain::Severity;

/// 一条告警
#[derive(Clone, Debug)]
pub struct Alert {
    pub id: u64,
    pub time: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub pid: Option<u32>,
    pub ip: Option<String>,
    pub auto_action: String,
    pub acknowledged: bool,
    /// MITRE ATT&CK 技术编号（如 T1490 / T1486），用于告警展示与导出
    pub attack: Vec<String>,
}

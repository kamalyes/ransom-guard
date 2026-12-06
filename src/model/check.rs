//! 安全自检模型 / Security posture & self-check models

use serde::{Deserialize, Serialize};

use crate::model::Severity;

/// 主机安全基线快照（用于 CVE / 补丁 / 暴露面 / 防护状态自检）
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPosture {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub last_hotfix_id: String,
    pub last_hotfix_date: String,
    pub hotfix_recent_90d: u32,
    pub smb1_enabled: Option<bool>,
    pub rdp_enabled: Option<bool>,
    pub winrm_running: Option<bool>,
    pub firewall_enabled: Option<bool>,
    pub defender_running: Option<bool>,
    pub iis_installed: Option<bool>,
    pub filevault_enabled: Option<bool>,
    pub sip_enabled: Option<bool>,
    pub gatekeeper_enabled: Option<bool>,
    pub listening_ports: Vec<u16>,
    pub ioc_paths: Vec<String>,
}

/// 单项自检/风险提示
#[derive(Clone, Debug, PartialEq)]
pub struct CheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: Severity,
    pub detail: String,
    pub advice: String,
    /// MITRE ATT&CK 技术编号（来自安全自检策略）
    pub attack: Vec<String>,
}

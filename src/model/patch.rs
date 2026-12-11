//! 系统补丁与自动更新模型 / OS patch & auto-update models

use serde::{Deserialize, Serialize};

/// 一次可用更新扫描结果
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PatchScan {
    pub total: usize,
    pub updates: Vec<String>,
    pub summary: String,
}

/// 一次补丁安装结果
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PatchInstall {
    pub installed: usize,
    pub reboot_required: bool,
    pub summary: String,
}

/// 补丁管理运行状态（供界面与 CLI 展示）
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PatchStatus {
    /// 是否有扫描或安装正在后台执行
    pub running: bool,
    /// 空闲 / 扫描中 / 安装中 / 成功 / 失败
    pub state: String,
    /// 当前或最近一次动作：扫描更新 / 安装补丁
    pub action: String,
    pub message: String,
    /// 最近一次扫描发现的可用更新数
    pub available: usize,
    /// 最近一次扫描到的更新标题（最多保留 20 个）
    pub updates: Vec<String>,
    pub updated_at: String,
    pub reboot_required: bool,
}

impl PatchStatus {
    pub fn idle() -> Self {
        Self {
            state: "空闲".into(),
            ..Default::default()
        }
    }

    pub fn summary(&self) -> String {
        if self.message.is_empty() {
            "尚未扫描或安装系统更新".into()
        } else {
            self.message.clone()
        }
    }
}

//! 进程快照 / Process snapshot

use serde::{Deserialize, Serialize};

/// 进程快照（PascalCase 对应 PowerShell Select-Object 的输出字段）
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct ProcInfo {
    pub process_id: u32,
    pub parent_process_id: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
}

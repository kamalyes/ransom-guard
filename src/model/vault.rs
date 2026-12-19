//! 保险箱与业务托管模型 / Protected vault & managed services
//!
//! 保险箱保护指定业务目录：只有白名单进程可以写入，其它进程一写入即告警（
//! 接入 ESF AUTH 时直接拒绝）。托管业务用于把金蝶云、Redis 等业务进程托管到
//! 本程序下运行，统一拉起 / 停止 / 重启并监控异常写入。

use serde::{Deserialize, Serialize};

/// 托管业务配置（持久化到 config.json）
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultService {
    /// 业务显示名称，如 金蝶云星空 / Redis
    pub name: String,
    /// 可执行文件绝对路径或 PATH 中的命令
    pub command: String,
    /// 启动参数
    pub args: Vec<String>,
    /// 工作目录（可留空）
    pub work_dir: String,
    /// 程序启动时自动拉起
    pub auto_start: bool,
}

impl VaultService {
    pub fn display(&self) -> String {
        let mut s = self.command.clone();
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

/// 托管业务运行状态（仅内存，不落盘）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultServiceState {
    pub name: String,
    pub pid: Option<u32>,
    pub running: bool,
    pub status: String,
    pub restarts: u32,
    pub last_error: String,
    pub started_at: String,
}

impl VaultServiceState {
    pub fn stopped(name: &str) -> Self {
        Self {
            name: name.to_string(),
            running: false,
            status: "未启动".to_string(),
            ..Default::default()
        }
    }
}

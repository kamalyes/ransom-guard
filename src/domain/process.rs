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

impl ProcInfo {
    /// 由实时进程启动事件构造：进程名取可执行文件名（同时兼容 `/` 与 `\` 分隔）
    pub fn spawned(pid: u32, ppid: u32, exe: &str, cmd: &str) -> Self {
        let name = exe.rsplit(['/', '\\']).next().unwrap_or(exe).to_string();
        ProcInfo {
            process_id: pid,
            parent_process_id: ppid,
            name,
            executable_path: (!exe.is_empty()).then(|| exe.to_string()),
            command_line: (!cmd.is_empty()).then(|| cmd.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawned_takes_file_name() {
        let p = ProcInfo::spawned(9, 1, r"C:\Windows\System32\net.exe", r#"net group "domain admins" /domain"#);
        assert_eq!(p.name, "net.exe");
        let p = ProcInfo::spawned(9, 1, "/usr/bin/whoami", "");
        assert_eq!((p.name.as_str(), p.command_line), ("whoami", None));
    }
}

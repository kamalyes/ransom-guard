//! Windows 采集 / Windows collection
//!
//! 通过 Windows PowerShell 一次性采集：进程、TCP 连接、服务、7045 服务安装事件
//! 用 [Console]::OutputEncoding 强制 UTF-8，避免中文 Windows 的 GBK 输出导致 JSON 解析失败

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::core::util::text::truncate;
use crate::model::Snapshot;

use super::process::{system_root, CREATE_NO_WINDOW};

const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='SilentlyContinue';
$procs=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine);
$con=@(Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess);
$svc=@(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName);
$evt=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 25 | Select-Object @{n='t';e={$_.TimeCreated.ToString('s')}},Message);
[pscustomobject]@{procs=$procs;con=$con;svc=$svc;evt=$evt} | ConvertTo-Json -Depth 5 -Compress
"#;

/// 采集一次快照；失败时返回明确错误，由上层展示“采集异常”而非静默降级
pub fn collect_snapshot() -> Result<Snapshot, String> {
    let ps = system_root().join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let ps = if ps.exists() {
        ps
    } else {
        PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    };
    let mut cmd = Command::new(ps);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "PowerShell 采集异常 (exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(err.trim(), 200)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("PowerShell 采集输出为空".into());
    }
    serde_json::from_str::<Snapshot>(trimmed).map_err(|e| format!("解析快照失败: {e}"))
}

//! Windows 系统更新扫描与安装 / Windows Update scan & install
//!
//! 通过 PowerShell 调用 Microsoft.Update COM 接口扫描并安装可用软件更新（需管理员权限）。

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::core::util::text::truncate;
use crate::model::{PatchInstall, PatchScan};

use super::process::{system_root, CREATE_NO_WINDOW};

const SCAN_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='Stop';
try {
  $session=New-Object -ComObject Microsoft.Update.Session;
  $searcher=$session.CreateUpdateSearcher();
  $result=$searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0");
  $titles=@();
  $count=$result.Updates.Count;
  for($i=0;$i -lt $count;$i++){ $titles += $result.Updates.Item($i).Title }
  [pscustomobject]@{count=$count; titles=@($titles)} | ConvertTo-Json -Depth 4 -Compress
} catch {
  [Console]::Error.WriteLine($_.Exception.Message); exit 1
}
"#;

const INSTALL_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='Stop';
try {
  $session=New-Object -ComObject Microsoft.Update.Session;
  $searcher=$session.CreateUpdateSearcher();
  $result=$searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0");
  $count=$result.Updates.Count;
  if($count -eq 0){
    [pscustomobject]@{installed=0; reboot_required=$false; summary='未发现可安装的更新'} | ConvertTo-Json -Compress;
    exit 0
  }
  $toDownload=New-Object -ComObject Microsoft.Update.UpdateColl;
  for($i=0;$i -lt $count;$i++){
    $u=$result.Updates.Item($i);
    if(-not $u.EulaAccepted){ [void]$u.AcceptEula() }
    [void]$toDownload.Add($u)
  }
  $downloader=$session.CreateUpdateDownloader();
  $downloader.Updates=$toDownload;
  [void]$downloader.Download();
  $toInstall=New-Object -ComObject Microsoft.Update.UpdateColl;
  for($i=0;$i -lt $count;$i++){
    $u=$result.Updates.Item($i);
    if($u.IsDownloaded){ [void]$toInstall.Add($u) }
  }
  if($toInstall.Count -eq 0){
    [pscustomobject]@{installed=0; reboot_required=$false; summary='更新下载失败或无可安装更新'} | ConvertTo-Json -Compress;
    exit 0
  }
  $installer=$session.CreateUpdateInstaller();
  $installer.Updates=$toInstall;
  $inst=$installer.Install();
  $reboot=[bool]$inst.RebootRequired;
  $summary=('已安装 ' + $toInstall.Count + ' 个更新');
  [pscustomobject]@{installed=$toInstall.Count; reboot_required=$reboot; summary=$summary} | ConvertTo-Json -Compress
} catch {
  [Console]::Error.WriteLine($_.Exception.Message); exit 1
}
"#;

fn run_ps(script: &str) -> Result<String, String> {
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
            script,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Windows Update 操作失败（需管理员权限）(exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(err.trim(), 220)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// 扫描 Windows 可用软件更新
pub fn scan_patches() -> Result<PatchScan, String> {
    let text = run_ps(SCAN_SCRIPT)?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析更新扫描结果失败: {e}"))?;
    let total = value
        .get("count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let mut updates: Vec<String> = value
        .get("titles")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    updates.truncate(20);
    let summary = if total == 0 {
        "未发现可用系统更新".to_string()
    } else {
        format!("发现 {total} 个可用系统更新")
    };
    Ok(PatchScan {
        total,
        updates,
        summary,
    })
}

/// 安装 Windows 可用软件更新（需管理员权限）
pub fn install_patches() -> Result<PatchInstall, String> {
    let text = run_ps(INSTALL_SCRIPT)?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析更新安装结果失败: {e}"))?;
    let installed = value
        .get("installed")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let reboot_required = value
        .get("reboot_required")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let summary = value
        .get("summary")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if installed == 0 {
                "未发现可安装的更新".into()
            } else {
                format!("已安装 {installed} 个更新")
            }
        });
    Ok(PatchInstall {
        installed,
        reboot_required,
        summary,
    })
}

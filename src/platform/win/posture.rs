//! Windows 安全基线采集 / Windows security posture collection
//!
//! 低频采集（由采集服务缓存）：补丁安装情况、SMBv1/RDP/WinRM/防火墙/Defender、IIS、
//! 监听端口与常见 IOC 残留文件，用于漏洞与暴露面自检预警

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::core::util::text::truncate;
use crate::model::SystemPosture;

use super::process::{system_root, CREATE_NO_WINDOW};

const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='SilentlyContinue';
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 Caption,Version,BuildNumber;
$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending);
$latest = if ($hf.Count -gt 0) { $hf[0] } else { $null };
$hid = if ($latest) { "$($latest.HotFixID)" } else { '' };
$hdate = if ($latest -and $latest.InstalledOn) { $latest.InstalledOn.ToString('yyyy-MM-dd') } else { '' };
$recent = @($hf | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-90) }).Count;
$smb1 = $null;
try { $smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
$rdp = $null;
try { $rdp = (-not ([int](Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections -eq 1)) } catch {}
$winrm = $null;
try { $winrm = ((Get-Service WinRM -ErrorAction Stop).Status -eq 'Running') } catch {}
$fw = $null;
try {
  $enabled = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [bool]$_.Enabled });
  if ($enabled.Count -gt 0) { $fw = ($enabled -notcontains $false) }
} catch {}
$def = $null;
try { $def = ((Get-Service WinDefend -ErrorAction Stop).Status -eq 'Running') } catch {}
$iis = $false;
try { $iis = Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\inetsrv\w3wp.exe') } catch {}
$ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object);
$ioc = @();
$cands = @(
  (Join-Path $env:SystemRoot 'Temp\Chrome-Helper.exe'),
  (Join-Path $env:SystemRoot 'Temp\nemesis_url'),
  (Join-Path $env:SystemRoot 'Temp\demo_payload.exe'),
  (Join-Path $env:ProgramData 'SysHealth'),
  (Join-Path $env:SystemRoot 'System32\Tasks\Microsoft\Windows\SysHealth\Update')
);
foreach ($p in $cands) { if ($p -and (Test-Path -LiteralPath $p)) { $ioc += $p } }
[pscustomobject]@{
  os_name = "$($os.Caption)";
  os_version = "$($os.Version)";
  os_build = "$($os.BuildNumber)";
  last_hotfix_id = $hid;
  last_hotfix_date = $hdate;
  hotfix_recent_90d = [int]$recent;
  smb1_enabled = $smb1;
  rdp_enabled = $rdp;
  winrm_running = $winrm;
  firewall_enabled = $fw;
  defender_running = $def;
  iis_installed = [bool]$iis;
  listening_ports = @($ports);
  ioc_paths = @($ioc)
} | ConvertTo-Json -Depth 4 -Compress
"#;

/// 采集 Windows 主机安全基线（失败时不阻塞主采集，由调用方记录自检异常）
pub fn collect_posture() -> Result<SystemPosture, String> {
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
            "安全基线采集异常 (exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(err.trim(), 200)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("安全基线采集输出为空".into());
    }
    serde_json::from_str::<SystemPosture>(trimmed).map_err(|e| format!("解析安全基线失败: {e}"))
}

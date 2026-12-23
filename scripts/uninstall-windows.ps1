# RansomGuard Windows 卸载脚本（需管理员）
param(
    [switch]$PurgeData
)
$ErrorActionPreference = 'Continue'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

$taskName = 'RansomGuard'
$dst = Join-Path $env:ProgramFiles 'RansomGuard'

Write-Host '停止并删除计划任务...'
try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}

Write-Host '结束 RansomGuard 进程...'
Get-Process -Name 'ransom-guard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host '卸载 minifilter 驱动...'
$mfUninstall = Join-Path $PSScriptRoot 'uninstall-minifilter.ps1'
if (Test-Path -LiteralPath $mfUninstall) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $mfUninstall 2>$null | Out-Null
} else {
    & fltmc.exe unload RansomGuardMinifilter 2>$null | Out-Null
    & sc.exe stop RansomGuardMinifilter 2>$null | Out-Null
    & sc.exe delete RansomGuardMinifilter 2>$null | Out-Null
}
Remove-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\RansomGuardMinifilter.sys') -Force -ErrorAction SilentlyContinue

Write-Host '删除开始菜单快捷方式与程序目录...'
Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\RansomGuard.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction SilentlyContinue

if ($PurgeData) {
    Write-Host '清理数据目录 C:\ProgramData\RansomGuard ...'
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'RansomGuard') -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host '卸载完成'

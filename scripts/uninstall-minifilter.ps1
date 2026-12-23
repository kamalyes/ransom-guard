# 卸载 Ransom Guard Windows minifilter
#
# 用法（管理员 PowerShell）：
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall-minifilter.ps1

param([string]$ServiceName = "RansomGuardMinifilter")

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "请以管理员身份运行 PowerShell"
    }
}

Assert-Admin

& fltmc.exe unload $ServiceName 2>$null | Out-Null
& sc.exe stop $ServiceName 2>$null | Out-Null
& sc.exe delete $ServiceName 2>$null | Out-Null

$driver = Join-Path $env:SystemRoot "System32\drivers\RansomGuardMinifilter.sys"
if (Test-Path $driver) {
    Remove-Item $driver -Force
    Write-Host "==> 已删除 $driver"
}
Write-Host "==> 已卸载 $ServiceName（如提示文件占用，重启后会自动清理）"

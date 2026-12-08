# RansomGuard Windows 正常安装脚本（需管理员）
# 用法：右键“以管理员身份运行 PowerShell” 或双击 install-windows.cmd
param(
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '正在请求管理员权限...'
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $env:ProgramFiles 'RansomGuard'
$taskName = 'RansomGuard'

Write-Host "[1/5] 停止旧服务与进程..."
try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
Get-Process -Name 'ransom-guard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[2/5] 安装文件到 $dst ..."
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Get-ChildItem -Path $src -Force | Where-Object { $_.Name -notlike '*.zip' } | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination $dst -Recurse -Force
}
$exe = Join-Path $dst 'ransom-guard.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    throw "安装失败：未找到 $exe"
}
if (-not (Test-Path -LiteralPath (Join-Path $dst 'rules'))) {
    Write-Warning "未找到 rules 目录，请确认安装包完整解压"
}

Write-Host "[3/5] 注册开机自启后台守护任务（SYSTEM + 失败自动重启）..."
$action = New-ScheduledTaskAction -Execute $exe -Argument '--watchdog --daemon' -WorkingDirectory $dst
$trigger = New-ScheduledTaskTrigger -AtStartup
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -Description 'RansomGuard 轻量 EDR 后台守护（watchdog 保活）' -Force | Out-Null

Write-Host "[4/5] 创建开始菜单快捷方式..."
$shell = New-Object -ComObject WScript.Shell
$lnkPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\RansomGuard.lnk'
$lnk = $shell.CreateShortcut($lnkPath)
$lnk.TargetPath = $exe
$lnk.WorkingDirectory = $dst
$lnk.Description = 'RansomGuard 轻量 EDR'
$lnk.Save()

if (-not $NoStart) {
    Write-Host "[5/5] 启动后台守护..."
    Start-ScheduledTask -TaskName $taskName
}
Write-Host ''
Write-Host '安装完成：'
Write-Host "  后台守护任务: $taskName（开机自启，异常退出后 watchdog 3 秒重启 / 计划任务 1 分钟恢复）"
Write-Host "  程序目录: $dst"
Write-Host "  数据目录: C:\ProgramData\RansomGuard（配置、审计、forensics 自动取证）"
Write-Host '  日常查看界面：开始菜单 -> RansomGuard（独立 GUI，不会停止后台守护）'
Write-Host '  说明：本机管理员仍可手动停止计划任务；如需更强自保护需签名内核驱动，脚本不提供该能力'

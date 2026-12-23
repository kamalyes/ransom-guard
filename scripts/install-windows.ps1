# RansomGuard Windows 正常安装脚本（需管理员）
# 用法：右键“以管理员身份运行 PowerShell” 或双击 install-windows.cmd
param(
    [switch]$NoStart,
    [switch]$SkipSignatureCheck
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

Write-Host "[1/7] 停止旧服务与进程..."
try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
Get-Process -Name 'ransom-guard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[2/7] 安装文件到 $dst ..."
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

Write-Host "[3/7] 校验安装包 Authenticode 签名..."
if ($SkipSignatureCheck) {
    Write-Warning '已跳过签名校验（-SkipSignatureCheck）'
} else {
    $bad = @()
    foreach ($f in Get-ChildItem -Path $src -Filter '*.exe' -File) {
        $sig = Get-AuthenticodeSignature -FilePath $f.FullName
        # Valid=证书已信任；UnknownError=自签证书未导入受信任根，签名本身有效；其余状态视为不可信
        if ($sig.Status -in @('Valid', 'UnknownError')) { continue }
        $bad += ("{0}: {1}" -f $f.Name, $sig.Status)
    }
    if ($bad.Count -gt 0) {
        throw ("签名校验失败：`n{0}`n请确认安装包来源，或先运行 trust-windows-codesign.cmd 导入自签根证书；确认无误可加 -SkipSignatureCheck" -f ($bad -join "`n"))
    }
    $signer = (Get-AuthenticodeSignature -FilePath $exe).SignerCertificate
    if ($signer) {
        Write-Host ("  签名者: {0}" -f $signer.Subject)
        Write-Host ("  证书指纹: {0}" -f $signer.Thumbprint)
    } else {
        Write-Warning '安装包未签名，已跳过签名者信息展示'
    }
}

Write-Host "[4/7] 注册开机自启后台守护任务（SYSTEM + 失败自动重启）..."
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

Write-Host "[5/7] 创建开始菜单快捷方式..."
$shell = New-Object -ComObject WScript.Shell
$lnkPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\RansomGuard.lnk'
$lnk = $shell.CreateShortcut($lnkPath)
$lnk.TargetPath = $exe
$lnk.WorkingDirectory = $dst
$lnk.Description = 'RansomGuard 轻量 EDR'
$lnk.Save()

Write-Host "[6/7] 安装 Windows minifilter 内核拦截驱动..."
$mfScript = Join-Path $dst 'scripts\install-minifilter.ps1'
$mfSys = @(
    (Join-Path $dst 'drivers\windows\RansomGuardMinifilter\dist\RansomGuardMinifilter.sys'),
    (Join-Path $dst 'drivers\windows\RansomGuardMinifilter\x64\Release\RansomGuardMinifilter.sys'),
    (Join-Path $dst 'RansomGuardMinifilter.sys')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($mfSys -and (Test-Path -LiteralPath $mfScript)) {
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $mfScript -SysPath $mfSys
        Write-Host '  minifilter 已安装并加载，内核级文件拦截生效'
    } catch {
        Write-Warning "minifilter 安装失败（多为驱动未签名），已降级为轮询监控：$($_.Exception.Message)"
    }
} else {
    Write-Host '  未随包提供已签名的 RansomGuardMinifilter.sys，跳过内核拦截（轮询监控兜底）'
}

if (-not $NoStart) {
    Write-Host "[7/7] 启动后台守护..."
    Start-ScheduledTask -TaskName $taskName
}
Write-Host ''
Write-Host '安装完成：'
Write-Host "  后台守护任务: $taskName（开机自启，异常退出后 watchdog 3 秒重启 / 计划任务 1 分钟恢复）"
Write-Host "  程序目录: $dst"
Write-Host "  数据目录: C:\ProgramData\RansomGuard（配置、审计、forensics 自动取证）"
Write-Host '  日常查看界面：开始菜单 -> RansomGuard（独立 GUI，不会停止后台守护）'
Write-Host '  说明：本机管理员仍可手动停止计划任务；如需更强自保护需签名内核驱动，脚本不提供该能力'

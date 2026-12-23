# 安装 / 更新 Ransom Guard Windows minifilter
#
# 用法（管理员 PowerShell）：
#   powershell -ExecutionPolicy Bypass -File scripts\install-minifilter.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install-minifilter.ps1 -SysPath D:\build\RansomGuardMinifilter.sys
#
# 说明：
# - 驱动必须已签名才能在普通机器加载；测试机可开启 testsigning 后用测试证书
# - 策略从 %ProgramData%\RansomGuard\config.json 读取，写入服务 Parameters 后加载驱动
# - 修改保险箱目录 / 白名单后，重新运行本脚本即可下发新策略

param(
    [string]$SysPath = "",
    [string]$ConfigPath = "$env:ProgramData\RansomGuard\config.json",
    [string]$ServiceName = "RansomGuardMinifilter"
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "请以管理员身份运行 PowerShell"
    }
}

function Resolve-SysPath {
    param([string]$Path)
    if ($Path) {
        if (-not (Test-Path $Path)) { throw "未找到驱动文件 $Path" }
        return (Resolve-Path $Path).Path
    }
    $root = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $root "drivers\windows\RansomGuardMinifilter\dist\RansomGuardMinifilter.sys"),
        (Join-Path $root "drivers\windows\RansomGuardMinifilter\x64\Release\RansomGuardMinifilter.sys"),
        (Join-Path $root "RansomGuardMinifilter.sys")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return (Resolve-Path $c).Path }
    }
    throw "未找到 RansomGuardMinifilter.sys，请先运行 drivers\windows\RansomGuardMinifilter\build.ps1 或使用 -SysPath 指定"
}

function Read-Policy {
    param([string]$Path)
    $policy = @{
        VaultDirs = @()
        AllowedProcesses = @()
        RansomExts = @(
            ".locked", ".encrypted", ".crypt", ".enc", ".lockbit", ".phobos",
            ".ryuk", ".zepto", ".cerber", ".666", ".sorry", ".sorry1", ".sorry2"
        )
    }
    if (Test-Path $Path) {
        try {
            $cfg = Get-Content $Path -Raw | ConvertFrom-Json
            if ($cfg.vault_dirs) { $policy.VaultDirs = @($cfg.vault_dirs) }
            if ($cfg.vault_allowed_processes) { $policy.AllowedProcesses = @($cfg.vault_allowed_processes) }
            if ($cfg.watch_exts) {
                $policy.RansomExts = @($cfg.watch_exts | ForEach-Object {
                    $e = $_.ToString().Trim().ToLower()
                    if (-not $e.StartsWith(".")) { $e = "." + $e }
                    $e
                })
            }
            Write-Host "==> 已读取配置 $Path"
        } catch {
            Write-Warning "解析配置失败，使用内置默认策略：$($_.Exception.Message)"
        }
    } else {
        Write-Warning "未找到 $Path，使用内置默认策略"
    }
    return $policy
}

Assert-Admin
$source = Resolve-SysPath $SysPath
$signature = Get-AuthenticodeSignature $source
if ($signature.Status -ne "Valid") {
    Write-Warning "驱动签名状态为 $($signature.Status)，普通机器将拒绝加载（测试机请开启 testsigning）"
}

$target = Join-Path $env:SystemRoot "System32\drivers\RansomGuardMinifilter.sys"
Write-Host "==> 安装驱动到 $target"
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    & fltmc.exe unload $ServiceName 2>$null | Out-Null
    & sc.exe stop $ServiceName 2>$null | Out-Null
    & sc.exe delete $ServiceName 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
}
Copy-Item $source $target -Force

Write-Host "==> 创建文件系统驱动服务（开机自动加载）"
& sc.exe create $ServiceName type= filesys start= system error= normal binPath= $target DisplayName= "Ransom Guard Minifilter" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "创建服务失败（退出码 $LASTEXITCODE）" }

$policy = Read-Policy $ConfigPath
$paramsKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters"
New-Item -Path $paramsKey -Force | Out-Null
Set-ItemProperty -Path $paramsKey -Name "Enabled" -Type DWord -Value 1
Set-ItemProperty -Path $paramsKey -Name "VaultDirs" -Type MultiString -Value ([string[]]$policy.VaultDirs)
Set-ItemProperty -Path $paramsKey -Name "AllowedProcesses" -Type MultiString -Value ([string[]]$policy.AllowedProcesses)
Set-ItemProperty -Path $paramsKey -Name "CanaryPrefixes" -Type MultiString -Value ([string[]]@(
    ".ransomguard_canary",
    ".ransomguard_canary_box",
    ".ransomguard_canary_vault",
    ".ransomguard_canary_backup"
))
Set-ItemProperty -Path $paramsKey -Name "RansomExts" -Type MultiString -Value ([string[]]$policy.RansomExts)

Write-Host "==> 加载 minifilter"
& fltmc.exe load $ServiceName
if ($LASTEXITCODE -ne 0) {
    throw "fltmc load 失败（$LASTEXITCODE）：请确认驱动签名有效、altitude 未被占用，或重启后再试"
}

& fltmc.exe filters | Select-String -Pattern $ServiceName | ForEach-Object { Write-Host "==> $_" }
Write-Host "==> 完成：保险箱 $($policy.VaultDirs.Count) 个目录 / 白名单 $($policy.AllowedProcesses.Count) 项 / 后缀 $($policy.RansomExts.Count) 条"
Write-Host "    RansomGuard 后台守护会自动接入通信端口接收拦截事件，并每 60 秒重载一次策略"
Write-Host "    修改配置后也可重新运行本脚本立即下发；卸载使用 scripts\uninstall-minifilter.ps1"

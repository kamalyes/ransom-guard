# 构建 Windows minifilter 驱动（需在 Windows 上执行）
#
# 前置条件：
#   - Visual Studio 2022（含「使用 C++ 的桌面开发」）
#   - Windows Driver Kit (WDK) 10
#   - 可选：EV 代码签名证书（正式分发还必须做 Microsoft 驱动签名）
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File build.ps1
#   powershell -ExecutionPolicy Bypass -File build.ps1 -Sign
#
# 输出：
#   x64\Release\RansomGuardMinifilter.sys
#   dist\RansomGuardMinifilter.sys（已复制）

param(
    [switch]$Sign,
    [string]$CertPath = $env:RG_WINDOWS_CERT,
    [string]$CertPassword = $env:RG_WINDOWS_CERT_PASSWORD,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Find-MSBuild {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $path = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
        if ($path) { return $path }
    }
    $fallback = "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
    if (Test-Path $fallback) { return $fallback }
    throw "未找到 MSBuild，请安装 Visual Studio 2022 与 WDK"
}

if (-not (Test-Path "${env:WindowsSdkDir}Include") -and -not (Test-Path "${env:ProgramFiles(x86)}\Windows Kits\10\Include")) {
    Write-Warning "未检测到 Windows Kits 10（WDK），驱动构建大概率失败"
}

$msbuild = Find-MSBuild
Write-Host "==> MSBuild: $msbuild"
& $msbuild "$root\RansomGuardMinifilter.vcxproj" /p:Configuration=Release /p:Platform=x64 /m
if ($LASTEXITCODE -ne 0) {
    throw "驱动构建失败（退出码 $LASTEXITCODE）"
}

$sys = Join-Path $root "x64\Release\RansomGuardMinifilter.sys"
if (-not (Test-Path $sys)) {
    throw "未找到构建产物 $sys"
}

if ($Sign) {
    if (-not $CertPath -or -not (Test-Path $CertPath)) {
        throw "签名需要 -CertPath 或环境变量 RG_WINDOWS_CERT 指向 .pfx"
    }
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe |
        Where-Object { $_.FullName -match "x64" } | Select-Object -Last 1
    if (-not $signtool) { throw "未找到 signtool.exe" }
    & $signtool.FullName sign /fd SHA256 /f $CertPath /p $CertPassword /tr $TimestampUrl /td SHA256 $sys
    if ($LASTEXITCODE -ne 0) { throw "签名失败" }
    Write-Host "==> 已签名（仍需要 Microsoft 驱动签名才能在普通机器加载）"
} else {
    Write-Warning "未签名：测试机需开启测试签名模式（bcdedit /set testsigning on）并重启"
}

$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Copy-Item $sys (Join-Path $dist "RansomGuardMinifilter.sys") -Force
Write-Host "==> 输出: $(Join-Path $dist 'RansomGuardMinifilter.sys')"

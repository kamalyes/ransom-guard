@echo off
:: 将 RansomGuard 自签代码签名证书导入「受信任的根证书颁发机构」（需管理员）
:: 导入后 Windows 与 SmartScreen 会显示真实发布者，不再提示「未知发布者」
setlocal
cd /d "%~dp0"
set "CERT=%~dp0ransom-guard-codesign.crt"
if not exist "%CERT%" (
  echo [错误] 未找到 ransom-guard-codesign.crt，请在解压后的安装包目录中运行本脚本
  pause
  exit /b 1
)

net session >nul 2>&1
if errorlevel 1 (
  echo 正在请求管理员权限...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b 0
)

echo 正在导入自签代码签名证书到「受信任的根证书颁发机构」...
certutil -addstore -f Root "%CERT%"
if errorlevel 1 (
  echo [失败] 导入证书失败，请确认文件完整并以管理员身份运行
  pause
  exit /b 1
)

for /f "tokens=*" %%i in ('powershell -NoProfile -Command "(Get-PfxCertificate -FilePath '%CERT%').Thumbprint"') do set "THUMB=%%i"
echo.
echo 完成：已信任 RansomGuard 自签代码签名证书
if defined THUMB echo 证书指纹: %THUMB%
echo 之后运行 ransom-guard-setup.exe 或 install-windows.cmd 将不再提示未知发布者
pause

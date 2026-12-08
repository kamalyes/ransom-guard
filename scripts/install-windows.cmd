@echo off
chcp 65001 >nul
echo 正在启动 RansomGuard 安装程序（将请求管理员权限）...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1"
if errorlevel 1 pause

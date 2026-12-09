#!/usr/bin/env bash
# RansomGuard macOS 卸载脚本
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "请使用管理员权限运行：sudo bash \"$0\""
  exit 1
fi

LABEL="com.kamalyes.ransom-guard"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
APP_DST="/Applications/Ransom Guard.app"

clear_immutable() {
  local target="$1"
  if [[ -e "$target" || -L "$target" ]]; then
    chflags -R nouchg "$target" 2>/dev/null || true
    chflags -R noschg "$target" 2>/dev/null || true
  fi
}

echo "[1/3] 停止并移除 LaunchDaemon..."
launchctl bootout "system/${LABEL}" 2>/dev/null || true
pkill -f "Ransom Guard.app/Contents/MacOS/ransom-guard" 2>/dev/null || true
sleep 1
pkill -9 -f "Ransom Guard.app/Contents/MacOS/ransom-guard" 2>/dev/null || true
clear_immutable "$PLIST"
clear_immutable "/Library/LaunchAgents/${LABEL}.plist"
rm -f "$PLIST" "/Library/LaunchAgents/${LABEL}.plist"

echo "[2/3] 删除应用程序..."
clear_immutable "$APP_DST"
rm -rf "$APP_DST"

if [[ "${1:-}" == "--purge" ]]; then
  echo "[3/3] 清理数据目录..."
  rm -rf "/var/root/Library/Application Support/RansomGuard"
  rm -rf "/Library/Application Support/RansomGuard"
else
  echo "[3/3] 已保留配置与取证数据（如需清理请加 --purge）"
fi
echo "卸载完成"

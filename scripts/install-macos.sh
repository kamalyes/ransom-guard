#!/usr/bin/env bash
# RansomGuard macOS 正常安装脚本（LaunchDaemon 后台保活）
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "请使用管理员权限运行：sudo bash \"$0\""
  exit 1
fi

SRC="$(cd "$(dirname "$0")" && pwd)"
APP_SRC="$SRC/Ransom Guard.app"
APP_DST="/Applications/Ransom Guard.app"
LABEL="com.kamalyes.ransom-guard"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"

if [[ ! -d "$APP_SRC" ]]; then
  echo "未找到 $APP_SRC，请在解压后的 RansomGuard-macOS-arm64 目录中执行" >&2
  exit 1
fi

clear_immutable() {
  local target="$1"
  if [[ -e "$target" || -L "$target" ]]; then
    chflags -R nouchg "$target" 2>/dev/null || true
    chflags -R noschg "$target" 2>/dev/null || true
  fi
}

echo "[1/4] 停止旧服务..."
launchctl bootout "system/${LABEL}" 2>/dev/null || true
pkill -f "Ransom Guard.app/Contents/MacOS/ransom-guard" 2>/dev/null || true
sleep 1
pkill -9 -f "Ransom Guard.app/Contents/MacOS/ransom-guard" 2>/dev/null || true

echo "[2/4] 清除旧版自保护不可变标记并安装应用到 $APP_DST ..."
clear_immutable "$APP_DST"
clear_immutable "$PLIST"
clear_immutable "/Library/LaunchAgents/${LABEL}.plist"
rm -rf "$APP_DST"
cp -R "$APP_SRC" "$APP_DST"
xattr -dr com.apple.quarantine "$APP_DST" 2>/dev/null || true
chown -R root:wheel "$APP_DST"

echo "[3/4] 写入 LaunchDaemon（KeepAlive + watchdog）..."
clear_immutable "$PLIST"
rm -f "$PLIST"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>${LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${APP_DST}/Contents/MacOS/ransom-guard</string>
        <string>--watchdog</string>
        <string>--daemon</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key><string>/var/root</string>
    </dict>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ThrottleInterval</key><integer>3</integer>
    <key>StandardOutPath</key><string>/var/log/ransom-guard.log</string>
    <key>StandardErrorPath</key><string>/var/log/ransom-guard.err.log</string>
</dict>
</plist>
PLISTEOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

echo "[4/4] 启动后台守护..."
launchctl enable "system/${LABEL}" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl kickstart -k "system/${LABEL}"

echo ""
echo "安装完成："
echo "  应用: $APP_DST"
echo "  LaunchDaemon: ${PLIST}（KeepAlive=true，watchdog 3 秒拉起守护进程）"
echo "  日志: /var/log/ransom-guard.log / /var/log/ransom-guard.err.log"
echo "  数据目录: /var/root/Library/Application Support/RansomGuard（root 守护）"
echo "  说明：本机管理员仍可通过 launchctl 停止服务；更强自保护需签名系统扩展"

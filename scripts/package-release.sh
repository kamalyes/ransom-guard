#!/usr/bin/env bash
# 打全平台发布包：macOS arm64 / macOS x64 / Windows x64
# 用法：bash scripts/package-release.sh            （构建 + 打包 + 生成 dist/*.zip）
#       bash scripts/package-release.sh --no-build （只重新打包已有产物）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VER="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"
BUILD=1
[[ "${1:-}" == "--no-build" ]] && BUILD=0

MAC_APP="Ransom Guard.app"
INSTALLER_APP="Ransom Guard Installer.app"
CLUSTER_BINS=(ransom-guard-master ransom-guard-control ransom-guard-agent ransom-guard-demo-cluster)

if [[ "$BUILD" == "1" ]]; then
  echo "==> 构建 macOS arm64"
  cargo build --release --bins
  echo "==> 构建 macOS x64"
  rustup target add x86_64-apple-darwin >/dev/null 2>&1 || true
  cargo build --release --bins --target x86_64-apple-darwin
  echo "==> 构建 Windows x64（mingw-w64 交叉编译）"
  rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
  CC_x86_64_pc_windows_gnu="${CC_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-gcc}" \
  AR_x86_64_pc_windows_gnu="${AR_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ar}" \
    cargo build --release --bins --target x86_64-pc-windows-gnu
fi

mac_plist() {
  local name="$1" exe="$2" bundle_id="$3"
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>${name}</string>
  <key>CFBundleDisplayName</key><string>${name}</string>
  <key>CFBundleIdentifier</key><string>${bundle_id}</string>
  <key>CFBundleExecutable</key><string>${exe}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VER}</string>
  <key>CFBundleVersion</key><string>${VER}</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>MIT License</string>
</dict>
</plist>
PLIST
}

make_app_bundle() {
  local dir="$1" name="$2" exe="$3" bundle_id="$4"
  mkdir -p "$dir/Contents/MacOS" "$dir/Contents/Resources"
  mac_plist "$name" "$exe" "$bundle_id" > "$dir/Contents/Info.plist"
  printf 'APPL????' > "$dir/Contents/PkgInfo"
  cp "$ROOT/assets/macos/AppIcon.icns" "$dir/Contents/Resources/AppIcon.icns"
}

stage_mac() {
  local target="$1" out="$2" zip="$3"
  local bin_dir
  if [[ "$target" == "host" ]]; then
    bin_dir="$ROOT/target/release"
  else
    bin_dir="$ROOT/target/$target/release"
  fi
  echo "==> 打包 $out"
  rm -rf "$out"
  mkdir -p "$out"
  cp "$ROOT/scripts/install-macos.sh" "$ROOT/scripts/uninstall-macos.sh" "$ROOT/README.md" "$out/"
  cp -R "$ROOT/rules" "$out/rules"

  for b in "${CLUSTER_BINS[@]}"; do
    cp "$bin_dir/$b" "$out/$b"
  done

  make_app_bundle "$out/$MAC_APP" "Ransom Guard" "ransom-guard" "com.kamalyes.ransom-guard"
  cp "$bin_dir/ransom-guard" "$out/$MAC_APP/Contents/MacOS/ransom-guard"

  make_app_bundle "$out/$INSTALLER_APP" "Ransom Guard Installer" "ransom-guard-setup" "com.kamalyes.ransom-guard-installer"
  cp "$bin_dir/ransom-guard-setup" "$out/$INSTALLER_APP/Contents/MacOS/ransom-guard-setup"

  codesign --force --deep --sign - "$out/$MAC_APP" >/dev/null 2>&1 || echo "警告: 主应用签名失败"
  codesign --force --deep --sign - "$out/$INSTALLER_APP" >/dev/null 2>&1 || echo "警告: 安装器签名失败"

  rm -f "$zip"
  (cd "$(dirname "$out")" && ditto -c -k --sequesterRsrc --keepParent "$(basename "$out")" "$zip")
}

stage_windows() {
  local bin_dir="$ROOT/target/x86_64-pc-windows-gnu/release"
  local out="$ROOT/dist/RansomGuard-${VER}-Windows-x64"
  local zip="$out.zip"
  echo "==> 打包 $out"
  rm -rf "$out"
  mkdir -p "$out"
  cp "$bin_dir"/ransom-guard.exe "$bin_dir"/ransom-guard-setup.exe "$out/"
  for b in "${CLUSTER_BINS[@]}"; do
    cp "$bin_dir/$b.exe" "$out/"
  done
  cp "$ROOT/scripts/install-windows.ps1" "$ROOT/scripts/install-windows.cmd" \
     "$ROOT/scripts/uninstall-windows.ps1" "$ROOT/README.md" "$out/"
  cp -R "$ROOT/rules" "$out/rules"
  rm -f "$zip"
  (cd "$ROOT/dist" && ditto -c -k --sequesterRsrc --keepParent "$(basename "$out")" "$zip")
}

mkdir -p dist
stage_mac "host" "$ROOT/dist/RansomGuard-${VER}-macOS-arm64" "$ROOT/dist/RansomGuard-${VER}-macOS-arm64.zip"
stage_mac "x86_64-apple-darwin" "$ROOT/dist/RansomGuard-${VER}-macOS-x64" "$ROOT/dist/RansomGuard-${VER}-macOS-x64.zip"
stage_windows

echo "==> 完成"
ls -lh dist/*.zip

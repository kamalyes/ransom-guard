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
CLUSTER_BINS=(ransom-guard-master ransom-guard-control ransom-guard-demo-cluster)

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
  local bin_dir arch
  if [[ "$target" == "host" ]]; then
    bin_dir="$ROOT/target/release"
    arch="$(uname -m)"
  else
    bin_dir="$ROOT/target/$target/release"
    arch="x86_64"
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

  # 原生 ESF helper：随包分发（无 entitlement 时界面会提示需 Apple 特批签名）
  local esf_helper="$ROOT/esf/build/RansomGuardESF"
  local esf_archs
  esf_archs="$(lipo -archs "$esf_helper" 2>/dev/null || true)"
  if [[ -x "$esf_helper" && "$esf_archs" == *"$arch"* ]]; then
    cp "$esf_helper" "$out/$MAC_APP/Contents/MacOS/RansomGuardESF"
    cp "$esf_helper" "$out/RansomGuardESF"
  elif [[ -x "$esf_helper" ]]; then
    echo "警告: ESF helper 架构 ($esf_archs) 不含 $arch，跳过嵌入"
  else
    echo "警告: 未找到 ESF helper，先运行 scripts/build-esf-macos.sh"
  fi

  make_app_bundle "$out/$INSTALLER_APP" "Ransom Guard Installer" "ransom-guard-setup" "com.kamalyes.ransom-guard-installer"
  cp "$bin_dir/ransom-guard-setup" "$out/$INSTALLER_APP/Contents/MacOS/ransom-guard-setup"

  local mac_identity="${RANSOM_GUARD_MAC_IDENTITY:--}"
  if [[ -f "$out/$MAC_APP/Contents/MacOS/RansomGuardESF" ]]; then
    # helper 已由 build-esf-macos.sh 单独签名；不能再被 --deep 重签，否则会丢失 entitlement
    codesign --force --sign "$mac_identity" "$out/$MAC_APP" >/dev/null 2>&1 \
      || echo "警告: 主应用签名失败"
  else
    codesign --force --deep --sign "$mac_identity" "$out/$MAC_APP" >/dev/null 2>&1 \
      || echo "警告: 主应用签名失败"
  fi
  codesign --force --deep --sign "$mac_identity" "$out/$INSTALLER_APP" >/dev/null 2>&1 || echo "警告: 安装器签名失败"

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
  sign_windows_exes "$out"
  cp "$ROOT/scripts/install-windows.ps1" "$ROOT/scripts/install-windows.cmd" \
     "$ROOT/scripts/uninstall-windows.ps1" "$ROOT/scripts/trust-windows-codesign.cmd" \
     "$ROOT/scripts/install-minifilter.ps1" "$ROOT/scripts/uninstall-minifilter.ps1" \
     "$ROOT/README.md" "$out/"
  cp -R "$ROOT/rules" "$out/rules"
  # 随包附带 minifilter 驱动源码与构建脚本，便于在 Windows 上用 WDK 构建并签名后启用内核拦截
  cp -R "$ROOT/drivers" "$out/drivers"
  rm -f "$zip"
  (cd "$ROOT/dist" && ditto -c -k --sequesterRsrc --keepParent "$(basename "$out")" "$zip")
}

# Windows Authenticode 自签证书签名：证书与私钥默认放在 pki/（.gitignore 已忽略），
# 可用 RANSOM_GUARD_WINDOWS_CERT / RANSOM_GUARD_WINDOWS_KEY 指定其它路径
sign_windows_exes() {
  local out="$1"
  local cert="${RANSOM_GUARD_WINDOWS_CERT:-$ROOT/pki/windows-codesign.crt}"
  local key="${RANSOM_GUARD_WINDOWS_KEY:-$ROOT/pki/windows-codesign.key}"
  if ! command -v osslsigncode >/dev/null 2>&1; then
    echo "警告: 未安装 osslsigncode，跳过 Windows 代码签名（brew install osslsigncode）"
    return 0
  fi
  if [[ ! -f "$cert" || ! -f "$key" ]]; then
    echo "警告: 未找到自签代码签名证书 $cert，跳过 Windows 代码签名"
    return 0
  fi
  local exe
  local ts_url="${RANSOM_GUARD_WINDOWS_TS:-http://timestamp.digicert.com}"
  for exe in "$out"/*.exe; do
    # 优先带 RFC3161 时间戳（证书过期后签名仍有效）；时间戳服务不可达时回退为无时间戳签名
    osslsigncode sign -certs "$cert" -key "$key" \
      -n "Ransom Guard" -i "https://github.com/kamalyes/ransom-guard" \
      -ts "$ts_url" -h sha256 -in "$exe" -out "$exe.signed" >/dev/null 2>&1 || \
    osslsigncode sign -certs "$cert" -key "$key" \
      -n "Ransom Guard" -i "https://github.com/kamalyes/ransom-guard" \
      -h sha256 -in "$exe" -out "$exe.signed" >/dev/null 2>&1 || {
        echo "警告: 签名失败 $(basename "$exe")"
        rm -f "$exe.signed"
        continue
      }
    mv "$exe.signed" "$exe"
  done
  # 附上公钥证书与一键信任脚本，方便用户把自签根证书加入「受信任的根证书颁发机构」
  cp "$cert" "$out/ransom-guard-codesign.crt"
  local fp
  fp="$(openssl x509 -in "$cert" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//')"
  echo "==> Windows 可执行文件已用自签证书签名（SHA256 指纹 ${fp:-未知}）"
}

mkdir -p dist
echo "==> 构建 macOS ESF helper"
bash "$ROOT/scripts/build-esf-macos.sh" || echo "警告: ESF helper 构建失败，发布包将不含内核拦截 helper"
stage_mac "host" "$ROOT/dist/RansomGuard-${VER}-macOS-arm64" "$ROOT/dist/RansomGuard-${VER}-macOS-arm64.zip"
stage_mac "x86_64-apple-darwin" "$ROOT/dist/RansomGuard-${VER}-macOS-x64" "$ROOT/dist/RansomGuard-${VER}-macOS-x64.zip"
stage_windows

# 自检：用刚编出来的程序扫描全部发布包（含压缩包内文件），有任何检出即视为误报回归，打包失败。
# 用临时数据目录，不写入本机的查杀记录与隔离区
echo "==> 自检：扫描发布包"
self_cfg="$(mktemp -d)"
set +e
RANSOM_GUARD_CONFIG_DIR="$self_cfg" "$ROOT/target/release/ransom-guard" --scan "$ROOT/dist" --no-cache > "$self_cfg/scan.log" 2>&1
self_rc=$?
set -e
grep '^\[' "$self_cfg/scan.log" || true
tail -1 "$self_cfg/scan.log"
rm -rf "$self_cfg"
if [[ $self_rc -eq 2 ]]; then
  echo "错误: 发布包被自身查杀引擎检出（见上），请修正特征后重新打包" >&2
  exit 1
fi

echo "==> 完成"
ls -lh dist/*.zip

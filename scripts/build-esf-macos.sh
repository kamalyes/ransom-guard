#!/usr/bin/env bash
# 构建 macOS 原生 ESF 客户端 helper
# 用法：bash scripts/build-esf-macos.sh [输出路径]
# 默认输出：esf/build/RansomGuardESF
#
# 说明：
# - 需要 Xcode Command Line Tools（swiftc）
# - 生成 arm64 + x86_64 通用二进制，并用 ad-hoc 签名附上 ES entitlement
# - ad-hoc 签名不会获得内核认可，正式分发需 Apple 特批的开发者证书重新签名
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/esf/build/RansomGuardESF}"
SRC="$ROOT/esf/RansomGuardESF.swift"
ENT="$ROOT/esf/RansomGuardESF.entitlements"
BUILD_DIR="$(dirname "$OUT")"

if ! command -v swiftc >/dev/null 2>&1; then
  echo "错误: 未找到 swiftc，请先安装 Xcode Command Line Tools（xcode-select --install）" >&2
  exit 1
fi
if [[ ! -f "$SRC" || ! -f "$ENT" ]]; then
  echo "错误: 缺少 $SRC 或 $ENT" >&2
  exit 1
fi

mkdir -p "$BUILD_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

ARCHS=()
echo "==> 编译 arm64"
if swiftc -O -whole-module-optimization -target arm64-apple-macos11.0 \
  -lEndpointSecurity -o "$TMP/RansomGuardESF-arm64" "$SRC"; then
  ARCHS+=("$TMP/RansomGuardESF-arm64")
fi
echo "==> 编译 x86_64"
if swiftc -O -whole-module-optimization -target x86_64-apple-macos11.0 \
  -lEndpointSecurity -o "$TMP/RansomGuardESF-x86_64" "$SRC"; then
  ARCHS+=("$TMP/RansomGuardESF-x86_64")
fi

if [[ ${#ARCHS[@]} -eq 0 ]]; then
  echo "错误: arm64 与 x86_64 均编译失败" >&2
  exit 1
fi
if [[ ${#ARCHS[@]} -eq 1 ]]; then
  echo "警告: 仅编译出单架构 helper（另一架构缺少 Swift 运行时，可安装完整 Xcode 后重试）"
  cp "${ARCHS[0]}" "$OUT"
else
  lipo -create "${ARCHS[@]}" -output "$OUT"
fi
chmod +x "$OUT"

echo "==> 签名 helper"
IDENTITY="${RANSOM_GUARD_ESF_IDENTITY:--}"
if [[ "$IDENTITY" == "-" && "${RANSOM_GUARD_ESF_ADHOC_ENTITLEMENT:-0}" != "1" ]]; then
  # ad-hoc 签名 + 受限 entitlement 会被 AMFI 直接 SIGKILL，本地自测先不带 entitlement，
  # 便于得到「缺少 EndpointSecurity entitlement」的可读错误；正式分发用 Apple 特批证书签名
  codesign --force --sign - "$OUT" >/dev/null
  echo "警告: 使用 ad-hoc 签名且未写入 entitlement（会被 AMFI 终止）"
  echo "      正式分发请设置 RANSOM_GUARD_ESF_IDENTITY 为 Apple 特批签名证书后重新执行"
else
  codesign --force --sign "$IDENTITY" --entitlements "$ENT" --options runtime \
    ${RANSOM_GUARD_ESF_TIMESTAMP:+--timestamp} "$OUT" >/dev/null
  echo "==> 已按 $IDENTITY 签名并写入 EndpointSecurity entitlement"
fi

echo "==> 已生成 $OUT"
codesign -d --entitlements :- "$OUT" 2>/dev/null | grep -q "endpoint-security.client" \
  && echo "==> entitlement 已写入" \
  || echo "==> 当前 helper 未带 entitlement，运行时会输出可读的缺失提示"

"""CI 专用：vendor/ 未入库，改用 crates.io 上同版本的原版依赖。

vendor/ 中的 rusqlite / libsqlite3-sys / vcpkg / fallible-streaming-iterator 与 crates.io 原版
逐字节一致；hashlink / fallible-iterator 仅有消除编译警告的改动（'_ 生命周期、usize::MAX），
行为相同。本脚本只修改 CI 工作区内的 Cargo.toml，不影响本地开发。
"""
import pathlib
import re

p = pathlib.Path("Cargo.toml")
text = p.read_text(encoding="utf-8")
text = text.replace(
    'rusqlite = { path = "vendor/rusqlite", default-features = false, features = ["bundled"] }',
    'rusqlite = { version = "=0.32.1", default-features = false, features = ["bundled"] }',
)
text = re.sub(r"\[patch\.crates-io\]\n(?:[^\n\[]+\n)+", "", text)
if "vendor/" in text:
    raise SystemExit("Cargo.toml 中仍有 vendor/ 引用，请同步更新 unvendor.py")
p.write_text(text, encoding="utf-8")
print("Cargo.toml 已切换为 crates.io 依赖")

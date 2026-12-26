//! Authenticode 签名校验 / Authenticode signature check
//!
//! Windows 通过 `Get-AuthenticodeSignature` 判断文件签名是否有效；其它平台无此概念，返回 `None`。
#![allow(unused_imports)]

use std::path::Path;

#[cfg(windows)]
pub fn verify_signature(path: &Path) -> Option<bool> {
    let escaped = path.display().to_string().replace('\'', "''");
    let script = format!(
        "try {{ (Get-AuthenticodeSignature -LiteralPath '{escaped}').Status }} catch {{ 'UnknownError' }}"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    if text.contains("Valid") {
        Some(true)
    } else {
        Some(false)
    }
}

#[cfg(not(windows))]
pub fn verify_signature(_path: &Path) -> Option<bool> {
    None
}

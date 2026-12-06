//! macOS EndpointSecurity 状态检测 / EndpointSecurity availability
//!
//! 原生 ESF 客户端需要 Apple 特批的 `com.apple.developer.endpoint-security.client`
//! entitlement 与受信任签名；未具备时通过 `--esf-feed` 接入外部已授权 ESF 事件流。

/// 检测当前可执行文件是否具备 ESF entitlement，返回可读状态
pub fn status() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "无法获取自身路径，无法检测 ESF entitlement".into();
    };
    let out = std::process::Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(&exe)
        .output();
    match out {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if text.contains("com.apple.developer.endpoint-security.client") {
                "已具备 EndpointSecurity entitlement，可使用原生 ESF 事件能力".into()
            } else {
                "未检测到 com.apple.developer.endpoint-security.client entitlement；原生 ESF 需 Apple 特批签名，当前可通过 --esf-feed 接入外部 ESF 事件流".into()
            }
        }
        Err(e) => format!("检测 ESF entitlement 失败: {e}"),
    }
}

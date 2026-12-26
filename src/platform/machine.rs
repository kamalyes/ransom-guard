//! 本机硬件标识 / Machine identifier
//!
//! macOS 读 `IOPlatformUUID`，Windows 读注册表 `MachineGuid`；取不到时返回空串，由授权模块回退到其它因子。
#![allow(unused_imports)]

use std::process::Command;

#[cfg(target_os = "macos")]
pub fn machine_id() -> String {
    let out = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(v) = line.split('"').nth(3) {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

#[cfg(target_os = "windows")]
pub fn machine_id() -> String {
    let out = Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if line.contains("MachineGuid") {
                if let Some(v) = line.split_whitespace().last() {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn machine_id() -> String {
    String::new()
}

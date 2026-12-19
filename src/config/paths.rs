//! 配置与数据路径 / Config and data paths

use std::path::PathBuf;

use crate::constants::paths::{AUDIT_FILE_NAME, CONFIG_FILE_NAME, LOCK_FILE_NAME};

/// 程序数据目录：Windows 为 ProgramData，macOS 为用户 Application Support
pub fn config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\RansomGuard")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            PathBuf::from(home).join("Library/Application Support/RansomGuard")
        } else {
            PathBuf::from("ransom-guard-data")
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        PathBuf::from("ransom-guard-data")
    }
}

/// 配置文件路径
pub fn config_path() -> PathBuf {
    config_dir().join(CONFIG_FILE_NAME)
}

/// 审计日志路径
pub fn audit_path() -> PathBuf {
    config_dir().join(AUDIT_FILE_NAME)
}

/// 本地病毒库路径
pub fn virusdb_path() -> PathBuf {
    config_dir().join("virusdb.json")
}

/// 单实例锁路径
pub fn lock_path() -> PathBuf {
    config_dir().join(LOCK_FILE_NAME)
}

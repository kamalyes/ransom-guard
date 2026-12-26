//! 配置与数据路径 / Config and data paths

use std::path::PathBuf;

use crate::domain::constants::paths::{AUDIT_FILE_NAME, CONFIG_FILE_NAME, LOCK_FILE_NAME};

/// 程序数据目录：Windows 为 ProgramData，macOS 为用户 Application Support
pub fn config_dir() -> PathBuf {
    // 测试 / 评测 / 便携部署：整个数据目录（审计日志、取证、隔离区、配置）重定向
    if let Some(dir) = std::env::var_os("RANSOM_GUARD_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    // 单元测试一律用本进程的临时目录：测试会关掉演示模式验证真实处置，
    // 不能因此写到本机正在使用的审计日志、隔离区、样本目录
    #[cfg(test)]
    {
        // 进程结束后不会自动删，由 sweep_stale 在一小时后回收
        crate::util::testdir::sweep_stale();
        std::env::temp_dir().join(format!("{}unit-{}", crate::util::testdir::PREFIX, std::process::id()))
    }
    #[cfg(not(test))]
    platform_dir()
}

/// 正式运行时的数据目录
#[cfg(not(test))]
fn platform_dir() -> PathBuf {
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
/// 界面已在运行时，新启动的界面进程留下这个文件请它把主窗口叫出来，自己退出
pub fn ui_show_request_path() -> PathBuf {
    config_dir().join("ui-show.request")
}

pub fn lock_path() -> PathBuf {
    config_dir().join(LOCK_FILE_NAME)
}

//! 路径与默认监控目录常量 / Paths and default watch directory helpers

/// 配置文件文件名
pub const CONFIG_FILE_NAME: &str = "config.json";
/// 审计日志文件名
pub const AUDIT_FILE_NAME: &str = "audit.log";
/// 单实例锁文件名
pub const LOCK_FILE_NAME: &str = "ransom-guard.lock";
/// 外置规则目录名
pub const RULES_DIR_NAME: &str = "rules";

/// 平台默认监控目录：Windows 监控系统盘，macOS 监控用户文档/桌面/下载
pub fn default_watch_dirs() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        vec![r"C:\".into(), r"D:\".into()]
    }
    #[cfg(target_os = "macos")]
    {
        use std::path::PathBuf;

        let mut dirs = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            for name in ["Documents", "Desktop", "Downloads"] {
                dirs.push(PathBuf::from(&home).join(name).to_string_lossy().to_string());
            }
        }
        dirs
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

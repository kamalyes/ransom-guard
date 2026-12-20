//! 路径与默认监控目录常量 / Paths and default watch directory helpers

/// 配置文件文件名
pub const CONFIG_FILE_NAME: &str = "config.json";
/// 审计日志文件名
pub const AUDIT_FILE_NAME: &str = "audit.log";
/// 单实例锁文件名
pub const LOCK_FILE_NAME: &str = "ransom-guard.lock";
/// 外置规则目录名
pub const RULES_DIR_NAME: &str = "rules";

/// 平台默认监控目录：Windows 监控所有本地固定磁盘（系统目录与缓存由过滤器忽略），macOS 监控用户目录
pub fn default_watch_dirs() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

        const DRIVE_FIXED: u32 = 3;
        let mut dirs = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            if unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED {
                dirs.push(root);
            }
        }
        if dirs.is_empty() {
            dirs.push(r"C:\".into());
        }
        dirs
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

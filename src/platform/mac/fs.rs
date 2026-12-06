//! macOS 持久化目录 / macOS persistence watch directories

use std::path::Path;

/// 文件级持久化目录：监听 LaunchAgents / LaunchDaemons 的新增与修改
pub fn persistence_watch_dirs() -> Vec<String> {
    let mut dirs = vec![
        "/Library/LaunchAgents".to_string(),
        "/Library/LaunchDaemons".to_string(),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(
            Path::new(&home)
                .join("Library/LaunchAgents")
                .to_string_lossy()
                .to_string(),
        );
    }
    dirs
}

//! Windows 持久化监听 / Windows persistence watch

/// Windows 持久化主要通过注册表 / 服务，文件级持久化目录留空（由 7045 与服务检测覆盖）
pub fn persistence_watch_dirs() -> Vec<String> {
    Vec::new()
}

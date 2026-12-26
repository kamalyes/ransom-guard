//! 单实例锁 / Single-instance lock

#[allow(unused_imports)]
use super::prelude::*;

/// 单实例锁：防止多实例重复监控与重复处置，退出时自动清理
pub(crate) struct InstanceLock {
    path: PathBuf,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// 获取单实例锁；若已有存活实例返回 None；陈旧锁（进程已不存在）自动清理
pub(crate) fn acquire_instance_lock(path: PathBuf) -> Result<Option<InstanceLock>, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败: {e}"))?;
    }
    for _ in 0..2 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = write!(f, "{}", std::process::id());
                return Ok(Some(InstanceLock { path }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let alive = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .map(platform::process_alive)
                    .unwrap_or(false);
                if alive {
                    return Ok(None);
                }
                let _ = std::fs::remove_file(&path);
            }
            Err(e) => return Err(format!("创建单实例锁失败: {e}")),
        }
    }
    Ok(None)
}

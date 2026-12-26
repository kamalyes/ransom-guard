//! 测试临时目录 / Self-cleaning temporary directories for tests
//!
//! 统一放在系统临时目录的 `rg-test-` 前缀下，用完（含测试失败展开时）自动删除；
//! 测试进程第一次用到时顺手清掉一小时前残留的 `rg-test-*`（被强制中断的测试留下的）。
//! 只清这个前缀，不碰正式运行时的临时文件。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;
use std::time::{Duration, SystemTime};

pub const PREFIX: &str = "rg-test-";
const STALE_AFTER: Duration = Duration::from_secs(3600);

/// 测试结束即删除的目录
pub struct TestDir(PathBuf);

impl TestDir {
    /// 新建空目录：`rg-test-{tag}-{进程号}-{序号}`，同一进程里同名也互不干扰
    pub fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        sweep_stale();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{PREFIX}{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建测试临时目录");
        TestDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for TestDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 清理一小时前残留的测试目录（每个测试进程只做一次）
pub fn sweep_stale() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
        let now = SystemTime::now();
        for e in entries.flatten() {
            if !e.file_name().to_string_lossy().starts_with(PREFIX) {
                continue;
            }
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).is_some_and(|age| age > STALE_AFTER);
            if old {
                let path = e.path();
                let _ = if path.is_dir() { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removed_on_drop_and_unique() {
        let a = TestDir::new("probe");
        let b = TestDir::new("probe");
        assert_ne!(a.path(), b.path());
        std::fs::write(a.join("x"), b"1").unwrap();
        let kept = a.to_path_buf();
        drop(a);
        assert!(!kept.exists());
        assert!(b.exists());
    }
}

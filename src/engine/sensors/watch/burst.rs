//! 文件事件突发滑动窗口 / Sliding window for file event bursts

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::domain::constants::limits::BURST_WINDOW_SECS;

/// 统计窗口内文件事件次数（默认 10 秒）
#[derive(Default)]
pub struct BurstWindow {
    window: VecDeque<Instant>,
}

impl BurstWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一次事件并返回清理后的窗口计数
    pub fn record(&mut self, now: Instant) -> usize {
        self.window.push_back(now);
        self.prune(now)
    }

    /// 清理超过窗口期的旧事件并返回当前计数
    pub fn prune(&mut self, now: Instant) -> usize {
        while let Some(t) = self.window.front() {
            if now.duration_since(*t) > Duration::from_secs(BURST_WINDOW_SECS) {
                self.window.pop_front();
            } else {
                break;
            }
        }
        self.window.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_window_counts_and_expires() {
        let start = Instant::now();
        let mut w = BurstWindow::new();
        assert_eq!(w.record(start), 1);
        assert_eq!(w.record(start + Duration::from_secs(2)), 2);
        // 11 秒后记录：第一条（10 秒前）过期，只剩第二条与当前
        let rate = w.record(start + Duration::from_secs(11));
        assert_eq!(rate, 2);
        assert_eq!(w.prune(start + Duration::from_secs(30)), 0);
        assert!(w.window.is_empty());
    }
}

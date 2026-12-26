//! CrowdSec 风格行为场景引擎 / Leaky-bucket scenario engine
//!
//! 借鉴 CrowdSec 的 `type: leaky` 场景模型：
//! - `capacity`：桶容量，累计事件达到容量即溢出告警
//! - `leak_speed`：泄漏速度，每经过该时长自动减少 1 个事件
//! - `distinct`：同一窗口内同一文件只计一次，避免单文件反复写入误报
//! - `blackhole`：溢出后进入冷却期，冷却期内不再重复告警
//! - `group`：按目录或全局分组，不同目录互不影响

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::domain::Severity;

/// 行为场景定义
#[derive(Clone, Copy, Debug)]
pub struct Scenario {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub capacity: usize,
    pub leak_speed: Duration,
    pub blackhole: Duration,
    pub attack: &'static [&'static str],
}

/// 场景溢出结果
#[derive(Clone, Debug, PartialEq)]
pub struct Overflow {
    pub scenario_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub attack: Vec<String>,
    pub group: String,
    /// 溢出时桶内事件数
    pub count: usize,
    /// 窗口内不同文件数
    pub distinct: usize,
    /// 冷却时长（秒），用于告警去重桶
    pub blackhole_secs: u64,
}

#[derive(Default)]
struct Bucket {
    tokens: f64,
    last: Option<Instant>,
    distinct: HashMap<String, Instant>,
    last_overflow: Option<Instant>,
    recent: VecDeque<Instant>,
}

/// 场景引擎：按 `(scenario_id, group)` 维护独立漏桶
#[derive(Default)]
pub struct ScenarioEngine {
    buckets: HashMap<(String, String), Bucket>,
}

impl ScenarioEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一次事件；若场景溢出返回 `Some(Overflow)`
    pub fn record(
        &mut self,
        scenario: &Scenario,
        group: &str,
        distinct: &str,
        now: Instant,
    ) -> Option<Overflow> {
        if scenario.capacity == 0 {
            return None;
        }
        let bucket = self
            .buckets
            .entry((scenario.id.to_string(), group.to_string()))
            .or_default();

        // 黑名单冷却期内不再处理该分组的同类事件
        if let Some(last) = bucket.last_overflow {
            if now.saturating_duration_since(last) < scenario.blackhole {
                return None;
            }
        }

        let leak_secs = scenario.leak_speed.as_secs_f64();
        if let Some(last) = bucket.last {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            if leak_secs > 0.0 {
                bucket.tokens = (bucket.tokens - elapsed / leak_secs).max(0.0);
            }
        }
        bucket.last = Some(now);
        bucket.recent.push_back(now);
        while let Some(front) = bucket.recent.front() {
            if now.saturating_duration_since(*front) > scenario.leak_speed {
                bucket.recent.pop_front();
            } else {
                break;
            }
        }

        // 同一窗口内相同 distinct 键只计一次
        bucket
            .distinct
            .retain(|_, t| now.saturating_duration_since(*t) <= scenario.leak_speed);
        if !bucket.distinct.contains_key(distinct) {
            bucket.distinct.insert(distinct.to_string(), now);
            bucket.tokens += 1.0;
        }

        let count = bucket.tokens.ceil() as usize;
        let distinct_count = bucket.distinct.len();
        if bucket.tokens >= scenario.capacity as f64 {
            bucket.tokens = 0.0;
            bucket.distinct.clear();
            bucket.recent.clear();
            bucket.last_overflow = Some(now);
            return Some(Overflow {
                scenario_id: scenario.id,
                title: scenario.title,
                severity: scenario.severity,
                attack: scenario.attack.iter().map(|s| s.to_string()).collect(),
                group: group.to_string(),
                count,
                distinct: distinct_count,
                blackhole_secs: scenario.blackhole.as_secs().max(1),
            });
        }
        None
    }

    /// 清理长时间无活动的桶，避免长期运行内存增长
    pub fn prune(&mut self, now: Instant, idle: Duration) {
        self.buckets.retain(|_, b| {
            let last = b.last_overflow.or(b.last);
            last.map(|t| now.saturating_duration_since(t) <= idle)
                .unwrap_or(false)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario(capacity: usize) -> Scenario {
        Scenario {
            id: "test-burst",
            title: "测试突发",
            severity: Severity::Critical,
            capacity,
            leak_speed: Duration::from_secs(10),
            blackhole: Duration::from_secs(60),
            attack: &["T1486"],
        }
    }

    #[test]
    fn overflows_when_capacity_reached_and_respects_blackhole() {
        let sc = scenario(3);
        let mut engine = ScenarioEngine::new();
        let t0 = Instant::now();
        assert!(engine.record(&sc, "dir-a", "f1", t0).is_none());
        assert!(engine.record(&sc, "dir-a", "f2", t0).is_none());
        let hit = engine.record(&sc, "dir-a", "f3", t0).expect("第三次应溢出");
        assert_eq!(hit.count, 3);
        assert_eq!(hit.distinct, 3);
        assert_eq!(hit.attack, vec!["T1486"]);
        // 冷却期内不再告警
        assert!(engine
            .record(&sc, "dir-a", "f4", t0 + Duration::from_secs(30))
            .is_none());
        // 冷却期结束后重新累积
        let later = t0 + Duration::from_secs(61);
        assert!(engine.record(&sc, "dir-a", "f5", later).is_none());
        assert!(engine.record(&sc, "dir-a", "f6", later).is_none());
        assert!(engine.record(&sc, "dir-a", "f7", later).is_some());
    }

    #[test]
    fn leaky_bucket_leaks_tokens_over_time() {
        let sc = scenario(3);
        let mut engine = ScenarioEngine::new();
        let t0 = Instant::now();
        assert!(engine.record(&sc, "g", "f1", t0).is_none());
        assert!(engine.record(&sc, "g", "f2", t0).is_none());
        // 30 秒泄漏 3 个 token，桶清空，再记 2 个不应溢出
        let later = t0 + Duration::from_secs(30);
        assert!(engine.record(&sc, "g", "f3", later).is_none());
        assert!(engine.record(&sc, "g", "f4", later).is_none());
        assert!(engine.record(&sc, "g", "f5", later).is_some());
    }

    #[test]
    fn same_file_is_counted_once_within_window() {
        let sc = scenario(3);
        let mut engine = ScenarioEngine::new();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(engine.record(&sc, "g", "same-file", t0).is_none());
        }
    }

    #[test]
    fn groups_are_isolated() {
        let sc = scenario(3);
        let mut engine = ScenarioEngine::new();
        let t0 = Instant::now();
        assert!(engine.record(&sc, "dir-a", "f1", t0).is_none());
        assert!(engine.record(&sc, "dir-a", "f2", t0).is_none());
        // 另一目录重新计数，不应受 dir-a 影响
        assert!(engine.record(&sc, "dir-b", "f3", t0).is_none());
        assert!(engine.record(&sc, "dir-b", "f4", t0).is_none());
        assert!(engine.record(&sc, "dir-a", "f5", t0).is_some());
    }

    #[test]
    fn prune_removes_idle_buckets() {
        let sc = scenario(2);
        let mut engine = ScenarioEngine::new();
        let t0 = Instant::now();
        assert!(engine.record(&sc, "g", "f1", t0).is_none());
        engine.prune(t0 + Duration::from_secs(3600), Duration::from_secs(600));
        assert!(engine.buckets.is_empty());
    }
}

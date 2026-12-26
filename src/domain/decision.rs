//! 封禁决策实体 / Blocking decision entity
//!
//! 借鉴 CrowdSec Decision + Bouncer 模型：每条决策带创建时间与到期时间（TTL），
//! 到期后由 Bouncer 自动解除封禁，支持手动撤销与持久化恢复

use serde::{Deserialize, Serialize};

/// 一条带 TTL 的封禁决策
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub id: u64,
    /// 封禁目标（当前仅出站 IP）
    pub target: String,
    /// 触发原因（自动处置 / 手动封禁等）
    pub reason: String,
    /// 关联告警 ID（手动封禁为空）
    #[serde(default)]
    pub alert_id: Option<u64>,
    /// 创建时间（Unix 秒）
    pub created_at: i64,
    /// 到期时间（Unix 秒）
    pub expires_at: i64,
    /// 是否仍处于生效状态
    #[serde(default)]
    pub active: bool,
}

impl Decision {
    /// 当前剩余有效秒数（已到期返回 0）
    pub fn remaining_secs(&self, now: i64) -> i64 {
        (self.expires_at - now).max(0)
    }

    /// 是否已到期
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_ttl_helpers() {
        let d = Decision {
            id: 1,
            target: "1.2.3.4".into(),
            reason: "测试".into(),
            alert_id: Some(9),
            created_at: 100,
            expires_at: 160,
            active: true,
        };
        assert_eq!(d.remaining_secs(130), 30);
        assert_eq!(d.remaining_secs(200), 0);
        assert!(!d.is_expired(159));
        assert!(d.is_expired(160));
    }
}

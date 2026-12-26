//! 告警级别 / Alert severity

use crate::domain::constants::severities::{
    WEIGHT_CRITICAL, WEIGHT_HIGH, WEIGHT_INFO, WEIGHT_MEDIUM,
};

/// 告警级别（等级越高权重越大，用于综合风险分）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "严重",
            Severity::High => "高危",
            Severity::Medium => "中危",
            Severity::Info => "提示",
        }
    }

    /// 风险分权重：严重 45 / 高危 25 / 中危 10 / 提示 0
    pub fn weight(self) -> u32 {
        match self {
            Severity::Critical => WEIGHT_CRITICAL,
            Severity::High => WEIGHT_HIGH,
            Severity::Medium => WEIGHT_MEDIUM,
            Severity::Info => WEIGHT_INFO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_weights_match_labels() {
        assert_eq!(Severity::Critical.label(), "严重");
        assert_eq!(Severity::Critical.weight(), 45);
        assert_eq!(Severity::High.weight(), 25);
        assert_eq!(Severity::Medium.weight(), 10);
        assert_eq!(Severity::Info.weight(), 0);
    }
}

//! 告警级别风险权重 / Risk weights by severity

/// 严重
pub const WEIGHT_CRITICAL: u32 = 45;
/// 高危
pub const WEIGHT_HIGH: u32 = 25;
/// 中危
pub const WEIGHT_MEDIUM: u32 = 10;
/// 提示
pub const WEIGHT_INFO: u32 = 0;
/// 综合风险分上限
pub const RISK_MAX: u32 = 100;

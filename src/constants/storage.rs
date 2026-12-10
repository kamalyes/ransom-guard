//! 存储与轮转常量 / Storage and rotation constants

/// 审计日志单文件大小上限（超过后轮转为 audit.log.1）
pub const AUDIT_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// 告警导出文件名前缀
pub const ALERTS_EXPORT_PREFIX: &str = "alerts-";

/// 活动监视指标导出文件名前缀
pub const ACTIVITIES_EXPORT_PREFIX: &str = "activities-";

/// 蜜罐攻击溯源报告导出文件名前缀
pub const CANARY_TRACE_EXPORT_PREFIX: &str = "canary-trace-";

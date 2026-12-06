//! 时间格式化 / Time formatting helpers

/// 完整日期时间（审计日志使用）
pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 时分秒（界面与告警使用）
pub fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

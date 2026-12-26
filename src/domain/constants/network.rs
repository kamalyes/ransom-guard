//! 网络与黑名单常量 / Network and blacklist constants

/// 默认 C2 黑名单
pub const DEFAULT_BLACKLIST: &[&str] = &[
    "203.0.113.66",
    "203.0.113.77",
    "203.0.113.88",
    "203.0.113.99",
];

/// 防火墙阻断规则名前缀
pub const FIREWALL_RULE_PREFIX: &str = "RansomGuard-Block-";

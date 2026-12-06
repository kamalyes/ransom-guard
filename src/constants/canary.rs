//! 诱饵蜜罐常量 / Canary honeypot constants

/// 诱饵文件名前缀
pub const CANARY_PREFIX: &str = ".ransomguard_canary";

/// 隐藏诱饵子目录（覆盖会递归遍历目录的勒索软件）
pub const CANARY_SUBDIR: &str = ".ransomguard_canary_box";

/// 多个隐藏诱饵子目录：伪装成回收站 / 备份 / 私密保险箱，提高递归加密命中率
pub const CANARY_SUBDIRS: &[&str] = &[
    ".ransomguard_canary_box",
    ".ransomguard_canary_vault",
    ".ransomguard_canary_backup",
];

/// 监控目录根部的诱饵扩展名（覆盖办公文档、表格、PDF、压缩包、数据库备份等常见勒索目标）
pub const ROOT_CANARY_EXTS: &[&str] = &[
    "docx", "xlsx", "pdf", "txt", "csv", "sql", "bak", "jpg", "pptx", "png", "zip", "key",
];

/// 隐藏诱饵子目录内的诱饵扩展名（提高目录递归加密覆盖）
pub const NESTED_CANARY_EXTS: &[&str] = &[
    "zip", "pdf", "sql", "jpg", "docx", "xlsx", "bak", "key",
];

/// 诱饵文件头标识
pub const CANARY_CONTENT: &str = "RansomGuard honeypot file. Do not modify.\n";

/// 按扩展名生成大小更接近真实业务文件的诱饵目标大小
pub fn canary_target_size(ext: &str) -> usize {
    match ext.to_ascii_lowercase().as_str() {
        "pdf" => 4096,
        "jpg" | "zip" => 2048,
        "sql" | "bak" => 8192,
        "xlsx" | "docx" | "pptx" | "csv" => 1024,
        "png" => 768,
        "key" => 256,
        _ => 512,
    }
}

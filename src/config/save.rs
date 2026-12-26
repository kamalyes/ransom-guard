//! 配置保存与原子写入 / Config save and atomic write

use std::path::Path;

use crate::config::paths::config_path;
use crate::config::sanitize::sanitize_settings;
use crate::domain::Settings;

/// 原子写入：先写临时文件再重命名，避免断电/崩溃导致配置损坏
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, data).map_err(|e| format!("写入临时文件失败: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("替换目标文件失败: {e}")
    })
}

/// 保存配置：清洗后原子写入，失败返回错误供界面提示
pub fn save_settings(s: &Settings) -> Result<(), String> {
    let mut clean = s.clone();
    let _ = sanitize_settings(&mut clean);
    let text = serde_json::to_string_pretty(&clean).map_err(|e| format!("序列化配置失败: {e}"))?;
    write_atomic(&config_path(), text.as_bytes())
}

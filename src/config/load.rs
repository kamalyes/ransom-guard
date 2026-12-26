//! 配置加载 / Config loading

use crate::config::paths::config_path;
use crate::config::sanitize::sanitize_settings;
use crate::domain::Settings;

/// 加载并清洗配置，同时返回清洗过程中的告警提示
pub fn load_settings_with_warnings() -> (Settings, Vec<String>) {
    let path = config_path();
    let mut warnings = Vec::new();
    let mut settings = match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Settings>(&text) {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("配置文件解析失败，已回退默认策略: {e}"));
                Settings::default()
            }
        },
        Err(_) => Settings::default(),
    };
    warnings.extend(sanitize_settings(&mut settings));
    (settings, warnings)
}

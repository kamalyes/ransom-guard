//! 告警导出 / Alert export

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::{config_dir, write_atomic};
use crate::constants::storage::ALERTS_EXPORT_PREFIX;
use crate::model::Alert;

/// 导出告警为 JSON 文件（写入程序数据目录）
pub fn export_alerts(alerts: &[Alert]) -> Result<PathBuf, String> {
    let text = alerts_to_json(alerts)?;
    let path = config_dir().join(format!(
        "{}{}.json",
        ALERTS_EXPORT_PREFIX,
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    write_atomic(&path, text.as_bytes())?;
    Ok(path)
}

fn alerts_to_json(alerts: &[Alert]) -> Result<String, String> {
    let items: Vec<BTreeMap<&str, serde_json::Value>> = alerts
        .iter()
        .map(|a| {
            let mut m = BTreeMap::new();
            m.insert("id", serde_json::json!(a.id));
            m.insert("time", serde_json::json!(a.time));
            m.insert("severity", serde_json::json!(a.severity.label()));
            m.insert("category", serde_json::json!(a.category));
            m.insert("title", serde_json::json!(a.title));
            m.insert("detail", serde_json::json!(a.detail));
            m.insert("pid", serde_json::json!(a.pid));
            m.insert("ip", serde_json::json!(a.ip));
            m.insert("auto_action", serde_json::json!(a.auto_action));
            m.insert("acknowledged", serde_json::json!(a.acknowledged));
            m.insert("attack", serde_json::json!(a.attack));
            m
        })
        .collect();
    serde_json::to_string_pretty(&items).map_err(|e| format!("序列化告警失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    #[test]
    fn alerts_to_json_contains_fields() {
        let alerts = vec![Alert {
            id: 7,
            time: "12:00:00".into(),
            severity: Severity::Critical,
            category: "文件".into(),
            title: "诱饵被篡改".into(),
            detail: "蜜罐".into(),
            pid: None,
            ip: Some("1.2.3.4".into()),
            auto_action: String::new(),
            acknowledged: false,
            attack: vec!["T1486".into()],
        }];
        let text = alerts_to_json(&alerts).unwrap();
        assert!(text.contains("\"severity\": \"严重\""));
        assert!(text.contains("\"title\": \"诱饵被篡改\""));
        assert!(text.contains("\"ip\": \"1.2.3.4\""));
        assert!(text.contains("\"attack\""));
        assert!(text.contains("T1486"));
    }
}

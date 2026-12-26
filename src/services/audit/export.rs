//! 告警导出 / Alert export

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::{config_dir, write_atomic};
use crate::domain::constants::storage::{
    ACTIVITIES_EXPORT_PREFIX, ALERTS_EXPORT_PREFIX, CANARY_TRACE_EXPORT_PREFIX,
};
use crate::engine::sensors::watch::canary::build_canary_trace;
use crate::domain::{Alert, CanaryInfo, ProcActivity};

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

/// 导出进程活动指标为 JSON 文件（写入程序数据目录）
pub fn export_activities(activities: &[ProcActivity]) -> Result<PathBuf, String> {
    let text = activities_to_json(activities)?;
    let path = config_dir().join(format!(
        "{}{}.json",
        ACTIVITIES_EXPORT_PREFIX,
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    write_atomic(&path, text.as_bytes())?;
    Ok(path)
}

fn activities_to_json(activities: &[ProcActivity]) -> Result<String, String> {
    serde_json::to_string_pretty(activities).map_err(|e| format!("序列化活动指标失败: {e}"))
}

/// 序列化蜜罐攻击溯源报告（供界面导出与 CLI --canary-report 共用）
pub fn canary_trace_to_json(
    canaries: &[CanaryInfo],
    generated_at: &str,
) -> Result<String, String> {
    let report = build_canary_trace(canaries, generated_at);
    serde_json::to_string_pretty(&report).map_err(|e| format!("序列化蜜罐溯源报告失败: {e}"))
}

/// 导出蜜罐攻击溯源报告为 JSON 文件（写入程序数据目录）
pub fn export_canary_trace(canaries: &[CanaryInfo]) -> Result<PathBuf, String> {
    let now = chrono::Local::now();
    let text = canary_trace_to_json(canaries, &now.format("%Y-%m-%d %H:%M:%S").to_string())?;
    let path = config_dir().join(format!(
        "{}{}.json",
        CANARY_TRACE_EXPORT_PREFIX,
        now.format("%Y%m%d-%H%M%S")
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
    use crate::domain::Severity;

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

    #[test]
    fn canary_trace_json_contains_attackers_and_phases() {
        let canaries = vec![CanaryInfo {
            path: "/tmp/d/.ransomguard_canary_box/middleware/redis/node-01/dump.rdb".into(),
            dir: "/tmp/d".into(),
            name: "dump.rdb".into(),
            category: "Redis".into(),
            state: "访问触发".into(),
            hit_count: 1,
            last_process: "powershell.exe".into(),
            last_pid: Some(8888),
            last_action: "读取访问".into(),
            last_time: "2026-12-19 12:00:00".into(),
            ..Default::default()
        }];
        let text = canary_trace_to_json(&canaries, "2026-12-19 12:10:00").unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["hit_canaries"], 1);
        assert_eq!(v["attackers"][0]["process"], "powershell.exe");
        assert_eq!(v["hits"][0]["attack"], "T1552");
        assert_eq!(v["hits"][0]["category"], "Redis");
    }

    #[test]
    fn activities_to_json_roundtrip() {
        let acts = vec![ProcActivity {
            process_id: 9,
            name: "demo".into(),
            cpu_percent: Some(12.5),
            memory_bytes: Some(1024),
            ..Default::default()
        }];
        let text = activities_to_json(&acts).unwrap();
        let parsed: Vec<ProcActivity> = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, acts);
    }
}

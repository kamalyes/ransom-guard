//! 持久化规则 / Persistence rules
//!
//! 覆盖 7045 服务安装事件与服务/launchd 加载路径检测

use crate::engine::respond::policy::Action;
use crate::util::text::truncate;
use crate::domain::*;

use super::engine::push_alert;
use crate::engine::state::Shared;

pub(super) fn detect_events(s: &mut Shared, actions: &mut Vec<Action>, snap: &Snapshot) {
    let now = chrono::Local::now().naive_local();
    for e in &snap.evt {
        let msg = e.message.replace('\r', " ").replace('\n', " ");
        let low = msg.to_ascii_lowercase();
        let hit = low.contains("\\temp\\")
            || low.contains("\\appdata\\")
            || low.contains("syshealth")
            || low.contains("chrome-helper");
        if !hit {
            continue;
        }
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(&e.time, "%Y-%m-%dT%H:%M:%S") {
            if now.signed_duration_since(t).num_hours() > 48 {
                continue;
            }
        }
        let (sev, title) = if low.contains("syshealth")
            || low.contains("chrome-helper")
            || low.contains("\\windows\\temp\\")
        {
            (Severity::Critical, "可疑服务安装（7045 事件）")
        } else {
            // 正常安装器也会写入 AppData / Temp，非 Windows\Temp 先记录为 Medium 避免通知噪声
            (Severity::Medium, "服务安装事件（7045，已记录）")
        };
        let h = simple_hash(&e.message);
        push_alert(
            s,
            actions,
            sev,
            "持久化",
            title,
            &format!("{} | {}", e.time, truncate(&msg, 240)),
            None,
            None,
            format!("evt:{h}"),
        );
    }
}

pub(super) fn detect_services(s: &mut Shared, actions: &mut Vec<Action>, snap: &Snapshot) {
    for svc in &snap.svc {
        let name_l = svc.name.to_ascii_lowercase();
        // 部分资产采集/监控工具会临时注册内存驱动，按已知前缀排除误报
        if name_l.starts_with("assetmon_") {
            continue;
        }
        let path = svc.path_name.clone().unwrap_or_default().to_ascii_lowercase();
        let suspicious = path.contains("\\temp\\")
            || path.contains("\\appdata\\")
            || path.contains("syshealth")
            || path.contains("/tmp/")
            || path.contains("/private/tmp/")
            || path.contains("/library/caches/")
            || path.contains("/users/shared/");
        if suspicious {
            let sev = if path.contains("\\windows\\temp\\")
                || path.contains("syshealth")
                || path.contains("/private/tmp/")
                || path.contains("/users/shared/")
            {
                Severity::Critical
            } else {
                Severity::Medium
            };
            push_alert(
                s,
                actions,
                sev,
                "持久化",
                "服务从可疑目录加载",
                &format!(
                    "{} | {} | {}",
                    svc.name,
                    svc.display_name,
                    truncate(&path, 200)
                ),
                None,
                None,
                format!("svc:{}:{}", svc.name, path),
            );
        }
    }
}

fn simple_hash(s: &str) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

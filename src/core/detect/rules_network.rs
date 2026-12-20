//! 网络规则 / Network rules

use std::collections::HashMap;

use crate::core::respond::guard;
use crate::core::respond::policy::Action;
use crate::model::*;

use super::engine::{mark, push_alert_with_attack};

pub(super) fn detect_network(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    snap: &Snapshot,
    by_pid: &HashMap<u32, &ProcInfo>,
    settings: &Settings,
) {
    let blacklist: Vec<String> = settings
        .blacklist
        .iter()
        .filter_map(|x| guard::validate_ip(x).ok())
        .collect();
    for c in &snap.con {
        let rip = c.remote_address.clone();
        let rip_norm = guard::validate_ip(&rip).unwrap_or_else(|_| rip.clone());
        let pinfo = by_pid.get(&c.owning_process);
        let pname = pinfo
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "?".to_string());
        let intel_hit = if settings.intel_enabled {
            s.intel.is_bad_ip(&rip_norm)
        } else {
            None
        };
        if blacklist.iter().any(|b| b == &rip_norm) {
            push_alert_with_attack(
                s,
                actions,
                Severity::Critical,
                "网络",
                "连接黑名单 C2 IP",
                &format!(
                    "{}:{} -> {}:{} ({} PID {})",
                    c.local_address, c.local_port, rip, c.remote_port, pname, c.owning_process
                ),
                Some(c.owning_process),
                Some(rip.clone()),
                format!("c2:{}:{}", c.owning_process, rip),
                vec!["T1071".into()],
            );
            mark(s, c.owning_process, "外联 C2 黑名单");
        } else if let Some(reason) = intel_hit {
            // 情报源常把共享 CDN / 云服务 IP 标为恶意，浏览器与系统更新外联先跳过，避免大面积误报
            if crate::core::watch::benign::is_benign_network_process(&pname) {
                continue;
            }
            push_alert_with_attack(
                s,
                actions,
                Severity::Critical,
                "网络",
                "连接威胁情报恶意 IP",
                &format!(
                    "{}:{} -> {}:{} ({} PID {}) | {}",
                    c.local_address,
                    c.local_port,
                    rip,
                    c.remote_port,
                    pname,
                    c.owning_process,
                    reason
                ),
                Some(c.owning_process),
                Some(rip.clone()),
                format!("intel:ip:{}:{}", c.owning_process, rip),
                vec!["T1071".into()],
            );
            mark(s, c.owning_process, "外联威胁情报恶意 IP");
        } else if c.remote_port == 443 {
            let exe = pinfo
                .and_then(|p| p.executable_path.clone())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if exe.contains("\\temp\\")
                || exe.starts_with("/tmp/")
                || exe.starts_with("/private/tmp/")
                || exe.starts_with("/var/tmp/")
                || exe.contains("syshealth")
            {
                push_alert_with_attack(
                    s,
                    actions,
                    Severity::High,
                    "网络",
                    "可疑程序外联 443",
                    &format!(
                        "{}:{} -> {}:{} ({} PID {})",
                        c.local_address, c.local_port, rip, c.remote_port, pname, c.owning_process
                    ),
                    Some(c.owning_process),
                    None,
                    format!("c2h:{}:{}", c.owning_process, rip),
                    vec!["T1071.001".into()],
                );
                mark(s, c.owning_process, "可疑程序外联");
            }
        }
    }
}

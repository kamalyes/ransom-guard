//! 网络规则 / Network rules

use std::collections::HashMap;

use crate::engine::respond::guard;
use crate::engine::respond::policy::Action;
use crate::domain::*;

use super::engine::{dedup_bucket, mark, process_dedup_id, push_alert_with_attack};
use crate::engine::sensors::watch::benign;
use crate::engine::state::Shared;

pub(super) fn detect_network(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    snap: &Snapshot,
    by_pid: &HashMap<u32, &ProcInfo>,
    settings: &Settings,
) {
    let cpu_of: HashMap<u32, Option<f32>> = snap.act.iter().map(|a| (a.process_id, a.cpu_percent)).collect();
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
        let exe = pinfo
            .and_then(|p| p.executable_path.clone())
            .unwrap_or_default();
        let exe_l = exe.to_ascii_lowercase();
        let bucket = dedup_bucket();
        let proc_key = process_dedup_id(&pname, &exe_l);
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
                format!("c2:{}:{}:{}", proc_key, rip_norm, bucket),
                vec!["T1071".into()],
            );
            mark(s, c.owning_process, "外联 C2 黑名单");
        } else if let Some(reason) = intel_hit {
            // 情报源常把共享 CDN / 云服务 IP 标为恶意，浏览器、系统更新与平台进程外联先跳过
            if benign::is_benign_network_process(&pname)
                || benign::is_platform_process(&pname, &exe_l)
            {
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
                format!("intel:ip:{}:{}:{}", proc_key, rip_norm, bucket),
                vec!["T1071".into()],
            );
            mark(s, c.owning_process, "外联威胁情报恶意 IP");
        } else if super::miner::pool_connection(c.remote_port, cpu_of.get(&c.owning_process).copied().flatten())
            && !benign::is_benign_network_process(&pname)
        {
            push_alert_with_attack(
                s,
                actions,
                Severity::High,
                "挖矿",
                "疑似挖矿：持续高 CPU 且连接矿池常用端口",
                &format!(
                    "{}:{} -> {}:{} ({} PID {}) | CPU {:.0}%",
                    c.local_address,
                    c.local_port,
                    rip,
                    c.remote_port,
                    pname,
                    c.owning_process,
                    cpu_of.get(&c.owning_process).copied().flatten().unwrap_or(0.0)
                ),
                Some(c.owning_process),
                Some(rip.clone()),
                format!("minerpool:{}:{}:{}", proc_key, rip_norm, bucket),
                vec!["T1496".into()],
            );
            mark(s, c.owning_process, "疑似挖矿外联");
        } else if let Some(h) = super::net_anomaly::judge(&pname.to_ascii_lowercase(), &exe_l, &rip_norm, c.remote_port) {
            push_alert_with_attack(
                s,
                actions,
                h.severity,
                "网络",
                h.title,
                &format!(
                    "{}:{} -> {}:{} ({} PID {})",
                    c.local_address, c.local_port, rip, c.remote_port, pname, c.owning_process
                ),
                Some(c.owning_process),
                Some(rip.clone()),
                format!("netanom:{}:{}:{}:{}", h.title, proc_key, rip_norm, bucket),
                h.attack_tags(),
            );
            mark(s, c.owning_process, h.title);
        } else if c.remote_port == 443 {
            if exe_l.contains("\\temp\\")
                || exe_l.starts_with("/tmp/")
                || exe_l.starts_with("/private/tmp/")
                || exe_l.starts_with("/var/tmp/")
                || exe_l.contains("syshealth")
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
                    format!("c2h:{}:{}:{}", proc_key, rip, bucket),
                    vec!["T1071.001".into()],
                );
                mark(s, c.owning_process, "可疑程序外联");
            }
        }
    }
}

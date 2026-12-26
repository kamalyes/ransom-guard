//! 本地威胁狩猎 / Local threat hunting (osquery / Velociraptor-inspired)
//!
//! 在单次采集快照与当前告警中按关键字做大小写不敏感检索，覆盖进程、网络连接、
//! 服务/持久化项、系统事件、告警与自检 IOC 路径，输出命中字段便于研判与取证

use serde::Serialize;

use crate::domain::{Alert, Snapshot};

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct HuntProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: String,
    pub cmd: String,
    /// 命中字段（name / exe / cmd / pid）
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct HuntConnection {
    pub pid: u32,
    pub process: String,
    pub local: String,
    pub remote: String,
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct HuntService {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub path: String,
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct HuntEvent {
    pub time: String,
    pub message: String,
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct HuntAlert {
    pub id: u64,
    pub time: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub attack: Vec<String>,
    pub matched: Vec<String>,
}

/// 一次狩猎结果
#[derive(Clone, Debug, Serialize, Default)]
pub struct HuntReport {
    pub query: String,
    pub platform: String,
    pub total: usize,
    pub processes: Vec<HuntProcess>,
    pub connections: Vec<HuntConnection>,
    pub services: Vec<HuntService>,
    pub events: Vec<HuntEvent>,
    pub alerts: Vec<HuntAlert>,
    pub iocs: Vec<String>,
}

fn match_fields<'a>(q: &str, fields: &[(&'a str, String)]) -> Vec<String> {
    let mut matched = Vec::new();
    for (name, value) in fields {
        if !value.is_empty() && value.to_ascii_lowercase().contains(q) {
            matched.push((*name).to_string());
        }
    }
    matched
}

/// 在快照与告警中检索关键字；空查询返回空结果
pub fn hunt(snap: &Snapshot, alerts: &[Alert], query: &str) -> HuntReport {
    let raw = query.trim();
    let q = raw.to_ascii_lowercase();
    let mut report = HuntReport {
        query: raw.to_string(),
        platform: crate::platform::platform_name().to_string(),
        ..Default::default()
    };
    if q.is_empty() {
        return report;
    }

    for p in &snap.procs {
        let exe = p.executable_path.clone().unwrap_or_default();
        let cmd = p.command_line.clone().unwrap_or_default();
        let matched = match_fields(
            &q,
            &[
                ("pid", p.process_id.to_string()),
                ("name", p.name.clone()),
                ("exe", exe.clone()),
                ("cmd", cmd.clone()),
            ],
        );
        if !matched.is_empty() {
            report.processes.push(HuntProcess {
                pid: p.process_id,
                ppid: p.parent_process_id,
                name: p.name.clone(),
                exe,
                cmd,
                matched,
            });
        }
    }

    for c in &snap.con {
        let process = snap
            .procs
            .iter()
            .find(|p| p.process_id == c.owning_process)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "-".into());
        let local = format!("{}:{}", c.local_address, c.local_port);
        let remote = format!("{}:{}", c.remote_address, c.remote_port);
        let matched = match_fields(
            &q,
            &[
                ("pid", c.owning_process.to_string()),
                ("process", process.clone()),
                ("local", local.clone()),
                ("remote", remote.clone()),
            ],
        );
        if !matched.is_empty() {
            report.connections.push(HuntConnection {
                pid: c.owning_process,
                process,
                local,
                remote,
                matched,
            });
        }
    }

    for svc in &snap.svc {
        let path = svc.path_name.clone().unwrap_or_default();
        let matched = match_fields(
            &q,
            &[
                ("name", svc.name.clone()),
                ("display_name", svc.display_name.clone()),
                ("state", svc.state.clone()),
                ("path", path.clone()),
            ],
        );
        if !matched.is_empty() {
            report.services.push(HuntService {
                name: svc.name.clone(),
                display_name: svc.display_name.clone(),
                state: svc.state.clone(),
                path,
                matched,
            });
        }
    }

    for ev in &snap.evt {
        let matched = match_fields(
            &q,
            &[
                ("time", ev.time.clone()),
                ("message", ev.message.clone()),
            ],
        );
        if !matched.is_empty() {
            report.events.push(HuntEvent {
                time: ev.time.clone(),
                message: ev.message.clone(),
                matched,
            });
        }
    }

    for a in alerts {
        let attack = a.attack.join(",");
        let ip = a.ip.clone().unwrap_or_default();
        let pid = a.pid.map(|p| p.to_string()).unwrap_or_default();
        let matched = match_fields(
            &q,
            &[
                ("title", a.title.clone()),
                ("detail", a.detail.clone()),
                ("category", a.category.clone()),
                ("attack", attack),
                ("ip", ip),
                ("pid", pid),
                ("auto_action", a.auto_action.clone()),
            ],
        );
        if !matched.is_empty() {
            report.alerts.push(HuntAlert {
                id: a.id,
                time: a.time.clone(),
                severity: a.severity.label().to_string(),
                category: a.category.clone(),
                title: a.title.clone(),
                detail: a.detail.clone(),
                attack: a.attack.clone(),
                matched,
            });
        }
    }

    for path in &snap.posture.ioc_paths {
        if path.to_ascii_lowercase().contains(&q) {
            report.iocs.push(path.clone());
        }
    }

    report.total = report.processes.len()
        + report.connections.len()
        + report.services.len()
        + report.events.len()
        + report.alerts.len()
        + report.iocs.len();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        ConnInfo, ProcInfo, ServiceInfo, Severity, SystemPosture,
    };

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            procs: vec![ProcInfo {
                process_id: 4242,
                parent_process_id: 1,
                name: "ToDesk.exe".into(),
                executable_path: Some(r"C:\Program Files\ToDesk\ToDesk.exe".into()),
                command_line: Some("ToDesk.exe --hidden".into()),
            }],
            con: vec![ConnInfo {
                local_address: "10.0.0.5".into(),
                local_port: 50000,
                remote_address: "203.0.113.5".into(),
                remote_port: 445,
                owning_process: 4242,
            }],
            svc: vec![ServiceInfo {
                name: "EvilSvc".into(),
                display_name: "Evil Service".into(),
                state: "Running".into(),
                start_mode: "Auto".into(),
                path_name: Some(r"C:\Temp\evil.exe".into()),
            }],
            posture: SystemPosture {
                ioc_paths: vec![r"C:\Windows\Temp\Chrome-Helper.exe".into()],
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn sample_alert() -> Alert {
        Alert {
            id: 1,
            time: "12:00:00".into(),
            severity: Severity::Critical,
            category: "文件".into(),
            title: "诱饵文件被篡改".into(),
            detail: "蜜罐文件: /tmp/.ransomguard_canary_x.docx".into(),
            pid: Some(4242),
            ip: None,
            auto_action: String::new(),
            acknowledged: false,
            attack: vec!["T1486".into()],
        }
    }

    #[test]
    fn hunts_process_connection_service_alert_and_ioc() {
        let snap = sample_snapshot();
        let alerts = vec![sample_alert()];

        let r = hunt(&snap, &alerts, "EVIL");
        assert_eq!(r.services.len(), 1);
        assert!(r.services[0].matched.contains(&"name".to_string()));
        assert!(r.services[0].matched.contains(&"path".to_string()));

        let r = hunt(&snap, &alerts, "203.0.113");
        assert_eq!(r.connections.len(), 1);
        assert_eq!(r.connections[0].process, "ToDesk.exe");
        assert!(r.connections[0].matched.contains(&"remote".to_string()));

        let r = hunt(&snap, &alerts, "t1486");
        assert_eq!(r.alerts.len(), 1);
        assert!(r.alerts[0].matched.contains(&"attack".to_string()));

        let r = hunt(&snap, &alerts, "chrome-helper");
        assert_eq!(r.iocs.len(), 1);

        let r = hunt(&snap, &alerts, "4242");
        assert_eq!(r.processes.len(), 1);
        assert_eq!(r.connections.len(), 1);
        assert_eq!(r.alerts.len(), 1);
        assert_eq!(r.total, 3);
    }

    #[test]
    fn empty_query_returns_empty_report() {
        let snap = sample_snapshot();
        let r = hunt(&snap, &[sample_alert()], "   ");
        assert_eq!(r.total, 0);
        assert!(r.processes.is_empty());
    }
}

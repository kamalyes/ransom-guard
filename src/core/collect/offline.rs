//! 离线取证包 / Offline forensic collection bundle (Velociraptor offline collector-inspired)
//!
//! 将单次快照、告警、摘要与 SHA-256 清单写入指定目录，便于离线研判与证据完整性校验

use std::path::Path;

use serde::Serialize;

use crate::core::util::file::sha256_bytes;
use crate::model::{Alert, Snapshot};

/// 清单中的单个文件指纹
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct BundleFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// 离线取证包写入结果
#[derive(Clone, Debug, Serialize)]
pub struct OfflineBundle {
    pub dir: String,
    pub created_at: String,
    pub host: String,
    pub platform: String,
    pub files: Vec<BundleFile>,
    pub counts: BundleCounts,
}

#[derive(Clone, Debug, Serialize, Default, PartialEq)]
pub struct BundleCounts {
    pub processes: usize,
    pub connections: usize,
    pub services: usize,
    pub events: usize,
    pub alerts: usize,
}

fn host_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "-".into())
}

fn alerts_to_json(alerts: &[Alert]) -> serde_json::Value {
    serde_json::Value::Array(
        alerts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id,
                    "time": a.time,
                    "severity": a.severity.label(),
                    "category": a.category,
                    "title": a.title,
                    "detail": a.detail,
                    "pid": a.pid,
                    "ip": a.ip,
                    "auto_action": a.auto_action,
                    "acknowledged": a.acknowledged,
                    "attack": a.attack,
                })
            })
            .collect(),
    )
}

fn build_summary(snap: &Snapshot, alerts: &[Alert], created_at: &str) -> String {
    let mut out = String::new();
    out.push_str("RansomGuard 离线取证包 / Offline Collection Bundle\n");
    out.push_str(&format!(
        "created_at={created_at}\nhost={}\nplatform={}\n",
        host_name(),
        crate::platform::platform_name()
    ));
    out.push_str(&format!(
        "processes={} connections={} services={} events={} alerts={}\n",
        snap.procs.len(),
        snap.con.len(),
        snap.svc.len(),
        snap.evt.len(),
        alerts.len()
    ));
    if !snap.posture.os_name.is_empty() || !snap.posture.os_build.is_empty() {
        out.push_str(&format!(
            "posture_os={} {} build={} last_hotfix={} {}\n",
            snap.posture.os_name,
            snap.posture.os_version,
            snap.posture.os_build,
            snap.posture.last_hotfix_id,
            snap.posture.last_hotfix_date
        ));
    }
    if !alerts.is_empty() {
        out.push_str("\n[Alerts]\n");
        for a in alerts.iter().take(50) {
            out.push_str(&format!(
                "[{}] {} | {} | {} | attack={}\n",
                a.severity.label(),
                a.time,
                a.title,
                a.detail,
                if a.attack.is_empty() {
                    "-".into()
                } else {
                    a.attack.join(",")
                }
            ));
        }
    }
    if !snap.warnings.is_empty() {
        out.push_str("\n[Warnings]\n");
        for w in &snap.warnings {
            out.push_str(&format!("{w}\n"));
        }
    }
    out
}

/// 写入离线取证包（snapshot.json / alerts.json / summary.txt / manifest.json）
pub fn write_offline_bundle(
    dir: &Path,
    snap: &Snapshot,
    alerts: &[Alert],
) -> Result<OfflineBundle, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("创建离线取证目录失败 {}: {e}", dir.display()))?;
    let created_at = chrono::Local::now().to_rfc3339();
    let host = host_name();
    let platform = crate::platform::platform_name().to_string();

    let snapshot_json = serde_json::to_string_pretty(snap)
        .map_err(|e| format!("序列化快照失败: {e}"))?;
    let alerts_json = serde_json::to_string_pretty(&alerts_to_json(alerts))
        .map_err(|e| format!("序列化告警失败: {e}"))?;
    let summary = build_summary(snap, alerts, &created_at);

    let payload: [(&str, Vec<u8>); 3] = [
        ("snapshot.json", snapshot_json.into_bytes()),
        ("alerts.json", alerts_json.into_bytes()),
        ("summary.txt", summary.into_bytes()),
    ];
    let mut files = Vec::new();
    for (name, data) in payload {
        std::fs::write(dir.join(name), &data)
            .map_err(|e| format!("写入 {name} 失败: {e}"))?;
        files.push(BundleFile {
            name: name.to_string(),
            bytes: data.len() as u64,
            sha256: sha256_bytes(&data),
        });
    }

    let counts = BundleCounts {
        processes: snap.procs.len(),
        connections: snap.con.len(),
        services: snap.svc.len(),
        events: snap.evt.len(),
        alerts: alerts.len(),
    };
    let manifest = serde_json::json!({
        "bundle_id": dir.file_name().and_then(|n| n.to_str()).unwrap_or("bundle"),
        "kind": "offline_collect",
        "created_at": created_at,
        "host": host,
        "platform": platform,
        "counts": counts,
        "files": files,
    });
    let manifest_text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("序列化清单失败: {e}"))?;
    std::fs::write(dir.join("manifest.json"), manifest_text)
        .map_err(|e| format!("写入 manifest.json 失败: {e}"))?;

    Ok(OfflineBundle {
        dir: dir.display().to_string(),
        created_at,
        host,
        platform,
        files,
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::file::sha256_file;

    #[test]
    fn writes_bundle_and_manifest_hashes() {
        let dir = std::env::temp_dir().join(format!("rg-offline-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap = Snapshot {
            procs: vec![crate::model::ProcInfo {
                process_id: 7,
                parent_process_id: 1,
                name: "evil.exe".into(),
                executable_path: None,
                command_line: None,
            }],
            ..Default::default()
        };
        let alert = Alert {
            id: 1,
            time: "12:00:00".into(),
            severity: crate::model::Severity::Critical,
            category: "文件".into(),
            title: "测试告警".into(),
            detail: "详情".into(),
            pid: Some(7),
            ip: None,
            auto_action: String::new(),
            acknowledged: false,
            attack: vec!["T1486".into()],
        };
        let bundle = write_offline_bundle(&dir, &snap, &[alert]).unwrap();
        assert_eq!(bundle.counts.processes, 1);
        assert_eq!(bundle.counts.alerts, 1);
        assert_eq!(bundle.files.len(), 3);
        for f in &bundle.files {
            let path = dir.join(&f.name);
            assert!(path.exists());
            assert_eq!(sha256_file(&path).unwrap(), f.sha256);
        }
        let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        assert!(manifest.contains("offline_collect"));
        assert!(manifest.contains("alerts.json"));
        let alerts_json = std::fs::read_to_string(dir.join("alerts.json")).unwrap();
        assert!(alerts_json.contains("T1486"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

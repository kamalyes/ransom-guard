//! 本地中招排查 / Local compromise analysis
//!
//! 将本机当前可见的活跃网络连接、进程命令行、进程文件哈希、已有告警与蜜罐命中记录
//! 与威胁情报 IOC 进行比对，给出本地是否存在中招迹象的结构化报告。

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::services::intel::IntelStore;
use crate::util::file::sha256_file;
use crate::util::text::truncate;
use crate::domain::{Alert, CanaryInfo, ConnInfo, ProcInfo};
use crate::engine::state::Shared;

const MAX_HASH_FILES: usize = 120;
const MAX_HASH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ALERTS_CHECKED: usize = 120;
const MAX_FINDINGS: usize = 200;

/// 单条本地中招线索
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelFinding {
    /// 线索来源：网络连接 / 进程命令 / 进程哈希 / 告警记录 / 蜜罐命中
    pub kind: String,
    /// 命中的 IOC 或目标（IP、哈希、路径、诱饵名等）
    pub target: String,
    /// 关联进程展示名（含 PID）
    pub process: String,
    pub pid: Option<u32>,
    pub detail: String,
    pub severity: String,
    pub attack: Vec<String>,
}

/// 本地中招排查报告
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalIntelReport {
    pub scanned_at: String,
    pub ioc_total: usize,
    pub checked_conns: usize,
    pub checked_procs: usize,
    pub hashed_files: usize,
    pub checked_alerts: usize,
    pub checked_canaries: usize,
    pub findings: Vec<IntelFinding>,
    pub notes: Vec<String>,
}

impl LocalIntelReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn summary(&self) -> String {
        let base = format!(
            "检查连接 {} 条 / 进程 {} 个 / 哈希 {} 个 / 告警 {} 条 / 蜜罐 {} 个",
            self.checked_conns,
            self.checked_procs,
            self.hashed_files,
            self.checked_alerts,
            self.checked_canaries
        );
        if self.findings.is_empty() {
            format!("未发现本地中招迹象 · {base}")
        } else {
            format!("发现 {} 项本地中招/可疑迹象 · {base}", self.findings.len())
        }
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "严重" => 3,
        "高危" => 2,
        "中危" => 1,
        _ => 0,
    }
}

fn proc_label(name: &str, pid: Option<u32>) -> String {
    match pid {
        Some(p) => format!("{name} (PID {p})"),
        None => name.to_string(),
    }
}

/// 在本机快照与蜜罐数据中排查威胁情报命中情况（纯函数，便于测试与后台线程调用）
pub fn analyze_local(
    intel: &IntelStore,
    procs: &[ProcInfo],
    conns: &[ConnInfo],
    alerts: &[Alert],
    canaries: &[CanaryInfo],
) -> LocalIntelReport {
    let mut report = LocalIntelReport {
        scanned_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        ioc_total: intel.ips.len() + intel.domains.len() + intel.urls.len() + intel.sha256.len(),
        checked_procs: procs.len(),
        checked_canaries: canaries.len(),
        ..Default::default()
    };
    if report.ioc_total == 0 {
        report
            .notes
            .push("威胁情报库为空，请先同步云端情报后再排查".into());
    }

    let proc_by_pid: HashMap<u32, &ProcInfo> =
        procs.iter().map(|p| (p.process_id, p)).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_finding = |finding: IntelFinding, findings: &mut Vec<IntelFinding>| {
        let key = format!(
            "{}|{}|{}",
            finding.kind,
            finding.target.to_ascii_lowercase(),
            finding.pid.unwrap_or(0)
        );
        if seen.insert(key) && findings.len() < MAX_FINDINGS {
            findings.push(finding);
        }
    };

    // 1) 活跃网络连接远端 IP
    for c in conns {
        let remote = c.remote_address.trim();
        if remote.is_empty() {
            continue;
        }
        report.checked_conns += 1;
        if let Some(reason) = intel.is_bad_ip(remote) {
            let pname = proc_by_pid
                .get(&c.owning_process)
                .map(|p| p.name.as_str())
                .unwrap_or("未知进程");
            push_finding(
                IntelFinding {
                    kind: "网络连接".into(),
                    target: format!("{}:{}", remote, c.remote_port),
                    process: proc_label(pname, Some(c.owning_process)),
                    pid: Some(c.owning_process),
                    detail: reason,
                    severity: "严重".into(),
                    attack: vec!["T1071".into()],
                },
                &mut report.findings,
            );
        }
    }

    // 2) 进程命令行文本与可执行文件哈希
    let mut hashed_paths: HashSet<String> = HashSet::new();
    let hash_enabled = !intel.sha256.is_empty();
    if !hash_enabled && !procs.is_empty() {
        report
            .notes
            .push("情报库暂无 SHA-256 IOC，已跳过进程文件哈希比对".into());
    }
    for p in procs {
        let exe = p.executable_path.clone().unwrap_or_default();
        let cmd = p.command_line.clone().unwrap_or_default();
        let text = format!("{exe} {cmd}");
        if let Some(reason) = intel.match_text(&text) {
            push_finding(
                IntelFinding {
                    kind: "进程命令".into(),
                    target: p.name.clone(),
                    process: proc_label(&p.name, Some(p.process_id)),
                    pid: Some(p.process_id),
                    detail: format!("{reason} · {}", truncate(&cmd, 160)),
                    severity: "严重".into(),
                    attack: vec!["T1071".into(), "T1059".into()],
                },
                &mut report.findings,
            );
        }
        if !hash_enabled || exe.trim().is_empty() {
            continue;
        }
        let exe_path = exe.trim();
        if hashed_paths.contains(exe_path) || hashed_paths.len() >= MAX_HASH_FILES {
            continue;
        }
        let path = Path::new(exe_path);
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_HASH_BYTES {
            continue;
        }
        hashed_paths.insert(exe_path.to_string());
        let Ok(hash) = sha256_file(path) else {
            continue;
        };
        report.hashed_files += 1;
        if let Some(reason) = intel.is_bad_hash(&hash) {
            push_finding(
                IntelFinding {
                    kind: "进程哈希".into(),
                    target: hash,
                    process: proc_label(&p.name, Some(p.process_id)),
                    pid: Some(p.process_id),
                    detail: format!(
                        "{} · {} · {}",
                        reason,
                        truncate(exe_path, 120),
                        truncate(&cmd, 100)
                    ),
                    severity: "严重".into(),
                    attack: vec!["T1204".into()],
                },
                &mut report.findings,
            );
        }
    }
    if hashed_paths.len() >= MAX_HASH_FILES {
        report.notes.push(format!(
            "可执行文件哈希最多比对 {MAX_HASH_FILES} 个，超出部分未计算"
        ));
    }

    // 3) 已有告警记录中是否命中情报
    for a in alerts.iter().take(MAX_ALERTS_CHECKED) {
        report.checked_alerts += 1;
        let reason = a
            .ip
            .as_deref()
            .and_then(|ip| intel.is_bad_ip(ip))
            .or_else(|| intel.match_text(&format!("{} {}", a.title, a.detail)));
        if let Some(reason) = reason {
            let pname = a
                .pid
                .and_then(|pid| proc_by_pid.get(&pid))
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "告警进程".into());
            push_finding(
                IntelFinding {
                    kind: "告警记录".into(),
                    target: format!("{} {}", a.time, a.title),
                    process: match a.pid {
                        Some(pid) => proc_label(&pname, Some(pid)),
                        None => pname,
                    },
                    pid: a.pid,
                    detail: format!("{reason} · {}", truncate(&a.detail, 140)),
                    severity: a.severity.label().to_string(),
                    attack: a.attack.clone(),
                },
                &mut report.findings,
            );
        }
    }

    // 4) 蜜罐命中记录（本地已出现攻击行为的最直接证据）
    for c in canaries {
        if c.hit_count == 0 {
            continue;
        }
        let (phase, attack) = c.attack_phase();
        let proc = if c.last_process.is_empty() {
            "未知进程".to_string()
        } else {
            c.last_process.clone()
        };
        let severity = if attack == "T1486" { "严重" } else { "高危" };
        push_finding(
            IntelFinding {
                kind: "蜜罐命中".into(),
                target: format!("[{}] {}", c.category, c.name),
                process: proc_label(&proc, c.last_pid),
                pid: c.last_pid,
                detail: format!(
                    "{} · {} · {} · 命中 {} 次 · {}",
                    phase,
                    c.last_action,
                    c.state,
                    c.hit_count,
                    truncate(&c.last_process_detail, 120)
                ),
                severity: severity.to_string(),
                attack: vec![attack.to_string()],
            },
            &mut report.findings,
        );
    }

    report.findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    if report.findings.len() >= MAX_FINDINGS {
        report
            .notes
            .push(format!("线索最多展示 {MAX_FINDINGS} 条，其余已折叠"));
    }
    report
}

/// 在后台线程执行本地中招排查并更新 Shared 状态
pub fn start_local_scan(shared: &Arc<Mutex<Shared>>) -> Result<(), String> {
    {
        let mut s = shared.lock().unwrap();
        if s.intel_scan_running {
            return Err("本地中招排查正在进行中".into());
        }
        s.intel_scan_running = true;
    }
    let shared_bg = shared.clone();
    std::thread::spawn(move || {
        let (intel, procs, conns, alerts, canaries) = {
            let s = shared_bg.lock().unwrap();
            (
                s.intel.clone(),
                s.procs.clone(),
                s.conns.clone(),
                s.alerts.clone(),
                s.canaries.clone(),
            )
        };
        let report = analyze_local(&intel, &procs, &conns, &alerts, &canaries);
        let msg = format!("本地中招排查完成：{}", report.summary());
        let mut s = shared_bg.lock().unwrap();
        s.intel_scan = Some(report);
        s.intel_scan_running = false;
        s.log(msg);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    fn proc(pid: u32, name: &str, exe: Option<&str>, cmd: Option<&str>) -> ProcInfo {
        ProcInfo {
            process_id: pid,
            parent_process_id: 1,
            name: name.into(),
            executable_path: exe.map(|s| s.to_string()),
            command_line: cmd.map(|s| s.to_string()),
        }
    }

    #[test]
    fn analyze_reports_intel_hits_from_conn_cmd_alert_and_canary() {
        let mut intel = IntelStore::default();
        intel.ips.insert("203.0.113.9".into());
        intel.domains.insert("evil.example".into());
        let conns = vec![ConnInfo {
            local_address: "10.0.0.2".into(),
            local_port: 50000,
            remote_address: "203.0.113.9".into(),
            remote_port: 443,
            owning_process: 42,
        }];
        let procs = vec![proc(
            42,
            "curl",
            Some("/usr/bin/curl"),
            Some("curl https://evil.example/payload"),
        )];
        let alerts = vec![Alert {
            id: 1,
            time: "12:00:00".into(),
            severity: Severity::High,
            category: "网络".into(),
            title: "可疑外联".into(),
            detail: "连接 evil.example".into(),
            pid: Some(42),
            ip: Some("203.0.113.9".into()),
            auto_action: String::new(),
            acknowledged: false,
            attack: vec!["T1071".into()],
        }];
        let canaries = vec![CanaryInfo {
            path: "/tmp/d/.ransomguard_canary_box/middleware/redis/node-01/dump.rdb".into(),
            name: "dump.rdb".into(),
            category: "Redis".into(),
            state: "访问触发".into(),
            hit_count: 1,
            last_process: "powershell.exe".into(),
            last_pid: Some(8888),
            last_action: "读取访问".into(),
            ..Default::default()
        }];
        let report = analyze_local(&intel, &procs, &conns, &alerts, &canaries);
        assert!(!report.is_clean());
        assert!(report.findings.iter().any(|f| f.kind == "网络连接"
            && f.target.starts_with("203.0.113.9")
            && f.pid == Some(42)));
        assert!(report.findings.iter().any(|f| f.kind == "进程命令"));
        assert!(report.findings.iter().any(|f| f.kind == "告警记录"));
        assert!(report.findings.iter().any(|f| f.kind == "蜜罐命中"
            && f.attack.contains(&"T1552".to_string())));
        assert!(report.summary().contains("发现"));
    }

    #[test]
    fn analyze_reports_hash_hit_and_clean_case() {
        let path = std::env::temp_dir().join(format!(
            "rg_intel_scan_test_{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, b"ransom-guard-intel-scan").unwrap();
        let hash = sha256_file(&path).unwrap();
        let mut intel = IntelStore::default();
        intel.sha256.insert(hash.clone());
        let procs = vec![proc(
            7,
            "suspect",
            Some(path.to_string_lossy().as_ref()),
            Some("suspect --run"),
        )];
        let report = analyze_local(&intel, &procs, &[], &[], &[]);
        assert_eq!(report.hashed_files, 1);
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "进程哈希" && f.target == hash));
        let _ = std::fs::remove_file(&path);

        let clean = analyze_local(
            &IntelStore::default(),
            &[proc(1, "zsh", Some("/bin/zsh"), Some("zsh -l"))],
            &[],
            &[],
            &[],
        );
        assert!(clean.is_clean());
        assert!(clean.summary().contains("未发现"));
    }
}

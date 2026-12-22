//! 活动异常规则 / Activity anomaly rules
//!
//! 按进程活动指标检测异常资源占用：持续高 CPU / 内存 / 磁盘写入 / 网络外发 / GPU。
//! 需连续 `ACTIVITY_STREAK` 个采集周期命中才告警，抑制编译、加载等瞬时峰值误报；
//! 最高级别为高危，不触发自动结束进程（自动处置仅作用于严重级别告警）

use std::collections::HashMap;

use crate::core::respond::policy::Action;
use crate::core::util::text::truncate;
use crate::model::*;

use super::engine::{dedup_bucket, process_dedup_id, push_alert_with_attack};
use crate::core::watch::benign;

/// 连续命中采样次数（默认 2 秒采集周期，约 4 秒持续异常）
const ACTIVITY_STREAK: u8 = 2;

/// 收集父进程链名称，用于识别开发构建与终端上下文 / Collect ancestor names for dev context
fn ancestor_names(pid: u32, by_pid: &HashMap<u32, &ProcInfo>) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = pid;
    for _ in 0..6 {
        let Some(p) = by_pid.get(&cur) else {
            break;
        };
        if p.parent_process_id == 0 || p.parent_process_id == cur || p.parent_process_id == p.process_id {
            break;
        }
        let parent = p.parent_process_id;
        if let Some(pp) = by_pid.get(&parent) {
            out.push(pp.name.to_ascii_lowercase());
        }
        cur = parent;
    }
    out
}

fn bump_streak(prev: &HashMap<String, u8>, next: &mut HashMap<String, u8>, key: String) -> u8 {
    let n = prev.get(&key).copied().unwrap_or(0).saturating_add(1);
    next.insert(key, n.min(10));
    n
}

fn mb_per_sec(bps: u64) -> f64 {
    bps as f64 / (1024.0 * 1024.0)
}

pub(super) fn detect_activity(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    snap: &Snapshot,
    by_pid: &HashMap<u32, &ProcInfo>,
    settings: &Settings,
) {
    let prev_streaks = std::mem::take(&mut s.activity_streaks);
    if !settings.activity_monitor_enabled {
        return;
    }
    let mut next_streaks: HashMap<String, u8> = HashMap::new();

    let cpu_thr = settings.activity_cpu_threshold as f32;
    let mem_thr = settings.activity_memory_mb.saturating_mul(1024 * 1024);
    let disk_thr = settings.activity_disk_write_mbps.saturating_mul(1024 * 1024);
    let net_thr = settings.activity_net_tx_mbps.saturating_mul(1024 * 1024);
    let gpu_thr = settings.activity_gpu_threshold as f32;

    for act in &snap.act {
        let pid = act.process_id;
        // 跳过内核/Idle 等伪进程（Windows PID 0/4、macOS kernel_task）与自身进程
        if pid <= 4 || pid == std::process::id() {
            continue;
        }
        let pname = if !act.name.is_empty() {
            act.name.clone()
        } else {
            by_pid
                .get(&pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("PID {pid}"))
        };
        if pname.eq_ignore_ascii_case("kernel_task") {
            continue;
        }
        let exe = by_pid
            .get(&pid)
            .and_then(|p| p.executable_path.as_deref())
            .unwrap_or("");
        let exe_txt = if exe.is_empty() {
            "-".to_string()
        } else {
            truncate(exe, 140)
        };
        // 平台系统进程只做资源展示，不按恶意资源占用告警 / Platform processes are never flagged by resource metrics
        if benign::is_platform_process(&pname, exe) {
            continue;
        }
        let cmd = by_pid
            .get(&pid)
            .and_then(|p| p.command_line.clone())
            .unwrap_or_default();
        let ancestors = ancestor_names(pid, by_pid);
        let build_tool = benign::is_build_tool(&pname, &cmd);
        let dev_build = build_tool
            && (benign::is_dev_context(&ancestors)
                || benign::is_build_cache_path(exe)
                || ancestors
                    .iter()
                    .any(|a| benign::is_build_tool(a, "")));
        let benign_bulk = benign::is_benign_bulk_process(&pname, &cmd);
        let bucket = dedup_bucket();
        let proc_key = process_dedup_id(&pname, exe);

        if let Some(cpu) = act.cpu_percent {
            if cpu >= cpu_thr && !dev_build {
                let key = format!("cpu:{pid}");
                let n = bump_streak(&prev_streaks, &mut next_streaks, key);
                if n >= ACTIVITY_STREAK {
                    push_alert_with_attack(
                        s,
                        actions,
                        Severity::Medium,
                        "活动",
                        "进程持续高 CPU 占用",
                        &format!(
                            "PID {pid} | {pname} | CPU {cpu:.1}% ≥ 阈值 {cpu_thr:.0}% | {exe_txt}"
                        ),
                        Some(pid),
                        None,
                        format!("act:cpu:{}:{}", proc_key, bucket),
                        vec!["T1496".into()],
                    );
                }
            }
        }

        if let Some(mem) = act.memory_bytes {
            if mem >= mem_thr && mem_thr > 0 && !dev_build {
                let key = format!("mem:{pid}");
                let n = bump_streak(&prev_streaks, &mut next_streaks, key);
                if n >= ACTIVITY_STREAK {
                    push_alert_with_attack(
                        s,
                        actions,
                        Severity::Medium,
                        "活动",
                        "进程内存占用过高",
                        &format!(
                            "PID {pid} | {pname} | 内存 {:.1} MB ≥ 阈值 {} MB | {exe_txt}",
                            mem as f64 / (1024.0 * 1024.0),
                            settings.activity_memory_mb
                        ),
                        Some(pid),
                        None,
                        format!("act:mem:{}:{}", proc_key, bucket),
                        vec!["T1496".into()],
                    );
                }
            }
        }

        if let Some(w) = act.disk_write_bps {
            if w >= disk_thr && disk_thr > 0 && !dev_build && !benign_bulk {
                let key = format!("diskwrite:{pid}");
                let n = bump_streak(&prev_streaks, &mut next_streaks, key);
                if n >= ACTIVITY_STREAK {
                    push_alert_with_attack(
                        s,
                        actions,
                        Severity::High,
                        "活动",
                        "进程持续高磁盘写入（疑似批量加密）",
                        &format!(
                            "PID {pid} | {pname} | 写 {:.1} MB/s ≥ 阈值 {} MB/s | {exe_txt}",
                            mb_per_sec(w),
                            settings.activity_disk_write_mbps
                        ),
                        Some(pid),
                        None,
                        format!("act:diskwrite:{}:{}", proc_key, bucket),
                        vec!["T1486".into()],
                    );
                }
            }
        }

        if let Some(tx) = act.net_tx_bps {
            if tx >= net_thr && net_thr > 0 && !dev_build {
                let key = format!("nettx:{pid}");
                let n = bump_streak(&prev_streaks, &mut next_streaks, key);
                if n >= ACTIVITY_STREAK {
                    push_alert_with_attack(
                        s,
                        actions,
                        Severity::Medium,
                        "活动",
                        "进程持续高网络外发",
                        &format!(
                            "PID {pid} | {pname} | 外发 {:.1} MB/s ≥ 阈值 {} MB/s | {exe_txt}",
                            mb_per_sec(tx),
                            settings.activity_net_tx_mbps
                        ),
                        Some(pid),
                        None,
                        format!("act:nettx:{}:{}", proc_key, bucket),
                        vec!["T1041".into()],
                    );
                }
            }
        }

        if let Some(gpu) = act.gpu_percent {
            if gpu >= gpu_thr && !dev_build {
                let key = format!("gpu:{pid}");
                let n = bump_streak(&prev_streaks, &mut next_streaks, key);
                if n >= ACTIVITY_STREAK {
                    push_alert_with_attack(
                        s,
                        actions,
                        Severity::Medium,
                        "活动",
                        "进程持续高 GPU 占用（疑似挖矿）",
                        &format!(
                            "PID {pid} | {pname} | GPU {gpu:.1}% ≥ 阈值 {gpu_thr:.0}% | {exe_txt}"
                        ),
                        Some(pid),
                        None,
                        format!("act:gpu:{}:{}", proc_key, bucket),
                        vec!["T1496".into()],
                    );
                }
            }
        }
    }

    s.activity_streaks = next_streaks;
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::core::detect::evaluate;
    use crate::model::{ProcActivity, ProcInfo, Snapshot};

    use super::*;

    fn activity(pid: u32, name: &str) -> ProcActivity {
        ProcActivity {
            process_id: pid,
            name: name.into(),
            cpu_percent: Some(50.0),
            memory_bytes: Some(64 * 1024 * 1024),
            threads: Some(8),
            disk_read_bps: Some(0),
            disk_write_bps: Some(0),
            net_rx_bps: Some(0),
            net_tx_bps: Some(0),
            energy_watts: Some(0.1),
            gpu_percent: Some(0.0),
            ..Default::default()
        }
    }

    fn activity_alert_titles(shared: &Arc<Mutex<Shared>>) -> Vec<String> {
        let s = shared.lock().unwrap();
        s.alerts
            .iter()
            .filter(|a| a.category == "活动")
            .map(|a| a.title.clone())
            .collect()
    }

    fn test_shared() -> Arc<Mutex<Shared>> {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.shield_enabled = true;
            s.settings.activity_monitor_enabled = true;
            s.settings.activity_cpu_threshold = 90;
            s.settings.activity_memory_mb = 2048;
            s.settings.activity_disk_write_mbps = 20;
            s.settings.activity_net_tx_mbps = 2;
            s.settings.activity_gpu_threshold = 85;
            s.alerts.clear();
            s.auto_log.clear();
        }
        shared
    }

    #[test]
    fn high_cpu_requires_consecutive_samples() {
        let shared = test_shared();
        let mut a = activity(99999, "evil-miner");
        a.cpu_percent = Some(120.0);
        let snap = Snapshot {
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        assert!(
            activity_alert_titles(&shared).is_empty(),
            "单次采样不应立即告警"
        );
        evaluate(&shared, &snap);
        let titles = activity_alert_titles(&shared);
        assert!(
            titles.iter().any(|t| t == "进程持续高 CPU 占用"),
            "连续两次高 CPU 应告警: {titles:?}"
        );
    }

    #[test]
    fn high_disk_write_alerts_high_severity() {
        let shared = test_shared();
        let mut a = activity(99998, "ransom-like");
        a.disk_write_bps = Some(30 * 1024 * 1024);
        let snap = Snapshot {
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        let s = shared.lock().unwrap();
        let alert = s
            .alerts
            .iter()
            .find(|x| x.category == "活动" && x.title.contains("磁盘写入"))
            .expect("应生成高磁盘写入告警");
        assert_eq!(alert.severity, Severity::High);
        assert!(alert.attack.iter().any(|t| t == "T1486"));
        assert!(alert.auto_action.is_empty());
        // 高危不进入自动处置动作
        assert!(s.auto_log.iter().all(|l| !l.contains("自动处置")));
    }

    #[test]
    fn disabled_monitor_skips_alerts() {
        let shared = test_shared();
        shared.lock().unwrap().settings.activity_monitor_enabled = false;
        let mut a = activity(99997, "busy");
        a.cpu_percent = Some(300.0);
        a.net_tx_bps = Some(10 * 1024 * 1024);
        a.gpu_percent = Some(99.0);
        let snap = Snapshot {
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        assert!(activity_alert_titles(&shared).is_empty());
    }

    #[test]
    fn skips_kernel_and_low_pids() {
        let shared = test_shared();
        let mut a = activity(4, "System");
        a.cpu_percent = Some(500.0);
        let mut b = activity(99996, "kernel_task");
        b.cpu_percent = Some(500.0);
        let snap = Snapshot {
            act: vec![a, b],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        assert!(activity_alert_titles(&shared).is_empty());
    }

    #[test]
    fn skips_self_process() {
        let shared = test_shared();
        let mut a = activity(std::process::id(), "ransom-guard");
        a.cpu_percent = Some(500.0);
        a.memory_bytes = Some(8 * 1024 * 1024 * 1024);
        let snap = Snapshot {
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        assert!(activity_alert_titles(&shared).is_empty());
    }

    #[test]
    fn platform_process_resource_alerts_are_suppressed() {
        let shared = test_shared();
        let mut a = activity(12345, "mediaanalysisd");
        a.cpu_percent = Some(150.0);
        a.memory_bytes = Some(4096 * 1024 * 1024);
        a.disk_write_bps = Some(60 * 1024 * 1024);
        let snap = Snapshot {
            procs: vec![ProcInfo {
                process_id: 12345,
                parent_process_id: 1,
                name: "mediaanalysisd".into(),
                executable_path: Some(
                    "/System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd"
                        .into(),
                ),
                command_line: Some("mediaanalysisd".into()),
            }],
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        assert!(activity_alert_titles(&shared).is_empty());
    }

    #[test]
    fn dev_build_tool_resource_alerts_are_suppressed() {
        let shared = test_shared();
        let mut a = activity(12346, "rustc");
        a.cpu_percent = Some(300.0);
        a.disk_write_bps = Some(80 * 1024 * 1024);
        let snap = Snapshot {
            procs: vec![
                ProcInfo {
                    process_id: 12346,
                    parent_process_id: 100,
                    name: "rustc".into(),
                    executable_path: Some("/Users/a/.rustup/toolchains/stable/bin/rustc".into()),
                    command_line: Some("rustc src/main.rs".into()),
                },
                ProcInfo {
                    process_id: 100,
                    parent_process_id: 1,
                    name: "zsh".into(),
                    executable_path: Some("/bin/zsh".into()),
                    command_line: Some("/bin/zsh -c cargo build".into()),
                },
            ],
            act: vec![a],
            ..Default::default()
        };
        evaluate(&shared, &snap);
        evaluate(&shared, &snap);
        assert!(activity_alert_titles(&shared).is_empty());
    }
}

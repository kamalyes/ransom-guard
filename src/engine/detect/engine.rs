//! 检测编排 / Detection engine

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::engine::respond::apply_actions;
use crate::engine::respond::policy::Action;
use crate::util::time::now_str;
use crate::domain::*;

use super::{
    rules_activity, rules_network, rules_persistence, rules_process, rules_signature,
};
use crate::engine::state::Shared;

/// 标记危险进程（用于 UI 高亮与详情）
pub(super) fn mark(s: &mut Shared, pid: u32, reason: &str) {
    s.danger_pids.insert(pid);
    s.danger_reason.insert(pid, reason.to_string());
}

/// 10 分钟去重时间桶，避免同一噪声随 PID 变化反复告警 / 10-minute dedup bucket independent of PID
pub(super) fn dedup_bucket() -> String {
    let now = chrono::Local::now();
    let minutes = now.format("%M").to_string().parse::<u32>().unwrap_or(0);
    format!("{}{:02}", now.format("%Y%m%d%H"), minutes / 10)
}

/// 稳定进程标识：优先可执行文件路径，其次进程名 / Stable process key for alert dedup
pub(super) fn process_dedup_id(name: &str, exe: &str) -> String {
    let path = exe.trim().to_ascii_lowercase();
    if !path.is_empty() {
        return crate::util::text::truncate(&path, 160);
    }
    crate::util::text::truncate(&name.trim().to_ascii_lowercase(), 80)
}

/// 写入一条告警；若为新告警则记录候选处置动作
#[allow(clippy::too_many_arguments)]
pub(super) fn push_alert(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    sev: Severity,
    cat: &str,
    title: &str,
    detail: &str,
    pid: Option<u32>,
    ip: Option<String>,
    dedup: String,
) {
    push_alert_with_attack(
        s,
        actions,
        sev,
        cat,
        title,
        detail,
        pid,
        ip,
        dedup,
        Vec::new(),
    );
}

/// 写入一条带 ATT&CK 标签的告警；若为新告警则记录候选处置动作
#[allow(clippy::too_many_arguments)]
pub(super) fn push_alert_with_attack(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    sev: Severity,
    cat: &str,
    title: &str,
    detail: &str,
    pid: Option<u32>,
    ip: Option<String>,
    dedup: String,
    attack: Vec<String>,
) {
    if let Some(id) = s.raise_tagged(sev, cat, title, detail, pid, ip.clone(), dedup, attack) {
        actions.push(Action {
            id,
            pid,
            ip,
            sev,
            expected_exe: None,
        });
    }
}

/// 实时进程启动事件（macOS ESF exec / Windows 进程创建审核）：新进程一出现就过一遍进程规则，
/// 几十毫秒就结束的侦察、删卷影、下载执行命令不再因为错过轮询而漏检。
/// 父进程链取自上一轮快照的进程表；首轮快照建立基线前不判定，与轮询路径一致。
pub fn evaluate_spawn(shared: &Arc<Mutex<Shared>>, p: ProcInfo) {
    let settings = { shared.lock().unwrap().settings.clone() };
    let mut actions: Vec<Action> = Vec::new();
    let precursors;
    let lineage: Vec<ProcInfo>;
    {
        let mut s = shared.lock().unwrap();
        if s.scan_count < 2 {
            return;
        }
        let alerts_before = s.alerts.first().map(|a| a.id).unwrap_or(0);
        let table = std::mem::take(&mut s.procs);
        let mut by_pid: HashMap<u32, &ProcInfo> = table.iter().map(|x| (x.process_id, x)).collect();
        by_pid.insert(p.process_id, &p);
        rules_process::detect_one(&mut s, &mut actions, &p, &by_pid);
        for a in &mut actions {
            if a.pid == Some(p.process_id) {
                a.expected_exe = p.executable_path.clone();
            }
        }
        // 父进程链：供前兆命令把证据挂到整棵进程树上
        let mut chain = vec![p.clone()];
        let mut cur = p.parent_process_id;
        while let Some(pp) = by_pid.get(&cur).filter(|_| chain.len() < 8 && cur != 0) {
            chain.push((*pp).clone());
            cur = pp.parent_process_id;
        }
        lineage = chain;
        drop(by_pid);
        s.procs = table;
        if actions.is_empty() && s.alerts.first().map(|a| a.id).unwrap_or(0) == alerts_before {
            return;
        }
        refresh_risk(&mut s);
        precursors = crate::engine::sensors::watch::behavior_feed::precursor_hits(&s, alerts_before);
    }
    crate::engine::sensors::watch::behavior_feed::prime_precursors(&precursors, &lineage);
    apply_actions(shared, &settings, actions);
}

/// 对一次采集快照执行全部检测规则，并触发可选自动处置
pub fn evaluate(shared: &Arc<Mutex<Shared>>, snap: &Snapshot) {
    let settings = { shared.lock().unwrap().settings.clone() };
    let mut actions: Vec<Action> = Vec::new();
    let precursors;
    {
        let mut s = shared.lock().unwrap();
        let alerts_before = s.alerts.first().map(|a| a.id).unwrap_or(0);
        s.scan_count += 1;
        // 首次采集只建立基线：不对既有临时目录进程 / 服务 / 外联做启发式告警，避免启动即误报
        let first_pass = s.scan_count == 1;
        s.procs = snap.procs.clone();
        s.activities = snap.act.clone();
        s.conns = snap.con.clone();
        s.services = snap.svc.clone();
        s.raw_events = snap.evt.clone();
        s.last_scan = now_str();
        s.danger_pids.clear();
        s.danger_reason.clear();

        let mut by_pid: HashMap<u32, &ProcInfo> = HashMap::new();
        for p in &snap.procs {
            by_pid.insert(p.process_id, p);
        }

        s.collect_warning = snap.warnings.join("；");

        if !first_pass {
            rules_process::detect_processes(&mut s, &mut actions, snap, &by_pid);
        } else if !snap.procs.is_empty() {
            s.log(format!("首次采集：已建立 {} 个进程基线", snap.procs.len()));
        }
        rules_activity::detect_activity(&mut s, &mut actions, snap, &by_pid, &settings);
        rules_persistence::detect_events(&mut s, &mut actions, snap);
        if !first_pass {
            rules_persistence::detect_services(&mut s, &mut actions, snap);
            rules_network::detect_network(&mut s, &mut actions, snap, &by_pid, &settings);
        }
        rules_signature::evaluate(&mut s, snap, &mut actions);
        super::posture::evaluate(&mut s, snap);
        s.flow_chains = super::correlate::build_chains(snap, &s.alerts);

        // 为待处置动作补齐期望进程路径，供执行前身份校验
        for a in &mut actions {
            if let Some(pid) = a.pid {
                a.expected_exe = by_pid.get(&pid).and_then(|p| p.executable_path.clone());
            }
        }

        refresh_risk(&mut s);
        precursors = crate::engine::sensors::watch::behavior_feed::precursor_hits(&s, alerts_before);
    }
    // 删卷影 / 关防护等前兆命令作为对应进程树的先验证据，加速后续加密行为确认
    crate::engine::sensors::watch::behavior_feed::prime_precursors(&precursors, &snap.procs);

    // 危险进程实时内存扫描与可疑外联在线威胁情报查询（异步，不阻塞检测循环）
    crate::engine::scan::memscan::auto_scan_danger_pids(shared);
    crate::services::intel::enrich_async(shared, snap);

    // 严重告警：在自动处置之前先采集现场与进程内存
    crate::engine::recovery::forensics::capture_on_critical(shared, snap, &actions);

    apply_actions(shared, &settings, actions);
}

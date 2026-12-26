//! 事件关联分析 / Event correlation into suspected operation chains
//!
//! 将告警按实体关系聚类为时间有序的事件链：同一 PID、父子进程树、同源 IP、短时间相邻的
//! 文件/蜜罐事件等，用于 UI「事件流向」图展示「事件 A → 事件 B → 事件 C 疑似同一操作」

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::domain::*;

const MAX_CHAINS: usize = 8;
const MAX_NODES_PER_CHAIN: usize = 10;
const SAME_PID_WINDOW: i64 = 7200;
const LINEAGE_WINDOW: i64 = 3600;
const SAME_IP_WINDOW: i64 = 1800;
const NEAR_FILE_WINDOW: i64 = 60;

fn parse_hms(s: &str) -> Option<i64> {
    let t = s.trim();
    let t = t.rsplit(' ').next().unwrap_or(t);
    let mut parts = t.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let sec: i64 = parts.next()?.split('.').next()?.parse().ok()?;
    if !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..60).contains(&sec) {
        return None;
    }
    Some(h * 3600 + m * 60 + sec)
}

fn time_gap(a: &str, b: &str) -> i64 {
    match (parse_hms(a), parse_hms(b)) {
        (Some(x), Some(y)) => {
            let d = (x - y).abs();
            d.min(86_400 - d)
        }
        _ => 0,
    }
}

fn classify(a: &Alert) -> FlowKind {
    let c = a.category.to_ascii_lowercase();
    let t = a.title.to_ascii_lowercase();
    if c.contains("文件") || c.contains("蜜罐") || t.contains("蜜罐") || t.contains("加密") || t.contains("勒索") {
        FlowKind::File
    } else if c.contains("持久化") || t.contains("计划任务") || t.contains("服务") || t.contains("7045") || t.contains("syshealth") {
        FlowKind::Persistence
    } else if c.contains("网络") || a.ip.is_some() || t.contains("c2") || t.contains("外联") || t.contains("连接") {
        FlowKind::Network
    } else if c.contains("进程") || a.pid.is_some() {
        FlowKind::Process
    } else if c.contains("自检") {
        FlowKind::Posture
    } else {
        FlowKind::Other
    }
}

struct Dsu {
    p: Vec<usize>,
}

impl Dsu {
    fn new(n: usize) -> Self {
        Self { p: (0..n).collect() }
    }
    fn find(&mut self, x: usize) -> usize {
        if self.p[x] != x {
            let r = self.find(self.p[x]);
            self.p[x] = r;
        }
        self.p[x]
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.p[rb] = ra;
        }
    }
}

/// 根据告警与进程/连接快照，生成疑似同一操作的事件流向链
pub fn build_chains(snap: &Snapshot, alerts: &[Alert]) -> Vec<FlowChain> {
    if alerts.len() < 2 {
        return Vec::new();
    }
    // 取最近 120 条告警，按时间/id 升序排列
    let mut evs: Vec<&Alert> = alerts.iter().take(120).collect();
    evs.sort_by(|a, b| {
        let ta = parse_hms(&a.time);
        let tb = parse_hms(&b.time);
        ta.cmp(&tb).then(a.id.cmp(&b.id))
    });

    let parent_of: HashMap<u32, u32> = snap
        .procs
        .iter()
        .map(|p| (p.process_id, p.parent_process_id))
        .collect();
    let proc_name: HashMap<u32, String> = snap
        .procs
        .iter()
        .map(|p| (p.process_id, p.name.clone()))
        .collect();
    let ancestors_of = |pid: u32| -> HashSet<u32> {
        let mut out = HashSet::new();
        out.insert(pid);
        let mut cur = pid;
        for _ in 0..5 {
            match parent_of.get(&cur) {
                Some(pp) if *pp != 0 && *pp != cur && out.insert(*pp) => cur = *pp,
                _ => break,
            }
        }
        out
    };

    let n = evs.len();
    let mut dsu = Dsu::new(n);
    let mut last_pid: HashMap<u32, usize> = HashMap::new();
    let mut last_ip: HashMap<String, usize> = HashMap::new();
    let mut last_ancestor: HashMap<u32, (usize, String)> = HashMap::new();
    let mut last_file: Option<usize> = None;

    for (i, a) in evs.iter().enumerate() {
        let kind = classify(a);
        if let Some(pid) = a.pid {
            if let Some(&j) = last_pid.get(&pid) {
                if time_gap(&evs[j].time, &a.time) <= SAME_PID_WINDOW {
                    dsu.union(i, j);
                }
            }
            last_pid.insert(pid, i);
            for anc in ancestors_of(pid) {
                if let Some((j, _)) = last_ancestor.get(&anc) {
                    if *j != i && time_gap(&evs[*j].time, &a.time) <= LINEAGE_WINDOW {
                        dsu.union(i, *j);
                    }
                }
                last_ancestor.insert(anc, (i, proc_name.get(&anc).cloned().unwrap_or_default()));
            }
        }
        if let Some(ip) = a.ip.as_ref().map(|s| s.trim().to_ascii_lowercase()) {
            if !ip.is_empty() {
                if let Some(&j) = last_ip.get(&ip) {
                    if time_gap(&evs[j].time, &a.time) <= SAME_IP_WINDOW {
                        dsu.union(i, j);
                    }
                }
                last_ip.insert(ip, i);
            }
        }
        if kind == FlowKind::File {
            if let Some(j) = last_file {
                if time_gap(&evs[j].time, &a.time) <= NEAR_FILE_WINDOW && evs[j].pid.is_none() {
                    dsu.union(i, j);
                }
            }
            last_file = Some(i);
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let r = dsu.find(i);
        groups.entry(r).or_default().push(i);
    }

    let mut chains = Vec::new();
    for (root, idxs) in groups {
        if idxs.len() < 2 {
            continue;
        }
        let total_events = idxs.len();
        let idxs: Vec<usize> = idxs.into_iter().take(MAX_NODES_PER_CHAIN).collect();
        let mut nodes = Vec::new();
        for &i in &idxs {
            let a = evs[i];
            let extra = match (a.pid, a.ip.as_ref()) {
                (Some(pid), Some(ip)) => format!("PID {pid} · {ip}"),
                (Some(pid), None) => format!("PID {pid}"),
                (None, Some(ip)) => ip.clone(),
                (None, None) => classify(a).label().to_string(),
            };
            nodes.push(FlowNode {
                id: format!("ev-{}", a.id),
                label: a.title.clone(),
                sub: format!("{} · {}", a.time, extra),
                kind: classify(a),
                severity: a.severity,
                pid: a.pid,
                path: crate::domain::flow::extract_path_from_detail(&a.detail),
            });
        }
        let mut edges = Vec::new();
        let mut reasons: Vec<String> = Vec::new();
        for pair in idxs.windows(2) {
            let a = evs[pair[0]];
            let b = evs[pair[1]];
            let mut rel = String::from("关联");
            let mut rel_kind = "关联";
            if a.pid.is_some() && a.pid == b.pid {
                rel = "同进程".into();
                rel_kind = "同进程";
            } else if let (Some(pa), Some(pb)) = (a.pid, b.pid) {
                let anca = ancestors_of(pa);
                let ancb = ancestors_of(pb);
                if anca.contains(&pb) || ancb.contains(&pa) {
                    rel = "父子/同进程树".into();
                    rel_kind = "同进程树";
                }
            }
            if rel == "关联" {
                if let (Some(ia), Some(ib)) = (&a.ip, &b.ip) {
                    if ia.eq_ignore_ascii_case(ib) {
                        rel = "同源 IP".into();
                        rel_kind = "同源 IP";
                    }
                }
            }
            if rel == "关联" && time_gap(&a.time, &b.time) <= NEAR_FILE_WINDOW {
                rel = "时间相邻".into();
                rel_kind = "时间相邻";
            }
            if !reasons.contains(&rel_kind.to_string()) {
                reasons.push(rel_kind.to_string());
            }
            edges.push(FlowEdge {
                from: format!("ev-{}", a.id),
                to: format!("ev-{}", b.id),
                label: rel,
            });
        }
        let severity = idxs
            .iter()
            .map(|&i| evs[i].severity)
            .max_by_key(|s| s.weight())
            .unwrap_or(Severity::Info);
        let primary = idxs
            .iter()
            .find_map(|&i| evs[i].pid.and_then(|p| proc_name.get(&p).cloned()))
            .or_else(|| idxs.iter().find_map(|&i| evs[i].ip.clone()))
            .unwrap_or_else(|| format!("关联事件组 #{}", root));
        let title = if severity.weight() >= Severity::High.weight() {
            format!("疑似同一操作链 · {primary}")
        } else {
            format!("关联事件链 · {primary}")
        };
        chains.push(FlowChain {
            id: format!("chain-{root}"),
            title,
            reason: format!("依据：{}（共 {} 个事件）", reasons.join(" + "), total_events),
            severity,
            nodes,
            edges,
            total_events,
        });
    }

    chains.sort_by(|a, b| {
        b.severity
            .weight()
            .cmp(&a.severity.weight())
            .then(b.total_events.cmp(&a.total_events))
    });
    chains.truncate(MAX_CHAINS);
    chains
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_alert(id: u64, time: &str, cat: &str, title: &str, pid: Option<u32>, ip: Option<&str>) -> Alert {
        Alert {
            id,
            time: time.into(),
            severity: Severity::Critical,
            category: cat.into(),
            title: title.into(),
            detail: String::new(),
            pid,
            ip: ip.map(|s| s.to_string()),
            auto_action: String::new(),
            acknowledged: false,
            attack: Vec::new(),
        }
    }

    fn snap_with_procs() -> Snapshot {
        Snapshot {
            procs: vec![
                ProcInfo {
                    process_id: 100,
                    parent_process_id: 1,
                    name: "w3wp.exe".into(),
                    executable_path: None,
                    command_line: None,
                },
                ProcInfo {
                    process_id: 200,
                    parent_process_id: 100,
                    name: "MSBuild.exe".into(),
                    executable_path: None,
                    command_line: None,
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn correlates_same_pid_events_in_time_order() {
        let snap = snap_with_procs();
        let mut alerts = vec![
            mk_alert(2, "22:02:00", "网络", "连接 C2", Some(200), Some("203.0.113.66")),
            mk_alert(1, "22:01:00", "进程", "可疑进程启动", Some(200), None),
        ];
        alerts.reverse(); // 模拟 Shared 最新在前
        let chains = build_chains(&snap, &alerts);
        assert_eq!(chains.len(), 1);
        let c = &chains[0];
        assert_eq!(c.nodes.len(), 2);
        assert_eq!(c.nodes[0].label, "可疑进程启动");
        assert_eq!(c.nodes[1].label, "连接 C2");
        assert_eq!(c.edges[0].label, "同进程");
    }

    #[test]
    fn correlates_parent_child_process_tree() {
        let snap = snap_with_procs();
        let alerts = vec![
            mk_alert(3, "22:03:00", "文件", "蜜罐被修改", Some(200), None),
            mk_alert(2, "22:02:00", "持久化", "创建计划任务", Some(100), None),
            mk_alert(1, "21:00:00", "进程", "无关进程", Some(999), None),
        ];
        let chains = build_chains(&snap, &alerts);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].nodes.len(), 2);
        assert_eq!(chains[0].edges[0].label, "父子/同进程树");
    }

    #[test]
    fn correlates_same_ip_and_ignores_unrelated() {
        let snap = Snapshot::default();
        let alerts = vec![
            mk_alert(1, "10:00:00", "网络", "外联 A", None, Some("1.2.3.4")),
            mk_alert(2, "10:05:00", "网络", "外联 B", None, Some("1.2.3.4")),
            mk_alert(3, "12:00:00", "进程", "孤立事件", Some(42), None),
        ];
        let chains = build_chains(&snap, &alerts);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].nodes.len(), 2);
        assert!(chains[0].nodes.iter().all(|n| n.label.starts_with("外联")));
    }
}

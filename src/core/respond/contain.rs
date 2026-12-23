//! 勒索行为判定后的告警与进程树遏制 / Alerting and process-tree containment for behavior verdicts
//!
//! 勒索软件常见做法是主进程派生多个加密工作进程，或由脚本宿主拉起加密器。只处置一个
//! PID 时其它工作进程会继续加密；直接结束根进程则会让子进程变成孤儿、脱离进程树。
//! 本模块在行为引擎给出「勒索」判定后：
//! 1. 以严重告警记录全部证据（分值、指标、样例文件、归因来源）
//! 2. **先冻结后处置**：先挂起根进程（使其无法再派生），再用实时进程表枚举全部后代并逐个挂起；
//!    配置为「结束」时，在整棵树冻结后再逐个结束
//! 3. 根进程是会话级系统进程（explorer / launchd / services 等）时绝不展开整棵树：
//!    进程组归因只处置实际写入的工作进程，单进程归因则放弃处置
//! 4. 文件共享服务（smbd / nfsd 等）是远程加密的「代写者」，不挂起，提示取消共享
//!
//! 遏制遵循与其它自动处置相同的总开关：演示模式、暂停防护、体验期只读模式均不执行。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use crate::core::attribution::{self, Attribution, Confidence};
use crate::core::detect::ransom_behavior::{Actor, Indicator, Level, Verdict};
use crate::core::respond::guard;
use crate::core::util::text::truncate;
use crate::core::watch::filters::ten_min_bucket;
use crate::model::*;
use crate::platform;

/// 单次遏制最多处理的进程数（防止异常进程树导致长时间阻塞）
pub const MAX_TREE: usize = 64;

/// 代表远程客户端写文件的共享服务进程：远程加密时它们是主导写入者，但不应被挂起
const SHARE_SERVICES: &[&str] = &["smbd", "nfsd", "afpd", "netbiosd", "srvsvc", "system"];

/// 会话级根进程：其子树包含用户的全部应用，绝不整棵冻结
const SESSION_ROOTS: &[&str] = &[
    "launchd",
    "kernel_task",
    "loginwindow",
    "windowserver",
    "finder",
    "dock",
    "terminal",
    "iterm2",
    "sshd",
    "login",
    "explorer",
    "services",
    "svchost",
    "wininit",
    "winlogon",
    "userinit",
    "smss",
    "csrss",
    "lsass",
    "taskhostw",
    "sihost",
    "conhost",
    "windowsterminal",
];

fn base_name(name: &str) -> String {
    name.rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim_end_matches(".exe")
        .trim_end_matches(".app")
        .to_ascii_lowercase()
}

/// 进程是否为文件共享服务
pub fn is_share_service(name: &str) -> bool {
    SHARE_SERVICES.contains(&base_name(name).as_str())
}

/// 进程是否为会话级根进程（不可整棵冻结）
pub fn is_session_root(pid: u32, name: &str, exe: &str) -> bool {
    pid <= 1
        || SESSION_ROOTS.contains(&base_name(name).as_str())
        || (!exe.is_empty() && SESSION_ROOTS.contains(&base_name(exe).as_str()))
        || guard::ensure_killable(pid, (!exe.is_empty()).then_some(exe)).is_err()
}

/// 收集 `root` 及其全部后代（广度优先，先根后子），最多 [`MAX_TREE`] 个
pub fn process_tree(procs: &[ProcInfo], root: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if p.process_id != p.parent_process_id {
            children.entry(p.parent_process_id).or_default().push(p.process_id);
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([root]);
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) || out.len() >= MAX_TREE {
            continue;
        }
        out.push(pid);
        if let Some(kids) = children.get(&pid) {
            let mut kids = kids.clone();
            kids.sort_unstable();
            queue.extend(kids);
        }
    }
    out
}

/// 处置目标
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub pid: u32,
    pub source: &'static str,
    /// 进程组归因时实际写入的工作进程
    pub members: Vec<u32>,
}

/// 判定处置目标：确定 PID 直接使用；匿名桶仅在高置信度写入归因时使用推断 PID
pub fn resolve_target(verdict: &Verdict, attribution: Option<&Attribution>) -> Option<Target> {
    match verdict.actor {
        Actor::Pid(pid) => Some(Target {
            pid,
            source: "事件携带 PID",
            members: Vec::new(),
        }),
        Actor::Unattributed => attribution
            .filter(|a| a.confidence == Confidence::High)
            .map(|a| Target {
                pid: a.pid,
                source: if a.group {
                    "磁盘写入归因（同父进程组，高置信度）"
                } else {
                    "磁盘写入归因（高置信度）"
                },
                members: if a.group { a.members.clone() } else { Vec::new() },
            }),
    }
}

/// 遏制计划：需要先冻结的「根」（各自的子树会被展开）
#[derive(Clone, Debug, PartialEq)]
pub enum Plan {
    /// 冻结这些根及其全部后代
    Trees(Vec<u32>),
    /// 根为会话级系统进程且没有可单独处置的工作进程
    Refused(String),
}

/// 根据目标与根进程身份决定遏制范围（纯函数，便于测试）
pub fn plan_for(target: &Target, root_name: &str, root_exe: &str) -> Plan {
    if is_session_root(target.pid, root_name, root_exe) {
        if target.members.is_empty() {
            return Plan::Refused(format!(
                "归因进程 {} (PID {}) 为会话级系统进程，已放弃自动处置以免冻结整个会话",
                if root_name.is_empty() { "?" } else { root_name },
                target.pid
            ));
        }
        return Plan::Trees(target.members.clone());
    }
    Plan::Trees(vec![target.pid])
}

/// 查询进程镜像：优先快照，其次实时查询
fn exe_of(procs: &[ProcInfo], pid: u32) -> Option<String> {
    procs
        .iter()
        .find(|p| p.process_id == pid)
        .and_then(|p| p.executable_path.clone())
        .or_else(|| platform::process_identity(pid).map(|(_, exe)| exe))
}

/// 执行冻结 / 结束：先冻结每个根，再枚举实时后代逐个冻结；结束模式在全部冻结后再结束
fn execute(roots: &[u32], procs: &[ProcInfo], kill: bool) -> (Vec<u32>, Vec<u32>, Vec<String>) {
    let mut frozen = Vec::new();
    let mut killed = Vec::new();
    let mut failed = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut freeze = |pid: u32, frozen: &mut Vec<u32>, failed: &mut Vec<String>| {
        if !seen.insert(pid) || seen.len() > MAX_TREE {
            return;
        }
        let exe = exe_of(procs, pid);
        match platform::suspend_process(pid, exe.as_deref()) {
            Ok(_) => frozen.push(pid),
            Err(e) => failed.push(format!("挂起 PID {pid}: {}", truncate(&e, 80))),
        }
    };
    for root in roots {
        // 根先冻结：此后它无法再派生新进程，枚举到的后代是完整的
        freeze(*root, &mut frozen, &mut failed);
        let live = attribution::list_procs();
        let mut kids = attribution::descendants(&live, *root, MAX_TREE);
        // 实时表缺失时（权限 / 平台不支持）回退到快照中的父子关系
        for k in process_tree(procs, *root).into_iter().skip(1) {
            if !kids.contains(&k) {
                kids.push(k);
            }
        }
        for k in kids {
            freeze(k, &mut frozen, &mut failed);
        }
    }
    if kill {
        // 子进程先结束，避免根进程退出后子进程被收养、身份校验失效
        for pid in frozen.iter().rev() {
            let exe = exe_of(procs, *pid);
            match platform::kill_process(*pid, exe.as_deref()) {
                Ok(_) => killed.push(*pid),
                Err(e) => failed.push(format!("结束 PID {pid}: {}", truncate(&e, 80))),
            }
        }
    }
    (frozen, killed, failed)
}

fn join_pids(pids: &[u32]) -> String {
    pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

/// 处理一次行为引擎判定：告警 + （勒索等级时）进程树遏制
pub fn on_verdict(shared: &Arc<Mutex<Shared>>, verdict: &Verdict, attribution: Option<&Attribution>) {
    if verdict.level == Level::None {
        return;
    }
    let target = resolve_target(verdict, attribution);
    let bucket = ten_min_bucket();
    // 新启动的勒索进程往往还不在最近一次进程快照中：持锁前直接向内核查询镜像路径，
    // 平台层挂起前仍会再次比对镜像，防止 PID 复用误伤
    let live_identity = target.as_ref().and_then(|t| platform::process_identity(t.pid));

    // 第一段（持锁）：写告警、计算遏制计划
    let (alert_id, plan, procs, settings) = {
        let mut s = shared.lock().unwrap();
        let settings = s.settings.clone();
        let (root_name, root_exe, live) = match &target {
            Some(t) => match s.procs.iter().find(|p| p.process_id == t.pid) {
                Some(p) => (p.name.clone(), p.executable_path.clone().unwrap_or_default(), false),
                None => live_identity
                    .clone()
                    .map(|(n, e)| (n, e, true))
                    .unwrap_or_default(),
            },
            None => Default::default(),
        };
        let share_service = target.is_some() && (is_share_service(&root_name) || is_share_service(&root_exe));
        let proc_desc = match &target {
            Some(t) if root_name.is_empty() => format!("PID {}（进程已退出或无权查询）", t.pid),
            Some(t) => format!(
                "{} (PID {}) {}{}",
                root_name,
                t.pid,
                truncate(&root_exe, 160),
                if live { "（实时查询）" } else { "" }
            ),
            None => "未归因".to_string(),
        };
        let source = target.as_ref().map(|t| t.source).unwrap_or("无");
        let attr_note = attribution
            .filter(|_| verdict.actor == Actor::Unattributed)
            .map(|a| format!(" | {}", a.describe()))
            .unwrap_or_default();
        let ransomware = verdict.level == Level::Ransomware;
        let title = match (ransomware, target.is_some()) {
            (true, true) => "行为引擎: 进程正在执行勒索加密（多证据确认）",
            (true, false) => "行为引擎: 检测到勒索加密行为（未能归因进程）",
            (false, _) => "行为引擎: 疑似勒索行为（证据累积中）",
        };
        let mut attack = vec!["T1486".to_string()];
        if verdict
            .indicators
            .iter()
            .any(|(i, _)| matches!(i, Indicator::MassDelete | Indicator::OutOfPlace))
        {
            attack.push("T1485".into());
        }
        if verdict.indicators.iter().any(|(i, _)| *i == Indicator::Precursor) {
            attack.push("T1490".into());
        }
        let detail = format!(
            "进程: {} | 归因: {}{} | 评分 {}{} | 证据: {} | 涉及目录 {} 个 | 样例: {}{}",
            proc_desc,
            source,
            attr_note,
            verdict.score,
            if verdict.dampened { "（良性工具已降权）" } else { "" },
            verdict.reasons(),
            verdict.dirs,
            verdict
                .samples
                .iter()
                .map(|x| truncate(x, 120))
                .collect::<Vec<_>>()
                .join(", "),
            if share_service {
                " | 写入者为文件共享服务：加密可能来自远程客户端，建议立即取消共享并排查访问来源"
            } else if target.is_none() && ransomware {
                " | 建议启用 ESF / minifilter 以获得精确 PID 归因"
            } else {
                ""
            }
        );
        let actor_key = target
            .as_ref()
            .map(|t| t.pid.to_string())
            .unwrap_or_else(|| "anon".into());
        let id = s.raise_tagged(
            if ransomware { Severity::Critical } else { Severity::High },
            "文件",
            title,
            &detail,
            target.as_ref().map(|t| t.pid),
            None,
            format!("rb:{actor_key}:{:?}:{bucket}", verdict.level),
            attack,
        );
        if let Some(t) = &target {
            for pid in std::iter::once(t.pid).chain(t.members.iter().copied()) {
                s.danger_pids.insert(pid);
                s.danger_reason.insert(
                    pid,
                    format!("勒索行为评分 {}：{}", verdict.score, truncate(&verdict.reasons(), 120)),
                );
            }
        }
        refresh_risk(&mut s);

        let may_respond = ransomware
            && !share_service
            && !settings.demo
            && settings.shield_enabled
            && (settings.auto_suspend || settings.auto_kill)
            && !crate::core::trial::restricted();
        let plan = match (&target, may_respond) {
            (Some(t), true) => Some(plan_for(t, &root_name, &root_exe)),
            _ => None,
        };
        (id, plan, s.procs.clone(), settings)
    };

    // 首次可疑即打保护性快照（全局节流），为挂起前已被加密的文件保留还原点
    if alert_id.is_some() {
        crate::core::respond::snapshot::protect(shared, verdict.samples.first().cloned());
    }
    let (Some(alert_id), Some(plan)) = (alert_id, plan) else {
        return;
    };
    let roots = match plan {
        Plan::Trees(roots) => roots,
        Plan::Refused(reason) => {
            let mut s = shared.lock().unwrap();
            s.set_alert_auto_action(alert_id, &reason);
            s.log(format!("行为引擎自动遏制: {reason}"));
            return;
        }
    };

    // 第二段（不持锁）：冻结 / 结束，身份校验与受保护进程检查在平台层完成
    let kill = !settings.auto_suspend && settings.auto_kill;
    let (frozen, killed, failed) = execute(&roots, &procs, kill);

    let mut msg = String::new();
    if kill && !killed.is_empty() {
        msg.push_str(&format!("已冻结并结束勒索进程树 {} 个进程（{}）", killed.len(), join_pids(&killed)));
    } else if !frozen.is_empty() {
        msg.push_str(&format!(
            "已挂起勒索进程树 {} 个进程（{}），可在活动监视中恢复或结束",
            frozen.len(),
            join_pids(&frozen)
        ));
    }
    if !failed.is_empty() {
        if !msg.is_empty() {
            msg.push('；');
        }
        msg.push_str(&format!("处置失败: {}", failed.join("；")));
    }
    let mut s = shared.lock().unwrap();
    s.set_alert_auto_action(alert_id, &msg);
    s.log(format!("行为引擎自动遏制: {msg}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, name: &str) -> ProcInfo {
        ProcInfo {
            process_id: pid,
            parent_process_id: ppid,
            name: name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn tree_is_root_first_and_bounded() {
        let procs = vec![
            proc(1, 0, "launchd"),
            proc(100, 1, "locker"),
            proc(101, 100, "worker"),
            proc(102, 100, "worker"),
            proc(103, 101, "sub"),
            proc(200, 1, "other"),
            proc(300, 300, "self-parent"),
        ];
        assert_eq!(process_tree(&procs, 100), vec![100, 101, 102, 103]);
        assert_eq!(process_tree(&procs, 300), vec![300]);
        let cyc = vec![proc(10, 11, "a"), proc(11, 10, "b")];
        assert_eq!(process_tree(&cyc, 10), vec![10, 11]);
    }

    #[test]
    fn share_services_are_recognized() {
        assert!(is_share_service("/usr/sbin/smbd"));
        assert!(is_share_service("System"));
        assert!(!is_share_service("C:\\Users\\a\\locker.exe"));
    }

    fn verdict(actor: Actor) -> Verdict {
        Verdict {
            actor,
            level: Level::Ransomware,
            score: 90,
            indicators: vec![(Indicator::FormatDestroyed, 6), (Indicator::UniformNewExt, 6)],
            samples: vec!["/d/a.docx.zz".into()],
            dirs: 3,
            dampened: false,
        }
    }

    fn attr(confidence: Confidence, group: bool) -> Attribution {
        Attribution {
            pid: 55,
            bytes: 1 << 24,
            bytes_per_sec: 1 << 24,
            share: 0.9,
            confidence,
            group,
            members: if group { vec![56, 57] } else { vec![55] },
        }
    }

    #[test]
    fn target_resolution_requires_high_confidence_for_inference() {
        let high = attr(Confidence::High, false);
        let low = attr(Confidence::Low, false);
        assert_eq!(resolve_target(&verdict(Actor::Pid(7)), Some(&high)).unwrap().pid, 7);
        assert_eq!(resolve_target(&verdict(Actor::Unattributed), Some(&high)).unwrap().pid, 55);
        assert!(resolve_target(&verdict(Actor::Unattributed), Some(&low)).is_none());
        assert!(resolve_target(&verdict(Actor::Unattributed), None).is_none());
        let g = resolve_target(&verdict(Actor::Unattributed), Some(&attr(Confidence::High, true))).unwrap();
        assert_eq!(g.members, vec![56, 57]);
    }

    #[test]
    fn session_roots_are_never_frozen_as_a_tree() {
        let single = Target { pid: 900, source: "x", members: vec![] };
        assert_eq!(plan_for(&single, "locker", "/tmp/locker"), Plan::Trees(vec![900]));
        assert!(matches!(plan_for(&single, "explorer.exe", "C:\\Windows\\explorer.exe"), Plan::Refused(_)));
        assert!(matches!(plan_for(&single, "Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"), Plan::Refused(_)));
        // 进程组归因到会话根时，只处置实际写入的工作进程
        let group = Target { pid: 900, source: "x", members: vec![901, 902] };
        assert_eq!(plan_for(&group, "explorer.exe", ""), Plan::Trees(vec![901, 902]));
        assert_eq!(plan_for(&group, "python3", "/usr/bin/python3"), Plan::Trees(vec![900]));
        let launchd = Target { pid: 1, source: "x", members: vec![] };
        assert!(matches!(plan_for(&launchd, "launchd", "/sbin/launchd"), Plan::Refused(_)));
    }

    #[test]
    fn demo_mode_raises_alert_without_response() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = true;
            s.settings.shield_enabled = true;
            s.procs = vec![proc(4242, 1, "locker")];
        }
        on_verdict(&shared, &verdict(Actor::Pid(4242)), None);
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title.contains("行为引擎")).expect("alert");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.pid, Some(4242));
        assert!(a.auto_action.is_empty());
        assert!(a.detail.contains("文件格式头被破坏"));
        assert!(s.danger_pids.contains(&4242));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn execute_freezes_root_then_live_children_then_kills() {
        // 真实进程树：sh 派生两个 sleep，快照为空（模拟新启动的进程）
        let mut root = std::process::Command::new("/bin/sh")
            .args(["-c", "/bin/sleep 30 & /bin/sleep 30 & wait"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let rp = root.id();
        let (frozen, killed, failed) = execute(&[rp], &[], true);
        let _ = root.kill();
        let _ = root.wait();
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(frozen.first(), Some(&rp));
        assert_eq!(frozen.len(), 3, "frozen={frozen:?}");
        assert_eq!(killed.len(), 3);
    }
}

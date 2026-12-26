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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::engine::detect::attribution::{self, Attribution, Confidence, Linkage};
use crate::engine::detect::ransom_behavior::{Actor, Indicator, Level, Verdict};
use crate::engine::respond::guard;
use crate::util::text::truncate;
use crate::engine::sensors::watch::filters::ten_min_bucket;
use crate::domain::*;
use crate::platform;
use crate::engine::state::Shared;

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

/// 常被勒索借用的 Windows 系统工具：即使位于 System32 也照常处置
const WINDOWS_LOLBINS: &[&str] = &[
    "powershell", "pwsh", "cmd", "rundll32", "regsvr32", "mshta", "wscript", "cscript",
    "certutil", "msiexec", "cipher", "bitsadmin", "installutil", "msbuild", "wmic", "forfiles",
];

/// 操作系统自带组件（macOS 受 SIP 保护的系统目录 / Windows 系统目录，常被借用的工具除外）
///
/// 这些镜像本身不可能是勒索程序；当归因只是**推断**时（磁盘写入差分），
/// 指向它们几乎一定是被常驻写入（虚拟机、索引、更新）误导，不作为自动处置依据。
pub fn is_os_component(exe: &str) -> bool {
    if exe.is_empty() {
        return false;
    }
    let lower = exe.replace('\\', "/").to_ascii_lowercase();
    if ["/system/library/", "/system/applications/", "/usr/libexec/"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return true;
    }
    let windows_sys = ["/windows/system32/", "/windows/syswow64/"]
        .iter()
        .any(|p| lower.get(2..).is_some_and(|rest| rest.starts_with(p)));
    windows_sys && !WINDOWS_LOLBINS.contains(&base_name(&lower).as_str())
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
    /// 由磁盘写入推断（而非事件携带的 PID）
    pub inferred: bool,
}

/// 判定处置目标：确定 PID 直接使用；匿名桶仅在高置信度写入归因时使用推断 PID
pub fn resolve_target(verdict: &Verdict, attribution: Option<&Attribution>) -> Option<Target> {
    match verdict.actor {
        Actor::Pid(pid) => Some(Target {
            pid,
            source: "事件携带 PID",
            members: Vec::new(),
            inferred: false,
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
                inferred: true,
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
    if target.inferred && target.members.is_empty() && is_os_component(root_exe) {
        return Plan::Refused(format!(
            "推断归因指向操作系统组件 {} (PID {})，可能是被常驻写入（虚拟机 / 索引 / 更新）误导，已放弃自动处置",
            if root_name.is_empty() { "?" } else { root_name },
            target.pid
        ));
    }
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

/// 推断归因的写入句柄确认窗口（连续检查，期间占用一个核）
const LINK_TIMEOUT: Duration = Duration::from_secs(3);

/// 受害文件所在目录（去重，最多 256 个）
fn victim_dirs(verdict: &Verdict) -> Vec<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = crate::engine::sensors::watch::behavior_feed::affected(verdict.actor)
        .into_iter()
        .filter_map(|a| a.current.parent().map(|p| p.to_path_buf()))
        .chain(
            verdict
                .samples
                .iter()
                .filter_map(|s| std::path::Path::new(s).parent().map(|p| p.to_path_buf())),
        )
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs.truncate(256);
    dirs
}

/// 推断归因在处置前必须得到直接证据：候选进程以写入方式打开着受害目录中的文件。
///
/// 磁盘写入量只说明「谁在大量写盘」：与攻击同时启动的编译 / 同步任务会被误认为加密进程。
/// 在归因目标与超额写入排名前列的进程中确认真正的写入者；确认到其它进程时改为处置它，
/// 都未确认时放弃推断目标（不点名、不处置）。平台不支持句柄枚举时维持原判定。
fn confirm_inferred(
    shared: &Arc<Mutex<Shared>>,
    verdict: &Verdict,
    attribution: Option<&Attribution>,
    target: &mut Option<Target>,
) -> String {
    if verdict.level != Level::Ransomware {
        return String::new();
    }
    let respond = {
        let s = shared.lock().unwrap();
        !s.settings.demo && s.settings.shield_enabled && (s.settings.auto_suspend || s.settings.auto_kill)
    };
    if !respond {
        return String::new();
    }
    let Some(t) = target.clone() else {
        return if verdict.actor == Actor::Unattributed {
            find_writer_without_attribution(verdict, target)
        } else {
            String::new()
        };
    };
    if !t.inferred {
        return String::new();
    }
    let mut cands: Vec<u32> = if t.members.is_empty() { vec![t.pid] } else { t.members.clone() };
    for c in attribution.map(|a| a.candidates.clone()).unwrap_or_default() {
        if !cands.contains(&c) && c != t.pid {
            cands.push(c);
        }
    }
    let dirs = victim_dirs(verdict);
    match attribution::confirm_writer(&cands, &dirs, LINK_TIMEOUT) {
        Linkage::Confirmed(pid) if pid == t.pid || t.members.contains(&pid) => {
            format!(" | 写入句柄确认: PID {pid} 以写入方式打开受害目录中的文件")
        }
        Linkage::Confirmed(pid) => {
            let note = format!(
                " | 写入句柄确认: 写盘量最大的 PID {} 未写受害文件，实际写入者为 PID {pid}，已改为处置该进程",
                t.pid
            );
            *target = Some(Target {
                pid,
                source: "磁盘写入归因（写入句柄确认）",
                members: Vec::new(),
                inferred: true,
            });
            note
        }
        Linkage::NotFound => {
            *target = None;
            // 写盘量最大的进程（如同时运行的虚拟机、同步盘）与攻击者无关时，不等下一轮重试：
            // 直接在所有正在写盘的进程里找持有受害目录写入句柄的那个
            let found = find_writer_without_attribution(verdict, target);
            if target.is_some() {
                format!(" | 推断归因 PID {} 未写受害文件{found}", t.pid)
            } else {
                format!(
                    " | 推断归因 PID {} 及其它正在写盘的进程均未在受害目录中持有写入句柄（可能是同时运行的编译 / 同步任务），已放弃自动处置",
                    t.pid
                )
            }
        }
        Linkage::Unsupported => String::new(),
    }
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
/// 告警并按需遏制；返回实际被冻结 / 结束的根进程（未处置时为 None）
pub fn on_verdict(shared: &Arc<Mutex<Shared>>, verdict: &Verdict, attribution: Option<&Attribution>) -> Option<u32> {
    if verdict.level == Level::None {
        return None;
    }
    let mut target = resolve_target(verdict, attribution);
    let bucket = ten_min_bucket();
    let mut link_note = confirm_inferred(shared, verdict, attribution, &mut target);
    // 「可疑」等级不做写入句柄确认：磁盘写入占比推断只是线索（编辑器、同步盘等常驻写入者也会占大头），
    // 不点名、不标记危险进程，只在详情里注明推断结果；勒索等级仍先确认实际写入者再处置
    if verdict.level != Level::Ransomware {
        if let Some(t) = target.as_ref().filter(|t| t.inferred) {
            link_note.push_str(&format!(" | 写盘推断指向 PID {}（未经写入句柄确认，未标记）", t.pid));
            target = None;
        }
    }
    // 匿名判定靠写入句柄才定位到具体进程：剔除该进程启动之前就存在的上下文证据再评一次。
    // 先前无关活动（删除放有诱饵的文件夹、投放说明文件）的残留不能算到刚启动的进程头上
    let mut rescored: Option<Verdict> = None;
    if verdict.actor == Actor::Unattributed && verdict.level == Level::Ransomware {
        if let Some(t) = &target {
            match crate::engine::sensors::watch::behavior_feed::rescore_anon_since(t.pid) {
                Some(None) => {
                    if crate::engine::sensors::watch::behavior_feed::debug_on() {
                        eprintln!("[behavior] on_verdict: 剔除 PID {} 启动前证据后无证据，放弃", t.pid);
                    }
                    return None;
                }
                // 等级不变时也用剔除后的判定：告警里只列这个进程自己的证据
                Some(Some(v)) if v.level <= verdict.level => rescored = Some(v),
                _ => {}
            }
        }
    }
    // 只换判定内容，处置目标仍以写入句柄确认的结果为准
    let verdict: &Verdict = rescored.as_ref().unwrap_or(verdict);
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
        // 推断归因指向操作系统组件：几乎一定是被常驻写入误导，按未归因处理，
        // 既不点名、不标记危险进程，也不处置；归因改善后由补做处置接手
        let mut ignored_note = String::new();
        if let Some(t) = &target {
            if t.inferred && t.members.is_empty() && is_os_component(&root_exe) {
                ignored_note = format!(
                    " | 已忽略指向系统组件 {} (PID {}) 的推断归因（可能被虚拟机 / 索引等常驻写入误导）",
                    if root_name.is_empty() { "?" } else { &root_name },
                    t.pid
                );
                target = None;
            }
        }
        let (root_name, root_exe) = if target.is_some() { (root_name, root_exe) } else { Default::default() };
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
        ) + &ignored_note + &link_note;
        // 未归因时按受害目录区分去重键：固定的 "anon" 会让 10 分钟内的第二起攻击被整个吞掉
        let actor_key = target
            .as_ref()
            .map(|t| t.pid.to_string())
            .unwrap_or_else(|| anon_key(verdict));
        let mut id = s.raise_tagged(
            if ransomware { Severity::Critical } else { Severity::High },
            "文件",
            title,
            &detail,
            target.as_ref().map(|t| t.pid),
            None,
            format!("rb:{actor_key}:{:?}:{bucket}", verdict.level),
            attack.clone(),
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
            && !crate::services::trial::restricted();
        let plan = match (&target, may_respond) {
            (Some(t), true) => Some(plan_for(t, &root_name, &root_exe)),
            _ => None,
        };
        // 告警去重只用于降噪，绝不能吞掉处置：要动手时另起一条带处置记录的告警
        if id.is_none() && plan.is_some() {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            id = s.raise_tagged(
                Severity::Critical,
                "文件",
                title,
                &detail,
                target.as_ref().map(|t| t.pid),
                None,
                format!("rb:{actor_key}:act:{nanos}"),
                attack,
            );
        }
        (id, plan, s.procs.clone(), settings)
    };

    // 首次可疑即打保护性快照（全局节流），为挂起前已被加密的文件保留还原点
    if alert_id.is_some() {
        crate::engine::respond::snapshot::protect(shared, verdict.samples.first().cloned());
    }
    let (Some(alert_id), Some(plan)) = (alert_id, plan) else {
        return None;
    };
    let roots = match plan {
        Plan::Trees(roots) => roots,
        Plan::Refused(reason) => {
            let mut s = shared.lock().unwrap();
            s.set_alert_auto_action(alert_id, &reason);
            s.log(format!("行为引擎自动遏制: {reason}"));
            return None;
        }
    };

    // 回滚清单须在处置前取出：结束模式下进程退出事件会清掉该主体的评分状态
    let affected = if settings.auto_rollback {
        crate::engine::sensors::watch::behavior_feed::affected(verdict.actor)
    } else {
        Vec::new()
    };

    // 第二段（不持锁）：冻结 / 结束，身份校验与受保护进程检查在平台层完成
    let kill = !settings.auto_suspend && settings.auto_kill;
    let (frozen, killed, failed) = execute(&roots, &procs, kill);
    // 冻结的进程仍存活、累计写入量仍最大：从写入归因中排除，免得下一个攻击者被算到它头上
    crate::engine::detect::attribution::mark_contained(&frozen);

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
    drop(s);

    // 写入者已停下（根进程冻结 / 已结束）才回滚：否则边还原边被加密
    let stopped = roots.iter().all(|r| frozen.contains(r) || killed.contains(r));
    if stopped {
        let shared = shared.clone();
        let actor = verdict.actor;
        let rollback = settings.auto_rollback;
        std::thread::spawn(move || {
            // 挂起瞬间正在加密的文件，其事件此刻往往还在队列里：等事件排空后补取清单
            std::thread::sleep(DRAIN_DELAY);
            let mut affected = merge_affected(affected, crate::engine::sensors::watch::behavior_feed::affected(actor));
            // 晚到事件可能落进了匿名桶（匿名判定遏制后桶已清空，排队中的事件会重新填进去），
            // 按受害目录认领回来。不开回滚也要认领，否则这些残留会被并进下一次无关攻击的回滚清单
            let dirs = affected_dirs(&affected);
            affected = merge_affected(affected, crate::engine::sensors::watch::behavior_feed::claim_anonymous(&dirs));
            // 事件仍可能漏到（挂起瞬间改写了内容、还没来得及改名）：直接复查受害目录兜底
            let swept = sweep_victim_dirs(&dirs, &affected, std::time::SystemTime::now());
            affected = merge_affected(affected, swept);
            crate::engine::sensors::watch::behavior_feed::forget_anonymous();
            if rollback && !affected.is_empty() {
                run_rollback(&shared, alert_id, &msg, &affected);
            }
        });
    }
    let acted = frozen.first().or(killed.first()).copied();
    if stopped {
        roots.first().copied().or(acted)
    } else {
        acted
    }
}

/// 写盘推断没有结果时（同时有大量其它写盘、或加密器写入量小），
/// 从「此刻正在写盘的进程」中找出以写入方式打开受害目录文件的那个
fn find_writer_without_attribution(verdict: &Verdict, target: &mut Option<Target>) -> String {
    // 只认近期确有文件被加密的目录：匿名桶的样例可能混入同时进行的正常写入
    let dirs = recent_encrypted_dirs(
        &crate::engine::sensors::watch::behavior_feed::affected(verdict.actor),
        crate::engine::detect::ransom_behavior::ANON_CONTENT_IDLE,
    );
    if dirs.is_empty() {
        return String::new();
    }
    let (hot, cold) = active_writers(ACTIVE_SAMPLE);
    if hot.is_empty() {
        return String::new();
    }
    let total = hot.len() + cold.len();
    match attribution::confirm_writer_tiered(&hot, &cold, &dirs, LINK_TIMEOUT) {
        Linkage::Confirmed(pid) => {
            let table = attribution::list_procs();
            if let Some((parent, members)) = worker_pool(pid, &table, &attribution::exe_path) {
                let list = members.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                let text = format!(
                    " | 写盘推断无结果，从 {total} 个候选进程中定位到写入者 PID {pid}，属于父进程 PID {parent} 的 {} 个工作进程（{list}）",
                    members.len()
                );
                *target = Some(Target { pid: parent, source: "写入句柄定位（同父进程组）", members, inferred: true });
                return text;
            }
            *target = Some(Target {
                pid,
                source: "写入句柄定位（写盘推断无结果）",
                members: Vec::new(),
                inferred: true,
            });
            format!(" | 写盘推断无结果，从 {total} 个候选进程中定位到以写入方式打开受害文件的 PID {pid}")
        }
        _ => String::new(),
    }
}

/// 定位到的写入者是否为「工作进程池」中的一员：父进程与它是同一个程序，且父进程下有 ≥2 个同程序的子进程
/// （multiprocessing / 自身 fork 出的并行加密线程）。是则返回 (父进程, 全部同程序子进程)，
/// 处置父进程整棵树，避免只冻结一个工作进程、其余继续加密。
/// 父进程是 shell、终端或系统进程时程序不同，不会被提升
fn worker_pool(pid: u32, table: &[(u32, u32)], exe_of: &dyn Fn(u32) -> Option<String>) -> Option<(u32, Vec<u32>)> {
    let ppid = table.iter().find(|(p, _)| *p == pid).map(|(_, pp)| *pp)?;
    if ppid <= 1 || ppid == std::process::id() {
        return None;
    }
    let exe = exe_of(pid)?;
    if exe_of(ppid).as_deref() != Some(exe.as_str()) || is_os_component(&exe) {
        return None;
    }
    let mut members: Vec<u32> = table
        .iter()
        .filter(|(p, pp)| *pp == ppid && exe_of(*p).as_deref() == Some(exe.as_str()))
        .map(|(p, _)| *p)
        .collect();
    if members.len() < 2 {
        return None;
    }
    members.sort_unstable();
    Some((ppid, members))
}

/// 最近 `within` 内被加密文件所在的目录
fn recent_encrypted_dirs(
    affected: &[crate::engine::detect::ransom_behavior::Affected],
    within: Duration,
) -> Vec<std::path::PathBuf> {
    let now = SystemTime::now();
    let mut dirs: Vec<std::path::PathBuf> = affected
        .iter()
        .filter(|a| now.duration_since(a.at).map(|d| d <= within).unwrap_or(true))
        .filter_map(|a| a.current.parent().map(|p| p.to_path_buf()))
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs.truncate(256);
    dirs
}

/// 写入者候选，分成 hot（每轮都查）/ cold（轮换查）两层：
/// 采样间隔内有写盘的进程，加上攻击期间新启动的进程（间歇加密器在采样窗口内可能恰好没写盘）；
/// 新启动的进程与脚本解释器排在前面。排除自身、已冻结进程与内核 / 早期系统进程
fn active_writers(window: Duration) -> (Vec<u32>, Vec<u32>) {
    let a = attribution::sample_all();
    std::thread::sleep(window);
    let b = attribution::sample_all();
    let mut skip = attribution::contained_pids();
    skip.push(std::process::id());
    let now = SystemTime::now();
    let recent = |pid: u32| {
        attribution::started_at(pid)
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age <= RECENT_PROCESS)
    };
    let mut seen: HashSet<u32> = HashSet::new();
    let mut cands: Vec<attribution::WriterCandidate> = Vec::new();
    let mut add = |pid: u32, bytes: u64, is_recent: bool| {
        if pid <= 8 || skip.contains(&pid) || !seen.insert(pid) {
            return;
        }
        let interpreter = attribution::exe_path(pid).is_some_and(|e| attribution::is_interpreter(&e));
        cands.push(attribution::WriterCandidate { pid, bytes, recent: is_recent, interpreter });
    };
    for (pid, s) in &b {
        let Some(before) = a.get(pid) else { continue };
        let d = s.bytes.saturating_sub(before.bytes);
        if d > 0 {
            add(*pid, d, recent(*pid));
        }
    }
    for (pid, _) in attribution::list_procs() {
        if recent(pid) {
            add(pid, 0, true);
        }
    }
    attribution::rank_candidates(cands, MAX_ACTIVE_WRITERS)
}

/// 视为「攻击期间新启动」的进程年龄上限
const RECENT_PROCESS: Duration = Duration::from_secs(120);
const ACTIVE_SAMPLE: Duration = Duration::from_millis(400);
const MAX_ACTIVE_WRITERS: usize = 48;

/// 处置后等待在途文件事件排空的时间
const DRAIN_DELAY: Duration = Duration::from_millis(1500);

/// 复查受害目录，找出事件没有覆盖到的受害文件：
/// - 带着本次攻击追加的陌生后缀（`a.csv.lb3x`），而原文件不在清单里
/// - 内容已被破坏（格式头损坏 / 文本被随机化）的文件
/// 只看受害目录本层，单目录最多复查 [`SWEEP_MAX`] 个文件；诱饵与回滚自身产物跳过
fn sweep_victim_dirs(
    dirs: &[std::path::PathBuf],
    known: &[crate::engine::detect::ransom_behavior::Affected],
    at: std::time::SystemTime,
) -> Vec<crate::engine::detect::ransom_behavior::Affected> {
    use crate::engine::detect::file_probe::probe_file;
    use crate::engine::detect::ransom_behavior::Affected;
    use crate::engine::respond::rollback::{is_decoy, is_rollback_artifact};
    // 本次攻击追加的后缀：current = original + "." + 后缀
    let mut suffixes: HashSet<String> = HashSet::new();
    for a in known {
        let (o, c) = (a.original.to_string_lossy(), a.current.to_string_lossy());
        if let Some(rest) = c.strip_prefix(o.as_ref()).and_then(|r| r.strip_prefix('.')) {
            if !rest.is_empty() && !rest.contains(['/', '\\']) {
                suffixes.insert(rest.to_ascii_lowercase());
            }
        }
    }
    let seen: HashSet<&std::path::Path> = known.iter().flat_map(|a| [a.original.as_path(), a.current.as_path()]).collect();
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for e in rd.flatten().take(SWEEP_MAX) {
            let path = e.path();
            if !e.file_type().is_ok_and(|t| t.is_file()) || seen.contains(path.as_path()) || is_decoy(&path) || is_rollback_artifact(&path) {
                continue;
            }
            let ext = path.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if suffixes.contains(&ext) {
                let original = path.with_extension("");
                if !seen.contains(original.as_path()) {
                    out.push(Affected { original, current: path, at });
                }
                continue;
            }
            let p = probe_file(&path);
            if p.readable && (p.format_destroyed || p.text_randomized) {
                out.push(Affected { original: path.clone(), current: path, at });
            }
        }
    }
    out
}

/// 单个受害目录最多复查的文件数
const SWEEP_MAX: usize = 5000;

/// 受害文件所在目录（去重）
fn affected_dirs(items: &[crate::engine::detect::ransom_behavior::Affected]) -> Vec<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = items
        .iter()
        .flat_map(|a| [a.original.parent(), a.current.parent()])
        .flatten()
        .map(|d| d.to_path_buf())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// 合并处置前后两次取得的受害清单（同一原文件保留最早的加密时间）
fn merge_affected(
    mut a: Vec<crate::engine::detect::ransom_behavior::Affected>,
    b: Vec<crate::engine::detect::ransom_behavior::Affected>,
) -> Vec<crate::engine::detect::ransom_behavior::Affected> {
    for x in b {
        match a.iter_mut().find(|y| y.original == x.original) {
            Some(y) => {
                if x.at < y.at {
                    y.at = x.at;
                }
                y.current = x.current;
            }
            None => a.push(x),
        }
    }
    a
}

/// 未归因判定的去重键：按首个样例的所在目录区分不同攻击
fn anon_key(verdict: &Verdict) -> String {
    use std::hash::{Hash, Hasher};
    let dir = verdict
        .samples
        .first()
        .and_then(|p| std::path::Path::new(p).parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    dir.hash(&mut h);
    format!("anon-{:x}", h.finish())
}

/// 执行回滚并记录结果（告警 + 原告警处置结果追加）
fn run_rollback(
    shared: &Arc<Mutex<Shared>>,
    alert_id: u64,
    contain_msg: &str,
    affected: &[crate::engine::detect::ransom_behavior::Affected],
) {
    use crate::engine::respond::rollback;
    let res = rollback::rollback(affected);
    let mut s = shared.lock().unwrap();
    let (severity, title, detail, short) = match &res {
        Ok(r) => {
            let list = |v: &[std::path::PathBuf]| {
                v.iter().take(8).map(|p| truncate(&p.display().to_string(), 120)).collect::<Vec<_>>().join(", ")
            };
            let restored: Vec<std::path::PathBuf> = r.restored.iter().map(|(p, _)| p.clone()).collect();
            let sources: HashSet<&str> = r.restored.iter().map(|(_, l)| l.as_str()).collect();
            let mut detail = format!("受害文件 {} 个：{}", affected.len(), r.summary());
            if !restored.is_empty() {
                detail.push_str(&format!(
                    " | 还原来源: {} | 已还原: {}",
                    sources.into_iter().collect::<Vec<_>>().join(", "),
                    list(&restored)
                ));
                detail.push_str(" | 被加密的版本已改名保留为 .rg-encrypted，确认无误后可删除");
            }
            if !r.unrecoverable.is_empty() {
                detail.push_str(&format!(" | 无加密前还原点: {}", list(&r.unrecoverable)));
            }
            if !r.failed.is_empty() {
                detail.push_str(&format!(
                    " | 失败: {}",
                    r.failed.iter().take(5).map(|(p, e)| format!("{} ({e})", p.display())).collect::<Vec<_>>().join("; ")
                ));
            }
            let all_ok = r.unrecoverable.is_empty() && r.failed.is_empty();
            (
                if all_ok { Severity::Medium } else { Severity::High },
                if all_ok { "勒索回滚：被加密文件已全部还原" } else { "勒索回滚：部分文件未能还原" },
                detail,
                r.summary(),
            )
        }
        Err(e) => (
            Severity::High,
            "勒索回滚失败",
            format!("受害文件 {} 个，没有可用的还原点（快照不可读且无文件克隆）: {e}", affected.len()),
            format!("失败（{}）", truncate(e, 60)),
        ),
    };
    s.raise_tagged(severity, "恢复", title, &detail, None, None, format!("rb:rollback:{alert_id}"), vec!["T1486".into()]);
    s.set_alert_auto_action(alert_id, &format!("{contain_msg}；回滚：{short}"));
    s.log(format!("勒索回滚: {detail}"));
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
            partial_files: 0,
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
            candidates: vec![55, 56, 57],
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
        let single = Target { pid: 900, source: "x", members: vec![], inferred: false };
        assert_eq!(plan_for(&single, "locker", "/tmp/locker"), Plan::Trees(vec![900]));
        assert!(matches!(plan_for(&single, "explorer.exe", "C:\\Windows\\explorer.exe"), Plan::Refused(_)));
        assert!(matches!(plan_for(&single, "Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"), Plan::Refused(_)));
        // 进程组归因到会话根时，只处置实际写入的工作进程
        let group = Target { pid: 900, source: "x", members: vec![901, 902], inferred: false };
        assert_eq!(plan_for(&group, "explorer.exe", ""), Plan::Trees(vec![901, 902]));
        assert_eq!(plan_for(&group, "python3", "/usr/bin/python3"), Plan::Trees(vec![900]));
        let launchd = Target { pid: 1, source: "x", members: vec![], inferred: false };
        assert!(matches!(plan_for(&launchd, "launchd", "/sbin/launchd"), Plan::Refused(_)));
    }

    #[test]
    fn inferred_attribution_never_contains_os_components() {
        let vm = "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine";
        let inferred = Target { pid: 97125, source: "x", members: vec![], inferred: true };
        assert!(matches!(plan_for(&inferred, "com.apple.Virtualization.VirtualMachine", vm), Plan::Refused(_)));
        assert!(matches!(plan_for(&inferred, "svchost.exe", "C:\\Windows\\System32\\svchost.exe"), Plan::Refused(_)));
        // 常被借用的系统工具、普通程序照常处置
        assert_eq!(plan_for(&inferred, "rundll32.exe", "C:\\Windows\\System32\\rundll32.exe"), Plan::Trees(vec![97125]));
        assert_eq!(plan_for(&inferred, "python3", "/usr/bin/python3"), Plan::Trees(vec![97125]));
        assert_eq!(plan_for(&inferred, "locker", "/Users/a/Downloads/locker"), Plan::Trees(vec![97125]));
        // 事件携带的精确 PID 不受此限制（系统组件被注入时仍可处置）
        let precise = Target { inferred: false, ..inferred };
        assert_eq!(plan_for(&precise, "com.apple.Virtualization.VirtualMachine", vm), Plan::Trees(vec![97125]));
        assert!(is_os_component("/usr/libexec/sharingd"));
        assert!(!is_os_component("/usr/bin/openssl"));
        assert!(!is_os_component("D:\\Windows\\System32\\cipher.exe"));
    }

    #[test]
    fn demo_mode_raises_alert_without_response() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = true;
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

    #[test]
    fn inferred_os_component_is_not_named_or_marked_dangerous() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            // 演示模式：不触发快照等副作用；系统组件判定发生在处置决策之前
            s.settings.demo = true;
            let mut vm = proc(55, 1, "com.apple.Virtualization.VirtualMachine");
            vm.executable_path = Some(
                "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine".into(),
            );
            s.procs = vec![vm];
        }
        on_verdict(&shared, &verdict(Actor::Unattributed), Some(&attr(Confidence::High, false)));
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title.contains("行为引擎")).expect("alert");
        assert!(a.title.contains("未能归因"), "{}", a.title);
        assert_eq!(a.pid, None);
        assert!(a.detail.contains("已忽略指向系统组件"), "{}", a.detail);
        assert!(!s.danger_pids.contains(&55));
    }

    /// 评测发现：同一 10 分钟窗口内告警已被去重时，处置曾被整个跳过
    #[cfg(target_os = "macos")]
    #[test]
    fn deduplicated_alert_still_contains_the_attacker() {
        use std::process::Command;
        let mut child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let pid = child.id();
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = false;
            s.settings.auto_suspend = true;
            s.settings.auto_rollback = false;
            // 先占用同一去重键（同一进程 10 分钟内的第一次判定）
            s.raise_tagged(
                Severity::High,
                "文件",
                "先前告警",
                "",
                None,
                None,
                format!("rb:{pid}:Ransomware:{}", ten_min_bucket()),
                vec![],
            );
        }
        let acted = on_verdict(&shared, &verdict(Actor::Pid(pid)), None);
        let action = shared
            .lock()
            .unwrap()
            .alerts
            .iter()
            .find(|a| a.pid == Some(pid))
            .map(|a| a.auto_action.clone())
            .unwrap_or_default();
        let _ = Command::new("/bin/kill").args(["-CONT", &pid.to_string()]).output();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(acted, Some(pid));
        assert!(action.contains("已挂起"), "{action}");
    }

    #[test]
    fn sweep_finds_victims_the_events_missed_but_leaves_clean_files() {
        use crate::engine::detect::ransom_behavior::Affected;
        let dir = crate::util::testdir::TestDir::new("sweep");
        let text: String = (0..4000).map(|i| format!("{i},2026-12-23,凭证,{}.00\n", i * 3)).collect();
        let mut noise = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    noise ^= noise << 13;
                    noise ^= noise >> 7;
                    noise ^= noise << 17;
                    noise as u8
                })
                .collect()
        };
        // 事件已覆盖：a.csv → a.csv.lb3x
        std::fs::write(dir.join("a.csv.lb3x"), random(8192)).unwrap();
        // 事件漏掉：b 已改名、c 已原地改写文件头还没改名
        std::fs::write(dir.join("b.csv.lb3x"), random(8192)).unwrap();
        let mut c = random(4096);
        c.extend_from_slice(text.as_bytes());
        std::fs::write(dir.join("c.csv"), c).unwrap();
        // 正常文件与诱饵不动
        std::fs::write(dir.join("d.csv"), &text).unwrap();
        std::fs::write(dir.join(".ransomguard_canary_x_01.csv"), random(8192)).unwrap();

        let at = std::time::SystemTime::now();
        let known = vec![Affected { original: dir.join("a.csv"), current: dir.join("a.csv.lb3x"), at }];
        let mut got: Vec<(String, String)> = sweep_victim_dirs(&[dir.to_path_buf()], &known, at)
            .into_iter()
            .map(|a| {
                let name = |p: &std::path::Path| p.file_name().unwrap().to_string_lossy().to_string();
                (name(&a.original), name(&a.current))
            })
            .collect();
        got.sort();
        assert_eq!(got, vec![("b.csv".into(), "b.csv.lb3x".into()), ("c.csv".into(), "c.csv".into())]);
    }

    #[test]
    fn affected_lists_are_merged_by_original_path() {
        use crate::engine::detect::ransom_behavior::Affected;
        use std::time::{Duration, SystemTime};
        let t = SystemTime::now();
        let item = |o: &str, c: &str, at| Affected { original: o.into(), current: c.into(), at };
        let before = vec![item("/d/a.csv", "/d/a.csv", t)];
        let after = vec![
            item("/d/a.csv", "/d/a.csv.lb3x", t + Duration::from_secs(1)),
            item("/d/b.csv", "/d/b.csv", t + Duration::from_secs(2)),
        ];
        let m = merge_affected(before, after);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].current, std::path::PathBuf::from("/d/a.csv.lb3x"));
        assert_eq!(m[0].at, t, "保留最早的加密时间，才能选到加密前的快照");
        assert_eq!(m[1].original, std::path::PathBuf::from("/d/b.csv"));
    }

    #[test]
    fn fallback_only_searches_recently_encrypted_directories() {
        use crate::engine::detect::ransom_behavior::Affected;
        let now = SystemTime::now();
        let item = |c: &str, ago: u64| Affected {
            original: c.into(),
            current: c.into(),
            at: now - Duration::from_secs(ago),
        };
        let dirs = recent_encrypted_dirs(
            &[item("/d/new/a.lb3x", 2), item("/d/new/b.lb3x", 3), item("/d/old/c.lb3x", 90)],
            Duration::from_secs(20),
        );
        assert_eq!(dirs, vec![std::path::PathBuf::from("/d/new")]);
    }

    #[test]
    fn anonymous_dedup_key_separates_victim_directories() {
        let mut a = verdict(Actor::Unattributed);
        let mut b = verdict(Actor::Unattributed);
        a.samples = vec!["/data/finance/q1.xlsx.lb3x".into()];
        b.samples = vec!["/data/hr/staff.docx.lb3x".into()];
        assert_ne!(anon_key(&a), anon_key(&b));
        b.samples = vec!["/data/finance/q2.xlsx.lb3x".into()];
        assert_eq!(anon_key(&a), anon_key(&b));
    }

    /// 真实演练中的误伤：与攻击同时启动的 Go 构建写盘量最大，被推断为加密进程组。
    /// 处置前必须确认谁以写入方式打开着受害文件。
    #[cfg(target_os = "macos")]
    #[test]
    fn inferred_target_is_replaced_by_the_process_holding_victim_files() {
        use std::process::Command;
        let dir = crate::util::testdir::TestDir::new("link");
        let victim = dir.join("ledger.csv.lb3x");
        std::fs::write(&victim, b"x").unwrap();
        // A：写盘量最大但不碰受害文件（编译进程）；B：以追加写方式打开受害文件（加密器）
        let mut a = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let mut b = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("exec 3>>'{}'; sleep 10", victim.display()))
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));

        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = false;
            s.settings.auto_suspend = true;
        }
        let mut v = verdict(Actor::Unattributed);
        v.samples = vec![victim.display().to_string()];
        let attr = Attribution {
            pid: a.id(),
            bytes: 1 << 26,
            bytes_per_sec: 1 << 26,
            share: 0.95,
            confidence: Confidence::High,
            group: false,
            members: vec![a.id()],
            candidates: vec![a.id(), b.id()],
        };
        let mut target = resolve_target(&v, Some(&attr));
        let note = confirm_inferred(&shared, &v, Some(&attr), &mut target);
        let got = target.as_ref().map(|t| t.pid);

        // 没有任何候选持有受害文件时放弃推断目标
        let lonely = Attribution { candidates: vec![a.id()], ..attr.clone() };
        let mut t2 = resolve_target(&v, Some(&lonely));
        let note2 = confirm_inferred(&shared, &v, Some(&lonely), &mut t2);

        let _ = a.kill();
        let _ = b.kill();
        let _ = a.wait();
        let _ = b.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Some(b.id()), "应改为处置持有受害文件写入句柄的进程: {note}");
        assert!(note.contains("实际写入者"), "{note}");
        assert!(t2.is_none(), "{note2}");
        assert!(note2.contains("已放弃自动处置"), "{note2}");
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

    #[test]
    fn worker_pool_promotes_only_same_program_parent() {
        let exe = |p: u32| -> Option<String> {
            Some(match p {
                100 => "/bin/zsh",
                200 | 201 | 202 | 203 => "/usr/bin/python3",
                300 => "/usr/bin/python3",
                _ => "/usr/bin/other",
            }.to_string())
        };
        // zsh(100) -> python(200) -> 工作进程 201 / 202 / 203
        let table = vec![(100, 1), (200, 100), (201, 200), (202, 200), (203, 200), (300, 100)];
        assert_eq!(worker_pool(202, &table, &exe), Some((200, vec![201, 202, 203])));
        // 父进程是 shell：不提升（300 与 200 都是 zsh 的孩子，但 zsh 不是同一程序）
        assert_eq!(worker_pool(300, &table, &exe), None);
        // 只有一个同程序子进程：不提升
        let single = vec![(100, 1), (200, 100), (201, 200)];
        assert_eq!(worker_pool(201, &single, &exe), None);
    }
}

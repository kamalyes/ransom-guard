//! 行为引擎接入层 / Feed file events into the ransomware behavior engine
//!
//! 所有文件事件来源（notify 实时监控、外部 ESF 事件流、原生 ESF helper）都经由这里：
//! 1. 规范化为 [`FileOp`]，在**不持有共享锁**时完成内容探测（带每秒预算，事件风暴时降级为只计行为）
//! 2. 写入进程级全局评分引擎
//! 3. 等级上升时交给 [`contain::on_verdict`] 告警并遏制进程树

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::engine::detect::attribution::{Attribution, Confidence};
use crate::engine::detect::file_probe::{self, inner_ext_of, is_known_format, ext_of};
use crate::engine::detect::ransom_behavior::{Actor, FileOp, Level, OpKind, RansomBehaviorEngine};
use crate::engine::respond::contain;
use crate::engine::state::Shared;

use super::benign::is_benign_bulk_process;
use super::canary::is_canary_path;
use super::filters::suspicious_extension;

/// 是否已有带精确 PID 的事件源（Windows ETW / 原生 ESF）在向行为引擎提交
static PRECISE_SOURCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 标记精确事件源已生效：此后 notify 链路的事件先挂起 [`NOTIFY_GRACE`]，
/// 期间精确事件源报过同一路径的丢弃（避免同一操作计入两个主体），没报过的才作为匿名事件补位
pub fn set_precise_source(active: bool) {
    PRECISE_SOURCE.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// 精确事件源是否生效
pub fn precise_source() -> bool {
    PRECISE_SOURCE.load(std::sync::atomic::Ordering::Relaxed)
}

/// notify 事件等待精确事件源覆盖的时间（ETW 缓冲区约 1 秒刷新一次）
pub const NOTIFY_GRACE: Duration = Duration::from_millis(1500);
/// 精确事件源报过的路径保留多久
const PRECISE_SEEN_TTL: Duration = Duration::from_secs(10);

/// 一条挂起的 notify 操作（到期时再做内容探测，避免抢占精确事件源同一路径的探测额度）
struct Deferred {
    at: Instant,
    kind: OpKind,
    path: PathBuf,
    target: Option<PathBuf>,
    benign: bool,
    attribution: Option<Attribution>,
}

#[derive(Default)]
struct Coverage {
    seen: HashMap<String, Instant>,
    pending: Vec<Deferred>,
}

fn coverage() -> &'static Mutex<Coverage> {
    static C: OnceLock<Mutex<Coverage>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Coverage::default()))
}

fn path_key(p: &str) -> String {
    p.trim().replace('\\', "/").to_lowercase()
}

/// 记录精确事件源报过的路径（含本程序自己的写入：它们不进评分，但也不能被 notify 当成匿名事件补报）
pub fn note_precise(path: &str, target: Option<&str>) {
    let now = Instant::now();
    let mut c = coverage().lock().unwrap();
    c.seen.insert(path_key(path), now);
    if let Some(t) = target {
        c.seen.insert(path_key(t), now);
    }
}

/// notify 操作：精确事件源未生效时直接提交；生效时挂起等待覆盖
pub fn submit_notify(
    shared: &Arc<Mutex<Shared>>,
    kind: OpKind,
    path: PathBuf,
    target: Option<PathBuf>,
    exts: &[String],
    benign: bool,
    attribution: Option<&Attribution>,
    now: Instant,
) {
    if !precise_source() {
        let op = build_op(Actor::Unattributed, kind, path, target, exts, benign, now);
        submit(shared, &op, attribution, now);
        return;
    }
    coverage().lock().unwrap().pending.push(Deferred { at: now, kind, path, target, benign, attribution: attribution.cloned() });
}

/// 到期的挂起操作：精确事件源已覆盖的丢弃，其余作为匿名事件提交。返回补位提交的条数
pub fn flush_notify(shared: &Arc<Mutex<Shared>>, exts: &[String], now: Instant) -> usize {
    let due = take_uncovered(&mut coverage().lock().unwrap(), now);
    let n = due.len();
    for d in due {
        let op = build_op(Actor::Unattributed, d.kind, d.path, d.target, exts, d.benign, now);
        submit(shared, &op, d.attribution.as_ref(), now);
    }
    n
}

/// 取出已到期且未被精确事件源覆盖的挂起操作（被覆盖的直接丢弃，未到期的留下）
fn take_uncovered(c: &mut Coverage, now: Instant) -> Vec<Deferred> {
    c.seen.retain(|_, t| now.saturating_duration_since(*t) <= PRECISE_SEEN_TTL);
    let (due, keep): (Vec<_>, Vec<_>) =
        std::mem::take(&mut c.pending).into_iter().partition(|d| now.saturating_duration_since(d.at) >= NOTIFY_GRACE);
    c.pending = keep;
    // 精确事件可能比 notify 早到或晚到，前后各放宽两个等待期
    let window = NOTIFY_GRACE * 2;
    let seen = &c.seen;
    let covered = |p: &Path, at: Instant| {
        seen.get(&path_key(&p.to_string_lossy()))
            .is_some_and(|t| t.saturating_duration_since(at) <= window && at.saturating_duration_since(*t) <= window)
    };
    due.into_iter().filter(|d| !covered(&d.path, d.at) && !d.target.as_deref().is_some_and(|t| covered(t, d.at))).collect()
}

/// 每秒最多做内容探测的文件数
pub const PROBE_BUDGET_PER_SEC: usize = 200;
/// 同一路径两次探测的最小间隔
pub const PROBE_REPEAT: Duration = Duration::from_secs(2);

struct Feed {
    engine: RansomBehaviorEngine,
    budget_at: Option<Instant>,
    budget_used: usize,
    recent: HashMap<PathBuf, Instant>,
    /// 匿名桶下一次允许补做遏制的时间（确认失败后退避重试）
    anon_retry_at: Option<Instant>,
    /// 匿名桶的遏制尝试正在进行（写入句柄确认最长数秒，期间不重复发起）
    anon_inflight: bool,
    /// 待确认的诱饵删除：(事件时间, 主体, 路径)
    canary_pending: Vec<(Instant, Actor, PathBuf)>,
    /// 匿名桶已上报过的高置信度写入进程：同一段证据换了写入者时按新进程再报一次，
    /// 避免一次错归因被告警去重吞掉后整段攻击无告警
    anon_reported: Vec<u32>,
    /// 进程号 → (进程启动时间, 上次核对时间)：Windows 回收进程号很快，新进程不能继承旧进程「已上报 / 已遏制」的状态
    identities: HashMap<u32, (Option<std::time::SystemTime>, Instant)>,
}

/// 同一进程号的身份最多每秒核对一次
const IDENTITY_RECHECK: Duration = Duration::from_secs(1);
/// 身份记录在进程号 10 分钟没有新事件后回收
const IDENTITY_TTL: Duration = Duration::from_secs(600);

/// 前后两次取到的启动时间都有效且不同：同一个进程号已换成另一个进程
fn identity_changed(old: Option<std::time::SystemTime>, new: Option<std::time::SystemTime>) -> bool {
    matches!((old, new), (Some(a), Some(b)) if a != b)
}

/// 核对进程号对应的进程是否还是同一个；换了进程就清掉旧进程的评分状态，并移出已遏制名单
fn check_identity(f: &mut Feed, pid: u32, now: Instant) {
    if f.identities.get(&pid).is_some_and(|(_, at)| now.saturating_duration_since(*at) < IDENTITY_RECHECK) {
        return;
    }
    let started = crate::engine::detect::attribution::started_at(pid);
    if let Some((old, _)) = f.identities.insert(pid, (started, now)) {
        if identity_changed(old, started) {
            f.engine.forget(Actor::Pid(pid));
            crate::engine::detect::attribution::release_contained(pid);
        }
    }
}

fn feed() -> &'static Mutex<Feed> {
    static FEED: OnceLock<Mutex<Feed>> = OnceLock::new();
    FEED.get_or_init(|| {
        Mutex::new(Feed {
            engine: RansomBehaviorEngine::new(),
            budget_at: None,
            budget_used: 0,
            recent: HashMap::new(),
            anon_retry_at: None,
            anon_reported: Vec::new(),
            anon_inflight: false,
            canary_pending: Vec::new(),
            identities: HashMap::new(),
        })
    })
}

/// 申请一次探测预算（同一路径短时间内只探测一次）
fn take_probe_budget(path: &Path, now: Instant) -> bool {
    let mut f = feed().lock().unwrap();
    if f
        .budget_at
        .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        .unwrap_or(true)
    {
        f.budget_at = Some(now);
        f.budget_used = 0;
        f.recent.retain(|_, t| now.saturating_duration_since(*t) < PROBE_REPEAT);
    }
    if f.budget_used >= PROBE_BUDGET_PER_SEC {
        return false;
    }
    if let Some(t) = f.recent.get(path) {
        if now.saturating_duration_since(*t) < PROBE_REPEAT {
            return false;
        }
    }
    f.budget_used += 1;
    f.recent.insert(path.to_path_buf(), now);
    true
}

/// notify 事件的规范化结果
#[derive(Clone, Debug, PartialEq)]
pub enum NotifyOp {
    Op(OpKind, PathBuf, Option<PathBuf>),
    Skip,
}

/// 把 notify 单路径事件映射为文件操作
///
/// FSEvents / ReadDirectoryChangesW 的改名常拆成两条单路径事件：
/// - 旧名（已不存在）：跳过，避免把改名误当删除
/// - 新名（存在）：若形如 `a.docx.x7k2`（内层为已知格式、外层陌生），还原为 `a.docx → a.docx.x7k2`
pub fn classify_notify(path: &Path, rename: bool, remove: bool, create: bool, exists: bool) -> NotifyOp {
    if remove {
        return NotifyOp::Op(OpKind::Delete, path.to_path_buf(), None);
    }
    if rename {
        if !exists {
            return NotifyOp::Skip;
        }
        let outer = ext_of(path);
        let appended = outer.as_deref().map(|e| !is_known_format(e)).unwrap_or(false)
            && inner_ext_of(path).is_some_and(|e| is_known_format(&e));
        if appended {
            let src = path.with_extension("");
            return NotifyOp::Op(OpKind::Rename, src, Some(path.to_path_buf()));
        }
        return NotifyOp::Op(OpKind::Create, path.to_path_buf(), None);
    }
    if !exists {
        return NotifyOp::Skip;
    }
    NotifyOp::Op(if create { OpKind::Create } else { OpKind::Write }, path.to_path_buf(), None)
}

/// 构造带内容证据的文件操作（会读取文件头部，调用方不得持有共享锁）
pub fn build_op(
    actor: Actor,
    kind: OpKind,
    path: PathBuf,
    target: Option<PathBuf>,
    exts: &[String],
    benign_actor: bool,
    now: Instant,
) -> FileOp {
    let mut op = FileOp::new(actor, kind, path);
    op.target = target;
    op.benign_actor = benign_actor;
    op.canary = (is_canary_path(&op.path) || op.target.as_deref().is_some_and(is_canary_path))
        && !tree_removed(kind, &op.path);
    if kind != OpKind::Delete {
        let fp = op.final_path().to_path_buf();
        op.known_ransom_ext = suspicious_extension(&fp, exts).is_some();
        if take_probe_budget(&fp, now) {
            op.probe = file_probe::probe_file(&fp);
        }
    }
    op
}

/// 进程是否为良性批量工具（按快照中的进程名与命令行判断）
pub fn actor_is_benign(shared: &Arc<Mutex<Shared>>, pid: Option<u32>) -> bool {
    let Some(pid) = pid else {
        return false;
    };
    let s = shared.lock().unwrap();
    s.procs
        .iter()
        .find(|p| p.process_id == pid)
        .map(|p| {
            let detail = p
                .command_line
                .clone()
                .or_else(|| p.executable_path.clone())
                .unwrap_or_default();
            is_benign_bulk_process(&p.name, &detail)
        })
        .unwrap_or(false)
}

/// 提交一次文件操作；等级上升时告警并遏制
pub fn submit(shared: &Arc<Mutex<Shared>>, op: &FileOp, attribution: Option<&Attribution>, now: Instant) {
    let (verdict, late) = {
        let mut f = feed().lock().unwrap();
        let settled = settle_canary_deletes(&mut f, now);
        if let Actor::Pid(pid) = op.actor {
            check_identity(&mut f, pid, now);
        }
        let mut verdict = if op.kind == OpKind::Delete && op.canary {
            // 目录还在的诱饵删除先挂起，到期后再补记
            if f.canary_pending.len() < 4096 {
                f.canary_pending.push((now, op.actor, op.path.clone()));
            }
            let mut plain = op.clone();
            plain.canary = false;
            f.engine.record(&plain, now)
        } else {
            f.engine.record(op, now)
        };
        verdict = verdict.or(settled);
        // 匿名判定已高置信度归因到某个写入进程：剔除它启动之前的上下文证据再评一次，
        // 避免先前无关活动（只投放说明文件、执行过的命令）与它的正常批量操作叠加成勒索
        if let (Some(v), Some(a)) = (verdict.as_ref(), attribution) {
            if v.actor == Actor::Unattributed && a.confidence == Confidence::High {
                if let Some(since) = started_instant(a.pid, now) {
                    let again = f.engine.peek_since(Actor::Unattributed, since);
                    let lowered = again.as_ref().map(|x| x.level).unwrap_or(Level::None);
                    if lowered < v.level {
                        f.engine.set_reported(Actor::Unattributed, lowered);
                        verdict = again.filter(|x| x.level > Level::None);
                    }
                }
            }
        }
        let high_pid = attribution.filter(|a| a.confidence == Confidence::High).map(|a| a.pid);
        if op.actor == Actor::Unattributed {
            if verdict.is_some() {
                // 未归因的上报记为 0：之后出现的高置信度写入者都算「新写入者」
                let pid = high_pid.unwrap_or(0);
                if !f.anon_reported.contains(&pid) {
                    f.anon_reported.push(pid);
                }
            } else if let Some(pid) = high_pid {
                // 已上报「可疑」后出现新的高置信度写入者：按新写入者再报一次，每个进程只报一次
                if !f.anon_reported.is_empty() && !f.anon_reported.contains(&pid) && f.anon_reported.len() < ANON_REREPORT_MAX && !f.anon_inflight {
                    if let Some(v) = f.engine.peek(Actor::Unattributed).filter(|v| v.level == Level::Suspicious) {
                        f.anon_reported.push(pid);
                        verdict = Some(v);
                    }
                }
            }
        }
        // 匿名桶已判定勒索、但当时没有高置信度归因：之后一旦归因成功，补做一次遏制
        let mut late = None;
        let retry_due = f.anon_retry_at.map(|t| now >= t).unwrap_or(true);
        if verdict.is_none() && op.actor == Actor::Unattributed && retry_due && !f.anon_inflight {
            if attribution.is_some_and(|a| a.confidence == Confidence::High) {
                if let Some(v) = f.engine.peek(Actor::Unattributed) {
                    if v.level == Level::Ransomware {
                        late = Some(v);
                    }
                }
            }
        }
        let anon_ransom = verdict
            .as_ref()
            .or(late.as_ref())
            .is_some_and(|v| v.actor == Actor::Unattributed && v.level == Level::Ransomware);
        if anon_ransom {
            f.anon_retry_at = Some(now + ANON_RETRY);
            f.anon_inflight = true;
        }
        (verdict, late)
    };
    if debug_on() && (verdict.is_some() || late.is_some() || op.probe.ransom_note() || op.probe.note_name) {
        eprintln!(
            "[behavior] {:?} {:?} {} | note={} | 判定 {:?} | 补做 {:?} | 归因 {:?}",
            op.actor,
            op.kind,
            op.path.display(),
            op.probe.ransom_note(),
            verdict.as_ref().map(|v| (v.level, v.score)),
            late.as_ref().map(|v| (v.level, v.score)),
            attribution.map(|a| (a.pid, a.confidence)),
        );
        eprintln!("[behavior]   {}", debug_snapshot());
    }
    let Some(v) = verdict.or(late) else { return };
    // 遏制（含推断归因的写入句柄确认，最长数秒）放到独立线程，不阻塞文件事件处理
    let shared = shared.clone();
    let attribution = attribution.cloned();
    std::thread::spawn(move || {
        let contained = contain::on_verdict(&shared, &v, attribution.as_ref());
        if v.actor == Actor::Unattributed && v.level == Level::Ransomware {
            // 遏制成功后清空匿名桶：桶的上报等级停在「勒索」时，窗口内出现的下一个攻击者
            // 既不会触发新判定，也不会触发补做遏制（回滚清单已在遏制前取出）。
            // 未能确认时保留状态，退避后由补做遏制重试（归因会随写入累积而改善）
            if contained.is_some() {
                reset_anon();
            }
            feed().lock().unwrap().anon_inflight = false;
        }
    });
}

/// 删除事件且所在目录也已不存在：整棵目录树被删除（`rm -rf` / 清空项目文件夹），
/// 里面的诱饵随之消失不算「篡改诱饵」，只按普通删除计
fn tree_removed(kind: OpKind, path: &Path) -> bool {
    kind == OpKind::Delete && path.parent().is_some_and(|d| !d.exists())
}

/// 诱饵被删除时目录还在：`rm -rf` 先删文件、最后删目录，事件处理得快时目录尚未消失。
/// 先不计为篡改，等 [`CANARY_GRACE`] 后目录仍在才补记（见 [`settle_canary_deletes`]），不阻塞事件线程
pub const CANARY_GRACE: Duration = Duration::from_millis(1500);

/// 补记到期的诱饵删除：目录仍在 → 诱饵确被删除；目录已消失 → 整棵目录删除，不计。
/// 返回补记过程中产生的判定（等级上升时）
fn settle_canary_deletes(f: &mut Feed, now: Instant) -> Option<crate::engine::detect::ransom_behavior::Verdict> {
    if f.canary_pending.is_empty() {
        return None;
    }
    let (due, keep): (Vec<_>, Vec<_>) = f
        .canary_pending
        .drain(..)
        .partition(|(t, _, _)| now.saturating_duration_since(*t) >= CANARY_GRACE);
    f.canary_pending = keep;
    let mut verdict = None;
    for (_, actor, path) in due {
        if path.parent().is_some_and(|d| d.exists()) {
            let mut op = FileOp::new(actor, OpKind::Delete, path);
            op.canary = true;
            verdict = f.engine.record(&op, now).or(verdict);
        }
    }
    verdict
}

/// 进程启动时刻换算为单调时钟（启动早于单调时钟起点时返回 None：此时不剔除任何证据）
fn started_instant(pid: u32, now: Instant) -> Option<Instant> {
    let start = crate::engine::detect::attribution::started_at(pid)?;
    let age = std::time::SystemTime::now().duration_since(start).ok()?;
    now.checked_sub(age)
}

/// 匿名桶判定经写入句柄定位到 `pid` 后，只保留它启动之后的上下文证据重新评分：
/// - `None`：读不到启动时间，维持原判定
/// - `Some(None)`：剔除后已无证据
/// - `Some(Some(v))`：新的判定；等级下降时同步上报等级，之后证据再升级才会重新告警
pub fn rescore_anon_since(pid: u32) -> Option<Option<crate::engine::detect::ransom_behavior::Verdict>> {
    let now = Instant::now();
    let since = started_instant(pid, now)?;
    let mut f = feed().lock().unwrap();
    let reported = f.engine.peek(Actor::Unattributed).map(|v| v.level).unwrap_or(Level::None);
    let again = f.engine.peek_since(Actor::Unattributed, since).filter(|v| v.level > Level::None);
    let lowered = again.as_ref().map(|v| v.level).unwrap_or(Level::None);
    if lowered < reported {
        f.engine.set_reported(Actor::Unattributed, lowered);
    }
    Some(again)
}

/// 清空匿名桶的评分与补做状态
fn reset_anon() {
    let mut f = feed().lock().unwrap();
    f.engine.forget(Actor::Unattributed);
    f.anon_retry_at = None;
    f.anon_inflight = false;
    f.anon_reported.clear();
}

/// 匿名桶「可疑」等级按新写入者重新上报的进程数上限（一段证据内）
const ANON_REREPORT_MAX: usize = 16;

/// 匿名桶推断目标未能确认时，再次尝试遏制的间隔
const ANON_RETRY: Duration = Duration::from_secs(3);

/// 视为勒索前兆的 ATT&CK 技术前缀：抑制恢复、关闭防护、清除日志、停止服务、篡改权限
pub const PRECURSOR_TECHNIQUES: &[&str] = &["T1490", "T1562", "T1070", "T1489", "T1222"];

/// 告警是否属于勒索前兆
pub fn is_precursor(attack: &[String]) -> bool {
    attack
        .iter()
        .any(|t| PRECURSOR_TECHNIQUES.iter().any(|p| t.starts_with(p)))
}

/// 收集 `since_id` 之后新产生的前兆告警：返回 (PID, 证据键)
pub fn precursor_hits(s: &Shared, since_id: u64) -> Vec<(u32, String)> {
    s.alerts
        .iter()
        .take_while(|a| a.id > since_id)
        .filter(|a| is_precursor(&a.attack))
        .filter_map(|a| a.pid.map(|pid| (pid, format!("{}#{}", a.title, a.id))))
        .collect()
}

/// 记录勒索前兆：执行前兆命令的进程本身、其最多两级非会话根祖先（如 `locker → cmd → vssadmin`
/// 中真正的加密器是祖父进程），以及匿名桶（notify 事件不带 PID）
pub fn prime_precursors(hits: &[(u32, String)], procs: &[crate::domain::ProcInfo]) {
    if hits.is_empty() {
        return;
    }
    let now = Instant::now();
    let parent: HashMap<u32, (u32, String, String)> = procs
        .iter()
        .map(|p| {
            (
                p.process_id,
                (
                    p.parent_process_id,
                    p.name.clone(),
                    p.executable_path.clone().unwrap_or_default(),
                ),
            )
        })
        .collect();
    let mut f = feed().lock().unwrap();
    for (pid, key) in hits {
        f.engine.prime(Actor::Pid(*pid), key, now);
        let mut cur = *pid;
        for _ in 0..2 {
            let Some((ppid, _, _)) = parent.get(&cur) else { break };
            let Some((_, name, exe)) = parent.get(ppid) else { break };
            if contain::is_session_root(*ppid, name, exe) {
                break;
            }
            f.engine.prime(Actor::Pid(*ppid), key, now);
            cur = *ppid;
        }
        f.engine.prime(Actor::Unattributed, key, now);
    }
}

/// 主体的回滚清单（被它加密的文件）
pub fn affected(actor: Actor) -> Vec<crate::engine::detect::ransom_behavior::Affected> {
    feed().lock().unwrap().engine.affected(actor)
}

/// 遏制某个已归因的攻击者后，取走匿名桶中落在它受害目录里的文件（晚到事件），并入它的回滚清单
pub fn claim_anonymous(dirs: &[std::path::PathBuf]) -> Vec<crate::engine::detect::ransom_behavior::Affected> {
    if dirs.is_empty() {
        return Vec::new();
    }
    feed().lock().unwrap().engine.take_affected_in(Actor::Unattributed, dirs)
}

/// 攻击者已被遏制、在途事件已认领后清空匿名桶：其中的证据属于这次攻击，
/// 留着会让紧接着的另一次可疑活动停在「已上报」等级而不再告警
pub fn forget_anonymous() {
    let mut f = feed().lock().unwrap();
    f.engine.forget(Actor::Unattributed);
    f.anon_retry_at = None;
    f.anon_reported.clear();
}

/// 诊断日志开关：设置环境变量 RG_DEBUG_BEHAVIOR 时把判定过程写到标准错误
pub fn debug_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("RG_DEBUG_BEHAVIOR").is_some())
}

/// 诊断：匿名桶当前判定、上报等级与补做状态（评测未检出时输出）
pub fn debug_snapshot() -> String {
    let f = feed().lock().unwrap();
    let anon = f.engine.peek(Actor::Unattributed);
    format!(
        "主体 {} 个 | 匿名桶: {} | 上报等级 {:?} | 补做中 {} | 重试 {:?}",
        f.engine.actor_count(),
        anon.map(|v| format!("{:?} 评分 {} 证据 {}", v.level, v.score, v.reasons())).unwrap_or_else(|| "空".into()),
        f.engine.reported(Actor::Unattributed),
        f.anon_inflight,
        f.anon_retry_at.map(|t| t.saturating_duration_since(Instant::now())),
    )
}

/// 进程退出时释放其评分状态（PID 可能被复用）
pub fn forget_pid(pid: u32) {
    let mut f = feed().lock().unwrap();
    f.engine.forget(Actor::Pid(pid));
    f.identities.remove(&pid);
}

/// 定期清理过期主体
pub fn prune(now: Instant) {
    let mut f = feed().lock().unwrap();
    f.engine.prune(now);
    f.identities.retain(|_, (_, at)| now.saturating_duration_since(*at) < IDENTITY_TTL);
    if f.engine.peek(Actor::Unattributed).is_none() {
        f.anon_retry_at = None;
    }
}

/// 带 PID 的事件源（ESF）一站式入口：构造、探测、提交
pub fn submit_pid_event(
    shared: &Arc<Mutex<Shared>>,
    pid: u32,
    kind: OpKind,
    path: &str,
    target: Option<&str>,
) {
    let path = path.trim();
    if path.is_empty() {
        return;
    }
    note_precise(path, target);
    if pid == std::process::id() {
        return;
    }
    let own = crate::config::config_dir().to_string_lossy().to_ascii_lowercase();
    if path.to_ascii_lowercase().starts_with(&own) {
        return;
    }
    let exts = {
        let s = shared.lock().unwrap();
        super::filters::normalize_extensions(&s.settings.watch_exts)
    };
    let benign = actor_is_benign(shared, Some(pid));
    let now = Instant::now();
    let op = build_op(
        Actor::Pid(pid),
        kind,
        PathBuf::from(path),
        target.map(|t| PathBuf::from(t.trim())).filter(|t| !t.as_os_str().is_empty()),
        &exts,
        benign,
        now,
    );
    submit(shared, &op, None, now);
}

#[cfg(test)]
mod tests {

    #[test]
    fn decoys_vanishing_with_their_whole_tree_are_not_tampering() {
        let dir = crate::util::testdir::TestDir::new("tree");
        let decoy = dir.join(".ransomguard_canary_ab12cd34_01.docx");
        std::fs::write(&decoy, b"decoy").unwrap();
        let now = Instant::now();
        // 目录还在：单独删除诱饵算篡改
        let op = build_op(Actor::Unattributed, OpKind::Delete, decoy.clone(), None, &[], false, now);
        assert!(op.canary);
        // 整个目录被删：不算篡改
        std::fs::remove_dir_all(&dir).unwrap();
        let op = build_op(Actor::Unattributed, OpKind::Delete, decoy.clone(), None, &[], false, now);
        assert!(!op.canary);
        // 改写 / 改名诱饵始终算篡改
        let op = build_op(Actor::Unattributed, OpKind::Write, decoy, None, &[], false, now);
        assert!(op.canary);
    }
    use super::*;

    #[test]
    fn notify_classification() {
        let p = Path::new("/d/report.docx.qz7x1");
        assert_eq!(
            classify_notify(p, true, false, false, true),
            NotifyOp::Op(OpKind::Rename, PathBuf::from("/d/report.docx"), Some(p.to_path_buf()))
        );
        // 改名旧名（已不存在）跳过
        assert_eq!(classify_notify(Path::new("/d/report.docx"), true, false, false, false), NotifyOp::Skip);
        // 正常改名得到已知格式：按新建处理
        assert_eq!(
            classify_notify(Path::new("/d/final.docx"), true, false, false, true),
            NotifyOp::Op(OpKind::Create, PathBuf::from("/d/final.docx"), None)
        );
        assert_eq!(
            classify_notify(Path::new("/d/a.txt"), false, true, false, false),
            NotifyOp::Op(OpKind::Delete, PathBuf::from("/d/a.txt"), None)
        );
        assert_eq!(classify_notify(Path::new("/d/gone.txt"), false, false, false, false), NotifyOp::Skip);
    }

    #[test]
    fn precursor_alerts_are_recognized() {
        assert!(is_precursor(&["T1490".into()]));
        assert!(is_precursor(&["T1562.001".into()]));
        assert!(!is_precursor(&["T1486".into(), "T1059.001".into()]));
    }

    /// 端到端：真实落盘的「加密 + 追加陌生后缀 + 勒索信」经过探测与引擎后触发严重告警
    #[test]
    fn real_files_end_to_end_raise_critical_alert() {
        use crate::engine::detect::file_probe::random_bytes;
        use crate::domain::Severity;

        let dir = crate::util::testdir::TestDir::new("feed-e2e");
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = true; // 演示模式：只告警不处置
        }
        let pid = 3_000_000 + std::process::id() % 1000;
        for i in 0..10u64 {
            let sub = dir.join(format!("p{}", i % 3));
            std::fs::create_dir_all(&sub).unwrap();
            let enc = sub.join(format!("doc{i}.xlsx.vk9q2"));
            std::fs::write(&enc, random_bytes(16 * 1024, i + 1)).unwrap();
            let src = sub.join(format!("doc{i}.xlsx"));
            submit_pid_event(&shared, pid, OpKind::Rename, &src.to_string_lossy(), Some(&enc.to_string_lossy()));
        }
        let note = dir.join("p0").join("HOW_TO_DECRYPT.txt");
        std::fs::write(&note, "Your files are encrypted. Pay bitcoin to decrypt. Contact via Tor .onion").unwrap();
        submit_pid_event(&shared, pid, OpKind::Create, &note.to_string_lossy(), None);

        // 遏制在独立线程中执行：等待告警写入
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let alert = loop {
            let found = shared
                .lock()
                .unwrap()
                .alerts
                .iter()
                .find(|a| a.title.contains("行为引擎") && a.severity == Severity::Critical)
                .cloned();
            match found {
                Some(a) => break a,
                None if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                None => panic!("critical behavior alert"),
            }
        };
        assert_eq!(alert.pid, Some(pid));
        assert!(alert.detail.contains("统一陌生后缀"));
        forget_pid(pid);
    }

    #[test]
    fn identity_change_needs_two_valid_distinct_start_times() {
        use std::time::UNIX_EPOCH;
        let a = Some(UNIX_EPOCH + Duration::from_secs(100));
        let b = Some(UNIX_EPOCH + Duration::from_secs(200));
        assert!(identity_changed(a, b));
        assert!(!identity_changed(a, a));
        assert!(!identity_changed(None, b), "首次取不到启动时间不算换了进程");
        assert!(!identity_changed(a, None), "进程刚退出取不到时间也不算");
    }

    /// 评测发现：Windows 回收进程号后，新进程继承了旧进程「已上报 / 已遏制」的状态，慢速加密整段未告警
    #[test]
    fn reused_pid_drops_previous_process_state() {
        use crate::engine::detect::ransom_behavior::{FileOp, Level, OpKind};
        let mut child = std::process::Command::new(if cfg!(windows) { "ping" } else { "/bin/sleep" })
            .args(if cfg!(windows) { vec!["-n", "6", "127.0.0.1"] } else { vec!["5"] })
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let actor = Actor::Pid(pid);
        let now = Instant::now();
        {
            let mut f = feed().lock().unwrap();
            // 旧进程：留下了状态并已上报，启动时间与当前进程不同
            f.engine.record(&FileOp::new(actor, OpKind::Write, "/tmp/rg-reuse/a.docx"), now);
            f.engine.set_reported(actor, Level::Ransomware);
            f.identities.insert(pid, (Some(std::time::UNIX_EPOCH), now - Duration::from_secs(5)));
        }
        crate::engine::detect::attribution::mark_contained(&[pid]);
        {
            let mut f = feed().lock().unwrap();
            check_identity(&mut f, pid, now);
            assert_eq!(f.engine.reported(actor), None, "旧进程的评分状态应被清掉");
        }
        assert!(!crate::engine::detect::attribution::contained_pids().contains(&pid), "应移出已遏制名单");
        {
            // 同一个进程再次核对：身份未变，不清状态
            let mut f = feed().lock().unwrap();
            f.engine.record(&FileOp::new(actor, OpKind::Write, "/tmp/rg-reuse/b.docx"), now);
            f.engine.set_reported(actor, Level::Suspicious);
            check_identity(&mut f, pid, now + Duration::from_secs(2));
            assert_eq!(f.engine.reported(actor), Some(Level::Suspicious));
        }
        forget_pid(pid);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn notify_fallback_drops_covered_and_keeps_missed() {
        let t0 = Instant::now();
        let d = |path: &str, target: Option<&str>, at: Instant| Deferred {
            at,
            kind: OpKind::Rename,
            path: PathBuf::from(path),
            target: target.map(PathBuf::from),
            benign: false,
            attribution: None,
        };
        let mut c = Coverage::default();
        // ETW 报过改名目标（Windows 路径大小写 / 斜杠不同也算同一个）
        c.seen.insert(path_key(r"C:\Data\A.CSV.lb3x"), t0 + Duration::from_millis(300));
        c.pending.push(d("c:/data/a.csv", Some("c:/data/a.csv.lb3x"), t0));
        // ETW 漏掉的
        c.pending.push(d("c:/data/b.csv", Some("c:/data/b.csv.lb3x"), t0));
        // 还没到等待期
        c.pending.push(d("c:/data/c.csv", None, t0 + Duration::from_millis(1000)));
        let out = take_uncovered(&mut c, t0 + NOTIFY_GRACE);
        let paths: Vec<String> = out.iter().map(|x| x.path.to_string_lossy().into_owned()).collect();
        assert_eq!(paths, vec!["c:/data/b.csv".to_string()]);
        assert_eq!(c.pending.len(), 1, "未到期的应留下");
        // 很久以前报过的同名路径不算覆盖
        let mut c2 = Coverage::default();
        c2.seen.insert(path_key("c:/data/x"), t0);
        c2.pending.push(d("c:/data/x", None, t0 + Duration::from_secs(5)));
        assert_eq!(take_uncovered(&mut c2, t0 + Duration::from_secs(7)).len(), 1);
    }
}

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

use crate::core::attribution::{Attribution, Confidence};
use crate::core::detect::file_probe::{self, inner_ext_of, is_known_format, ext_of};
use crate::core::detect::ransom_behavior::{Actor, FileOp, Level, OpKind, RansomBehaviorEngine};
use crate::core::respond::contain;
use crate::model::Shared;

use super::benign::is_benign_bulk_process;
use super::canary::is_canary_path;
use super::filters::suspicious_extension;

/// 是否已有带精确 PID 的事件源（Windows ETW / 原生 ESF）在向行为引擎提交
static PRECISE_SOURCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 标记精确事件源已生效：此后 notify 链路不再提交匿名事件，避免同一操作被计入两个主体
pub fn set_precise_source(active: bool) {
    PRECISE_SOURCE.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// 精确事件源是否生效
pub fn precise_source() -> bool {
    PRECISE_SOURCE.load(std::sync::atomic::Ordering::Relaxed)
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
    /// 匿名桶已按推断 PID 遏制过的目标，避免重复处置
    anon_contained: Option<u32>,
}

fn feed() -> &'static Mutex<Feed> {
    static FEED: OnceLock<Mutex<Feed>> = OnceLock::new();
    FEED.get_or_init(|| {
        Mutex::new(Feed {
            engine: RansomBehaviorEngine::new(),
            budget_at: None,
            budget_used: 0,
            recent: HashMap::new(),
            anon_contained: None,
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
    op.canary = is_canary_path(&op.path) || op.target.as_deref().is_some_and(is_canary_path);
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
        let verdict = f.engine.record(op, now);
        // 匿名桶已判定勒索、但当时没有高置信度归因：之后一旦归因成功，补做一次遏制
        let mut late = None;
        if verdict.is_none() && op.actor == Actor::Unattributed {
            if let Some(a) = attribution.filter(|a| a.confidence == Confidence::High) {
                if f.anon_contained != Some(a.pid) {
                    if let Some(v) = f.engine.peek(Actor::Unattributed) {
                        if v.level == Level::Ransomware {
                            f.anon_contained = Some(a.pid);
                            late = Some(v);
                        }
                    }
                }
            }
        }
        if let (Some(v), Some(a)) = (&verdict, attribution) {
            if v.actor == Actor::Unattributed && v.level == Level::Ransomware && a.confidence == Confidence::High {
                f.anon_contained = Some(a.pid);
            }
        }
        (verdict, late)
    };
    if let Some(v) = verdict.or(late) {
        contain::on_verdict(shared, &v, attribution);
    }
}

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
pub fn prime_precursors(hits: &[(u32, String)], procs: &[crate::model::ProcInfo]) {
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

/// 进程退出时释放其评分状态（PID 可能被复用）
pub fn forget_pid(pid: u32) {
    feed().lock().unwrap().engine.forget(Actor::Pid(pid));
}

/// 定期清理过期主体
pub fn prune(now: Instant) {
    let mut f = feed().lock().unwrap();
    f.engine.prune(now);
    if f.engine.peek(Actor::Unattributed).is_none() {
        f.anon_contained = None;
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
    if path.is_empty() || pid == std::process::id() {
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
        use crate::core::detect::file_probe::random_bytes;
        use crate::model::Severity;

        let dir = std::env::temp_dir().join(format!("rg-feed-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = true; // 演示模式：只告警不处置
            s.settings.shield_enabled = true;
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

        let s = shared.lock().unwrap();
        let alert = s
            .alerts
            .iter()
            .find(|a| a.title.contains("行为引擎") && a.severity == Severity::Critical)
            .expect("critical behavior alert");
        assert_eq!(alert.pid, Some(pid));
        assert!(alert.detail.contains("统一陌生后缀"));
        drop(s);
        forget_pid(pid);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

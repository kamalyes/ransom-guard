//! 文件事件写入者归因 / Disk-writer attribution for PID-less file events
//!
//! `notify`（FSEvents / ReadDirectoryChangesW）的文件事件不携带 PID。旧实现只能在进程
//! 命令行里搜索文件名，绝大多数勒索进程（`locker.exe -path C:\`）都归因不到，
//! 导致自动挂起 / 结束从未生效。
//!
//! 本模块在文件事件到达时对全部进程的**累计磁盘写入字节**做差分采样
//! （macOS `proc_pid_rusage`，Windows `GetProcessIoCounters`），找出当下的主导写入者：
//! - 单进程：写入量 ≥ [`MIN_BYTES`]、占比 ≥ [`HIGH_SHARE`] 且至少是第二名的 2 倍 → 高置信度
//! - 进程组：多个**同父**工作进程并行加密时单进程占比被摊薄；同父进程合计满足同样条件时，
//!   归因到父进程（`group = true`，`members` 为实际写入的子进程）
//! - 其余只作为低置信度线索写入告警详情，不作为处置依据
//!
//! **基线**：虚拟机、数据库、备份等常驻进程平时就持续大量写盘，单看「谁写得最多」会把它们
//! 误认为加密者（只改写文件头的间歇加密器写入量很小，尤其如此）。归因器在无文件事件的安静期
//! 采样每个进程的平时写入速率，事件期间只按**超出平时**的写入排名；并从事件开始累计排名，
//! 让写入量小的加密器也能在数秒内积累到足够证据。
//!
//! 同时提供实时进程表（PID → 父 PID），供遏制时枚举快照中还不存在的新子进程。

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// 两次采样最小间隔
pub const MIN_INTERVAL: Duration = Duration::from_millis(600);
/// 采样结果视为过期的时长
pub const STALE_AFTER: Duration = Duration::from_secs(5);
/// 主导写入者在采样间隔内的最少写入字节
pub const MIN_BYTES: u64 = 256 * 1024;
/// 高置信度最低占比
pub const HIGH_SHARE: f64 = 0.6;
/// 低置信度最低占比
pub const LOW_SHARE: f64 = 0.35;
/// 距上次文件事件超过该时长视为安静期：可采样基线，下一次事件开启新的事件窗口
pub const QUIET: Duration = Duration::from_secs(3);
/// 安静期基线采样的最小间隔
pub const BASELINE_INTERVAL: Duration = Duration::from_secs(3);
/// 事件窗口最长累计时长（超过后以最近一次安静期采样为起点重新累计）
pub const INCIDENT_MAX: Duration = Duration::from_secs(30);
/// 超额写入：平时速率的放大余量（吸收常驻写入者的突发；虚拟机 / 数据库常见 2 倍波动）
/// 代价：进入监控目录前已在别处大量写盘的进程，推断归因偏保守（只告警不处置）
const BASELINE_MARGIN: f64 = 3.0;
/// 超额写入：有基线的进程额外扣除的固定抖动（字节）
const BASELINE_JITTER: u64 = 128 * 1024;

/// 归因置信度
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    High,
}

/// 一次归因结果
#[derive(Clone, Debug, PartialEq)]
pub struct Attribution {
    /// 归因目标：单进程为写入者本身，进程组为共同父进程
    pub pid: u32,
    /// 采样间隔内写入字节（进程组为合计）
    pub bytes: u64,
    /// 写入速率（字节/秒）
    pub bytes_per_sec: u64,
    /// 占全部写入的比例
    pub share: f64,
    pub confidence: Confidence,
    /// 是否为同父进程组归因
    pub group: bool,
    /// 实际产生写入的进程（单进程时只有自己）
    pub members: Vec<u32>,
    /// 超额写入排名前列的进程（含目标本身），处置前在其中确认真正的写入者
    pub candidates: Vec<u32>,
}

impl Attribution {
    pub fn describe(&self) -> String {
        let who = if self.group {
            format!(
                "父进程 PID {} 的 {} 个工作进程（{}）",
                self.pid,
                self.members.len(),
                self.members.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
            )
        } else {
            format!("PID {}", self.pid)
        };
        format!(
            "磁盘写入归因 {}（{:.1} MB/s，占比 {:.0}%，置信度{}）",
            who,
            self.bytes_per_sec as f64 / 1_048_576.0,
            self.share * 100.0,
            if self.confidence == Confidence::High { "高" } else { "低" }
        )
    }
}

/// 单进程采样
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    pub ppid: u32,
    pub bytes: u64,
}

/// 根据前后两次累计写入计数选出主导写入者（纯函数，便于测试）
///
/// `exclude` 中的 PID 既不作为写入者，也不作为进程组的父进程。
pub fn rank(
    prev: &HashMap<u32, Sample>,
    cur: &HashMap<u32, Sample>,
    elapsed: Duration,
    exclude: &[u32],
) -> Option<Attribution> {
    rank_with(prev, cur, elapsed, exclude, &HashMap::new())
}

/// 同 [`rank`]，但按超出各进程平时写入速率（`baseline`，字节/秒）的部分排名
pub fn rank_with(
    prev: &HashMap<u32, Sample>,
    cur: &HashMap<u32, Sample>,
    elapsed: Duration,
    exclude: &[u32],
    baseline: &HashMap<u32, f64>,
) -> Option<Attribution> {
    let secs_f = elapsed.as_secs_f64();
    let mut deltas: Vec<(u32, u32, u64)> = cur
        .iter()
        .filter(|(pid, _)| **pid > 8 && !exclude.contains(pid))
        .map(|(pid, now)| {
            // 上次采样时还不存在的进程是在采样间隔内启动的，其累计写入全部发生在本间隔内：
            // 直接计入，新派生的加密 worker 不必再等一个采样周期
            let before = prev.get(pid).map(|s| s.bytes).unwrap_or(0);
            let delta = now.bytes.saturating_sub(before);
            // 平时就在写盘的进程只计超出部分
            let expected = match baseline.get(pid) {
                Some(rate) if *rate > 0.0 => (rate * secs_f * BASELINE_MARGIN) as u64 + BASELINE_JITTER,
                _ => 0,
            };
            (*pid, now.ppid, delta.saturating_sub(expected))
        })
        .filter(|(_, _, d)| *d > 0)
        .collect();
    if deltas.is_empty() {
        return None;
    }
    deltas.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    let total: u64 = deltas.iter().map(|(_, _, d)| *d).sum();
    if total == 0 {
        return None;
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    // 本次有超额写入的进程都作为候选：间歇加密器写入量小，未必排进前几名
    let candidates: Vec<u32> = deltas.iter().take(32).map(|(p, _, _)| *p).collect();
    let make = |pid: u32, bytes: u64, confidence, group, members: Vec<u32>| Attribution {
        pid,
        bytes,
        bytes_per_sec: (bytes as f64 / secs) as u64,
        share: bytes as f64 / total as f64,
        confidence,
        group,
        members,
        candidates: candidates.clone(),
    };

    let (top_pid, _, top) = deltas[0];
    let second = deltas.get(1).map(|(_, _, d)| *d).unwrap_or(0);
    let top_share = top as f64 / total as f64;
    if top >= MIN_BYTES && top_share >= HIGH_SHARE && top >= second.saturating_mul(2) {
        return Some(make(top_pid, top, Confidence::High, false, vec![top_pid]));
    }

    // 同父进程组：≥2 个写入成员，合计满足高置信度条件
    let mut groups: HashMap<u32, (u64, Vec<u32>)> = HashMap::new();
    for (pid, ppid, d) in &deltas {
        if *ppid > 1 && !exclude.contains(ppid) {
            let g = groups.entry(*ppid).or_default();
            g.0 += d;
            g.1.push(*pid);
        }
    }
    let mut best: Option<(u32, u64, Vec<u32>)> = None;
    for (ppid, (sum, members)) in groups {
        if members.len() < 2 {
            continue;
        }
        if best.as_ref().map(|b| sum > b.1).unwrap_or(true) {
            best = Some((ppid, sum, members));
        }
    }
    if let Some((ppid, sum, mut members)) = best {
        // 组外最大写入者
        let outside = deltas
            .iter()
            .filter(|(p, _, _)| !members.contains(p))
            .map(|(_, _, d)| *d)
            .max()
            .unwrap_or(0);
        if sum >= MIN_BYTES
            && sum as f64 / total as f64 >= HIGH_SHARE
            && sum >= outside.saturating_mul(2)
        {
            members.sort_unstable();
            return Some(make(ppid, sum, Confidence::High, true, members));
        }
    }

    if top >= MIN_BYTES && top_share >= LOW_SHARE {
        return Some(make(top_pid, top, Confidence::Low, false, vec![top_pid]));
    }
    None
}

/// 已被冻结的进程在排除名单中保留的时长（防 PID 复用误排除）
const CONTAINED_TTL: Duration = Duration::from_secs(30 * 60);

fn contained_set() -> &'static std::sync::Mutex<HashMap<u32, Instant>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<HashMap<u32, Instant>>> = std::sync::OnceLock::new();
    SET.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// 登记已被冻结的进程：它在事件窗口内的累计写入量仍然最大，
/// 不排除的话，窗口内出现的下一个攻击者会被归因到这个早已冻结的进程上
pub fn mark_contained(pids: &[u32]) {
    let now = Instant::now();
    let mut set = contained_set().lock().unwrap();
    set.retain(|_, t| now.saturating_duration_since(*t) < CONTAINED_TTL);
    for pid in pids {
        set.insert(*pid, now);
    }
}

/// 进程号已被新进程复用：把它移出排除名单，否则新进程的写入会被当成那个早已冻结的进程而跳过
pub fn release_contained(pid: u32) {
    contained_set().lock().unwrap().remove(&pid);
}

/// 当前排除名单（已冻结且未过期的进程）
pub fn contained_pids() -> Vec<u32> {
    let now = Instant::now();
    contained_set()
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, t)| now.saturating_duration_since(**t) < CONTAINED_TTL)
        .map(|(p, _)| *p)
        .collect()
}

/// 有状态的写入者归因器（每个文件监控线程持有一个）
#[derive(Default)]
pub struct WriterAttributor {
    /// 最近一次安静期采样（基线起点）
    base: Option<(HashMap<u32, Sample>, Instant)>,
    /// 各进程平时写入速率（字节/秒）
    rates: HashMap<u32, f64>,
    /// 本次事件窗口起点采样
    incident: Option<(HashMap<u32, Sample>, Instant)>,
    /// 上一次事件期采样（区间排名起点）
    prev: Option<(HashMap<u32, Sample>, Instant)>,
    last_event: Option<Instant>,
    current: Option<(Attribution, Instant)>,
    /// 上一次排名得到的高置信度目标（稳定性校验用）
    last_high: Option<u32>,
}

impl WriterAttributor {
    pub fn new() -> Self {
        Self::default()
    }

    /// 无文件事件时周期调用：安静期内刷新各进程平时写入速率
    pub fn tick(&mut self, now: Instant) {
        self.tick_with(now, sample_all());
    }

    fn quiet(&self, now: Instant) -> bool {
        self.last_event
            .map(|t| now.saturating_duration_since(t) >= QUIET)
            .unwrap_or(true)
    }

    fn tick_with(&mut self, now: Instant, cur: HashMap<u32, Sample>) {
        if !self.quiet(now) {
            return;
        }
        if let Some((base, at)) = &self.base {
            let elapsed = now.saturating_duration_since(*at);
            if elapsed < BASELINE_INTERVAL {
                return;
            }
            let secs = elapsed.as_secs_f64();
            let mut rates = HashMap::with_capacity(cur.len());
            for (pid, s) in &cur {
                let Some(b) = base.get(pid) else { continue };
                let new = s.bytes.saturating_sub(b.bytes) as f64 / secs;
                let old = self.rates.get(pid).copied().unwrap_or(0.0);
                // 偏保守地保留近期高点：常驻写入者的突发不会被一次低谷抹掉
                let rate = new.max(old * 0.7 + new * 0.3);
                if rate > 0.0 {
                    rates.insert(*pid, rate);
                }
            }
            self.rates = rates;
        }
        self.base = Some((cur, now));
        self.incident = None;
        self.prev = None;
        self.last_high = None;
    }

    /// 文件事件到达时调用：按节流间隔重新采样，返回仍有效的最近归因
    pub fn observe(&mut self, now: Instant) -> Option<Attribution> {
        let due = self
            .prev
            .as_ref()
            .map(|(_, t)| now.saturating_duration_since(*t) >= MIN_INTERVAL)
            .unwrap_or(true);
        if due {
            let cur = sample_all();
            self.observe_with(now, cur);
        } else {
            self.last_event = Some(now);
        }
        match &self.current {
            Some((a, at)) if now.saturating_duration_since(*at) <= STALE_AFTER => Some(a.clone()),
            _ => None,
        }
    }

    fn observe_with(&mut self, now: Instant, cur: HashMap<u32, Sample>) {
        let mut exclude = contained_pids();
        exclude.push(std::process::id());
        // 缓存的归因若指向已冻结进程，作废
        if self.current.as_ref().is_some_and(|(a, _)| exclude.contains(&a.pid)) {
            self.current = None;
            self.last_high = None;
        }
        let exclude = exclude.as_slice();
        // 安静期后的第一个事件：开启新的事件窗口，起点取最近一次安静期采样
        let expired = self
            .incident
            .as_ref()
            .map(|(_, t)| now.saturating_duration_since(*t) > INCIDENT_MAX)
            .unwrap_or(true);
        if self.quiet(now) || expired {
            let start = match &self.base {
                Some((b, t)) if now.saturating_duration_since(*t) <= INCIDENT_MAX => (b.clone(), *t),
                _ => (cur.clone(), now),
            };
            self.incident = Some(start);
            self.prev = None;
        }
        self.last_event = Some(now);

        let mut best: Option<Attribution> = None;
        // 区间排名：反映「当下」，并行 worker 的新进程能最快被计入
        if let Some((prev, at)) = &self.prev {
            let elapsed = now.saturating_duration_since(*at);
            if elapsed <= STALE_AFTER {
                best = rank_with(prev, &cur, elapsed, exclude, &self.rates);
            }
        }
        // 累计排名：写入量小的加密器（间歇加密只改写文件头）在事件窗口内逐步积累
        if best.as_ref().map(|a| a.confidence != Confidence::High).unwrap_or(true) {
            if let Some((start, at)) = &self.incident {
                let elapsed = now.saturating_duration_since(*at);
                if !elapsed.is_zero() {
                    if let Some(a) = rank_with(start, &cur, elapsed, exclude, &self.rates) {
                        if best.as_ref().map(|b| a.confidence > b.confidence).unwrap_or(true) {
                            best = Some(a);
                        }
                    }
                }
            }
        }
        if let Some(mut a) = best {
            // 稳定性：连续两次排名指向同一目标才给高置信度，单次突发写入（虚拟机 / 索引）不足以处置。
            // 事件开始后才出现的进程（刚启动的加密器、新派生的 worker）不可能是常驻写入者，无需等待
            let raw_high = (a.confidence == Confidence::High).then_some(a.pid);
            let born_in_incident = self
                .incident
                .as_ref()
                .is_some_and(|(start, _)| a.members.iter().all(|m| !start.contains_key(m)));
            if raw_high.is_some() && self.last_high != raw_high && !born_in_incident {
                a.confidence = Confidence::Low;
            }
            self.last_high = raw_high;
            self.current = Some((a, now));
        } else {
            self.last_high = None;
        }
        self.prev = Some((cur, now));
    }
}

/// 采集全部进程的父 PID 与累计磁盘写入字节
pub fn sample_all() -> HashMap<u32, Sample> {
    imp::list_procs()
        .into_iter()
        .filter_map(|(pid, ppid)| imp::write_bytes(pid).map(|bytes| (pid, Sample { ppid, bytes })))
        .collect()
}

/// 推断归因与受害文件的关联确认结果
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// 该进程以写入方式打开着受害目录中的文件
    Confirmed(u32),
    /// 确认窗口内候选进程都未在受害目录中持有写入句柄
    NotFound,
    /// 平台不支持句柄枚举（Windows 由 ETW 提供精确 PID）
    Unsupported,
}

/// `/var`、`/tmp`、`/etc` → `/private/...`，统一小写（APFS / NTFS 默认大小写不敏感）
fn norm_dir(p: &std::path::Path) -> String {
    let mut s = p.to_string_lossy().replace('\\', "/");
    for link in ["/var/", "/tmp/", "/etc/"] {
        if s.starts_with(link) {
            s = format!("/private{s}");
        }
    }
    let mut s = s.to_lowercase();
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// 写入句柄是否落在受害目录内（纯函数，便于测试）
pub fn touches_dirs(paths: &[std::path::PathBuf], dirs: &[std::path::PathBuf]) -> bool {
    let dirs: Vec<String> = dirs.iter().map(|d| norm_dir(d)).collect();
    paths.iter().any(|p| {
        let f = norm_dir(p);
        dirs.iter().any(|d| f.starts_with(d.as_str()))
    })
}

/// 进程以写入方式打开的普通文件路径（平台不支持或无权查询时为 None）
pub fn write_paths(pid: u32) -> Option<Vec<std::path::PathBuf>> {
    imp::write_paths(pid)
}

/// 处置前确认推断归因：在 `timeout` 内**连续**检查候选进程的写入句柄，
/// 任一进程以写入方式打开受害目录中的文件即确认。
///
/// 实测间歇加密器每个文件的写入句柄只打开约 50µs（占空比约 0.06%）：按毫秒间隔轮询 3 秒
/// 只命中 1 次，连续检查（单次约 2µs）可命中数百次。因此不休眠，只在每轮后让出时间片。
///
/// 磁盘写入量只说明「谁在大量写盘」，不说明「谁在写受害文件」：同时启动的编译 / 同步任务
/// 会被误认为加密进程。加密器必须以写入方式打开它要加密的文件，这是直接证据。
pub fn confirm_writer(pids: &[u32], dirs: &[std::path::PathBuf], timeout: Duration) -> Linkage {
    confirm_writer_tiered(pids, &[], dirs, timeout)
}

/// 分层确认：`hot`（最可疑的少数进程）每轮都查，`cold` 每轮只轮换查一个。
///
/// 一次句柄枚举的耗时随进程打开的文件数增长：编译、同步盘这类进程动辄数百个句柄，
/// 几十个候选平均轮询时，单轮耗时远超加密器每个文件约 50µs 的写入句柄窗口，几乎抓不到。
/// 把轮询集中在少数高可疑进程上，命中概率与系统忙碌程度基本无关。
pub fn confirm_writer_tiered(
    hot: &[u32],
    cold: &[u32],
    dirs: &[std::path::PathBuf],
    timeout: Duration,
) -> Linkage {
    if (hot.is_empty() && cold.is_empty()) || dirs.is_empty() {
        return Linkage::NotFound;
    }
    let deadline = Instant::now() + timeout;
    let mut supported = false;
    let mut next_cold = 0usize;
    let check = |pid: u32, supported: &mut bool| -> bool {
        match imp::write_paths(pid) {
            Some(paths) => {
                *supported = true;
                touches_dirs(&paths, dirs)
            }
            None => false,
        }
    };
    loop {
        for pid in hot {
            if check(*pid, &mut supported) {
                return Linkage::Confirmed(*pid);
            }
        }
        if !cold.is_empty() {
            let pid = cold[next_cold % cold.len()];
            next_cold += 1;
            if check(pid, &mut supported) {
                return Linkage::Confirmed(pid);
            }
        }
        if !supported && imp::write_paths(std::process::id()).is_none() {
            return Linkage::Unsupported;
        }
        if Instant::now() >= deadline {
            return Linkage::NotFound;
        }
        std::thread::yield_now();
    }
}

/// 写入者候选：用于在没有可靠归因时排定句柄轮询的先后
#[derive(Clone, Debug, PartialEq)]
pub struct WriterCandidate {
    pub pid: u32,
    /// 采样窗口内的磁盘写入增量
    pub bytes: u64,
    /// 攻击期间新启动的进程
    pub recent: bool,
    /// 脚本解释器（python / node / powershell 等，勒索脚本与 LOLBin 的常见载体）
    pub interpreter: bool,
}

/// 每轮都检查的高可疑进程数
pub const HOT_WRITERS: usize = 6;

/// 按可疑程度排序并分成 hot / cold 两层：新启动、解释器优先，其次按写入量（纯函数，便于测试）
pub fn rank_candidates(mut c: Vec<WriterCandidate>, max: usize) -> (Vec<u32>, Vec<u32>) {
    c.sort_by(|a, b| {
        let sa = a.recent as u8 + a.interpreter as u8;
        let sb = b.recent as u8 + b.interpreter as u8;
        sb.cmp(&sa).then(b.bytes.cmp(&a.bytes)).then(a.pid.cmp(&b.pid))
    });
    c.truncate(max);
    let pids: Vec<u32> = c.into_iter().map(|x| x.pid).collect();
    let split = pids.len().min(HOT_WRITERS);
    (pids[..split].to_vec(), pids[split..].to_vec())
}

/// 可执行文件名是否为脚本解释器
pub fn is_interpreter(exe: &str) -> bool {
    let name = exe.rsplit(['/', '\\']).next().unwrap_or(exe).to_ascii_lowercase();
    let name = name.trim_end_matches(".exe");
    const NAMES: [&str; 17] = [
        "python", "node", "ruby", "perl", "php", "bash", "sh", "zsh", "dash", "powershell", "pwsh",
        "cscript", "wscript", "osascript", "deno", "bun", "mshta",
    ];
    NAMES.iter().any(|n| {
        name == *n
            || name.strip_prefix(n).is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

/// 进程可执行文件路径（取不到时 None）
pub fn exe_path(pid: u32) -> Option<String> {
    imp::exe_path(pid)
}

/// 进程启动时间（取不到时 None）
pub fn started_at(pid: u32) -> Option<std::time::SystemTime> {
    imp::started_at(pid)
}

/// 实时进程表：(PID, 父 PID)
pub fn list_procs() -> Vec<(u32, u32)> {
    imp::list_procs()
}

/// 从 (PID, 父 PID) 表中收集 `root` 的全部后代（不含 root，广度优先）
pub fn descendants(table: &[(u32, u32)], root: u32, limit: usize) -> Vec<u32> {
    descendants_with(table, root, limit, imp::born_after)
}

/// 同 [`descendants`]，父子关系有效性校验可注入（Windows 以创建时间排除 PID 复用）
pub fn descendants_with(
    table: &[(u32, u32)],
    root: u32,
    limit: usize,
    born_after: impl Fn(u32, u32) -> bool,
) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, ppid) in table {
        if pid != ppid {
            children.entry(*ppid).or_default().push(*pid);
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::from([root]);
    let mut queue = std::collections::VecDeque::from([root]);
    while let Some(p) = queue.pop_front() {
        let Some(kids) = children.get(&p) else {
            continue;
        };
        let mut kids = kids.clone();
        kids.sort_unstable();
        for k in kids {
            if out.len() >= limit {
                return out;
            }
            if seen.insert(k) && born_after(k, p) {
                out.push(k);
                queue.push_back(k);
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
mod imp {
    use std::os::raw::{c_int, c_void};

    extern "C" {
        fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, size: c_int) -> c_int;
        fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buffer: *mut c_void, size: c_int) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    pub fn exe_path(pid: u32) -> Option<String> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut buf = vec![0u8; 4096];
        let n = unsafe { proc_pidpath(pid as c_int, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    /// `PROC_PIDLISTFDS`：`struct proc_fdinfo { int32 proc_fd; uint32 proc_fdtype; }`
    const PROC_PIDLISTFDS: c_int = 1;
    const PROX_FDTYPE_VNODE: u32 = 1;
    /// `PROC_PIDFDVNODEPATHINFO`：`struct vnode_fdinfowithpath`（1200 字节）
    /// = `proc_fileinfo`（24 字节，`fi_openflags` 位于偏移 0）+ `vnode_info`（152 字节）+ 路径（1024 字节）
    const PROC_PIDFDVNODEPATHINFO: c_int = 2;
    const VNODE_PATH_INFO_SIZE: usize = 1200;
    const VNODE_PATH_OFFSET: usize = 176;
    const FWRITE: u32 = 0x0002;

    /// 进程以写入方式打开的普通文件路径（无权查询或进程已退出时返回 None）
    pub fn write_paths(pid: u32) -> Option<Vec<std::path::PathBuf>> {
        use std::os::unix::ffi::OsStrExt;
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut fds = vec![0u64; 1024];
        let n = unsafe {
            proc_pidinfo(
                pid as c_int,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                (fds.len() * 8) as c_int,
            )
        };
        if n <= 0 {
            return None;
        }
        let count = (n as usize / 8).min(fds.len());
        let mut out = Vec::new();
        for entry in &fds[..count] {
            let fd = (*entry & 0xFFFF_FFFF) as u32 as i32;
            let kind = (*entry >> 32) as u32;
            if kind != PROX_FDTYPE_VNODE {
                continue;
            }
            let mut info = vec![0u8; VNODE_PATH_INFO_SIZE];
            let got = unsafe {
                proc_pidfdinfo(
                    pid as c_int,
                    fd,
                    PROC_PIDFDVNODEPATHINFO,
                    info.as_mut_ptr().cast::<c_void>(),
                    VNODE_PATH_INFO_SIZE as c_int,
                )
            };
            if got as usize != VNODE_PATH_INFO_SIZE {
                continue;
            }
            let flags = u32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
            if flags & FWRITE == 0 {
                continue;
            }
            let raw = &info[VNODE_PATH_OFFSET..];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            if end > 0 {
                out.push(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&raw[..end])));
            }
        }
        Some(out)
    }

    /// `RUSAGE_INFO_V2`：`ri_diskio_byteswritten` 是第 20 个 u64 字段（uuid 占 2 个）
    const RUSAGE_INFO_V2: c_int = 2;
    const DISKIO_WRITTEN_INDEX: usize = 19;
    /// `PROC_PIDTBSDINFO`：`struct proc_bsdinfo`（136 字节），`pbi_ppid` 位于偏移 16
    const PROC_PIDTBSDINFO: c_int = 3;
    const BSDINFO_SIZE: usize = 136;
    const PPID_OFFSET: usize = 16;

    fn ppid_of(pid: u32) -> Option<u32> {
        let mut buf = [0u8; BSDINFO_SIZE];
        let n = unsafe {
            proc_pidinfo(
                pid as c_int,
                PROC_PIDTBSDINFO,
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                BSDINFO_SIZE as c_int,
            )
        };
        if n as usize != BSDINFO_SIZE {
            return None;
        }
        let mut b = [0u8; 4];
        b.copy_from_slice(&buf[PPID_OFFSET..PPID_OFFSET + 4]);
        Some(u32::from_ne_bytes(b))
    }

    pub fn list_procs() -> Vec<(u32, u32)> {
        crate::platform::all_pids()
            .into_iter()
            .filter_map(|pid| ppid_of(pid).map(|ppid| (pid, ppid)))
            .collect()
    }

    pub fn write_bytes(pid: u32) -> Option<u64> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        // 缓冲区大于 rusage_info_v6，任何版本的内核都不会越界写入
        let mut buf = [0u64; 64];
        let rc = unsafe {
            proc_pid_rusage(pid as c_int, RUSAGE_INFO_V2, buf.as_mut_ptr().cast::<c_void>())
        };
        (rc == 0).then(|| buf[DISKIO_WRITTEN_INDEX])
    }

    /// macOS 父进程退出后子进程被 launchd 收养（父 PID 变为 1），不存在父 PID 复用问题
    pub fn born_after(_child: u32, _parent: u32) -> bool {
        true
    }

    /// 进程启动时间：`proc_bsdinfo.pbi_start_tvsec / tvusec`（偏移 120 / 128）
    pub fn started_at(pid: u32) -> Option<std::time::SystemTime> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut buf = [0u8; BSDINFO_SIZE];
        let n = unsafe {
            proc_pidinfo(pid as c_int, PROC_PIDTBSDINFO, 0, buf.as_mut_ptr().cast::<c_void>(), BSDINFO_SIZE as c_int)
        };
        if n as usize != BSDINFO_SIZE {
            return None;
        }
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[o..o + 8]);
            u64::from_ne_bytes(b)
        };
        let (sec, usec) = (u64_at(120), u64_at(128));
        (sec > 0).then(|| std::time::UNIX_EPOCH + std::time::Duration::from_secs(sec) + std::time::Duration::from_micros(usec))
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, OpenProcess, IO_COUNTERS,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Windows 有 ETW 提供精确 PID，不做句柄枚举
    pub fn write_paths(_pid: u32) -> Option<Vec<std::path::PathBuf>> {
        None
    }

    pub fn exe_path(_pid: u32) -> Option<String> {
        None
    }

    pub fn list_procs() -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    if e.th32ProcessID > 4 {
                        out.push((e.th32ProcessID, e.th32ParentProcessID));
                    }
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    pub fn write_bytes(pid: u32) -> Option<u64> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut io: IO_COUNTERS = std::mem::zeroed();
            let ok = GetProcessIoCounters(h, &mut io);
            CloseHandle(h);
            if ok == 0 {
                None
            } else {
                Some(io.WriteTransferCount)
            }
        }
    }

    fn created_at(pid: u32) -> Option<u64> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut c: FILETIME = std::mem::zeroed();
            let mut x: FILETIME = std::mem::zeroed();
            let mut k: FILETIME = std::mem::zeroed();
            let mut u: FILETIME = std::mem::zeroed();
            let ok = GetProcessTimes(h, &mut c, &mut x, &mut k, &mut u);
            CloseHandle(h);
            (ok != 0).then(|| ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
        }
    }

    /// 进程启动时间（FILETIME：1601 年起的 100ns 计数）
    pub fn started_at(pid: u32) -> Option<std::time::SystemTime> {
        const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
        let ft = created_at(pid)?.checked_sub(EPOCH_DIFF)?;
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ft.saturating_mul(100)))
    }

    /// Windows 父 PID 不会随父进程退出而更新，可能指向复用了该 PID 的无关进程：
    /// 子进程创建时间早于「父进程」时说明父子关系是陈旧的，不纳入进程树
    pub fn born_after(child: u32, parent: u32) -> bool {
        match (created_at(child), created_at(parent)) {
            (Some(c), Some(p)) => c >= p,
            _ => false,
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod imp {
    pub fn write_paths(_pid: u32) -> Option<Vec<std::path::PathBuf>> {
        None
    }
    pub fn exe_path(_pid: u32) -> Option<String> {
        None
    }
    pub fn list_procs() -> Vec<(u32, u32)> {
        Vec::new()
    }
    pub fn write_bytes(_pid: u32) -> Option<u64> {
        None
    }
    pub fn born_after(_child: u32, _parent: u32) -> bool {
        true
    }

    pub fn started_at(_pid: u32) -> Option<std::time::SystemTime> {
        None
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;

    fn c(pid: u32, bytes: u64, recent: bool, interpreter: bool) -> WriterCandidate {
        WriterCandidate { pid, bytes, recent, interpreter }
    }

    #[test]
    fn new_interpreters_beat_heavy_build_tools() {
        // 编译器写得多，但新启动的 python 才该每轮都查
        let mut v: Vec<WriterCandidate> = (100..140).map(|p| c(p, 50_000_000 - p as u64, false, false)).collect();
        v.push(c(7001, 4096, true, true));
        v.push(c(7002, 0, true, false));
        let (hot, cold) = rank_candidates(v, 48);
        assert_eq!(hot[0], 7001);
        assert_eq!(hot[1], 7002);
        assert_eq!(hot.len(), HOT_WRITERS);
        assert_eq!(hot.len() + cold.len(), 42);
        assert_eq!(hot[2], 100, "同分时按写入量排序");
    }

    #[test]
    fn interpreter_names() {
        for n in ["/usr/bin/python3", "/opt/homebrew/bin/python3.12", "node", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "/bin/zsh", "pwsh"] {
            assert!(is_interpreter(n), "{n}");
        }
        for n in ["/usr/local/go/pkg/tool/darwin_arm64/compile", "shasum", "nodejs-helper", "Python Launcher", "/usr/bin/shortcuts"] {
            assert!(!is_interpreter(n), "{n}");
        }
    }
}

#[cfg(test)]
mod tests {

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn process_start_time_is_in_the_past_and_recent_for_self() {
        let t = started_at(std::process::id()).expect("应能读到自身启动时间");
        let age = std::time::SystemTime::now().duration_since(t).expect("启动时间不应在未来");
        assert!(age < std::time::Duration::from_secs(3600), "测试进程启动不超过 1 小时: {age:?}");
        assert!(started_at(u32::MAX).is_none());
    }
    use super::*;

    fn map(items: &[(u32, u32, u64)]) -> HashMap<u32, Sample> {
        items
            .iter()
            .map(|(pid, ppid, bytes)| (*pid, Sample { ppid: *ppid, bytes: *bytes }))
            .collect()
    }

    #[test]
    fn dominant_writer_gets_high_confidence() {
        let prev = map(&[(100, 1, 1_000), (200, 1, 5_000), (300, 1, 0)]);
        let cur = map(&[
            (100, 1, 1_000 + (40 << 20)),
            (200, 1, 5_000 + 200_000),
            (300, 1, 50_000),
        ]);
        let a = rank(&prev, &cur, Duration::from_secs(1), &[]).unwrap();
        assert_eq!(a.pid, 100);
        assert_eq!(a.confidence, Confidence::High);
        assert!(!a.group);
        assert!(a.share > 0.9);
        // 采样间隔内新启动的进程：累计写入全部计入本间隔
        let mut cur2 = cur.clone();
        cur2.insert(400, Sample { ppid: 1, bytes: 400 << 20 });
        assert_eq!(rank(&prev, &cur2, Duration::from_secs(1), &[]).unwrap().pid, 400);
    }

    #[test]
    fn parallel_workers_are_attributed_to_their_parent() {
        // 父进程 50 派生 3 个加密 worker，各自约 30%：单进程不够，进程组合计 90%
        // worker 均为本间隔内新派生（无基线）
        let prev = map(&[(900, 1, 0)]);
        let cur = map(&[(51, 50, 10 << 20), (52, 50, 9 << 20), (53, 50, 11 << 20), (900, 1, 3 << 20)]);
        let a = rank(&prev, &cur, Duration::from_secs(1), &[]).unwrap();
        assert!(a.group);
        assert_eq!(a.pid, 50);
        assert_eq!(a.members, vec![51, 52, 53]);
        assert_eq!(a.confidence, Confidence::High);
        // 被排除的父进程（如自身 / 系统进程）不作为组根
        // 被排除后每个 worker 仅约 33%，不足以给出任何归因
        assert!(rank(&prev, &cur, Duration::from_secs(1), &[50]).is_none());
    }

    #[test]
    fn unrelated_comparable_writers_are_low_confidence() {
        let prev = map(&[(100, 10, 0), (200, 20, 0)]);
        let cur = map(&[(100, 10, 10 << 20), (200, 20, 8 << 20)]);
        let a = rank(&prev, &cur, Duration::from_secs(1), &[]).unwrap();
        assert_eq!(a.confidence, Confidence::Low);
        assert!(!a.group);
    }

    #[test]
    fn small_or_excluded_writes_yield_nothing() {
        let prev = map(&[(100, 1, 0), (200, 1, 0)]);
        let cur = map(&[(100, 1, 1024), (200, 1, 100 << 20)]);
        assert!(rank(&prev, &cur, Duration::from_secs(1), &[200]).is_none());
        let prev = map(&[(4, 0, 0)]);
        let cur = map(&[(4, 0, 1 << 30)]);
        assert!(rank(&prev, &cur, Duration::from_secs(1), &[]).is_none());
    }

    #[test]
    fn descendants_walk_the_table() {
        let table = [(10, 1), (11, 10), (12, 10), (13, 11), (20, 1), (30, 30)];
        let ok = |_: u32, _: u32| true;
        let mut d = descendants_with(&table, 10, 64, ok);
        d.sort_unstable();
        assert_eq!(d, vec![11, 12, 13]);
        assert!(descendants_with(&table, 30, 64, ok).is_empty());
        assert_eq!(descendants_with(&table, 10, 1, ok).len(), 1);
        // 陈旧父子关系（子进程早于父进程创建）被排除，其后代也不纳入
        let stale = |child: u32, _: u32| child != 11;
        assert_eq!(descendants_with(&table, 10, 64, stale), vec![12]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sampling_sees_own_writes_and_parent() {
        use std::io::Write;
        let me = std::process::id();
        let before = imp::write_bytes(me).expect("rusage for self");
        let path = std::env::temp_dir().join(format!("rg-attr-{me}.bin"));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&vec![7u8; 4 << 20]).unwrap();
            f.sync_all().unwrap();
        }
        let after = imp::write_bytes(me).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(after >= before + (1 << 20), "before={before} after={after}");
        let all = sample_all();
        let ppid = std::os::unix::process::parent_id();
        assert_eq!(all.get(&me).map(|s| s.ppid), Some(ppid));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_children_are_enumerated() {
        let mut child = std::process::Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let kids = descendants(&list_procs(), std::process::id(), 64);
        let _ = child.kill();
        let _ = child.wait();
        assert!(kids.contains(&child.id()), "kids={kids:?}");
    }

    /// 构造一次采样：VM（PID 500，ppid 1）与可选的加密器（PID 900，ppid 77）
    fn snap(vm: u64, enc: Option<u64>) -> HashMap<u32, Sample> {
        let mut m = HashMap::from([(500, Sample { ppid: 1, bytes: vm })]);
        if let Some(b) = enc {
            m.insert(900, Sample { ppid: 77, bytes: b });
        }
        m
    }

    #[test]
    fn steady_heavy_writer_is_not_blamed_for_small_encryptor() {
        // 真实演练中出现的误判：常驻虚拟机持续写 1.6 MB/s，间歇加密器每秒只写约 50 KB
        const VM: f64 = 1.6 * 1048576.0;
        const ENC: f64 = 50.0 * 1024.0;
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let vm_bytes = |ms: u64, burst: f64| (VM * ms as f64 / 1000.0 * burst) as u64;

        // 只按原始写入量排名（旧逻辑）：虚拟机会被高置信度归因
        let old = rank(&snap(0, None), &snap(vm_bytes(6000, 1.0), Some((ENC * 6.0) as u64)), Duration::from_secs(6), &[]);
        assert_eq!(old.map(|a| (a.pid, a.confidence)), Some((500, Confidence::High)));

        let mut w = WriterAttributor::new();
        // 安静期：两次基线采样，测得虚拟机平时速率
        w.tick_with(at(0), snap(0, None));
        w.tick_with(at(3000), snap(vm_bytes(3000, 1.0), None));
        assert!(w.rates.get(&500).copied().unwrap_or(0.0) > VM * 0.9);

        // 攻击开始：加密器启动，虚拟机同时突发到平时的 2 倍
        let vm_at_attack = vm_bytes(3000, 1.0);
        let mut last = None;
        for step in 1..=20u64 {
            let ms = 3000 + step * 600;
            let since = ms - 3000;
            let cur = snap(vm_at_attack + vm_bytes(since, 2.0), Some((ENC * since as f64 / 1000.0) as u64));
            w.observe_with(at(ms), cur);
            if let Some((a, _)) = &w.current {
                assert_ne!(a.pid, 500, "常驻写入者不应被归因: {a:?}");
                last = Some(a.clone());
            }
        }
        // 事件窗口内累计到足够写入后，加密器被高置信度归因
        let a = last.expect("应归因到加密器");
        assert_eq!((a.pid, a.confidence), (900, Confidence::High));
    }

    #[test]
    fn single_burst_is_not_enough_for_high_confidence() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut w = WriterAttributor::new();
        // 两个进程在事件前都已存在（常驻、平时不写盘）
        w.tick_with(at(0), snap(0, Some(0)));
        w.tick_with(at(3000), snap(0, Some(0)));
        // 第一次排名：PID 900 占绝对主导，但只出现一次 → 低置信度
        w.observe_with(at(3600), snap(0, Some(2 << 20)));
        assert_eq!(w.current.as_ref().map(|(a, _)| (a.pid, a.confidence)), Some((900, Confidence::Low)));
        // 第二次仍指向同一进程 → 高置信度
        w.observe_with(at(4200), snap(0, Some(4 << 20)));
        assert_eq!(w.current.as_ref().map(|(a, _)| (a.pid, a.confidence)), Some((900, Confidence::High)));
        // 主导者换人 → 重新从低置信度开始
        w.observe_with(at(4800), snap(64 << 20, Some(4 << 20)));
        assert_eq!(w.current.as_ref().map(|(a, _)| (a.pid, a.confidence)), Some((500, Confidence::Low)));
    }

    #[test]
    fn process_born_during_incident_is_trusted_immediately() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut w = WriterAttributor::new();
        w.tick_with(at(0), snap(0, None));
        w.tick_with(at(3000), snap(0, None));
        // 加密器在事件开始后才启动：第一次排名即高置信度
        w.observe_with(at(3600), snap(0, Some(2 << 20)));
        assert_eq!(w.current.as_ref().map(|(a, _)| (a.pid, a.confidence)), Some((900, Confidence::High)));
    }

    /// 评测发现：被冻结的上一个攻击者累计写入量仍最大，下一个攻击者被归因到它身上
    #[test]
    fn frozen_attacker_is_not_blamed_for_the_next_attack() {
        // 用不会与真实进程冲突的大 PID
        let (old, new) = (3_999_001u32, 3_999_002u32);
        let mut w = WriterAttributor::new();
        let t0 = Instant::now();
        let s = |a: u64, b: u64| {
            let mut m = HashMap::new();
            m.insert(old, Sample { ppid: 1, bytes: a });
            if b > 0 {
                m.insert(new, Sample { ppid: 1, bytes: b });
            }
            m
        };
        w.tick_with(t0, s(0, 0));
        // 第一起攻击：old 写入 40MB
        for k in 1..=4u64 {
            w.observe_with(t0 + Duration::from_millis(700 * k), s(k * (10 << 20), 0));
        }
        assert_eq!(w.current.as_ref().map(|(a, _)| a.pid), Some(old));
        mark_contained(&[old]);
        // old 已冻结（不再增长），new 开始少量写入
        let base = 4 * (10u64 << 20);
        for k in 5..=8u64 {
            // 间歇加密只改写文件头：单个区间写入量低于阈值，只能靠累计窗口识别
            w.observe_with(t0 + Duration::from_millis(700 * k), s(base, (k - 4) * 120_000));
        }
        let got = w.current.as_ref().map(|(a, _)| a.pid);
        contained_set().lock().unwrap().remove(&old);
        assert_eq!(got, Some(new));
    }

    #[test]
    fn incident_window_resets_after_quiet_period() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut w = WriterAttributor::new();
        w.tick_with(at(0), snap(0, None));
        w.observe_with(at(500), snap(10, Some(400 << 10)));
        assert!(w.incident.is_some());
        // 事件期间 tick 不刷新基线
        w.tick_with(at(1500), snap(20, Some(800 << 10)));
        assert!(w.incident.is_some());
        // 安静期后 tick 结束事件窗口并刷新基线
        w.tick_with(at(500 + QUIET.as_millis() as u64 + 3500), snap(30, Some(900 << 10)));
        assert!(w.incident.is_none());
        assert!(w.base.is_some());
    }

    #[test]
    fn write_handles_are_matched_against_victim_dirs() {
        use std::path::PathBuf;
        let dirs = vec![PathBuf::from("/var/folders/x/T/rg/acct0")];
        assert!(touches_dirs(&[PathBuf::from("/private/var/folders/x/T/rg/acct0/a.csv")], &dirs));
        assert!(!touches_dirs(&[PathBuf::from("/Users/a/Library/Caches/go-build/ab/x")], &dirs));
        // 目录名前缀相同但不是子路径
        assert!(!touches_dirs(&[PathBuf::from("/private/var/folders/x/T/rg/acct01/a.csv")], &dirs));
        assert!(touches_dirs(&[PathBuf::from(r"C:\Data\Acct0\A.csv")], &[PathBuf::from(r"c:\data\acct0")]));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn confirm_writer_sees_real_write_handles_only() {
        use std::path::PathBuf;
        let dir = crate::util::testdir::TestDir::new("fd");
        let path = dir.join("victim.csv");
        std::fs::write(&path, b"a,b,c\n").unwrap();
        let me = std::process::id();
        let dirs = vec![dir.to_path_buf()];

        // 只读打开：不算写入者
        let ro = std::fs::File::open(&path).unwrap();
        assert_eq!(confirm_writer(&[me], &dirs, Duration::from_millis(50)), Linkage::NotFound);
        drop(ro);
        // 写入打开：确认
        let rw = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(confirm_writer(&[me], &dirs, Duration::from_millis(50)), Linkage::Confirmed(me));
        // 写入句柄在别的目录：不算
        assert_eq!(
            confirm_writer(&[me], &[PathBuf::from("/private/tmp/definitely-not-here")], Duration::from_millis(30)),
            Linkage::NotFound
        );
        drop(rw);
    }
}

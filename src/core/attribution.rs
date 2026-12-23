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
    let mut deltas: Vec<(u32, u32, u64)> = cur
        .iter()
        .filter(|(pid, _)| **pid > 8 && !exclude.contains(pid))
        .map(|(pid, now)| {
            // 上次采样时还不存在的进程是在采样间隔内启动的，其累计写入全部发生在本间隔内：
            // 直接计入，新派生的加密 worker 不必再等一个采样周期
            let before = prev.get(pid).map(|s| s.bytes).unwrap_or(0);
            (*pid, now.ppid, now.bytes.saturating_sub(before))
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
    let make = |pid: u32, bytes: u64, confidence, group, members: Vec<u32>| Attribution {
        pid,
        bytes,
        bytes_per_sec: (bytes as f64 / secs) as u64,
        share: bytes as f64 / total as f64,
        confidence,
        group,
        members,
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

/// 有状态的写入者归因器（每个文件监控线程持有一个）
#[derive(Default)]
pub struct WriterAttributor {
    prev: HashMap<u32, Sample>,
    prev_at: Option<Instant>,
    current: Option<(Attribution, Instant)>,
}

impl WriterAttributor {
    pub fn new() -> Self {
        Self::default()
    }

    /// 文件事件到达时调用：按节流间隔重新采样，返回仍有效的最近归因
    pub fn observe(&mut self, now: Instant) -> Option<Attribution> {
        let due = self
            .prev_at
            .map(|t| now.saturating_duration_since(t) >= MIN_INTERVAL)
            .unwrap_or(true);
        if due {
            let cur = sample_all();
            if let Some(prev_at) = self.prev_at {
                let elapsed = now.saturating_duration_since(prev_at);
                // 间隔过长时差分已不能代表「当下」，只刷新基线
                if elapsed <= STALE_AFTER {
                    if let Some(a) = rank(&self.prev, &cur, elapsed, &[std::process::id()]) {
                        self.current = Some((a, now));
                    }
                }
            }
            self.prev = cur;
            self.prev_at = Some(now);
        }
        match &self.current {
            Some((a, at)) if now.saturating_duration_since(*at) <= STALE_AFTER => Some(a.clone()),
            _ => None,
        }
    }
}

/// 采集全部进程的父 PID 与累计磁盘写入字节
pub fn sample_all() -> HashMap<u32, Sample> {
    imp::list_procs()
        .into_iter()
        .filter_map(|(pid, ppid)| imp::write_bytes(pid).map(|bytes| (pid, Sample { ppid, bytes })))
        .collect()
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
        fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, size: c_int) -> c_int;
    }

    /// `RUSAGE_INFO_V2`：`ri_diskio_byteswritten` 是第 20 个 u64 字段（uuid 占 2 个）
    const RUSAGE_INFO_V2: c_int = 2;
    const DISKIO_WRITTEN_INDEX: usize = 19;
    /// `PROC_PIDTBSDINFO`：`struct proc_bsdinfo`（136 字节），`pbi_ppid` 位于偏移 16
    const PROC_PIDTBSDINFO: c_int = 3;
    const BSDINFO_SIZE: usize = 136;
    const PPID_OFFSET: usize = 16;

    fn all_pids() -> Vec<u32> {
        let mut buf: Vec<c_int> = vec![0; 8192];
        let n = unsafe {
            proc_listallpids(
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<c_int>()) as c_int,
            )
        };
        if n <= 0 {
            return Vec::new();
        }
        buf.truncate((n as usize).min(buf.len()));
        buf.into_iter().filter(|p| *p > 0).map(|p| p as u32).collect()
    }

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
        all_pids()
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
    pub fn list_procs() -> Vec<(u32, u32)> {
        Vec::new()
    }
    pub fn write_bytes(_pid: u32) -> Option<u64> {
        None
    }
    pub fn born_after(_child: u32, _parent: u32) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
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
}

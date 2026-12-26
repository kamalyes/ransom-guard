//! macOS 进程活动指标采集 / macOS per-process activity metrics
//!
//! - CPU / 内存 / 磁盘读写 / 能耗 / 空闲唤醒：`libproc` 原生接口（`proc_pid_rusage` + `proc_pidinfo`），
//!   按相邻两次采集的累计计数器差值计算速率，无需解析外部命令
//! - 网络收发字节与包数：`/usr/bin/nettop` 按进程累计计数，同样通过差值换算为 B/s 与包/s
//! - 所属用户：`/bin/ps -axo pid=,user=` 映射 PID → 用户名
//! - GPU：macOS 没有公开的非特权按进程 GPU 利用率接口，保持 `None`（界面显示 —）
//!
//! 时间字段说明：`ri_user_time` / `ri_system_time` 为 mach absolute time 计数值
//! （Apple Silicon 下 timebase 为 125/3，即 24MHz），需经 `mach_timebase_info`
//! 换算为纳秒后再按采样间隔计算 CPU 百分比与累计 CPU 时间。

use std::collections::HashMap;
use std::os::raw::{c_int, c_void};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use crate::domain::{ProcActivity, ProcInfo};

const RUSAGE_INFO_V4: c_int = 4;
const RUSAGE_INFO_V6: c_int = 6;
const PROC_PIDTASKINFO: c_int = 4;

#[link(name = "proc")]
extern "C" {
    fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
}

extern "C" {
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> c_int;
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

/// `<sys/proc_info.h>` 中的 `struct proc_taskinfo`（96 字节）
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ProcTaskInfo {
    virtual_size: u64,
    resident_size: u64,
    total_user: u64,
    total_system: u64,
    threads_user: u64,
    threads_system: u64,
    policy: i32,
    faults: i32,
    pageins: i32,
    cow_faults: i32,
    messages_sent: i32,
    messages_received: i32,
    syscalls_mach: i32,
    syscalls_unix: i32,
    csw: i32,
    threadnum: i32,
    numrunning: i32,
    priority: i32,
}

/// `<sys/resource.h>` 中的 `struct rusage_info_v6`（464 字节）
///
/// 前 35 个 u64 字段与 `rusage_info_v4` 完全一致，因此 V6 不可用时可用同一结构接收 V4
/// 数据（仅能量字段保持为 0，不参与计算）。
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RusageInfoV6 {
    uuid: [u8; 16],
    user_time: u64,
    system_time: u64,
    pkg_idle_wkups: u64,
    interrupt_wkups: u64,
    pageins: u64,
    wired_size: u64,
    resident_size: u64,
    phys_footprint: u64,
    proc_start_abstime: u64,
    proc_exit_abstime: u64,
    child_user_time: u64,
    child_system_time: u64,
    child_pkg_idle_wkups: u64,
    child_interrupt_wkups: u64,
    child_pageins: u64,
    child_elapsed_abstime: u64,
    diskio_bytesread: u64,
    diskio_byteswritten: u64,
    cpu_time_qos_default: u64,
    cpu_time_qos_maintenance: u64,
    cpu_time_qos_background: u64,
    cpu_time_qos_utility: u64,
    cpu_time_qos_legacy: u64,
    cpu_time_qos_user_initiated: u64,
    cpu_time_qos_user_interactive: u64,
    billed_system_time: u64,
    serviced_system_time: u64,
    logical_writes: u64,
    lifetime_max_phys_footprint: u64,
    instructions: u64,
    cycles: u64,
    billed_energy: u64,
    serviced_energy: u64,
    interval_max_phys_footprint: u64,
    runnable_time: u64,
    flags: u64,
    user_ptime: u64,
    system_ptime: u64,
    pinstructions: u64,
    pcycles: u64,
    energy_nj: u64,
    penergy_nj: u64,
    secure_time_in_system: u64,
    secure_ptime_in_system: u64,
    neural_footprint: u64,
    lifetime_max_neural_footprint: u64,
    interval_max_neural_footprint: u64,
    conclave_footprint: u64,
    page_wait_time_mach: u64,
    page_cache_hits: u64,
    reserved: [u64; 6],
}

/// 单进程一次原始采样（累计值）
#[derive(Clone, Copy)]
struct RawSample {
    start: u64,
    cpu_ticks: u64,
    cpu_time_ms: u64,
    memory_bytes: u64,
    virtual_memory_bytes: Option<u64>,
    threads: Option<u32>,
    idle_wakeups: u64,
    disk_read: u64,
    disk_write: u64,
    energy_nj: Option<u64>,
}

/// nettop 输出的进程网络累计计数
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct NetCounters {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
}

impl NetCounters {
    fn add(&mut self, other: NetCounters) {
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
        self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
    }
}

#[derive(Clone, Copy)]
struct PrevSample {
    start: u64,
    cpu_ticks: u64,
    disk_read: u64,
    disk_write: u64,
    energy_nj: Option<u64>,
    net_ok: bool,
    net_rx: u64,
    net_tx: u64,
    net_rx_packets: u64,
    net_tx_packets: u64,
}

struct SampleCache {
    at: Instant,
    entries: HashMap<u32, PrevSample>,
}

static CACHE: OnceLock<Mutex<Option<SampleCache>>> = OnceLock::new();
static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();

fn timebase() -> (u64, u64) {
    *TIMEBASE.get_or_init(|| {
        let mut info = MachTimebaseInfo {
            numer: 1,
            denom: 1,
        };
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.numer > 0 && info.denom > 0 {
            (info.numer as u64, info.denom as u64)
        } else {
            (1, 1)
        }
    })
}

/// 读取单进程累计指标：优先 `RUSAGE_INFO_V6`（含能耗），旧系统回退 V4
fn sample_pid(pid: u32) -> Option<RawSample> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut ru = RusageInfoV6::default();
    let rc6 = unsafe {
        proc_pid_rusage(
            pid as c_int,
            RUSAGE_INFO_V6,
            (&mut ru as *mut RusageInfoV6).cast::<c_void>(),
        )
    };
    let energy_available = if rc6 == 0 {
        true
    } else {
        ru = RusageInfoV6::default();
        let rc4 = unsafe {
            proc_pid_rusage(
                pid as c_int,
                RUSAGE_INFO_V4,
                (&mut ru as *mut RusageInfoV6).cast::<c_void>(),
            )
        };
        if rc4 != 0 {
            return None;
        }
        false
    };

    let mut ti = ProcTaskInfo::default();
    let n = unsafe {
        proc_pidinfo(
            pid as c_int,
            PROC_PIDTASKINFO,
            0,
            (&mut ti as *mut ProcTaskInfo).cast::<c_void>(),
            std::mem::size_of::<ProcTaskInfo>() as c_int,
        )
    };
    let task_ok = n as usize == std::mem::size_of::<ProcTaskInfo>();
    let threads = if task_ok && ti.threadnum > 0 {
        Some(ti.threadnum as u32)
    } else {
        None
    };
    let virtual_memory_bytes = if task_ok && ti.virtual_size > 0 {
        Some(ti.virtual_size)
    } else {
        None
    };

    let memory_bytes = if ru.phys_footprint > 0 {
        ru.phys_footprint
    } else {
        ru.resident_size
    };
    let energy_nj = if energy_available {
        Some(ru.energy_nj)
    } else {
        None
    };
    let cpu_ticks = ru.user_time.saturating_add(ru.system_time);
    let (numer, denom) = timebase();
    Some(RawSample {
        start: ru.proc_start_abstime,
        cpu_ticks,
        cpu_time_ms: ticks_to_nanos(cpu_ticks, numer, denom) / 1_000_000,
        memory_bytes,
        virtual_memory_bytes,
        threads,
        idle_wakeups: ru
            .pkg_idle_wkups
            .saturating_add(ru.interrupt_wkups),
        disk_read: ru.diskio_bytesread,
        disk_write: ru.diskio_byteswritten,
        energy_nj,
    })
}

/// nettop 列位置（按表头名解析，不依赖固定列顺序）
#[derive(Clone, Copy, Default)]
struct NetColumns {
    rx_bytes: Option<usize>,
    tx_bytes: Option<usize>,
    rx_packets: Option<usize>,
    tx_packets: Option<usize>,
}

impl NetColumns {
    fn any(&self) -> bool {
        self.rx_bytes.is_some()
            || self.tx_bytes.is_some()
            || self.rx_packets.is_some()
            || self.tx_packets.is_some()
    }
}

fn net_columns(header: &[&str]) -> Option<NetColumns> {
    let cols = NetColumns {
        rx_bytes: header.iter().position(|c| *c == "bytes_in"),
        tx_bytes: header.iter().position(|c| *c == "bytes_out"),
        rx_packets: header.iter().position(|c| *c == "packets_in"),
        tx_packets: header.iter().position(|c| *c == "packets_out"),
    };
    cols.any().then_some(cols)
}

fn parse_u64_at(cols: &[&str], pos: Option<usize>) -> u64 {
    pos.and_then(|i| cols.get(i))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 解析 `nettop -P -L 1 -x -J bytes_in,bytes_out,packets_in,packets_out` 输出，
/// 返回 `pid -> 累计网络计数`（同 PID 多行累加）
fn parse_nettop(output: &str) -> HashMap<u32, NetCounters> {
    let mut out: HashMap<u32, NetCounters> = HashMap::new();
    let mut columns = NetColumns::default();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if let Some(parsed) = net_columns(&cols) {
            columns = parsed;
            continue;
        }
        if !columns.any() {
            continue;
        }
        let name_pid = cols.first().copied().unwrap_or("");
        if name_pid.is_empty() {
            continue;
        }
        let (_, pid_str) = match name_pid.rsplit_once('.') {
            Some(v) => v,
            None => continue,
        };
        let pid: u32 = match pid_str.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let cur = NetCounters {
            rx_bytes: parse_u64_at(&cols, columns.rx_bytes),
            tx_bytes: parse_u64_at(&cols, columns.tx_bytes),
            rx_packets: parse_u64_at(&cols, columns.rx_packets),
            tx_packets: parse_u64_at(&cols, columns.tx_packets),
        };
        out.entry(pid).or_insert_with(NetCounters::default).add(cur);
    }
    out
}

/// 调用 `/usr/bin/nettop` 获取按进程累计网络字节与包数；失败返回 `None`
fn collect_nettop() -> Option<HashMap<u32, NetCounters>> {
    let out = Command::new("/usr/bin/nettop")
        .args([
            "-P",
            "-L",
            "1",
            "-x",
            "-J",
            "bytes_in,bytes_out,packets_in,packets_out",
        ])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_nettop(&String::from_utf8_lossy(&out.stdout)))
}

/// 解析 `ps -axo pid=,user=` 输出，返回 `pid -> 用户名`
fn parse_users(output: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let pid = parts.next().and_then(|v| v.trim().parse::<u32>().ok());
        let user = parts.next().map(str::trim).filter(|s| !s.is_empty());
        if let (Some(pid), Some(user)) = (pid, user) {
            out.insert(pid, user.to_string());
        }
    }
    out
}

/// 通过 `/bin/ps` 获取 PID → 用户名映射；失败返回空表（界面显示 —）
fn collect_users() -> HashMap<u32, String> {
    Command::new("/bin/ps")
        .args(["-axo", "pid=,user="])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_users(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn ticks_to_nanos(ticks: u64, numer: u64, denom: u64) -> u64 {
    if denom == 0 {
        return ticks;
    }
    ((ticks as u128 * numer as u128) / denom as u128).min(u64::MAX as u128) as u64
}

fn cpu_percent_from_ticks(delta_ticks: u64, numer: u64, denom: u64, dt: f64) -> Option<f32> {
    if dt <= 0.0 {
        return None;
    }
    let cpu_secs = ticks_to_nanos(delta_ticks, numer, denom) as f64 / 1_000_000_000.0;
    Some(((cpu_secs / dt) * 100.0).clamp(0.0, 6400.0) as f32)
}

fn rate_per_sec(delta: u64, dt: f64) -> u64 {
    if dt <= 0.0 {
        return 0;
    }
    ((delta as f64) / dt).clamp(0.0, u64::MAX as f64).round() as u64
}

fn watts_from_nj(delta_nj: u64, dt: f64) -> Option<f32> {
    if dt <= 0.0 {
        return None;
    }
    Some(((delta_nj as f64) / 1_000_000_000.0 / dt).clamp(0.0, 100_000.0) as f32)
}

/// 采集一批进程的活动指标；首次采样无历史基线时速率类字段为 `None`
pub fn collect_activities(procs: &[ProcInfo]) -> Vec<ProcActivity> {
    if procs.is_empty() {
        return Vec::new();
    }
    let net_map = collect_nettop();
    let net_ok = net_map.is_some();
    let net_cur = net_map.unwrap_or_default();
    let users = collect_users();
    let (numer, denom) = timebase();
    let now = Instant::now();

    let lock = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap();
    let prev_cache = guard.take();
    let (prev_entries, dt_opt) = match prev_cache {
        Some(c) => {
            let dt = now.saturating_duration_since(c.at).as_secs_f64();
            // 间隔异常（过快或休眠后超过 60 秒）时重置基线，避免速率失真
            let dt_opt = if dt > 0.0 && dt <= 60.0 { Some(dt) } else { None };
            (c.entries, dt_opt)
        }
        None => (HashMap::new(), None),
    };

    let mut activities = Vec::with_capacity(procs.len());
    let mut next_entries: HashMap<u32, PrevSample> = HashMap::with_capacity(procs.len());
    for p in procs {
        let pid = p.process_id;
        let cur = match sample_pid(pid) {
            Some(v) => v,
            None => continue,
        };
        let net_net = if net_ok {
            net_cur.get(&pid).copied().unwrap_or_default()
        } else {
            NetCounters::default()
        };
        let prev = prev_entries.get(&pid).filter(|e| e.start == cur.start);
        let mut cpu_percent = None;
        let mut disk_read_bps = None;
        let mut disk_write_bps = None;
        let mut net_rx_bps = None;
        let mut net_tx_bps = None;
        let mut net_rx_pps = None;
        let mut net_tx_pps = None;
        let mut energy_watts = None;
        if let (Some(prev), Some(dt)) = (prev, dt_opt) {
            cpu_percent = cpu_percent_from_ticks(
                cur.cpu_ticks.saturating_sub(prev.cpu_ticks),
                numer,
                denom,
                dt,
            );
            disk_read_bps = Some(rate_per_sec(cur.disk_read.saturating_sub(prev.disk_read), dt));
            disk_write_bps = Some(rate_per_sec(
                cur.disk_write.saturating_sub(prev.disk_write),
                dt,
            ));
            if net_ok && prev.net_ok {
                net_rx_bps = Some(rate_per_sec(
                    net_net.rx_bytes.saturating_sub(prev.net_rx),
                    dt,
                ));
                net_tx_bps = Some(rate_per_sec(
                    net_net.tx_bytes.saturating_sub(prev.net_tx),
                    dt,
                ));
                net_rx_pps = Some(rate_per_sec(
                    net_net.rx_packets.saturating_sub(prev.net_rx_packets),
                    dt,
                ));
                net_tx_pps = Some(rate_per_sec(
                    net_net.tx_packets.saturating_sub(prev.net_tx_packets),
                    dt,
                ));
            }
            if let (Some(e1), Some(e0)) = (cur.energy_nj, prev.energy_nj) {
                energy_watts = watts_from_nj(e1.saturating_sub(e0), dt);
            }
        }
        let name = if p.name.is_empty() {
            format!("PID {pid}")
        } else {
            p.name.clone()
        };
        activities.push(ProcActivity {
            process_id: pid,
            name,
            user: users.get(&pid).cloned(),
            cpu_percent,
            cpu_time_ms: Some(cur.cpu_time_ms),
            memory_bytes: if cur.memory_bytes > 0 {
                Some(cur.memory_bytes)
            } else {
                None
            },
            virtual_memory_bytes: cur.virtual_memory_bytes,
            threads: cur.threads,
            idle_wakeups: Some(cur.idle_wakeups),
            disk_read_bps,
            disk_write_bps,
            disk_read_bytes: Some(cur.disk_read),
            disk_write_bytes: Some(cur.disk_write),
            net_rx_bps,
            net_tx_bps,
            net_rx_pps,
            net_tx_pps,
            net_rx_bytes: net_ok.then_some(net_net.rx_bytes),
            net_tx_bytes: net_ok.then_some(net_net.tx_bytes),
            net_rx_packets: net_ok.then_some(net_net.rx_packets),
            net_tx_packets: net_ok.then_some(net_net.tx_packets),
            energy_watts,
            gpu_percent: None,
        });
        next_entries.insert(
            pid,
            PrevSample {
                start: cur.start,
                cpu_ticks: cur.cpu_ticks,
                disk_read: cur.disk_read,
                disk_write: cur.disk_write,
                energy_nj: cur.energy_nj,
                net_ok,
                net_rx: net_net.rx_bytes,
                net_tx: net_net.tx_bytes,
                net_rx_packets: net_net.rx_packets,
                net_tx_packets: net_net.tx_packets,
            },
        );
    }
    *guard = Some(SampleCache {
        at: now,
        entries: next_entries,
    });
    activities
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_struct_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<ProcTaskInfo>(), 96);
        assert_eq!(std::mem::size_of::<RusageInfoV6>(), 464);
    }

    #[test]
    fn parse_nettop_lines_with_packets() {
        let sample = ",packets_in,bytes_in,packets_out,bytes_out,\nlaunchd.1,51,81329,2,0,\nsyslogd.137,0,0,3,1164,\nname.with.dot.228,9,1024,15,2048,\nbroken,1,2,3,4,\nfoo.99999999999999999999,1,2,3,4,\n";
        let map = parse_nettop(sample);
        assert_eq!(
            map.get(&1),
            Some(&NetCounters {
                rx_bytes: 81329,
                tx_bytes: 0,
                rx_packets: 51,
                tx_packets: 2
            })
        );
        assert_eq!(
            map.get(&137),
            Some(&NetCounters {
                rx_bytes: 0,
                tx_bytes: 1164,
                rx_packets: 0,
                tx_packets: 3
            })
        );
        assert_eq!(
            map.get(&228),
            Some(&NetCounters {
                rx_bytes: 1024,
                tx_bytes: 2048,
                rx_packets: 9,
                tx_packets: 15
            })
        );
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn parse_nettop_accumulates_same_pid() {
        let sample = ",bytes_in,bytes_out,packets_in,packets_out,\ndemo.77,10,20,1,2,\ndemo.77,5,7,3,4,\n";
        let map = parse_nettop(sample);
        assert_eq!(
            map.get(&77),
            Some(&NetCounters {
                rx_bytes: 15,
                tx_bytes: 27,
                rx_packets: 4,
                tx_packets: 6
            })
        );
    }

    #[test]
    fn parse_users_lines() {
        let sample = "    1 root\nextra leading\n  932 _www\n 1200 kamalyes\n";
        let map = parse_users(sample);
        assert_eq!(map.get(&1).map(String::as_str), Some("root"));
        assert_eq!(map.get(&932).map(String::as_str), Some("_www"));
        assert_eq!(map.get(&1200).map(String::as_str), Some("kamalyes"));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn cpu_percent_uses_mach_timebase() {
        let numer = 125;
        let denom = 3;
        // 1 秒墙钟对应 24,000,000 mach ticks（Apple Silicon 24MHz）
        let p = cpu_percent_from_ticks(24_000_000, numer, denom, 1.0).unwrap();
        assert!((p - 100.0).abs() < 0.5, "cpu={p}");
        // 2 秒墙钟内消耗 1 秒 CPU => 50%
        let p = cpu_percent_from_ticks(24_000_000, numer, denom, 2.0).unwrap();
        assert!((p - 50.0).abs() < 0.5, "cpu={p}");
        assert!(cpu_percent_from_ticks(1, numer, denom, 0.0).is_none());
    }

    #[test]
    fn sample_current_process() {
        let s = sample_pid(std::process::id()).expect("读取自身进程指标失败");
        assert!(s.memory_bytes > 0);
        assert!(s.virtual_memory_bytes.unwrap_or(0) > 0);
        assert!(s.threads.unwrap_or(0) >= 1);
        assert!(s.cpu_time_ms > 0);
        let _ = s.idle_wakeups;
    }

    #[test]
    fn second_sample_computes_rates() {
        let pid = std::process::id();
        let procs = vec![ProcInfo {
            process_id: pid,
            name: "selftest".into(),
            ..Default::default()
        }];
        let first = collect_activities(&procs);
        assert_eq!(first.len(), 1);
        assert!(first[0].memory_bytes.unwrap_or(0) > 0);
        assert!(first[0].cpu_time_ms.is_some());
        assert!(first[0].disk_read_bytes.is_some());
        assert!(first[0].user.is_some(), "ps 用户映射应可用");
        // 忙等约 120ms 产生可观测的 CPU 时间增量
        let start = Instant::now();
        let mut acc: u64 = 0;
        while start.elapsed().as_millis() < 120 {
            acc = acc.wrapping_add(1);
        }
        std::hint::black_box(acc);
        let second = collect_activities(&procs);
        assert_eq!(second.len(), 1);
        let a = &second[0];
        assert!(a.cpu_percent.unwrap_or(0.0) > 0.0, "cpu={:?}", a.cpu_percent);
        assert!(a.disk_read_bps.is_some());
        assert!(a.disk_write_bps.is_some());
        assert!(a.energy_watts.is_some(), "v6 能量字段应可用");
        if a.net_rx_bps.is_some() {
            assert!(a.net_rx_pps.is_some(), "网络包速率应与字节速率同时可用");
            assert!(a.net_tx_pps.is_some());
        }
    }
}

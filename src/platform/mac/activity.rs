//! macOS 进程活动指标采集 / macOS per-process activity metrics
//!
//! - CPU / 内存 / 磁盘读写 / 能耗：`libproc` 原生接口（`proc_pid_rusage` + `proc_pidinfo`），
//!   按相邻两次采集的累计计数器差值计算速率，无需解析外部命令
//! - 网络收发：`/usr/bin/nettop` 按进程累计字节，同样通过差值换算为 B/s
//! - GPU：macOS 没有公开的非特权按进程 GPU 利用率接口，保持 `None`（界面显示 —）
//!
//! 时间字段说明：`ri_user_time` / `ri_system_time` 为 mach absolute time 计数值
//! （Apple Silicon 下 timebase 为 125/3，即 24MHz），需经 `mach_timebase_info`
//! 换算为纳秒后再按采样间隔计算 CPU 百分比。

use std::collections::HashMap;
use std::os::raw::{c_int, c_void};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use crate::model::{ProcActivity, ProcInfo};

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
    memory_bytes: u64,
    threads: Option<u32>,
    disk_read: u64,
    disk_write: u64,
    energy_nj: Option<u64>,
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
    let threads = if n as usize == std::mem::size_of::<ProcTaskInfo>() && ti.threadnum > 0 {
        Some(ti.threadnum as u32)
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
    Some(RawSample {
        start: ru.proc_start_abstime,
        cpu_ticks: ru.user_time.saturating_add(ru.system_time),
        memory_bytes,
        threads,
        disk_read: ru.diskio_bytesread,
        disk_write: ru.diskio_byteswritten,
        energy_nj,
    })
}

/// 解析 `nettop -P -L 1 -x -J bytes_in,bytes_out` 输出，返回 `pid -> (累计接收, 累计发送)`
fn parse_nettop(output: &str) -> HashMap<u32, (u64, u64)> {
    let mut out: HashMap<u32, (u64, u64)> = HashMap::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split(',');
        let name_pid = cols.next().unwrap_or("").trim();
        let rx = cols.next().unwrap_or("").trim();
        let tx = cols.next().unwrap_or("").trim();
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
        let (rx, tx): (u64, u64) = match (rx.parse(), tx.parse()) {
            (Ok(r), Ok(t)) => (r, t),
            _ => continue,
        };
        let entry = out.entry(pid).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(rx);
        entry.1 = entry.1.saturating_add(tx);
    }
    out
}

/// 调用 `/usr/bin/nettop` 获取按进程累计网络字节；失败返回 `None`
fn collect_nettop() -> Option<HashMap<u32, (u64, u64)>> {
    let out = Command::new("/usr/bin/nettop")
        .args(["-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_nettop(&String::from_utf8_lossy(&out.stdout)))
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
        let (cur_rx, cur_tx) = if net_ok {
            net_cur.get(&pid).copied().unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let prev = prev_entries.get(&pid).filter(|e| e.start == cur.start);
        let mut cpu_percent = None;
        let mut disk_read_bps = None;
        let mut disk_write_bps = None;
        let mut net_rx_bps = None;
        let mut net_tx_bps = None;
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
                net_rx_bps = Some(rate_per_sec(cur_rx.saturating_sub(prev.net_rx), dt));
                net_tx_bps = Some(rate_per_sec(cur_tx.saturating_sub(prev.net_tx), dt));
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
            cpu_percent,
            memory_bytes: if cur.memory_bytes > 0 {
                Some(cur.memory_bytes)
            } else {
                None
            },
            threads: cur.threads,
            disk_read_bps,
            disk_write_bps,
            net_rx_bps,
            net_tx_bps,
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
                net_rx: cur_rx,
                net_tx: cur_tx,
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
    fn parse_nettop_lines() {
        let sample = ",bytes_in,bytes_out,\nlaunchd.1,81329,0,\nsyslogd.137,0,1164,\nname.with.dot.228,1024,2048,\nbroken,1,2,\nfoo.99999999999999999999,1,2,\n";
        let map = parse_nettop(sample);
        assert_eq!(map.get(&1), Some(&(81329, 0)));
        assert_eq!(map.get(&137), Some(&(0, 1164)));
        assert_eq!(map.get(&228), Some(&(1024, 2048)));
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
        assert!(s.threads.unwrap_or(0) >= 1);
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
    }
}

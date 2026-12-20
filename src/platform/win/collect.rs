//! Windows 采集 / Windows collection
//!
//! 通过 Windows PowerShell 一次性采集：进程、活动指标、TCP 连接、服务、7045 服务安装事件
//! 用 [Console]::OutputEncoding 强制 UTF-8，避免中文 Windows 的 GBK 输出导致 JSON 解析失败
//!
//! 活动指标为 best effort：
//! - CPU 速率 / 磁盘速率：`Win32_PerfFormattedData_PerfProc_Process`（无需维护采样基线）
//! - 内存 / 虚拟内存 / 线程 / CPU 累计时间 / 磁盘累计读写：`Win32_Process`
//! - GPU：`Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine`（系统不支持或权限不足时为空）
//! - 用户 / 空闲唤醒 / 网络包与累计计数 / 能耗：Windows 无低开销的按进程接口，保持 null（界面显示 —）

use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::core::util::text::truncate;
use crate::model::{EventInfo, ServiceInfo, Snapshot};

use super::process::{system_root, CREATE_NO_WINDOW};

/// 服务 / 7045 事件 / GPU 采样较重，低频刷新，避免每 2 秒阻塞采集
const HEAVY_REFRESH: Duration = Duration::from_secs(15);

struct HeavyCache {
    at: Instant,
    svc: Vec<ServiceInfo>,
    evt: Vec<EventInfo>,
    gpu: HashMap<u32, f32>,
}

fn heavy_cache() -> &'static Mutex<Option<HeavyCache>> {
    static CACHE: OnceLock<Mutex<Option<HeavyCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='SilentlyContinue';
$procs=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,WorkingSetSize,VirtualSize,ThreadCount,ReadTransferCount,WriteTransferCount,KernelModeTime,UserModeTime);
$con=@(Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess);
$svc=@();
$evt=@();
if($env:RG_HEAVY -eq '1'){
  $svc=@(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName);
  $evt=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 25 | Select-Object @{n='t';e={$_.TimeCreated.ToString('s')}},Message);
}
$perf=@{};
try{foreach($p in @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop)){$perf[[int]$p.IDProcess]=$p}}catch{};
$gpu=@{};
if($env:RG_HEAVY -eq '1'){
  try{foreach($g in @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction Stop)){if($g.Name -match '^pid_(\d+)_'){$gid=[int]$Matches[1];if($gpu.ContainsKey($gid)){$gpu[$gid]=[double]$gpu[$gid]+[double]$g.UtilizationPercentage}else{$gpu[$gid]=[double]$g.UtilizationPercentage}}}}catch{};
}
$act=@(foreach($p in $procs){$procId=[int]$p.ProcessId;if($procId -le 0){continue};$f=$perf[$procId];$gpuVal=$null;if($gpu.ContainsKey($procId)){$gpuVal=[Math]::Min(100.0,[double]$gpu[$procId])};$cpuTimeMs=$null;if($p.KernelModeTime -ne $null -or $p.UserModeTime -ne $null){$cpuTimeMs=[int64](([int64]$p.KernelModeTime+[int64]$p.UserModeTime)/10000)};[pscustomobject]@{ProcessId=$procId;Name=[string]$p.Name;User=$null;CpuPercent=$(if($f){[Math]::Round([double]$f.PercentProcessorTime,2)}else{$null});CpuTimeMs=$cpuTimeMs;MemoryBytes=$(if($p.WorkingSetSize){[int64]$p.WorkingSetSize}else{$null});VirtualMemoryBytes=$(if($p.VirtualSize){[int64]$p.VirtualSize}else{$null});Threads=$(if($p.ThreadCount){[int]$p.ThreadCount}else{$null});IdleWakeups=$null;DiskReadBps=$(if($f){[int64]$f.IOReadBytesPersec}else{$null});DiskWriteBps=$(if($f){[int64]$f.IOWriteBytesPersec}else{$null});DiskReadBytes=$(if($p.ReadTransferCount -ne $null){[int64]$p.ReadTransferCount}else{$null});DiskWriteBytes=$(if($p.WriteTransferCount -ne $null){[int64]$p.WriteTransferCount}else{$null});NetRxBps=$null;NetTxBps=$null;NetRxPps=$null;NetTxPps=$null;NetRxBytes=$null;NetTxBytes=$null;NetRxPackets=$null;NetTxPackets=$null;EnergyWatts=$null;GpuPercent=$gpuVal}});
[pscustomobject]@{procs=$procs;act=$act;con=$con;svc=$svc;evt=$evt} | ConvertTo-Json -Depth 5 -Compress
"#;

/// 采集一次快照；失败时返回明确错误，由上层展示“采集异常”而非静默降级
pub fn collect_snapshot() -> Result<Snapshot, String> {
    let heavy = heavy_cache()
        .lock()
        .map(|c| {
            c.as_ref()
                .map(|c| c.at.elapsed() >= HEAVY_REFRESH)
                .unwrap_or(true)
        })
        .unwrap_or(true);
    let ps = system_root().join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let ps = if ps.exists() {
        ps
    } else {
        PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    };
    let mut cmd = Command::new(ps);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.env("RG_HEAVY", if heavy { "1" } else { "0" });
    let out = cmd
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "PowerShell 采集异常 (exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(err.trim(), 200)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("PowerShell 采集输出为空".into());
    }
    let mut snap = serde_json::from_str::<Snapshot>(trimmed)
        .map_err(|e| format!("解析快照失败: {e}"))?;
    if heavy {
        let gpu: HashMap<u32, f32> = snap
            .act
            .iter()
            .filter_map(|a| a.gpu_percent.map(|v| (a.process_id, v)))
            .collect();
        let mut cache = heavy_cache().lock().unwrap_or_else(|e| e.into_inner());
        *cache = Some(HeavyCache {
            at: Instant::now(),
            svc: snap.svc.clone(),
            evt: snap.evt.clone(),
            gpu,
        });
    } else {
        let guard = heavy_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cache) = guard.as_ref() {
            snap.svc = cache.svc.clone();
            snap.evt = cache.evt.clone();
            for act in &mut snap.act {
                if act.gpu_percent.is_none() {
                    act.gpu_percent = cache.gpu.get(&act.process_id).copied();
                }
            }
        }
    }
    Ok(snap)
}

//! 进程管理 · 进程表的列定义与单元格取值

#[allow(unused_imports)]
use crate::ui::*;

/// 明细单元格类型
#[derive(Clone, Copy)]
pub(in crate::ui) enum ProcCell {
    Cpu,
    CpuTime,
    Memory,
    VirtualMemory,
    Threads,
    IdleWakeups,
    Gpu,
    User,
    DiskIo,
    DiskReadRate,
    DiskWriteRate,
    DiskReadTotal,
    DiskWriteTotal,
    NetIo,
    NetRxRate,
    NetTxRate,
    NetRxPackets,
    NetTxPackets,
    NetRxTotal,
    NetTxTotal,
    Energy,
    EnergyGpu,
}

/// 活动监视表格列定义
#[derive(Clone, Copy)]
pub(in crate::ui) struct ProcColumn {
    pub(in crate::ui) title: &'static str,
    pub(in crate::ui) sort: Option<ProcSort>,
    pub(in crate::ui) cell: ProcCell,
    /// 11px 小字号（复合指标列沿用原有紧凑排版）
    pub(in crate::ui) small: bool,
    pub(in crate::ui) tip: &'static str,
}

pub(in crate::ui) const COLS_OVERVIEW: &[ProcColumn] = &[
    ProcColumn { title: "CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用（单核 100%）" },
    ProcColumn { title: "内存", sort: Some(ProcSort::Memory), cell: ProcCell::Memory, small: false, tip: "物理内存占用" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "磁盘 读 / 写", sort: Some(ProcSort::Disk), cell: ProcCell::DiskIo, small: true, tip: "磁盘读速率 / 写速率" },
    ProcColumn { title: "网络 收 / 发", sort: Some(ProcSort::Net), cell: ProcCell::NetIo, small: true, tip: "网络接收速率 / 发送速率" },
    ProcColumn { title: "能耗 / GPU", sort: Some(ProcSort::Energy), cell: ProcCell::EnergyGpu, small: true, tip: "能耗（瓦特）/ GPU 利用率" },
];

pub(in crate::ui) const COLS_CPU: &[ProcColumn] = &[
    ProcColumn { title: "%CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用（单核 100%）" },
    ProcColumn { title: "CPU 时间", sort: None, cell: ProcCell::CpuTime, small: false, tip: "累计 CPU 时间（用户 + 系统）" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "空闲唤醒", sort: None, cell: ProcCell::IdleWakeups, small: false, tip: "累计空闲唤醒次数（能耗影响）" },
    ProcColumn { title: "%GPU", sort: None, cell: ProcCell::Gpu, small: false, tip: "GPU 利用率" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

pub(in crate::ui) const COLS_MEMORY: &[ProcColumn] = &[
    ProcColumn { title: "内存", sort: Some(ProcSort::Memory), cell: ProcCell::Memory, small: false, tip: "物理内存占用" },
    ProcColumn { title: "虚拟内存", sort: None, cell: ProcCell::VirtualMemory, small: false, tip: "虚拟内存大小" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

pub(in crate::ui) const COLS_ENERGY: &[ProcColumn] = &[
    ProcColumn { title: "能耗", sort: Some(ProcSort::Energy), cell: ProcCell::Energy, small: false, tip: "能耗（瓦特）" },
    ProcColumn { title: "%GPU", sort: None, cell: ProcCell::Gpu, small: false, tip: "GPU 利用率" },
    ProcColumn { title: "%CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用" },
    ProcColumn { title: "空闲唤醒", sort: None, cell: ProcCell::IdleWakeups, small: false, tip: "累计空闲唤醒次数" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

pub(in crate::ui) const COLS_DISK: &[ProcColumn] = &[
    ProcColumn { title: "读 / 秒", sort: Some(ProcSort::Disk), cell: ProcCell::DiskReadRate, small: false, tip: "当前磁盘读速率" },
    ProcColumn { title: "写 / 秒", sort: Some(ProcSort::Disk), cell: ProcCell::DiskWriteRate, small: false, tip: "当前磁盘写速率" },
    ProcColumn { title: "累计读", sort: None, cell: ProcCell::DiskReadTotal, small: false, tip: "累计读取字节" },
    ProcColumn { title: "累计写", sort: None, cell: ProcCell::DiskWriteTotal, small: false, tip: "累计写入字节" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

pub(in crate::ui) const COLS_NETWORK: &[ProcColumn] = &[
    ProcColumn { title: "收 / 秒", sort: Some(ProcSort::Net), cell: ProcCell::NetRxRate, small: false, tip: "当前网络接收速率" },
    ProcColumn { title: "发 / 秒", sort: Some(ProcSort::Net), cell: ProcCell::NetTxRate, small: false, tip: "当前网络发送速率" },
    ProcColumn { title: "收包 / 秒", sort: None, cell: ProcCell::NetRxPackets, small: false, tip: "接收包速率" },
    ProcColumn { title: "发包 / 秒", sort: None, cell: ProcCell::NetTxPackets, small: false, tip: "发送包速率" },
    ProcColumn { title: "累计收", sort: None, cell: ProcCell::NetRxTotal, small: false, tip: "累计接收字节" },
    ProcColumn { title: "累计发", sort: None, cell: ProcCell::NetTxTotal, small: false, tip: "累计发送字节" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

pub(in crate::ui) fn proc_columns(view: ProcView) -> &'static [ProcColumn] {
    match view {
        ProcView::Overview => COLS_OVERVIEW,
        ProcView::Cpu => COLS_CPU,
        ProcView::Memory => COLS_MEMORY,
        ProcView::Energy => COLS_ENERGY,
        ProcView::Disk => COLS_DISK,
        ProcView::Network => COLS_NETWORK,
    }
}

/// 单元格取值上下文（异常阈值与行基色）
#[derive(Clone, Copy)]
pub(in crate::ui) struct ProcCellCtx {
    pub(in crate::ui) cpu_thr: f32,
    pub(in crate::ui) mem_thr: u64,
    pub(in crate::ui) disk_thr: u64,
    pub(in crate::ui) net_thr: u64,
    pub(in crate::ui) gpu_thr: f32,
    pub(in crate::ui) base: Color32,
}

/// 计算单元格文本与颜色；阈值命中用警示色，缺数据用 muted
pub(in crate::ui) fn proc_cell_value(
    cell: ProcCell,
    act: Option<&ProcActivity>,
    cx: &ProcCellCtx,
) -> (String, Color32) {
    let dash = "—".to_string();
    let hot = |v: Option<f32>, thr: f32| match v {
        Some(v) if v >= thr => c_yellow(),
        Some(_) => cx.base,
        None => c_muted(),
    };
    match cell {
        ProcCell::Cpu => {
            let v = act.and_then(|a| a.cpu_percent);
            (
                v.map(|v| format!("{v:.1}%")).unwrap_or_else(|| dash.clone()),
                hot(v, cx.cpu_thr),
            )
        }
        ProcCell::CpuTime => match act.and_then(|a| a.cpu_time_ms) {
            Some(ms) => (fmt_cpu_time(ms), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::Memory => {
            let v = act.and_then(|a| a.memory_bytes);
            let col = match v {
                Some(v) if v >= cx.mem_thr => c_yellow(),
                Some(_) => cx.base,
                None => c_muted(),
            };
            (v.map(fmt_mem).unwrap_or_else(|| dash.clone()), col)
        }
        ProcCell::VirtualMemory => match act.and_then(|a| a.virtual_memory_bytes) {
            Some(v) => (fmt_mem(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::Threads => match act.and_then(|a| a.threads) {
            Some(v) => (v.to_string(), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::IdleWakeups => match act.and_then(|a| a.idle_wakeups) {
            Some(v) => (fmt_count(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::Gpu => {
            let v = act.and_then(|a| a.gpu_percent);
            (
                v.map(|v| format!("{v:.0}%")).unwrap_or_else(|| dash.clone()),
                hot(v, cx.gpu_thr),
            )
        }
        ProcCell::User => match act.and_then(|a| a.user.clone()) {
            Some(u) if !u.is_empty() => (u, cx.base),
            _ => (dash.clone(), c_muted()),
        },
        ProcCell::DiskIo => (
            fmt_disk_cell(act),
            if act.and_then(|a| a.disk_write_bps).map(|v| v >= cx.disk_thr).unwrap_or(false) {
                c_red()
            } else {
                c_text()
            },
        ),
        ProcCell::DiskReadRate => match act.and_then(|a| a.disk_read_bps) {
            Some(v) => (format!("{}/s", fmt_size(v)), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::DiskWriteRate => match act.and_then(|a| a.disk_write_bps) {
            Some(v) => (
                format!("{}/s", fmt_size(v)),
                if v >= cx.disk_thr && cx.disk_thr > 0 {
                    c_red()
                } else {
                    cx.base
                },
            ),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::DiskReadTotal => match act.and_then(|a| a.disk_read_bytes) {
            Some(v) => (fmt_size(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::DiskWriteTotal => match act.and_then(|a| a.disk_write_bytes) {
            Some(v) => (fmt_size(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetIo => (
            fmt_net_cell(act),
            if act.and_then(|a| a.net_tx_bps).map(|v| v >= cx.net_thr).unwrap_or(false) {
                c_yellow()
            } else {
                c_text()
            },
        ),
        ProcCell::NetRxRate => match act.and_then(|a| a.net_rx_bps) {
            Some(v) => (format!("{}/s", fmt_size(v)), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetTxRate => match act.and_then(|a| a.net_tx_bps) {
            Some(v) => (
                format!("{}/s", fmt_size(v)),
                if v >= cx.net_thr && cx.net_thr > 0 {
                    c_yellow()
                } else {
                    cx.base
                },
            ),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetRxPackets => match act.and_then(|a| a.net_rx_pps) {
            Some(v) => (format!("{}/s", fmt_count(v)), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetTxPackets => match act.and_then(|a| a.net_tx_pps) {
            Some(v) => (format!("{}/s", fmt_count(v)), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetRxTotal => match act.and_then(|a| a.net_rx_bytes) {
            Some(v) => (fmt_size(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::NetTxTotal => match act.and_then(|a| a.net_tx_bytes) {
            Some(v) => (fmt_size(v), cx.base),
            None => (dash.clone(), c_muted()),
        },
        ProcCell::Energy => {
            let v = act.and_then(|a| a.energy_watts);
            match v {
                Some(w) => (format!("{w:.1} W"), cx.base),
                None => (dash.clone(), c_muted()),
            }
        }
        ProcCell::EnergyGpu => {
            let energy = act.and_then(|a| a.energy_watts);
            let gpu = act.and_then(|a| a.gpu_percent);
            (
                format!(
                    "{} / {}",
                    energy.map(|v| format!("{v:.1} W")).unwrap_or_else(|| dash.clone()),
                    gpu.map(|v| format!("{v:.0}%")).unwrap_or_else(|| dash.clone())
                ),
                if gpu.map(|v| v >= cx.gpu_thr).unwrap_or(false) {
                    c_yellow()
                } else if energy.is_some() || gpu.is_some() {
                    c_text()
                } else {
                    c_muted()
                },
            )
        }
    }
}

/// 进程是否命中高风险指标阈值（用于「仅看异常」筛选与概览统计）
#[allow(clippy::too_many_arguments)]
pub(in crate::ui) fn proc_metrics_abnormal(
    act: Option<&ProcActivity>,
    cpu_thr: f32,
    mem_thr: u64,
    disk_thr: u64,
    net_thr: u64,
    gpu_thr: f32,
) -> bool {
    let Some(a) = act else {
        return false;
    };
    a.cpu_percent.map(|v| v >= cpu_thr).unwrap_or(false)
        || a.memory_bytes
            .map(|v| mem_thr > 0 && v >= mem_thr)
            .unwrap_or(false)
        || a.disk_write_bps
            .map(|v| disk_thr > 0 && v >= disk_thr)
            .unwrap_or(false)
        || a.net_tx_bps
            .map(|v| net_thr > 0 && v >= net_thr)
            .unwrap_or(false)
        || a.gpu_percent.map(|v| v >= gpu_thr).unwrap_or(false)
}

pub(in crate::ui) fn fmt_bps_opt(v: Option<u64>) -> String {
    match v {
        Some(v) => format!("{}/s", fmt_size(v)),
        None => "—".into(),
    }
}

pub(in crate::ui) fn fmt_disk_cell(act: Option<&ProcActivity>) -> String {
    match act {
        Some(a) => format!(
            "{} / {}",
            fmt_bps_opt(a.disk_read_bps),
            fmt_bps_opt(a.disk_write_bps)
        ),
        None => "— / —".into(),
    }
}

pub(in crate::ui) fn fmt_net_cell(act: Option<&ProcActivity>) -> String {
    match act {
        Some(a) => format!(
            "{} / {}",
            fmt_bps_opt(a.net_rx_bps),
            fmt_bps_opt(a.net_tx_bps)
        ),
        None => "— / —".into(),
    }
}

/// 活动监视表排序键（名称单独按字符串比较）
pub(in crate::ui) fn proc_sort_value(sort: ProcSort, p: &ProcInfo, act: Option<&ProcActivity>) -> f64 {
    match sort {
        ProcSort::Pid => p.process_id as f64,
        ProcSort::Cpu => act
            .and_then(|a| a.cpu_percent)
            .map(|v| v as f64)
            .unwrap_or(-1.0),
        ProcSort::Memory => act
            .and_then(|a| a.memory_bytes)
            .map(|v| v as f64)
            .unwrap_or(-1.0),
        ProcSort::Threads => act
            .and_then(|a| a.threads)
            .map(|v| v as f64)
            .unwrap_or(-1.0),
        ProcSort::Disk => act
            .map(|a| {
                a.disk_read_bps
                    .unwrap_or(0)
                    .saturating_add(a.disk_write_bps.unwrap_or(0)) as f64
            })
            .unwrap_or(-1.0),
        ProcSort::Net => act
            .map(|a| {
                a.net_rx_bps
                    .unwrap_or(0)
                    .saturating_add(a.net_tx_bps.unwrap_or(0)) as f64
            })
            .unwrap_or(-1.0),
        ProcSort::Energy => act
            .and_then(|a| {
                a.energy_watts
                    .map(|v| v as f64)
                    .or_else(|| a.gpu_percent.map(|v| v as f64))
            })
            .unwrap_or(-1.0),
        ProcSort::Name => 0.0,
    }
}

/// 累计 CPU 时间（毫秒）格式化为 `时:分:秒` / `分:秒`
pub(in crate::ui) fn fmt_cpu_time(ms: u64) -> String {
    let secs = ms / 1000;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

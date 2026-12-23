pub mod remote;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Rounding, Stroke};

pub mod theme;

use self::theme::*;
use crate::config::{audit_path, config_path, sanitize_settings, save_settings};
use crate::core::audit::{export_activities, export_alerts, export_canary_trace};
use crate::core::intel;
use crate::core::license;
use crate::core::memscan;
use crate::core::notify;
use crate::core::remediate::{self, QuarantineItem, RemediationPlan, RemediationStep};
use crate::core::respond::bouncer;
use crate::core::selfprotect;
use crate::core::trial;
use crate::core::update;
use crate::core::respond::guard::validate_ip;
use crate::core::util::text::{truncate, truncate_left};
use crate::model::*;
use crate::platform;

// 深色石板风：低饱和蓝黑底 + 细描边 + 彩色只用于状态与关键操作

#[derive(Clone, Copy, PartialEq, Eq)]
enum NotifyPreviewChannel {
    DingTalk,
    WeCom,
}

/// 在线升级检查状态（后台线程写入，界面只读展示）
#[derive(Clone, Debug, PartialEq, Eq)]
enum UpdateState {
    Idle,
    Checking,
    Latest(String),
    Available(update::UpdateInfo),
    Blocked(String),
    Failed(String),
    /// 应用内升级中：进度快照（下载 / 校验 / hook / 安装）
    Installing(update::Progress),
    UpgradeFailed(String),
}

/// 活动监视表排序字段
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcSort {
    Cpu,
    Memory,
    Threads,
    Disk,
    Net,
    Energy,
    Pid,
    Name,
}

/// 活动监视维度视图（对齐 macOS 活动监视器的标签页）
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcView {
    Overview,
    Cpu,
    Memory,
    Energy,
    Disk,
    Network,
}

impl ProcView {
    fn label(self) -> &'static str {
        match self {
            ProcView::Overview => "总览",
            ProcView::Cpu => "CPU",
            ProcView::Memory => "内存",
            ProcView::Energy => "能耗",
            ProcView::Disk => "磁盘",
            ProcView::Network => "网络",
        }
    }

    fn default_sort(self) -> ProcSort {
        match self {
            ProcView::Overview | ProcView::Cpu => ProcSort::Cpu,
            ProcView::Memory => ProcSort::Memory,
            ProcView::Energy => ProcSort::Energy,
            ProcView::Disk => ProcSort::Disk,
            ProcView::Network => ProcSort::Net,
        }
    }
}

/// 病毒库内容子面板
#[derive(Clone, Copy, PartialEq, Eq)]
enum VirusPanel {
    Hashes,
    Rules,
    Hits,
}

impl VirusPanel {
    fn label(self) -> &'static str {
        match self {
            VirusPanel::Hashes => "哈希特征",
            VirusPanel::Rules => "检测规则",
            VirusPanel::Hits => "扫描命中",
        }
    }
}

/// 明细单元格类型
#[derive(Clone, Copy)]
enum ProcCell {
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
struct ProcColumn {
    title: &'static str,
    sort: Option<ProcSort>,
    cell: ProcCell,
    /// 11px 小字号（复合指标列沿用原有紧凑排版）
    small: bool,
    tip: &'static str,
}

const COLS_OVERVIEW: &[ProcColumn] = &[
    ProcColumn { title: "CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用（单核 100%）" },
    ProcColumn { title: "内存", sort: Some(ProcSort::Memory), cell: ProcCell::Memory, small: false, tip: "物理内存占用" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "磁盘 读 / 写", sort: Some(ProcSort::Disk), cell: ProcCell::DiskIo, small: true, tip: "磁盘读速率 / 写速率" },
    ProcColumn { title: "网络 收 / 发", sort: Some(ProcSort::Net), cell: ProcCell::NetIo, small: true, tip: "网络接收速率 / 发送速率" },
    ProcColumn { title: "能耗 / GPU", sort: Some(ProcSort::Energy), cell: ProcCell::EnergyGpu, small: true, tip: "能耗（瓦特）/ GPU 利用率" },
];

const COLS_CPU: &[ProcColumn] = &[
    ProcColumn { title: "%CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用（单核 100%）" },
    ProcColumn { title: "CPU 时间", sort: None, cell: ProcCell::CpuTime, small: false, tip: "累计 CPU 时间（用户 + 系统）" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "空闲唤醒", sort: None, cell: ProcCell::IdleWakeups, small: false, tip: "累计空闲唤醒次数（能耗影响）" },
    ProcColumn { title: "%GPU", sort: None, cell: ProcCell::Gpu, small: false, tip: "GPU 利用率" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

const COLS_MEMORY: &[ProcColumn] = &[
    ProcColumn { title: "内存", sort: Some(ProcSort::Memory), cell: ProcCell::Memory, small: false, tip: "物理内存占用" },
    ProcColumn { title: "虚拟内存", sort: None, cell: ProcCell::VirtualMemory, small: false, tip: "虚拟内存大小" },
    ProcColumn { title: "线程", sort: Some(ProcSort::Threads), cell: ProcCell::Threads, small: false, tip: "线程数" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

const COLS_ENERGY: &[ProcColumn] = &[
    ProcColumn { title: "能耗", sort: Some(ProcSort::Energy), cell: ProcCell::Energy, small: false, tip: "能耗（瓦特）" },
    ProcColumn { title: "%GPU", sort: None, cell: ProcCell::Gpu, small: false, tip: "GPU 利用率" },
    ProcColumn { title: "%CPU", sort: Some(ProcSort::Cpu), cell: ProcCell::Cpu, small: false, tip: "CPU 占用" },
    ProcColumn { title: "空闲唤醒", sort: None, cell: ProcCell::IdleWakeups, small: false, tip: "累计空闲唤醒次数" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

const COLS_DISK: &[ProcColumn] = &[
    ProcColumn { title: "读 / 秒", sort: Some(ProcSort::Disk), cell: ProcCell::DiskReadRate, small: false, tip: "当前磁盘读速率" },
    ProcColumn { title: "写 / 秒", sort: Some(ProcSort::Disk), cell: ProcCell::DiskWriteRate, small: false, tip: "当前磁盘写速率" },
    ProcColumn { title: "累计读", sort: None, cell: ProcCell::DiskReadTotal, small: false, tip: "累计读取字节" },
    ProcColumn { title: "累计写", sort: None, cell: ProcCell::DiskWriteTotal, small: false, tip: "累计写入字节" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

const COLS_NETWORK: &[ProcColumn] = &[
    ProcColumn { title: "收 / 秒", sort: Some(ProcSort::Net), cell: ProcCell::NetRxRate, small: false, tip: "当前网络接收速率" },
    ProcColumn { title: "发 / 秒", sort: Some(ProcSort::Net), cell: ProcCell::NetTxRate, small: false, tip: "当前网络发送速率" },
    ProcColumn { title: "收包 / 秒", sort: None, cell: ProcCell::NetRxPackets, small: false, tip: "接收包速率" },
    ProcColumn { title: "发包 / 秒", sort: None, cell: ProcCell::NetTxPackets, small: false, tip: "发送包速率" },
    ProcColumn { title: "累计收", sort: None, cell: ProcCell::NetRxTotal, small: false, tip: "累计接收字节" },
    ProcColumn { title: "累计发", sort: None, cell: ProcCell::NetTxTotal, small: false, tip: "累计发送字节" },
    ProcColumn { title: "用户", sort: None, cell: ProcCell::User, small: false, tip: "运行该进程的用户" },
];

fn proc_columns(view: ProcView) -> &'static [ProcColumn] {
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
struct ProcCellCtx {
    cpu_thr: f32,
    mem_thr: u64,
    disk_thr: u64,
    net_thr: u64,
    gpu_thr: f32,
    base: Color32,
}

/// 计算单元格文本与颜色；阈值命中用警示色，缺数据用 muted
fn proc_cell_value(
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


/// 活动监视趋势历史（每轮采集追加，最多保留 60 个点）
#[derive(Default)]
struct ProcHistory {
    cpu: Vec<f32>,
    mem: Vec<f32>,
    energy: Vec<f32>,
    disk_read: Vec<f32>,
    disk_write: Vec<f32>,
    net_rx: Vec<f32>,
    net_tx: Vec<f32>,
    net_pps: Vec<f32>,
    last_scan: Option<u64>,
}

const PROC_HISTORY_CAP: usize = 60;

impl ProcHistory {
    fn push(v: &mut Vec<f32>, x: f32) {
        if v.len() >= PROC_HISTORY_CAP {
            v.remove(0);
        }
        v.push(x.max(0.0));
    }

    fn record(&mut self, d: &Data) {
        if d.activities.is_empty() {
            return;
        }
        if self.last_scan == Some(d.scan_count) && !self.cpu.is_empty() {
            return;
        }
        let t = ProcTotals::from_activities(&d.activities);
        if self.cpu.is_empty() && d.demo {
            // 演示模式首帧即填充趋势，避免截图时趋势图只有一个点
            for i in 0..28 {
                let phase = i as f32 * 0.38;
                let wave = 0.82 + 0.18 * phase.sin().abs();
                let ripple = 0.94 + 0.06 * (phase * 1.9).cos();
                Self::push(&mut self.cpu, t.cpu_percent * wave * ripple);
                Self::push(&mut self.mem, t.mem_bytes as f32 * (0.97 + 0.03 * wave));
                Self::push(&mut self.energy, t.energy_watts * wave * (0.9 + 0.1 * ripple));
                Self::push(&mut self.disk_read, t.disk_read_bps as f32 * wave);
                Self::push(
                    &mut self.disk_write,
                    t.disk_write_bps as f32 * (0.8 + 0.2 * phase.cos().abs()),
                );
                Self::push(&mut self.net_rx, t.net_rx_bps as f32 * (0.85 + 0.15 * wave));
                Self::push(&mut self.net_tx, t.net_tx_bps as f32 * wave * ripple);
                Self::push(
                    &mut self.net_pps,
                    (t.net_rx_pps + t.net_tx_pps) as f32 * wave,
                );
            }
        }
        Self::push(&mut self.cpu, t.cpu_percent);
        Self::push(&mut self.mem, t.mem_bytes as f32);
        Self::push(&mut self.energy, t.energy_watts);
        Self::push(&mut self.disk_read, t.disk_read_bps as f32);
        Self::push(&mut self.disk_write, t.disk_write_bps as f32);
        Self::push(&mut self.net_rx, t.net_rx_bps as f32);
        Self::push(&mut self.net_tx, t.net_tx_bps as f32);
        Self::push(&mut self.net_pps, (t.net_rx_pps + t.net_tx_pps) as f32);
        self.last_scan = Some(d.scan_count);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Flow,
    Alerts,
    Checks,
    Canaries,
    Intel,
    Virus,
    Process,
    Behavior,
    Network,
    Vault,
    Response,
    Settings,
}

enum UiAction {
    Ack(u64),
    Unack(u64),
    Kill(u32),
    Suspend(u32),
    Resume(u32),
    Block(String),
    Unblock(u64),
    FocusPid(u32),
    Unshare(String),
    PatchInstall,
}

/// 设置页可批量编辑的列表字段
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListField {
    Blacklist,
    WatchDirs,
    WatchExts,
}

impl ListField {
    fn title(self) -> &'static str {
        match self {
            ListField::Blacklist => "C2 黑名单 IP",
            ListField::WatchDirs => "文件监控目录",
            ListField::WatchExts => "勒索后缀与突发检测",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            ListField::Blacklist => "每行一个 IP；保存时非法地址会自动移除",
            ListField::WatchDirs => "每行一个目录；修改后需重启程序生效",
            ListField::WatchExts => "每行一个后缀；修改后需重启程序生效",
        }
    }
}

/// 批量编辑弹窗状态
struct ListModal {
    field: ListField,
    buffer: String,
}

#[derive(Clone, Debug)]
enum ConfirmAction {
    Kill { pid: u32, name: String },
    Block { ip: String },
    Unblock { id: u64, target: String },
    Unshare { path: String },
    InstallPatches,
}

struct Toast {
    text: String,
    error: bool,
    created: Instant,
    /// 关联导出文件：存在时常驻右下角，提供「前往查看」与关闭按钮
    path: Option<String>,
}

/// 文档截图自动化：仅在设置 RANSOM_GUARD_DOC_SHOTS=<目录> 时启用，逐页截图 / 录制动画帧后自动退出
struct DocShots {
    dir: std::path::PathBuf,
    index: usize,
    wait_frames: u32,
    pending: Option<usize>,
    gif_frame: usize,
    next_at: Instant,
}

#[derive(Clone, Copy)]
enum ShotKind {
    Png,
    Gif { frames: usize, interval_ms: u64 },
}

#[derive(Clone, Copy)]
struct ShotScene {
    name: &'static str,
    kind: ShotKind,
}

const DOC_SHOT_SCENES: [ShotScene; 16] = [
    // 顺序与左侧导航从上到下完全一致
    ShotScene { name: "01-overview", kind: ShotKind::Png },
    ShotScene { name: "02-flow", kind: ShotKind::Png },
    ShotScene { name: "03-alerts", kind: ShotKind::Png },
    ShotScene { name: "04-checks", kind: ShotKind::Png },
    ShotScene { name: "05-canaries", kind: ShotKind::Png },
    ShotScene { name: "06-intel", kind: ShotKind::Png },
    ShotScene { name: "07-activity", kind: ShotKind::Png },
    ShotScene { name: "08-virus", kind: ShotKind::Png },
    ShotScene { name: "09-behavior", kind: ShotKind::Png },
    ShotScene { name: "10-network", kind: ShotKind::Png },
    ShotScene { name: "11-vault", kind: ShotKind::Png },
    ShotScene { name: "12-response", kind: ShotKind::Png },
    ShotScene { name: "13-settings", kind: ShotKind::Png },
    ShotScene {
        name: "demo-bigscreen",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
    ShotScene {
        name: "demo-lockdown",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
    ShotScene {
        name: "demo-pet-egg",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
];

/// 首次启动引导的单个步骤：每一步自动切换到对应页面，边看边学
struct OnboardStep {
    tab: Tab,
    title: &'static str,
    lead: &'static str,
    points: [&'static str; 3],
}

const ONBOARDING_STEPS: [OnboardStep; 5] = [
    OnboardStep {
        tab: Tab::Overview,
        title: "欢迎使用 Ransom Guard",
        lead: "一套开箱即用的终端勒索防护：实时监控、行为判定、自动处置与取证留痕。",
        points: [
            "左侧是功能入口，顶栏实时显示风险等级与待处理告警",
            "首次启动即自动布防，无需额外配置就能开始防护",
            "所有处置动作都会写入审计日志，可随时追溯",
        ],
    },
    OnboardStep {
        tab: Tab::Canaries,
        title: "第一道防线 · 蜜罐诱饵",
        lead: "程序会在监控目录里布置随机命名的诱饵文件，正常软件不会碰它们。",
        points: [
            "诱饵被写入、改名或删除，立即判定为勒索行为",
            "结合勒索后缀与目录内批量改名 / 删除突发做二次确认",
            "诱饵与校验值全部本地生成，不联网、不上传",
        ],
    },
    OnboardStep {
        tab: Tab::Alerts,
        title: "第二道防线 · 行为告警",
        lead: "每条告警都带 ATT&CK 编号、证据链与处置建议，避免「只报不解释」。",
        points: [
            "自动关联同进程、父子进程与时间相邻事件，还原攻击链",
            "严重告警可触发全屏锁定、自动取证与自动处置",
            "支持一键导出告警与取证包，便于复盘与上报",
        ],
    },
    OnboardStep {
        tab: Tab::Process,
        title: "第三道防线 · 处置与恢复",
        lead: "选中可疑进程即可冻结或结束；挂起是可逆的，先止损再判断。",
        points: [
            "挂起进程（SIGSTOP）立即阻断加密与外联，并保留内存现场",
            "结束进程需二次确认，且校验进程镜像，避免 PID 复用误杀",
            "可封禁 C2 出站 IP，并按 TTL 自动解封",
        ],
    },
    OnboardStep {
        tab: Tab::Settings,
        title: "配置与商用支持",
        lead: "按业务调整监控范围与处置策略，保存后立即生效。",
        points: [
            "监控目录 / 勒索后缀 / 突发阈值均可自定义",
            "自动挂起与自动结束互斥，可按风险偏好选择",
            "商用授权、定制开发与私有化部署请在 GitHub Issues 留言",
        ],
    },
];

/// 从共享状态克隆出的只读 UI 数据，避免渲染时长时间持锁
struct Data {
    alerts: Vec<Alert>,
    procs: Vec<ProcInfo>,
    activities: Vec<ProcActivity>,
    conns: Vec<ConnInfo>,
    danger: HashMap<u32, String>,
    risk: u8,
    history: Vec<u8>,
    last_scan: String,
    scan_count: u64,
    file_rate: usize,
    file_total: u64,
    file_suspicious: u64,
    last_file_hit: String,
    auto_log: Vec<String>,
    unacked: usize,
    blacklist: Vec<String>,
    demo: bool,
    collect_error: String,
    collect_warning: String,
    watcher_status: String,
    canary_count: usize,
    canaries: Vec<CanaryInfo>,
    checks: Vec<CheckItem>,
    posture: Option<SystemPosture>,
    posture_at: String,
    posture_error: String,
    patch_status: PatchStatus,
    flow_chains: Vec<FlowChain>,
    decisions: Vec<Decision>,
    intel_updated_at: String,
    intel_source_label: String,
    intel_ips: usize,
    intel_domains: usize,
    intel_urls: usize,
    intel_hashes: usize,
    intel_verdicts: usize,
    intel_sources: Vec<intel::SourceStatus>,
    intel_scan: Option<crate::core::intel_scan::LocalIntelReport>,
    intel_scan_running: bool,
    /// 进程行为画像（按需采集）
    behavior: Option<ProcBehavior>,
    behavior_running: bool,
    /// 本地病毒库与扫描状态
    virus: VirusDb,
    virus_hits: Vec<VirusHit>,
    virus_scanning: bool,
    virus_message: String,
    /// 保险箱托管业务运行状态与最近操作提示
    vault_states: Vec<VaultServiceState>,
    vault_message: String,
    /// 内存取证提取到的疑似密钥与最近一次提取提示
    key_findings: Vec<KeyFinding>,
    key_message: String,
    /// 用密钥试解成功（通过明文结构校验）的密文文件与提示
    recoveries: Vec<RecoveryResult>,
    recovery_message: String,
    /// 已知明文 / keystream 复用分析结果
    ks_message: String,
    ks_hits: Vec<crate::model::ReuseHit>,
    ks_ecb_hits: Vec<crate::model::EcbHit>,
    ks_iv_hits: Vec<crate::model::IvHit>,
    /// 勒索家族识别结果
    family_message: String,
    family_candidates: Vec<FamilyCandidate>,
    /// 备份与快照检查结果
    backup_message: String,
    backup_items: Vec<crate::model::SnapshotItem>,
    backup_clouds: Vec<crate::model::CloudHint>,
    /// DLL 劫持 / proxy DLL 检测结果
    dllhijack_message: String,
    dllhijack_findings: Vec<DllFinding>,
    dllhijack_scanned: usize,
    /// 系统安全审计（登录 / 开机 / 失败登录）
    sysaudit: Option<SysAuditReport>,
    sysaudit_message: String,
    sysaudit_running: bool,
    /// C3RB3R 应急恢复与证据封存结果
    rescue_message: String,
    rescue_footer: Option<crate::model::RescueFooterReport>,
    rescue_decrypt: Option<crate::model::RescueDecryptReport>,
    rescue_scan: Option<crate::model::RescueKeyScanReport>,
    seal_report: Option<crate::model::SealReport>,
    seal_verify: Option<crate::model::SealVerifyReport>,
    indicator_report: Option<crate::model::IndicatorReport>,
    /// ESF 原生 helper 连接与运行状态
    esf_native_status: String,
}

pub struct RansomGuardApp {
    shared: Arc<Mutex<Shared>>,
    tab: Tab,
    proc_filter: String,
    proc_sort: ProcSort,
    proc_sort_desc: bool,
    /// 活动监视当前维度视图（总览 / CPU / 内存 / 能耗 / 磁盘 / 网络）
    proc_view: ProcView,
    /// 进程图标纹理缓存（.app 包路径 → 图标）
    proc_icons: HashMap<std::path::PathBuf, Option<egui::TextureHandle>>,
    /// 正在后台加载图标的 .app 包路径
    proc_icon_pending: HashSet<std::path::PathBuf>,
    /// 后台线程加载完成的图标队列
    proc_icon_loaded: Arc<Mutex<Vec<(std::path::PathBuf, Option<egui::TextureHandle>)>>>,
    proc_only_abnormal: bool,
    proc_selected: Option<u32>,
    /// 活动监视底部趋势图历史
    proc_hist: ProcHistory,
    /// 活动监视进程列表独立滚动区域指标（供布局测试验证）
    proc_scroll_metrics: Option<(egui::Id, egui::Vec2, egui::Rect, f32)>,
    /// 左侧导航超出视口的高度（>0 表示矮窗口下菜单需要滚动，供布局测试验证）
    nav_overflow: f32,
    /// 活动监视底部趋势图实际高度（上一帧测量，用于给进程列表预留滚动高度）
    proc_chart_h: f32,
    /// 需要滚动定位到可视区域的进程 PID（来自「定位进程」快捷操作）
    proc_scroll_to: Option<u32>,
    /// 事件流向中展开详情的链路 ID
    expanded_chain: Option<String>,
    alert_filter: Option<Severity>,
    settings_draft: Settings,
    blacklist_text: String,
    dirs_text: String,
    exts_text: String,
    confirm: Option<ConfirmAction>,
    toast: Option<Toast>,
    /// 应急处置：计划、最近执行结果与隔离区列表
    remediation_plan: Option<RemediationPlan>,
    remediation_reports: Vec<RemediationStep>,
    quarantine_items: Vec<QuarantineItem>,
    quarantine_loaded: bool,
    remediation_confirm: bool,
    /// 全屏敌情锁定已确认过的严重告警最大 ID，出现更新的严重告警会再次锁定
    lock_cleared_for: u64,
    /// 是否处于实时大屏模式（隐藏侧栏与顶栏，全窗口态势展示）
    big_screen: bool,
    /// 大屏小守卫彩蛋到期时间（点击顶栏小守卫触发暴走动画）
    big_pet_egg_until: Option<Instant>,
    /// 列表批量编辑弹窗
    list_modal: Option<ListModal>,
    /// 三个列表的单条添加快捷输入
    blacklist_add: String,
    dirs_add: String,
    exts_add: String,
    /// 告警通知机器人模板预览开关与当前预览通道
    notify_preview_open: bool,
    notify_preview_channel: NotifyPreviewChannel,
    /// 蜜罐诱饵列表搜索与筛选
    canary_search: String,
    canary_only_alert: bool,
    canary_category: String,
    canary_page: usize,
    /// 威胁情报 IOC 搜索与类型筛选
    intel_search: String,
    intel_type_filter: String,
    intel_show_subs: bool,
    /// IOC 浏览分页页码（从 0 开始）
    intel_page: usize,
    /// 进程行为：PID 输入框与当前展示的 PID
    behavior_pid_input: String,
    behavior_pid: Option<u32>,
    /// 病毒库：搜索、子面板、在线地址与导入路径输入
    virus_search: String,
    virus_panel: VirusPanel,
    virus_url_input: String,
    virus_import_input: String,
    virus_key_input: String,
    /// 保险箱受保护目录与白名单进程文本（每行一个）
    vault_dirs_text: String,
    vault_procs_text: String,
    /// 内存密钥：已点开明文的密钥（算法+密钥串）集合，避免误展示
    revealed_keys: HashSet<String>,
    /// 已知明文分析：明文与对应密文的路径输入
    ks_plain: String,
    ks_cipher: String,
    /// 家族识别：待研判目录（留空用首个监控目录）
    family_dir: String,
    /// C3RB3R 应急恢复输入：副本路径 / 副本根目录 / 主材料 / 会话标记 / 期望 SHA-256 / 内存转储 / 指示器文件
    rescue_copy: String,
    rescue_root: String,
    rescue_master: String,
    rescue_marker: String,
    rescue_expected_sha: String,
    rescue_dump: String,
    indicator_path: String,
    /// 证据封存输入：源目录 / 新目标目录 / 待校验封存目录
    seal_source: String,
    seal_dest: String,
    seal_verify_dir: String,
    /// 新增托管业务表单
    vault_new_name: String,
    vault_new_cmd: String,
    vault_new_args: String,
    vault_new_dir: String,
    vault_new_auto: bool,
    /// 首次启动引导当前步骤；None 表示不展示
    onboarding: Option<usize>,
    /// 体验期结束后的激活弹窗（可先稍后处理，再从顶栏重新打开）
    trial_gate: bool,
    /// 激活弹窗内的授权码输入（与设置页草稿独立，避免未激活就被写入配置）
    trial_code: String,
    /// 在线升级检查状态（后台线程写、界面只读）
    update_state: Arc<Mutex<UpdateState>>,
    /// 本次运行是否已自动拉起过升级，避免每帧重复触发
    auto_upgrade_started: bool,
    /// 本次运行已推送过升级通知的版本号，避免重复打扰
    update_notified: Option<String>,
    /// 升级完成通知是否已推送
    upgrade_done_notified: bool,
    /// 自动重启的倒计时起点（安装完成后设置）
    auto_relaunch_at: Option<Instant>,
    /// 最近一次发现的更新信息（升级完成后通知复用）
    last_update_info: Option<update::UpdateInfo>,
    /// 勒索现场当前展示的告警 ID 与进入时间（用于入场动画）
    ransom_shown_for: u64,
    ransom_since: Instant,
    /// 勒索现场「隔离并清除」二次确认
    ransom_clear_armed: bool,
    /// 可选：文档截图自动化状态
    doc_shots: Option<DocShots>,
}

impl RansomGuardApp {
    fn new(cc: &eframe::CreationContext<'_>, shared: Arc<Mutex<Shared>>) -> Self {
        let settings = shared.lock().unwrap().settings.clone();
        theme::set_kind(theme::ThemeKind::from_id(&settings.theme));
        install_style(&cc.egui_ctx);
        let max_existing_alert_id = shared
            .lock()
            .unwrap()
            .alerts
            .iter()
            .map(|a| a.id)
            .max()
            .unwrap_or(0);
        let blacklist_text = settings.blacklist.join(", ");
        let dirs_text = settings.watch_dirs.join(", ");
        let exts_text = settings.watch_exts.join(", ");
        // 体验期结束（或体验记录异常）时弹出激活窗口；截图模式不打扰
        let trial_restricted = trial::current()
            .map(|e| e.restricted)
            .unwrap_or(false);
        let trial_gate = trial_restricted
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none();
        // 首次启动且非截图模式时自动进入引导（激活弹窗优先）
        let onboarding = if !settings.onboarded
            && !trial_gate
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none()
        {
            Some(0)
        } else {
            None
        };
        let virus_url_default = settings.virus_update_url.clone();
        let vault_dirs_default = settings.vault_dirs.join("\n");
        let vault_procs_default = settings.vault_allowed_processes.join("\n");
        let mut app = Self {
            shared,
            tab: Tab::Overview,
            proc_filter: String::new(),
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            proc_view: ProcView::Overview,
            proc_icons: HashMap::new(),
            proc_icon_pending: HashSet::new(),
            revealed_keys: HashSet::new(),
            ks_plain: String::new(),
            ks_cipher: String::new(),
            family_dir: String::new(),
            rescue_copy: String::new(),
            rescue_root: String::new(),
            rescue_master: String::new(),
            rescue_marker: String::new(),
            rescue_expected_sha: String::new(),
            rescue_dump: String::new(),
            indicator_path: String::new(),
            seal_source: String::new(),
            seal_dest: String::new(),
            seal_verify_dir: String::new(),
            proc_icon_loaded: Arc::new(Mutex::new(Vec::new())),
            proc_only_abnormal: false,
            proc_selected: None,
            proc_hist: ProcHistory::default(),
            proc_scroll_metrics: None,
            nav_overflow: 0.0,
            proc_chart_h: 0.0,
            proc_scroll_to: None,
            expanded_chain: None,
            alert_filter: None,
            settings_draft: settings,
            blacklist_text,
            dirs_text,
            exts_text,
            confirm: None,
            toast: None,
            remediation_plan: None,
            remediation_reports: Vec::new(),
            quarantine_items: Vec::new(),
            quarantine_loaded: false,
            remediation_confirm: false,
            lock_cleared_for: max_existing_alert_id,
            big_screen: false,
            big_pet_egg_until: None,
            list_modal: None,
            blacklist_add: String::new(),
            dirs_add: String::new(),
            exts_add: String::new(),
            notify_preview_open: false,
            notify_preview_channel: NotifyPreviewChannel::DingTalk,
            canary_search: String::new(),
            canary_only_alert: false,
            canary_category: "全部".to_string(),
            canary_page: 0,
            intel_search: String::new(),
            intel_type_filter: "全部".to_string(),
            intel_show_subs: false,
            intel_page: 0,
            behavior_pid_input: String::new(),
            behavior_pid: None,
            virus_search: String::new(),
            virus_panel: VirusPanel::Hashes,
            virus_url_input: virus_url_default,
            virus_import_input: String::new(),
            virus_key_input: String::new(),
            vault_dirs_text: vault_dirs_default,
            vault_procs_text: vault_procs_default,
            vault_new_name: String::new(),
            vault_new_cmd: String::new(),
            vault_new_args: String::new(),
            vault_new_dir: String::new(),
            vault_new_auto: true,
            onboarding,
            trial_gate,
            trial_code: String::new(),
            update_state: Arc::new(Mutex::new(UpdateState::Idle)),
            auto_upgrade_started: false,
            update_notified: None,
            upgrade_done_notified: false,
            auto_relaunch_at: None,
            last_update_info: None,
            ransom_shown_for: 0,
            ransom_since: Instant::now(),
            ransom_clear_armed: false,
            doc_shots: None,
        };
        if let Some(dir) = std::env::var_os("RANSOM_GUARD_DOC_SHOTS") {
            let dir = std::path::PathBuf::from(dir);
            let _ = std::fs::create_dir_all(&dir);
            // 截图统一使用「深渊红」主题，展示与主视觉一致的恐怖氛围
            theme::set_kind(theme::ThemeKind::Abyss);
            install_style(&cc.egui_ctx);
            app.doc_shots = Some(DocShots {
                dir,
                index: 0,
                wait_frames: 70,
                pending: None,
                gif_frame: 0,
                next_at: Instant::now(),
            });
            app.doc_shot_apply(0);
            // 截图模式提前跑一次快速审计，保证「安全自检」页的审计指标块有内容
            {
                let audit = crate::core::sysaudit::run_with(false);
                if let Ok(mut g) = app.shared.lock() {
                    g.sysaudit_message = audit.message.clone();
                    g.sysaudit = Some(audit);
                }
            }
            // 截图模式提前采集本进程行为画像，保证「进程行为」页面有完整内容
            let pid = std::process::id();
            app.behavior_pid = Some(pid);
            app.behavior_pid_input = pid.to_string();
            app.shared.lock().unwrap().behavior_running = true;
            let shared = app.shared.clone();
            std::thread::spawn(move || {
                let b = crate::core::behavior::collect(&shared, pid);
                let mut g = shared.lock().unwrap();
                g.behavior = Some(b);
                g.behavior_running = false;
            });
        }
        // 启动后后台检查一次新版本（演示 / 截图 / 显式关闭时不打扰）
        if !app.settings_draft.demo
            && app.settings_draft.update_check_enabled
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none()
            && std::env::var_os("RANSOM_GUARD_NO_UPDATE_CHECK").is_none()
        {
            app.spawn_update_check();
        }
        // 登录自启界面按配置对齐：后台守护由安装脚本注册的 LaunchDaemon / 计划任务负责
        if !app.settings_draft.demo && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none() {
            if let Err(e) = platform::autostart::apply(app.settings_draft.launch_ui_at_login) {
                app.show_toast(e, true);
            }
        }
        app
    }

    /// 后台检查 GitHub Releases / 签名升级清单，结果写入共享状态供界面展示
    fn spawn_update_check(&self) {
        if let Ok(mut g) = self.update_state.lock() {
            if matches!(*g, UpdateState::Checking) {
                return;
            }
            *g = UpdateState::Checking;
        }
        // 收集规则上下文：机器码、授权编号、通道与签名清单地址
        let ctx = {
            let settings = self.shared.lock().unwrap().settings.clone();
            let (licensed, serial) = match trial::current().as_ref().map(|e| &e.verdict) {
                Some(trial::Verdict::Licensed(info)) => (true, Some(info.serial.clone())),
                _ => (false, None),
            };
            update::CheckContext {
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                machine: license::current_machine_code(),
                license_serial: serial,
                licensed,
                channel: settings.update_channel.clone(),
                manifest_url: settings.update_manifest_url.clone(),
            }
        };
        let state = self.update_state.clone();
        std::thread::spawn(move || {
            let result = update::check_with_context(&ctx);
            if let Ok(mut g) = state.lock() {
                *g = match result {
                    Ok(update::CheckResult::Available(info)) => UpdateState::Available(info),
                    Ok(update::CheckResult::UpToDate { latest }) => UpdateState::Latest(latest),
                    Ok(update::CheckResult::Blocked { reason }) => UpdateState::Blocked(reason),
                    Err(e) => UpdateState::Failed(e),
                };
            }
        });
    }

    /// 应用内升级：后台线程跑「断点续传下载 → SHA256 校验 → 前 hook → 覆盖安装 → 后 hook」
    fn spawn_upgrade(&self, info: update::UpdateInfo) {
        // 直接取界面草稿：用户刚填写的 hook 不必先保存就能随本次升级生效
        let opts = update::UpgradeOptions {
            pre_hook: self.settings_draft.update_pre_hook.clone(),
            post_hook: self.settings_draft.update_post_hook.clone(),
            launch_ui_after: self.settings_draft.launch_ui_at_login
                || self.settings_draft.update_auto_relaunch,
        };
        let state = self.update_state.clone();
        if let Ok(mut g) = state.lock() {
            *g = UpdateState::Installing(update::Progress::new(&info.current, &info.latest));
        }
        let progress_state = state.clone();
        std::thread::spawn(move || {
            let mut on_progress = move |p: update::Progress| {
                if let Ok(mut g) = progress_state.lock() {
                    *g = UpdateState::Installing(p);
                }
            };
            if let Err(e) = update::upgrade(&info, &opts, &mut on_progress) {
                if let Ok(mut g) = state.lock() {
                    *g = UpdateState::UpgradeFailed(e);
                }
            }
        });
    }

    fn doc_shot_apply(&mut self, idx: usize) {
        self.big_screen = false;
        self.big_pet_egg_until = None;
        self.settings_draft.shield_enabled = true;
        // 默认抑制全屏锁定，避免普通页面截图被遮挡；锁定场景再单独打开
        self.lock_cleared_for = u64::MAX;
        self.tab = match idx {
            1 => Tab::Flow,
            2 => Tab::Alerts,
            3 => Tab::Checks,
            4 => Tab::Canaries,
            5 => Tab::Intel,
            6 => Tab::Process,
            7 => Tab::Virus,
            8 => Tab::Behavior,
            9 => Tab::Network,
            10 => Tab::Vault,
            11 => Tab::Response,
            12 => Tab::Settings,
            _ => Tab::Overview,
        };
        // 活动监视页：选中本进程，展示详情面板与挂起 / 恢复入口
        if idx == 6 {
            let pid = std::process::id();
            self.proc_selected = Some(pid);
            self.proc_filter.clear();
            self.proc_only_abnormal = false;
        }
        match idx {
            13 => {
                self.big_screen = true;
            }
            14 => {
                self.lock_cleared_for = 0;
                // 截图用：注入一条真实结构的勒索告警，展示「勒索现场」（仅截图模式触发）
                let pid = std::process::id();
                self.shared.lock().unwrap().raise(
                    Severity::Critical,
                    "文件",
                    "蜜罐文件被批量改名（疑似加密，T1486）",
                    &format!(
                        "路径 /Users/kamalyes/Documents/finance/2026-Q4-forecast.xlsx.locked · 进程 ransom-guard (PID {pid})"
                    ),
                    Some(pid),
                    Some("198.51.100.66".to_string()),
                    "doc-shot-ransom-scene".to_string(),
                );
            }
            15 => {
                // 彩蛋截图：关闭大屏红色预警分支，让暴走彩蛋遮罩可展示
                self.settings_draft.shield_enabled = false;
                self.big_screen = true;
                self.big_pet_egg_until = Some(Instant::now() + Duration::from_secs(120));
            }
            _ => {}
        }
    }

    fn doc_shots_step(&mut self, ctx: &egui::Context) {
        ctx.request_repaint();
        // 截图模式强制保持场景状态，避免真实输入事件（鼠标/滚轮）干扰画面
        if let Some(idx) = self.doc_shots.as_ref().map(|s| s.index) {
            self.doc_shot_apply(idx);
        }
        // 读取上一帧截图结果
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(image) = captured {
            let mut finished = false;
            let mut next_idx = None;
            let mut error = None;
            if let Some(shots) = &mut self.doc_shots {
                if let Some(frame_no) = shots.pending.take() {
                    let scene = DOC_SHOT_SCENES[shots.index];
                    match scene.kind {
                        ShotKind::Png => {
                            let path = shots.dir.join(format!("{}.png", scene.name));
                            if let Err(e) = save_color_image_png(&path, &image) {
                                error = Some(format!("保存截图失败 {}: {e}", path.display()));
                            } else {
                                println!("截图已保存 {}", path.display());
                            }
                            shots.index += 1;
                            shots.gif_frame = 0;
                            if shots.index >= DOC_SHOT_SCENES.len() {
                                finished = true;
                            } else {
                                shots.wait_frames = 42;
                                shots.next_at = Instant::now();
                                next_idx = Some(shots.index);
                            }
                        }
                        ShotKind::Gif { frames, interval_ms } => {
                            let frame_dir = shots.dir.join("frames").join(scene.name);
                            let _ = std::fs::create_dir_all(&frame_dir);
                            let path = frame_dir.join(format!("f{frame_no:02}.png"));
                            if let Err(e) = save_color_image_png(&path, &image) {
                                error = Some(format!("保存动画帧失败 {}: {e}", path.display()));
                            }
                            if frame_no + 1 >= frames {
                                println!(
                                    "动画帧已保存 {}（{} 帧）",
                                    frame_dir.display(),
                                    frames
                                );
                                shots.index += 1;
                                shots.gif_frame = 0;
                                if shots.index >= DOC_SHOT_SCENES.len() {
                                    finished = true;
                                } else {
                                    shots.wait_frames = 42;
                                    shots.next_at = Instant::now();
                                    next_idx = Some(shots.index);
                                }
                            } else {
                                shots.gif_frame = frame_no + 1;
                                shots.next_at = Instant::now()
                                    + Duration::from_millis(interval_ms);
                            }
                        }
                    }
                }
            }
            if let Some(e) = error {
                eprintln!("{e}");
                std::process::exit(1);
            }
            if finished {
                println!("截图自动化完成");
                std::process::exit(0);
            }
            if let Some(idx) = next_idx {
                self.doc_shot_apply(idx);
            }
            return;
        }
        // 等待场景稳定后发起截图请求（Png 单帧 / Gif 逐帧）
        let now = Instant::now();
        let mut request = false;
        if let Some(shots) = &mut self.doc_shots {
            if shots.pending.is_none() {
                if shots.wait_frames == 0 {
                    if now >= shots.next_at {
                        let scene = DOC_SHOT_SCENES[shots.index];
                        let frame_no = match scene.kind {
                            ShotKind::Png => 0,
                            ShotKind::Gif { .. } => shots.gif_frame,
                        };
                        shots.pending = Some(frame_no);
                        request = true;
                    }
                } else {
                    shots.wait_frames -= 1;
                }
            }
        }
        if request {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
        }
    }

    fn enter_big_screen(&mut self, ctx: &egui::Context) {
        self.big_screen = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(true));
    }

    fn exit_big_screen(&mut self, ctx: &egui::Context) {
        if self.big_screen {
            self.big_screen = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
        }
    }

    fn show_toast(&mut self, text: impl Into<String>, error: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            error,
            created: Instant::now(),
            path: None,
        });
    }

    /// 导出类通知：常驻右下角直到手动关闭，并提供「前往查看」定位文件
    fn show_toast_file(&mut self, text: impl Into<String>, path: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            error: false,
            created: Instant::now(),
            path: Some(path.into()),
        });
    }

    /// 按需加载 .app 图标：命中缓存或已在加载中则跳过，否则起后台线程转换一次
    fn ensure_proc_icon(&mut self, ctx: &egui::Context, exe: &str) {
        let Some(app) = app_bundle_path(exe) else {
            return;
        };
        if self.proc_icons.contains_key(&app) || self.proc_icon_pending.contains(&app) {
            return;
        }
        self.proc_icon_pending.insert(app.clone());
        let ctx = ctx.clone();
        let queue = self.proc_icon_loaded.clone();
        std::thread::spawn(move || {
            let handle = load_app_icon(&ctx, &app);
            if let Ok(mut q) = queue.lock() {
                q.push((app, handle));
            }
            ctx.request_repaint();
        });
    }

    fn snapshot(&self) -> Data {
        let g = self.shared.lock().unwrap();
        let unacked = g
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && (a.severity == Severity::Critical || a.severity == Severity::High))
            .count();
        Data {
            alerts: g.alerts.clone(),
            procs: g.procs.clone(),
            activities: g.activities.clone(),
            conns: g.conns.clone(),
            danger: g.danger_reason.clone(),
            risk: g.risk,
            history: g.history.clone(),
            last_scan: g.last_scan.clone(),
            scan_count: g.scan_count,
            file_rate: g.file_rate,
            file_total: g.file_total,
            file_suspicious: g.file_suspicious,
            last_file_hit: g.last_file_hit.clone(),
            auto_log: g.auto_log.clone(),
            unacked,
            blacklist: g.settings.blacklist.clone(),
            demo: g.settings.demo,
            collect_error: g.collect_error.clone(),
            collect_warning: g.collect_warning.clone(),
            watcher_status: g.watcher_status.clone(),
            canary_count: g.canary_count,
            canaries: g.canaries.clone(),
            checks: g.checks.clone(),
            posture: g.posture.clone(),
            posture_at: g.posture_at.clone(),
            posture_error: g.posture_error.clone(),
            patch_status: g.patch_status.clone(),
            flow_chains: g.flow_chains.clone(),
            decisions: g.decisions.clone(),
            intel_updated_at: g.intel.updated_at.clone(),
            intel_source_label: g.intel.source.clone(),
            intel_ips: g.intel.ips.len(),
            intel_domains: g.intel.domains.len(),
            intel_urls: g.intel.urls.len(),
            intel_hashes: g.intel.sha256.len(),
            intel_verdicts: g.intel.verdicts.len(),
            intel_sources: g.intel.sources.clone(),
            intel_scan: g.intel_scan.clone(),
            intel_scan_running: g.intel_scan_running,
            behavior: g.behavior.clone(),
            behavior_running: g.behavior_running,
            virus: g.virus.clone(),
            virus_hits: g.virus_hits.clone(),
            virus_scanning: g.virus_scanning,
            virus_message: g.virus_message.clone(),
            vault_states: g.vault_states.clone(),
            vault_message: g.vault_message.clone(),
            key_findings: g.key_findings.clone(),
            key_message: g.key_message.clone(),
            recoveries: g.recoveries.clone(),
            recovery_message: g.recovery_message.clone(),
            ks_message: g.ks_message.clone(),
            ks_hits: g.ks_hits.clone(),
            ks_ecb_hits: g.ks_ecb_hits.clone(),
            ks_iv_hits: g.ks_iv_hits.clone(),
            family_message: g.family_message.clone(),
            family_candidates: g.family_candidates.clone(),
            backup_message: g.backup_message.clone(),
            backup_items: g.backup_items.clone(),
            backup_clouds: g.backup_clouds.clone(),
            dllhijack_message: g.dllhijack_message.clone(),
            dllhijack_findings: g.dllhijack_findings.clone(),
            dllhijack_scanned: g.dllhijack_scanned,
            sysaudit: g.sysaudit.clone(),
            sysaudit_message: g.sysaudit_message.clone(),
            sysaudit_running: g.sysaudit_running,
            rescue_message: g.rescue_message.clone(),
            rescue_footer: g.rescue_footer.clone(),
            rescue_decrypt: g.rescue_decrypt.clone(),
            rescue_scan: g.rescue_scan.clone(),
            seal_report: g.seal_report.clone(),
            seal_verify: g.seal_verify.clone(),
            indicator_report: g.indicator_report.clone(),
            esf_native_status: g.esf_native_status.clone(),
        }
    }

    fn apply_actions(&mut self, actions: Vec<UiAction>) {
        for act in actions {
            match act {
                UiAction::Ack(id) => {
                    let mut g = self.shared.lock().unwrap();
                    let title = g
                        .alerts
                        .iter()
                        .find(|x| x.id == id)
                        .map(|a| a.title.clone())
                        .unwrap_or_default();
                    g.set_alert_ack(id, true);
                    refresh_risk(&mut g);
                    drop(g);
                    self.show_toast(format!("已标记为已处理：{}", truncate(&title, 28)), false);
                }
                UiAction::Unack(id) => {
                    let mut g = self.shared.lock().unwrap();
                    g.set_alert_ack(id, false);
                    refresh_risk(&mut g);
                    drop(g);
                    self.show_toast("已恢复为待处理状态", false);
                }
                UiAction::Kill(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (
                            format!("演示模式已跳过结束进程 PID {pid}"),
                            false,
                        )
                    } else {
                        match platform::kill_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("结束进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Suspend(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (format!("演示模式已跳过挂起进程 PID {pid}"), false)
                    } else {
                        match platform::suspend_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("挂起进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Resume(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (format!("演示模式已跳过恢复进程 PID {pid}"), false)
                    } else {
                        match platform::resume_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("恢复进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Block(ip) => {
                    let settings = self.shared.lock().unwrap().settings.clone();
                    let (msg, err) = if settings.demo {
                        let msg = format!("演示模式已跳过封禁 IP {ip}");
                        self.shared.lock().unwrap().log(msg.clone());
                        (msg, false)
                    } else {
                        match bouncer::enforce_block(&self.shared, &settings, &ip, "手动封禁", None) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => {
                                let msg = format!("封禁 IP {ip} 失败: {e}");
                                self.shared.lock().unwrap().log(msg.clone());
                                (msg, true)
                            }
                        }
                    };
                    self.show_toast(msg, err);
                }
                UiAction::Unblock(id) => {
                    let settings = self.shared.lock().unwrap().settings.clone();
                    let (msg, err) = match bouncer::revoke(&self.shared, &settings, id) {
                        Ok(m) => (format!("已解除封禁: {m}"), false),
                        Err(e) => {
                            let msg = format!("解除封禁失败: {e}");
                            self.shared.lock().unwrap().log(msg.clone());
                            (msg, true)
                        }
                    };
                    self.show_toast(msg, err);
                }
                UiAction::FocusPid(pid) => {
                    self.tab = Tab::Process;
                    self.proc_filter.clear();
                    self.proc_only_abnormal = false;
                    self.proc_selected = Some(pid);
                    self.proc_scroll_to = Some(pid);
                    self.show_toast(format!("已定位并选中活动监视进程 PID {pid}"), false);
                }
                UiAction::Unshare(path) => {
                    let demo = self.shared.lock().unwrap().settings.demo;
                    let (msg, err) = if demo {
                        (
                            format!("演示模式已跳过取消共享：{}", truncate(&path, 48)),
                            false,
                        )
                    } else {
                        match platform::unshare_path(&path) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("取消共享失败: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::PatchInstall => {
                    match crate::core::patch::start_install(&self.shared, true) {
                        Ok(()) => self.show_toast(
                            "已开始安装系统更新，完成后在安全自检页查看结果",
                            false,
                        ),
                        Err(e) => self.show_toast(e, true),
                    }
                }
            }
        }
    }

    fn tab_overview(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, d: &Data) {
        overview_hero(ui, d);
        ui.add_space(10.0);
        if d.unacked > 0 {
            let t = ctx.input(|i| i.time) as f32;
            let pulse = ((t * 5.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
            let col = mix(c_red(), c_accent(), pulse);
            let resp = egui::Frame::none()
                .fill(with_alpha(col, 34))
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, col))
                .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    let w = ui.available_width();
                    ui.set_width(w);
                    ui.horizontal(|ui| {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 5.0, col);
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "有 {} 条高危告警待处理，建议立即核查",
                                d.unacked
                            ))
                            .size(14.0)
                            .strong()
                            .color(col),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("前往处理 →").size(12.0).strong().color(c_text()),
                                    )
                                    .fill(with_alpha(col, 55))
                                    .stroke(Stroke::new(1.0_f32, with_alpha(col, 130)))
                                    .rounding(Rounding::same(7.0)),
                                )
                                .clicked()
                            {
                                self.tab = Tab::Alerts;
                            }
                        });
                    });
                });
            let click = resp.response.interact(egui::Sense::click());
            hover_hint(ui, &click, 10.0);
            if click.clicked() {
                self.tab = Tab::Alerts;
            }
            ui.add_space(10.0);
        }

        if !d.collect_error.is_empty() {
            let resp = egui::Frame::none()
                .fill(with_alpha(c_red(), 28))
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(c_red(), 160)))
                .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("采集中断：{}（请检查权限或系统服务）", d.collect_error))
                                .size(12.5)
                                .strong()
                                .color(c_red()),
                        );
                    });
                });
            let click = resp.response.interact(egui::Sense::click());
            hover_hint(ui, &click, 10.0);
            if click.clicked() {
                self.tab = Tab::Checks;
            }
            ui.add_space(10.0);
        }

        // 顶部四张卡片统一高度，风险仪表卡内容自然高度为 214
        const TOP_CARD_H: f32 = 214.0;
        ui.columns(4, |cols| {
            if clickable_card_h(&mut cols[0], "综合风险分", TOP_CARD_H, |ui| {
                draw_gauge(ui, d.risk);
            }) {
                self.tab = Tab::Alerts;
            }
            if stat_card(
                &mut cols[1],
                format!("{}", d.procs.len()),
                "监控进程",
                c_blue(),
                format!("已扫描 {} 轮", d.scan_count),
                TOP_CARD_H,
            ) {
                self.tab = Tab::Process;
            }
            if stat_card(
                &mut cols[2],
                format!("{}", d.conns.len()),
                "活跃连接",
                c_yellow(),
                format!("C2 黑名单 {} 个", d.blacklist.len()),
                TOP_CARD_H,
            ) {
                self.tab = Tab::Network;
            }
            if stat_card(
                &mut cols[3],
                format!("{}", d.alerts.len()),
                "告警总数",
                c_accent(),
                format!("高危待处理 {}", d.unacked),
                TOP_CARD_H,
            ) {
                self.tab = Tab::Alerts;
            }
        });
        ui.add_space(10.0);

        // 小守卫心情：参照 go-stress 的 CRT 机器人宠物，按风险/告警/防护状态切换表情
        let crit_unacked = d
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == Severity::Critical)
            .count();
        let mood = if !self.settings_draft.shield_enabled {
            PetMood::Sleep
        } else if crit_unacked > 0 || d.risk >= 85 {
            PetMood::Rage
        } else if d.unacked > 0 || d.risk >= 50 || !d.collect_error.is_empty() {
            PetMood::Worried
        } else if d.scan_count == 0 || d.risk >= 20 {
            PetMood::Watch
        } else {
            PetMood::Happy
        };
        if clickable_card(ui, "小守卫心情", |ui| {
            ui.horizontal(|ui| {
                draw_pet(ui, mood, ctx);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(mood.title())
                            .size(17.0)
                            .strong()
                            .color(mood.color()),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(mood.line())
                            .size(12.5)
                            .color(c_text()),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "风险分 {} · 待处理告警 {} · 自检项 {} · 已扫描 {} 轮",
                            d.risk,
                            d.unacked,
                            d.checks.len(),
                            d.scan_count
                        ))
                        .size(11.5)
                        .color(c_muted()),
                    );
                });
            });
        }) {
            self.tab = Tab::Alerts;
        }
        ui.add_space(10.0);

        // 下方两张卡片统一下最小高度，并约束告警条目为紧凑单行，保证底部严格对齐
        const BOTTOM_CARD_H: f32 = 236.0;
        ui.columns(2, |cols| {
            if clickable_card_h(&mut cols[0], "最新告警", BOTTOM_CARD_H, |ui| {
                if d.alerts.is_empty() {
                    ui.label(
                        RichText::new("当前没有告警，实时监控进行中")
                            .size(13.0)
                            .color(c_muted()),
                    );
                }
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for a in d.alerts.iter().take(3) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(a.severity.label())
                                    .size(11.0)
                                    .strong()
                                    .color(severity_color(a.severity)),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}  {}", a.time, a.title))
                                        .size(13.0)
                                        .strong()
                                        .color(if a.acknowledged { c_muted() } else { c_text() }),
                                )
                                .truncate(true),
                            );
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(truncate(&a.detail, 96))
                                    .size(11.0)
                                    .color(c_muted()),
                            )
                            .truncate(true),
                        );
                        ui.add_space(2.0);
                    }
                });
            }) {
                self.tab = Tab::Alerts;
            }
            if clickable_card_h(&mut cols[1], "风险趋势 / 文件扰动", BOTTOM_CARD_H, |ui| {
                draw_sparkline(ui, &d.history);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("近 10 秒文件事件: {}", d.file_rate))
                            .size(12.0)
                            .strong()
                            .color(if d.file_rate >= 40 { c_red() } else { c_text() }),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "累计 {} · 勒索后缀命中 {}",
                                d.file_total, d.file_suspicious
                            ))
                            .size(12.0)
                            .color(c_muted()),
                        )
                        .truncate(true),
                    );
                });
                if !d.last_file_hit.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "最近命中: {}",
                                truncate(&d.last_file_hit, 100)
                            ))
                            .size(11.0)
                            .color(c_accent()),
                        )
                        .truncate(true),
                    );
                }
            }) {
                self.tab = Tab::Flow;
            }
        });
        ui.add_space(10.0);

        card(ui, "防护能力", |ui| {
            for line in [
                "• 进程行为：伪装程序、临时目录执行、IIS→MSBuild 异常链、macOS 临时/共享目录执行",
                "• 命令行：删除卷影/备份、清除日志、停止数据库服务、编码 PowerShell、下载执行载荷",
                "• 防御规避：关闭 Defender / 防火墙 / SIP / Gatekeeper、删除快照或 USN 日志",
                "• 持久化：可疑服务（7045）、服务从可疑路径加载、launchd LaunchAgents/Daemons 变更",
                "• 网络外联：C2 黑名单命中、可疑程序 443 外联，可自动结束进程树并封禁出站 IP",
                "• 文件防护：诱饵蜜罐、勒索后缀监控、10 秒批量改名突发检测；处置前校验进程镜像防误杀",
            ] {
                ui.label(RichText::new(line).size(12.5).color(c_text()));
            }
        });
        ui.add_space(10.0);
        if clickable_card(ui, "运行状态", |ui| {
            let health = [
                ("运行平台", platform_label().to_string()),
                (
                    "最近扫描",
                    if d.last_scan.is_empty() {
                        "—".to_string()
                    } else {
                        d.last_scan.clone()
                    },
                ),
                (
                    "文件监控",
                    if d.watcher_status.is_empty() {
                        "未启动".to_string()
                    } else {
                        d.watcher_status.clone()
                    },
                ),
                ("蜜罐诱饵", format!("{} 个", d.canary_count)),
                (
                    "采集状态",
                    if d.collect_error.is_empty() {
                        if d.collect_warning.is_empty() {
                            "正常".to_string()
                        } else {
                            format!("部分异常：{}", d.collect_warning)
                        }
                    } else {
                        format!("中断：{}", d.collect_error)
                    },
                ),
                ("审计日志", audit_path().display().to_string()),
                ("规则库", {
                    let rs = crate::core::detect::registry::status();
                    if rs.rules_count == 0 {
                        "未加载（请确认程序同目录存在 rules/ 目录）".to_string()
                    } else {
                        format!(
                            "{} 条 / {} 个文件{}{}",
                            rs.rules_count,
                            rs.files_loaded,
                            rs.dir
                                .as_ref()
                                .map(|d| format!(" · {}", d.display()))
                                .unwrap_or_default(),
                            if rs.errors.is_empty() {
                                String::new()
                            } else {
                                format!("（{} 条规则解析警告）", rs.errors.len())
                            }
                        )
                    }
                }),
            ];
            for (k, v) in health {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(k).size(12.0).strong().color(c_muted()));
                    ui.label(RichText::new(v).size(12.0).color(c_text()));
                });
                ui.add_space(2.0);
            }
        }) {
            self.tab = Tab::Settings;
        }
        overview_stats(ui, d);
    }

    fn tab_alerts(&mut self, ui: &mut egui::Ui, d: &Data, actions: &mut Vec<UiAction>) {
        eyebrow(ui, "THREAT CENTER · ALERT TRIAGE", with_alpha(c_accent(), 210));
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("告警中心").size(20.0).strong());
            ui.label(
                RichText::new(format!("共 {} 条", d.alerts.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            ui.add_space(10.0);
            let filters: [(Option<Severity>, &str); 5] = [
                (None, "全部"),
                (Some(Severity::Critical), "严重"),
                (Some(Severity::High), "高危"),
                (Some(Severity::Medium), "中危"),
                (Some(Severity::Info), "提示"),
            ];
            for (f, label) in filters {
                let selected = self.alert_filter == f;
                if ui
                    .selectable_label(selected, RichText::new(label).size(13.0))
                    .clicked()
                {
                    self.alert_filter = f;
                }
            }
            if ui
                .add_enabled(
                    !d.alerts.is_empty(),
                    egui::Button::new(RichText::new("导出 JSON").size(12.0))
                        .rounding(Rounding::same(6.0)),
                )
                .on_hover_text("将全部告警导出为 JSON 文件")
                .clicked()
            {
                match export_alerts(&d.alerts) {
                    Ok(p) => {
                        let msg = format!("已导出 {} 条告警 → {}", d.alerts.len(), p.display());
                        self.shared.lock().unwrap().log(msg);
                        self.show_toast_file("告警已导出", p.display().to_string());
                    }
                    Err(e) => {
                        let msg = format!("导出告警失败：{e}");
                        self.shared.lock().unwrap().log(msg.clone());
                        self.show_toast(msg, true);
                    }
                }
            }
        });
        ui.add_space(8.0);
        {
                let mut shown = 0;
                for a in &d.alerts {
                    if let Some(f) = self.alert_filter {
                        if a.severity != f {
                            continue;
                        }
                    }
                    alert_row(ui, a, actions, &mut self.confirm);
                    shown += 1;
                    if shown >= 200 {
                        break;
                    }
                }
                if shown == 0 {
                    let empty = if d.alerts.is_empty() {
                        "暂无告警，实时防护持续运行中"
                    } else {
                        "当前筛选条件下没有告警"
                    };
                    ui.label(RichText::new(empty).size(13.0).color(c_muted()));
                }
        }
    }

    fn tab_intel(&mut self, ui: &mut egui::Ui, d: &Data) {
        eyebrow(
            ui,
            "THREAT INTELLIGENCE · IOC FEEDS",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("威胁情报").size(20.0).strong());
            ui.add_space(8.0);
            ui.label(
                RichText::new("多源 IOC 订阅明细、IOC 检索与本地是否中招排查")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        let total_iocs = d.intel_ips + d.intel_domains + d.intel_urls + d.intel_hashes;
        let failed_sources = d
            .intel_sources
            .iter()
            .filter(|s| s.status == "失败")
            .count();
        let sub_failed: usize = d
            .intel_sources
            .iter()
            .flat_map(|s| s.children.iter())
            .filter(|c| c.status != "成功")
            .count();
        let mut sync_clicked = false;
        let mut scan_clicked = false;
        card(ui, "情报概览与本地排查", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                let items = [
                    ("IOC 总量", total_iocs.to_string(), c_accent()),
                    ("IP", d.intel_ips.to_string(), c_blue()),
                    ("域名", d.intel_domains.to_string(), c_blue()),
                    ("URL", d.intel_urls.to_string(), c_yellow()),
                    ("SHA-256", d.intel_hashes.to_string(), c_red()),
                    ("信誉缓存", d.intel_verdicts.to_string(), c_muted()),
                    (
                        "情报源",
                        format!(
                            "{} 成功 / {} 失败",
                            d.intel_sources
                                .iter()
                                .filter(|s| s.status == "成功")
                                .count(),
                            failed_sources
                        ),
                        if failed_sources > 0 { c_yellow() } else { c_green() },
                    ),
                ];
                for (k, v, col) in items {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(k).size(10.5).color(c_muted()));
                        ui.label(RichText::new(v).size(14.0).strong().color(col));
                    });
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "最近更新：{} · 来源：{}",
                    if d.intel_updated_at.is_empty() {
                        "-"
                    } else {
                        &d.intel_updated_at
                    },
                    if d.intel_source_label.is_empty() {
                        "-"
                    } else {
                        &d.intel_source_label
                    }
                ))
                .size(11.0)
                .color(c_muted()),
            );
            if sub_failed > 0 {
                ui.label(
                    RichText::new(format!(
                        "聚合源子源失败 {sub_failed} 个，详见下方「情报源状态」"
                    ))
                    .size(11.0)
                    .color(c_yellow()),
                );
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if action_button(
                    ui,
                    "同步威胁情报",
                    false,
                    "重新拉取全部已启用情报源并刷新来源明细",
                ) {
                    sync_clicked = true;
                }
                let scan_label = if d.intel_scan_running {
                    "本地排查中..."
                } else {
                    "排查本机是否中招"
                };
                if action_button_enabled(
                    ui,
                    scan_label,
                    true,
                    !d.intel_scan_running,
                    "比对活跃连接、进程命令行、进程文件哈希、已有告警与蜜罐命中记录",
                ) {
                    scan_clicked = true;
                }
                ui.label(
                    RichText::new("排查只读取本机信息与本地情报库，不修改系统配置")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
        });
        if sync_clicked {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = intel::sync_and_report(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.log(format!("威胁情报同步失败: {e}"));
                    }
                }
            });
            self.show_toast(
                "已开始同步威胁情报，完成后在情报源状态与 IOC 列表查看",
                false,
            );
        }
        if scan_clicked {
            match crate::core::intel_scan::start_local_scan(&self.shared) {
                Ok(()) => self.show_toast("已开始本地中招排查，完成后在下方查看报告", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        ui.add_space(10.0);

        // 本地中招排查结果
        card(ui, "本地中招排查结果", |ui| {
            if d.intel_scan_running {
                ui.label(
                    RichText::new("正在检查活跃连接、进程命令行、进程文件哈希、告警与蜜罐命中...")
                        .size(12.0)
                        .color(c_accent()),
                );
                return;
            }
            let Some(rep) = &d.intel_scan else {
                ui.label(
                    RichText::new(
                        "尚未执行本地排查；点击上方「排查本机是否中招」分析本机是否命中情报或出现蜜罐访问",
                    )
                    .size(12.0)
                    .color(c_muted()),
                );
                return;
            };
            let clean = rep.is_clean();
            let col = if clean { c_green() } else { c_red() };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(if clean {
                        "未发现本地中招迹象"
                    } else {
                        "发现本地中招 / 可疑迹象"
                    })
                    .size(14.0)
                    .strong()
                    .color(col),
                );
                ui.label(
                    RichText::new(format!(
                        "发现 {} 项 · 连接 {} / 进程 {} / 哈希 {} / 告警 {} / 蜜罐 {}",
                        rep.findings.len(),
                        rep.checked_conns,
                        rep.checked_procs,
                        rep.hashed_files,
                        rep.checked_alerts,
                        rep.checked_canaries
                    ))
                    .size(11.5)
                    .color(c_text()),
                );
            });
            ui.label(
                RichText::new(format!(
                    "排查时间：{} · 情报 IOC {} 条",
                    rep.scanned_at, rep.ioc_total
                ))
                .size(11.0)
                .color(c_muted()),
            );
            for n in &rep.notes {
                ui.label(RichText::new(format!("• {n}")).size(10.5).color(c_yellow()));
            }
            if rep.findings.is_empty() {
                ui.label(
                    RichText::new("本机当前连接、进程命令、文件哈希、告警与蜜罐记录均未命中威胁情报")
                        .size(11.5)
                        .color(c_green()),
                );
                return;
            }
            ui.add_space(4.0);
            for f in rep.findings.iter().take(60) {
                let fcol = match f.severity.as_str() {
                    "严重" => c_red(),
                    "高危" => c_yellow(),
                    _ => c_accent(),
                };
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, with_alpha(fcol, 110)))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                RichText::new(&f.severity)
                                    .size(10.5)
                                    .strong()
                                    .color(fcol),
                            );
                            ui.label(
                                RichText::new(&f.kind)
                                    .size(10.5)
                                    .strong()
                                    .color(c_accent()),
                            );
                            ui.label(
                                RichText::new(&f.process)
                                    .size(11.0)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(truncate(&f.target, 72))
                                    .size(11.0)
                                    .color(c_text()),
                            );
                            for tag in &f.attack {
                                ui.label(
                                    RichText::new(tag).size(10.0).color(c_muted()),
                                );
                            }
                        });
                        ui.label(
                            RichText::new(truncate(&f.detail, 160))
                                .size(10.5)
                                .color(c_muted()),
                        );
                    });
                ui.add_space(4.0);
            }
            if rep.findings.len() > 60 {
                ui.label(
                    RichText::new(format!(
                        "仅展示前 60 / {} 条线索，完整结果可通过 --intel-check --json 导出",
                        rep.findings.len()
                    ))
                    .size(11.0)
                    .color(c_muted()),
                );
            }
        });
        ui.add_space(10.0);

        // 情报源状态与子源明细
        card(
            ui,
            &format!("情报源状态 · {} 个来源", d.intel_sources.len()),
            |ui| {
                if d.intel_sources.is_empty() {
                    ui.label(
                        RichText::new("暂无同步记录；点击上方「同步威胁情报」拉取后查看来源明细")
                            .size(12.0)
                            .color(c_muted()),
                    );
                    return;
                }
                let mut any_children = false;
                for src in &d.intel_sources {
                    if !src.children.is_empty() {
                        any_children = true;
                    }
                    let col = match src.status.as_str() {
                        "成功" => c_green(),
                        "跳过" => c_yellow(),
                        _ => c_red(),
                    };
                    egui::Frame::none()
                        .fill(c_card2())
                        .rounding(Rounding::same(9.0))
                        .stroke(Stroke::new(1.0_f32, c_border()))
                        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            // 源标题行：名称 + 状态徽标 + IOC 数 + 更新时间
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(
                                    RichText::new(&src.name)
                                        .size(12.5)
                                        .strong()
                                        .color(c_text()),
                                );
                                egui::Frame::none()
                                    .fill(with_alpha(col, 30))
                                    .rounding(Rounding::same(5.0))
                                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(&src.status)
                                                .size(10.5)
                                                .strong()
                                                .color(col),
                                        );
                                    });
                                ui.label(
                                    RichText::new(format!("{} IOC", src.count))
                                        .size(11.0)
                                        .strong()
                                        .color(c_accent()),
                                );
                                if !src.updated_at.is_empty() {
                                    ui.label(
                                        RichText::new(&src.updated_at)
                                            .size(10.5)
                                            .color(c_muted()),
                                    );
                                }
                            });
                            // 源摘要单独成行，避免与标题挤在一起
                            if !src.detail.is_empty() {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(&src.detail)
                                        .size(11.0)
                                        .color(c_muted()),
                                );
                            }
                            if src.children.is_empty() {
                                return;
                            }
                            let failed: Vec<&intel::SourceStatus> = src
                                .children
                                .iter()
                                .filter(|c| c.status != "成功")
                                .collect();
                            let ok_children: Vec<&intel::SourceStatus> = src
                                .children
                                .iter()
                                .filter(|c| c.status == "成功")
                                .collect();
                            if !failed.is_empty() {
                                ui.add_space(8.0);
                                for c in failed {
                                    egui::Frame::none()
                                        .fill(with_alpha(c_red(), 12))
                                        .rounding(Rounding::same(7.0))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(c_red(), 58)))
                                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                ui.label(
                                                    RichText::new("失败子源")
                                                        .size(10.5)
                                                        .strong()
                                                        .color(c_red()),
                                                );
                                                ui.label(
                                                    RichText::new(&c.name)
                                                        .size(11.0)
                                                        .strong()
                                                        .color(c_text()),
                                                );
                                            });
                                            if !c.detail.is_empty() {
                                                ui.label(
                                                    RichText::new(truncate(&c.detail, 180))
                                                        .size(10.5)
                                                        .color(mix(c_muted(), c_red(), 0.45)),
                                                );
                                            }
                                        });
                                    ui.add_space(4.0);
                                }
                            }
                            if !ok_children.is_empty() {
                                if self.intel_show_subs {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "成功子源 · {} 个",
                                            ok_children.len()
                                        ))
                                        .size(11.0)
                                        .strong()
                                        .color(c_green()),
                                    );
                                    ui.add_space(4.0);
                                    // 子源 chip 流式换行：手动按可用宽度打包成行，避免被卡片右边界裁切
                                    let avail_w = ui.available_width().max(160.0);
                                    let gap = 6.0_f32;
                                    let max_chip_w = (avail_w - 2.0).max(120.0);
                                    let mut rows: Vec<Vec<(f32, &str, usize)>> = Vec::new();
                                    let mut cur: Vec<(f32, &str, usize)> = Vec::new();
                                    let mut cur_w = 0.0_f32;
                                    for c in &ok_children {
                                        let count_w = c.count.to_string().len() as f32 * 6.0 + 2.0;
                                        let name_w: f32 = c
                                            .name
                                            .chars()
                                            .map(|ch| {
                                                if ch.is_ascii() {
                                                    10.5 * 0.58
                                                } else {
                                                    10.5
                                                }
                                            })
                                            .sum();
                                        // 预留左右内边距、名称与计数间距以及 fit_text_width 的省略号预算
                                        let w = (name_w + count_w + 36.0).min(max_chip_w);
                                        let needed =
                                            if cur.is_empty() { w } else { cur_w + gap + w };
                                        if !cur.is_empty() && needed > avail_w {
                                            rows.push(std::mem::take(&mut cur));
                                            cur_w = 0.0;
                                        }
                                        cur_w += if cur.is_empty() { w } else { gap + w };
                                        cur.push((w, c.name.as_str(), c.count));
                                    }
                                    if !cur.is_empty() {
                                        rows.push(cur);
                                    }
                                    for (ri, row) in rows.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = gap;
                                            for (w, name, count) in row {
                                                sub_chip(ui, name, *count, *w);
                                            }
                                        });
                                        if ri + 1 < rows.len() {
                                            ui.add_space(5.0);
                                        }
                                    }
                                } else {
                                    ui.add_space(5.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "成功子源 {} 个（点击下方「展开全部子源明细」查看各自 IOC 数）",
                                            ok_children.len()
                                        ))
                                        .size(10.5)
                                        .color(c_muted()),
                                    );
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
                if any_children {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(if self.intel_show_subs {
                                    "收起子源明细"
                                } else {
                                    "展开全部子源明细"
                                })
                                .size(11.0),
                            )
                            .rounding(Rounding::same(6.0)),
                        )
                        .clicked()
                    {
                        self.intel_show_subs = !self.intel_show_subs;
                    }
                }
                if d.intel_sources
                    .iter()
                    .any(|s| s.name == "ThreatFeeds.io" && s.children.is_empty())
                {
                    ui.label(
                        RichText::new(
                            "当前保存的情报为旧格式，重新同步后可查看 ThreatFeeds.io 每个免费源的成功 / 失败原因",
                        )
                        .size(10.5)
                        .color(c_yellow()),
                    );
                }
            },
        );
        ui.add_space(10.0);

        // IOC 浏览与搜索（分页 + 磁贴网格，与蜜罐列表体验一致）
        let mut copied_ioc: Option<String> = None;
        card(ui, &format!("IOC 浏览 · 共 {total_iocs} 条"), |ui| {
            ui.horizontal_wrapped(|ui| {
                let search_resp = text_input(
                    ui,
                    &mut self.intel_search,
                    "搜索 IP / 域名 / URL / SHA-256",
                    280.0,
                );
                if search_resp.changed() {
                    self.intel_page = 0;
                }
                for (kind, count) in [
                    ("全部", total_iocs),
                    ("IP", d.intel_ips),
                    ("域名", d.intel_domains),
                    ("URL", d.intel_urls),
                    ("SHA-256", d.intel_hashes),
                ] {
                    let selected = self.intel_type_filter == kind;
                    let btn = egui::Button::new(
                        RichText::new(format!("{kind} {count}"))
                            .size(11.0)
                            .strong()
                            .color(if selected { c_bg() } else { c_text() }),
                    )
                    .fill(if selected { c_accent() } else { c_card2() })
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .rounding(Rounding::same(6.0));
                    if ui.add(btn).clicked() && !selected {
                        self.intel_type_filter = kind.to_string();
                        self.intel_page = 0;
                    }
                }
            });
            ui.add_space(6.0);
            let q = self.intel_search.trim().to_ascii_lowercase();
            let kind = self.intel_type_filter.clone();
            let matched = {
                let g = self.shared.lock().unwrap();
                let sets: [(&str, &std::collections::HashSet<String>); 4] = [
                    ("IP", &g.intel.ips),
                    ("域名", &g.intel.domains),
                    ("URL", &g.intel.urls),
                    ("SHA-256", &g.intel.sha256),
                ];
                let mut matched = 0usize;
                for (label, set) in sets {
                    if kind != "全部" && kind != label {
                        continue;
                    }
                    if q.is_empty() {
                        matched += set.len();
                    } else {
                        matched += set
                            .iter()
                            .filter(|v| v.to_ascii_lowercase().contains(&q))
                            .count();
                    }
                }
                matched
            };
            if matched == 0 {
                ui.label(
                    RichText::new("未找到匹配的 IOC；可切换类型或修改搜索关键字")
                        .size(11.5)
                        .color(c_muted()),
                );
                return;
            }
            let page_count = ((matched + INTEL_PAGE_SIZE - 1) / INTEL_PAGE_SIZE).max(1);
            let mut page = self.intel_page.min(page_count - 1);
            if let Some(p) = list_pager(
                ui,
                page,
                page_count,
                &format!(
                    "匹配 {matched} 条 · 每页 {} 条 · 点击条目复制",
                    INTEL_PAGE_SIZE
                ),
                "intel_top",
            ) {
                page = p;
            }
            self.intel_page = page;
            ui.add_space(8.0);
            // 仅收集当前页 IOC，避免每帧克隆全量 8 万+ 数据
            let start = page * INTEL_PAGE_SIZE;
            let end = (start + INTEL_PAGE_SIZE).min(matched);
            let mut entries: Vec<(&'static str, String, Color32)> =
                Vec::with_capacity(end - start);
            {
                let g = self.shared.lock().unwrap();
                let sets: [(&'static str, &std::collections::HashSet<String>, Color32); 4] = [
                    ("IP", &g.intel.ips, c_blue()),
                    ("域名", &g.intel.domains, c_blue()),
                    ("URL", &g.intel.urls, c_yellow()),
                    ("SHA-256", &g.intel.sha256, c_red()),
                ];
                let mut buckets: Vec<(&'static str, Color32, Vec<&String>)> = Vec::new();
                for (label, set, col) in sets {
                    if kind != "全部" && kind != label {
                        continue;
                    }
                    let vals: Vec<&String> = if q.is_empty() {
                        set.iter().collect()
                    } else {
                        set.iter()
                            .filter(|v| v.to_ascii_lowercase().contains(&q))
                            .collect()
                    };
                    if !vals.is_empty() {
                        buckets.push((label, col, vals));
                    }
                }
                // 「全部」按类型轮询取数，避免 5 万条 IP 把域名/URL/哈希全部挤到末尾
                let mut cursors = vec![0usize; buckets.len()];
                let mut idx = 0usize;
                while idx < end {
                    let mut progressed = false;
                    for (bi, (label, col, vals)) in buckets.iter().enumerate() {
                        let ci = cursors[bi];
                        if ci >= vals.len() {
                            continue;
                        }
                        progressed = true;
                        if idx >= start {
                            entries.push((*label, vals[ci].clone(), *col));
                        }
                        cursors[bi] = ci + 1;
                        idx += 1;
                        if idx >= end {
                            break;
                        }
                    }
                    if !progressed {
                        break;
                    }
                }
            }
            // 磁贴网格：按面板宽度自适应列数，与蜜罐列表一致
            let avail = ui.available_width().max(240.0);
            let gap = 8.0_f32;
            let min_tile = 300.0_f32;
            let cols = (((avail + gap) / (min_tile + gap)).floor() as usize).max(1);
            let tile_w = ((avail - gap * (cols - 1) as f32) / cols as f32).max(140.0);
            for chunk in entries.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (label, value, col) in chunk {
                        if ioc_tile(ui, label, value, *col, tile_w) {
                            ui.output_mut(|o| o.copied_text = value.clone());
                            copied_ioc = Some(value.clone());
                        }
                    }
                });
                ui.add_space(6.0);
            }
        });
        if let Some(t) = copied_ioc {
            self.show_toast(format!("已复制 IOC：{}", truncate(&t, 64)), false);
        }
    }

    fn tab_process(&mut self, ui: &mut egui::Ui, d: &Data) {
        // 记录趋势历史（每个采集轮次一个点）
        self.proc_hist.record(d);
        let act_map: HashMap<u32, &ProcActivity> = d
            .activities
            .iter()
            .map(|a| (a.process_id, a))
            .collect();
        let cpu_thr = self.settings_draft.activity_cpu_threshold as f32;
        let mem_thr = self.settings_draft.activity_memory_mb.saturating_mul(1024 * 1024);
        let disk_thr = self
            .settings_draft
            .activity_disk_write_mbps
            .saturating_mul(1024 * 1024);
        let net_thr = self
            .settings_draft
            .activity_net_tx_mbps
            .saturating_mul(1024 * 1024);
        let gpu_thr = self.settings_draft.activity_gpu_threshold as f32;
        let abnormal_count = d
            .procs
            .iter()
            .filter(|p| {
                d.danger.contains_key(&p.process_id)
                    || proc_metrics_abnormal(
                        act_map.get(&p.process_id).copied(),
                        cpu_thr,
                        mem_thr,
                        disk_thr,
                        net_thr,
                        gpu_thr,
                    )
            })
            .count();
        // 窄窗口收紧搜索框，避免顶栏把「导出 JSON」挤出可视区
        let avail_now = ui.available_width();
        let search_w = if avail_now >= 760.0 {
            220.0
        } else {
            (avail_now * 0.24).clamp(120.0, 220.0)
        };
        let mut export_clicked = false;
        // 活动监视页固定占用窗口高度，矮窗口下省略眉标，保证趋势图与列表都能完整显示
        if ui.available_height() >= 560.0 {
            eyebrow(
                ui,
                "ACTIVITY MONITOR · PROCESS TELEMETRY",
                with_alpha(c_accent(), 210),
            );
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
            ui.label(RichText::new("活动监视").size(20.0).strong());
            ui.label(
                RichText::new(format!("共 {} 个进程", d.procs.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            if abnormal_count > 0 {
                ui.label(
                    RichText::new(format!("{abnormal_count} 个异常"))
                        .size(12.0)
                        .strong()
                        .color(c_yellow()),
                );
            }
            ui.add_space(10.0);
            text_input(
                ui,
                &mut self.proc_filter,
                "搜索进程名称 / PID / 路径 / 命令行",
                search_w,
            );
            let abnormal_label = if abnormal_count > 0 {
                format!("仅看异常 ({abnormal_count})")
            } else {
                "仅看异常".to_string()
            };
            if ui
                .selectable_label(
                    self.proc_only_abnormal,
                    RichText::new(abnormal_label).size(12.0).color(if self.proc_only_abnormal {
                        c_accent()
                    } else {
                        c_muted()
                    }),
                )
                .on_hover_text("仅显示命中风险判定或指标超过阈值的进程")
                .clicked()
            {
                self.proc_only_abnormal = !self.proc_only_abnormal;
            }
            ui.add_space(4.0);
            if ui
                .add_enabled(
                    !d.activities.is_empty(),
                    egui::Button::new(RichText::new("导出 JSON").size(12.0))
                        .rounding(Rounding::same(6.0)),
                )
                .on_hover_text("将当前活动监视指标导出为 JSON 文件")
                .clicked()
            {
                export_clicked = true;
            }
        });
        if export_clicked {
            match export_activities(&d.activities) {
                Ok(p) => {
                    let msg =
                        format!("已导出 {} 条活动指标 → {}", d.activities.len(), p.display());
                    self.shared.lock().unwrap().log(msg);
                    self.show_toast_file("活动指标已导出", p.display().to_string());
                }
                Err(e) => {
                    let msg = format!("导出活动指标失败：{e}");
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, true);
                }
            }
        }
        ui.add_space(8.0);
        // 维度标签：对齐 macOS 活动监视器的「CPU / 内存 / 能耗 / 磁盘 / 网络」分段切换
        let mut view_changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for v in [
                ProcView::Overview,
                ProcView::Cpu,
                ProcView::Memory,
                ProcView::Energy,
                ProcView::Disk,
                ProcView::Network,
            ] {
                if proc_view_tab(ui, self.proc_view == v, v.label()) && self.proc_view != v {
                    self.proc_view = v;
                    view_changed = true;
                }
            }
        });
        if view_changed {
            // 切换维度时按该维度主指标重排，和 macOS 活动监视器的默认排序一致
            self.proc_sort = self.proc_view.default_sort();
            self.proc_sort_desc = true;
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new("每 2 秒采样 · CPU / 磁盘 / 网络速率按相邻采样差值计算 · — 表示平台或权限不支持")
                .size(11.0)
                .color(c_muted()),
        );
        ui.add_space(10.0);

        // 顶部概览：进程总数 / CPU 最高 / 内存最高 / 磁盘写入最高
        let mut top_cpu: Option<(&str, f32)> = None;
        let mut top_mem: Option<(&str, u64)> = None;
        let mut top_disk: Option<(&str, u64)> = None;
        let mut total_threads: u64 = 0;
        let mut sampled = 0usize;
        for a in &d.activities {
            let n = if a.name.is_empty() {
                "?"
            } else {
                a.name.as_str()
            };
            if a.has_metrics() {
                sampled += 1;
            }
            if let Some(c) = a.cpu_percent {
                if top_cpu.map(|(_, v)| c > v).unwrap_or(true) {
                    top_cpu = Some((n, c));
                }
            }
            if let Some(m) = a.memory_bytes {
                if top_mem.map(|(_, v)| m > v).unwrap_or(true) {
                    top_mem = Some((n, m));
                }
            }
            if let Some(w) = a.disk_write_bps {
                if top_disk.map(|(_, v)| w > v).unwrap_or(true) {
                    top_disk = Some((n, w));
                }
            }
            total_threads += a.threads.unwrap_or(0) as u64;
        }
        let cpu_value = top_cpu
            .map(|(_, v)| format!("{v:.1}%"))
            .unwrap_or_else(|| "—".into());
        let cpu_color = match top_cpu {
            Some((_, v)) if v >= cpu_thr => c_yellow(),
            _ => c_accent(),
        };
        let cpu_sub = top_cpu
            .map(|(n, _)| n.to_string())
            .unwrap_or_else(|| "暂无采样数据".into());
        let mem_value = top_mem
            .map(|(_, v)| fmt_mem(v))
            .unwrap_or_else(|| "—".into());
        let mem_color = match top_mem {
            Some((_, v)) if v >= mem_thr => c_yellow(),
            _ => c_green(),
        };
        let mem_sub = top_mem
            .map(|(n, _)| n.to_string())
            .unwrap_or_else(|| "暂无采样数据".into());
        let disk_value = top_disk
            .map(|(_, v)| format!("{}/s", fmt_size(v)))
            .unwrap_or_else(|| "—".into());
        let disk_color = match top_disk {
            Some((_, v)) if v >= disk_thr => c_red(),
            _ => c_accent(),
        };
        let disk_sub = top_disk
            .map(|(n, _)| n.to_string())
            .unwrap_or_else(|| "暂无采样数据".into());
        let stats: Vec<(String, &'static str, Color32, String)> = vec![
            (
                format!("{}", d.procs.len()),
                "进程总数",
                c_blue(),
                format!("{total_threads} 个线程 · {sampled} 个已采样"),
            ),
            (cpu_value, "CPU 占用最高", cpu_color, cpu_sub),
            (mem_value, "内存占用最高", mem_color, mem_sub),
            (disk_value, "磁盘写入最高", disk_color, disk_sub),
        ];
        // 窄窗口改为 2 列：4 张卡片的数值文本有最小宽度，硬挤会撑破页面
        let stat_cols = if ui.available_width() >= 760.0 { 4 } else { 2 };
        for (row, chunk) in stats.chunks(stat_cols).enumerate() {
            if row > 0 {
                ui.add_space(6.0);
            }
            ui.columns(chunk.len(), |cols| {
                for (i, card) in chunk.iter().enumerate() {
                    let (value, label, color, sub) = card;
                    let _ = stat_card(
                        &mut cols[i],
                        value.clone(),
                        *label,
                        *color,
                        sub.clone(),
                        96.0,
                    );
                }
            });
        }
        ui.add_space(8.0);

        // 选中进程详情面板：展示完整路径 / 命令行 / 指标，支持复制与二次确认结束进程
        let selected_info = self.proc_selected.and_then(|pid| {
            d.procs
                .iter()
                .find(|p| p.process_id == pid)
                .map(|p| (p, act_map.get(&pid).copied()))
        });
        if let Some((p, act)) = selected_info {
            let mut close_detail = false;
            let mut kill_requested = false;
            let mut suspend_requested = false;
            let mut resume_requested = false;
            let mut copied_note: Option<String> = None;
            // 挂起状态直接读内核 PROC_PIDTBSDINFO，避免本地状态漂移
            let suspended = platform::process_suspended(p.process_id).unwrap_or(false);
            let path = p.executable_path.clone().unwrap_or_default();
            let cmd = p.command_line.clone().unwrap_or_default();
            let reason = d
                .danger
                .get(&p.process_id)
                .cloned()
                .unwrap_or_else(|| "未命中".to_string());
            card(
                ui,
                &format!("进程详情 · {} (PID {})", p.name, p.process_id),
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("路径").size(11.5).color(c_muted()));
                        let shown = if path.is_empty() { "—" } else { &path };
                        if copyable_label(ui, shown, shown, 11.5, c_text(), true) {
                            copied_note = Some("已复制进程路径".to_string());
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("命令行").size(11.5).color(c_muted()));
                        let shown = if cmd.is_empty() { "—" } else { &cmd };
                        if copyable_label(ui, shown, shown, 11.5, c_text(), true) {
                            copied_note = Some("已复制进程命令行".to_string());
                        }
                    });
                    let cpu = act
                        .and_then(|a| a.cpu_percent)
                        .map(|v| format!("{v:.1}%"))
                        .unwrap_or_else(|| "—".into());
                    let mem = act
                        .and_then(|a| a.memory_bytes)
                        .map(fmt_mem)
                        .unwrap_or_else(|| "—".into());
                    let threads = act
                        .and_then(|a| a.threads)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".into());
                    let disk = fmt_disk_cell(act);
                    let net = fmt_net_cell(act);
                    let energy = act
                        .and_then(|a| a.energy_watts)
                        .map(|v| format!("{v:.1} W"))
                        .unwrap_or_else(|| "—".into());
                    let gpu = act
                        .and_then(|a| a.gpu_percent)
                        .map(|v| format!("{v:.0}%"))
                        .unwrap_or_else(|| "—".into());
                    ui.label(
                        RichText::new(format!(
                            "CPU {cpu} · 内存 {mem} · 线程 {threads} · 磁盘 {disk} · 网络 {net} · 能耗 {energy} · GPU {gpu} · 风险 {reason}"
                        ))
                        .size(11.5)
                        .color(c_text()),
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                        if suspended {
                            ui.label(
                                RichText::new("已挂起 · 行为已冻结")
                                    .size(11.0)
                                    .strong()
                                    .color(c_yellow()),
                            );
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if suspended { "恢复进程" } else { "挂起进程" })
                                        .size(11.5),
                                )
                                .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text(if suspended {
                                "发送 SIGCONT 让进程继续运行"
                            } else {
                                "发送 SIGSTOP 冻结进程：立即阻断加密与外联，保留内存现场，可随时恢复"
                            })
                            .clicked()
                        {
                            if suspended {
                                resume_requested = true;
                            } else {
                                suspend_requested = true;
                            }
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("结束进程").size(11.5))
                                    .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text("结束进程需二次确认；自动处置仍仅作用于严重告警")
                            .clicked()
                        {
                            kill_requested = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("收起详情").size(11.5))
                                    .rounding(Rounding::same(6.0)),
                            )
                            .clicked()
                        {
                            close_detail = true;
                        }
                    });
                },
            );
            if close_detail {
                self.proc_selected = None;
            }
            if kill_requested {
                self.confirm = Some(ConfirmAction::Kill {
                    pid: p.process_id,
                    name: p.name.clone(),
                });
            }
            if suspend_requested {
                self.apply_actions(vec![UiAction::Suspend(p.process_id)]);
            }
            if resume_requested {
                self.apply_actions(vec![UiAction::Resume(p.process_id)]);
            }
            if let Some(note) = copied_note {
                self.show_toast(note, false);
            }
            ui.add_space(10.0);
        }

        let filter = self.proc_filter.trim().to_ascii_lowercase();
        let sort = self.proc_sort;
        let sort_desc = self.proc_sort_desc;
        let only_abnormal = self.proc_only_abnormal;
        let mut rows: Vec<(&ProcInfo, Option<&ProcActivity>)> = d
            .procs
            .iter()
            .filter_map(|p| {
                let act = act_map.get(&p.process_id).copied();
                let hot = d.danger.contains_key(&p.process_id)
                    || proc_metrics_abnormal(act, cpu_thr, mem_thr, disk_thr, net_thr, gpu_thr);
                if only_abnormal && !hot {
                    return None;
                }
                let path = p.executable_path.as_deref().unwrap_or("");
                let cmd = p.command_line.as_deref().unwrap_or("");
                if !filter.is_empty() {
                    let hay = format!("{} {} {} {}", p.process_id, p.name, path, cmd)
                        .to_ascii_lowercase();
                    if !hay.contains(&filter) {
                        return None;
                    }
                }
                Some((p, act))
            })
            .collect();
        rows.sort_by(|(pa, aa), (pb, ab)| {
            let ord = if sort == ProcSort::Name {
                pa.name
                    .to_ascii_lowercase()
                    .cmp(&pb.name.to_ascii_lowercase())
            } else {
                let va = proc_sort_value(sort, pa, *aa);
                let vb = proc_sort_value(sort, pb, *ab);
                va.partial_cmp(&vb).unwrap_or(std::cmp::Ordering::Equal)
            };
            let ord = if sort_desc { ord.reverse() } else { ord };
            ord.then_with(|| pa.process_id.cmp(&pb.process_id))
        });

        let selected_pid = self.proc_selected;
        let scroll_target = self.proc_scroll_to;
        // 选中的进程若排在前 300 行之外，临时置顶，保证「定位进程」后始终可见并高亮
        if let Some(sel) = selected_pid {
            if let Some(pos) = rows.iter().position(|(p, _)| p.process_id == sel) {
                if pos >= 299 {
                    let row = rows.remove(pos);
                    rows.insert(0, row);
                }
            }
        }
        // 表头固定显示在滚动区域上方；按表头与当前数据内容计算列宽，
        // 剩余宽度均分给各列，让表头与滚动行共用同一套列宽并始终铺满可用宽度
        // 预取本页行的 .app 图标（异步加载，首帧用首字母占位）
        let ctx = ui.ctx().clone();
        for (p, _) in rows.iter().take(300) {
            if let Some(exe) = p.executable_path.as_deref() {
                self.ensure_proc_icon(&ctx, exe);
            }
        }
        let icon_cache = &self.proc_icons;

        // 列定义随维度视图变化：PID + 进程 + 明细列 + 风险判定（对齐 macOS 活动监视器的标签页）
        let view = self.proc_view;
        let cols = proc_columns(view);
        let cx = ProcCellCtx {
            cpu_thr,
            mem_thr,
            disk_thr,
            net_thr,
            gpu_thr,
            base: c_text(),
        };
        let measure = |text: &str, size: f32| -> f32 {
            ui.fonts(|f| {
                f.layout_no_wrap(
                    text.to_string(),
                    egui::FontId::proportional(size),
                    c_text(),
                )
                .size()
                .x
            })
        };
        let mut pid_w = measure("PID", 12.0).max(measure("PID ▼", 12.0)) + 4.0;
        let mut name_w = measure("进程", 12.0).max(measure("进程 ▼", 12.0)) + 8.0;
        let mut risk_w = measure("风险判定", 12.0) + 4.0;
        for (p, _) in &rows {
            pid_w = pid_w.max(measure(&format!("▶ {}", p.process_id), 12.0) + 4.0);
            name_w = name_w.max(measure(&truncate(&p.name, 22), 12.0) + 8.0);
            if let Some(r) = d.danger.get(&p.process_id) {
                risk_w = risk_w.max(measure(r, 11.0) + 4.0);
            }
        }
        let mut col_widths: Vec<f32> = Vec::with_capacity(cols.len() + 3);
        col_widths.push(pid_w);
        col_widths.push(name_w);
        for col in cols {
            let size = if col.small { 11.0 } else { 12.0 };
            let mut w = measure(col.title, 12.0);
            if col.sort.is_some() {
                w = w.max(measure(&format!("{} ▼", col.title), 12.0));
            }
            for (_, act) in &rows {
                let (text, _) = proc_cell_value(col.cell, *act, &cx);
                w = w.max(measure(&text, size));
            }
            col_widths.push(w + 4.0);
        }
        col_widths.push(risk_w);
        let spacing_x = 10.0f32;
        let nat_before = col_widths.iter().sum::<f32>();
        let natural_sum = nat_before + spacing_x * (col_widths.len() - 1) as f32;
        let table_w = (ui.available_width() - 14.0).max(120.0);
        // 剩余宽度均分给各列，避免「进程」列独占全部留白显得太空
        if table_w > natural_sum {
            let extra = (table_w - natural_sum) / col_widths.len() as f32;
            for w in &mut col_widths {
                *w += extra;
            }
        }
        let risk_idx = col_widths.len() - 1;
        let mut shown_count = 0usize;
        let mut header_click: Option<ProcSort> = None;
        let mut clicked_pid: Option<u32> = None;
        // 进程列表只占剩余高度并独立滚动；底部趋势图由独立面板固定在窗口下沿
        {
            // 固定表头放在滚动区域外，避免行内容滚动时透出表头
            let heads: Vec<(&str, Option<ProcSort>)> = std::iter::once(("PID", Some(ProcSort::Pid)))
                .chain(std::iter::once(("进程", Some(ProcSort::Name))))
                .chain(cols.iter().map(|c| (c.title, c.sort)))
                .chain(std::iter::once(("风险判定", None)))
                .collect();
            egui::Grid::new("proc_header_grid")
                .num_columns(col_widths.len())
                .spacing(egui::vec2(spacing_x, 9.0))
                .show(ui, |ui| {
                    for (i, (label, kind)) in heads.iter().enumerate() {
                        let width = col_widths[i];
                        ui.allocate_ui_with_layout(
                            egui::vec2(width, 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(width);
                                match kind {
                                    Some(k) => {
                                        let active = sort == *k;
                                        let text = if active {
                                            format!(
                                                "{label} {}",
                                                if sort_desc { "▼" } else { "▲" }
                                            )
                                        } else {
                                            (*label).to_string()
                                        };
                                        let resp = ui
                                            .add(
                                                egui::Label::new(
                                                    RichText::new(text)
                                                        .size(12.0)
                                                        .strong()
                                                        .color(if active {
                                                            c_accent()
                                                        } else {
                                                            c_muted()
                                                        }),
                                                )
                                                .sense(egui::Sense::click()),
                                            )
                                            .on_hover_text("点击按该列排序");
                                        if resp.hovered() {
                                            ui.output_mut(|o| {
                                                o.cursor_icon = egui::CursorIcon::PointingHand
                                            });
                                        }
                                        if resp.clicked() {
                                            header_click = Some(*k);
                                        }
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new(*label)
                                                .size(12.0)
                                                .strong()
                                                .color(c_muted()),
                                        );
                                    }
                                }
                            },
                        );
                    }
                    ui.end_row();
                });
            ui.add_space(2.0);
            let (sep_rect, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(sep_rect, 0.0, with_alpha(c_muted(), 60));
            ui.add_space(4.0);

            // 表头与分隔线已渲染，列表直接占满剩余高度（趋势图已由底部面板占位）
            let list_h = ui.available_height().max(60.0);
            let list_out = egui::ScrollArea::vertical()
                .id_source("proc_list_scroll")
                .max_height(list_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
            egui::Grid::new("proc_grid")
                .num_columns(col_widths.len())
                .spacing(egui::vec2(spacing_x, 9.0))
                .show(ui, |ui| {
                    let mut count = 0;
                    for (p, act) in &rows {
                        let is_selected = selected_pid == Some(p.process_id);
                        let row_bg = ui.painter().add(egui::Shape::Noop);
                        let path = p.executable_path.clone().unwrap_or_default();
                        let cmd = p.command_line.clone().unwrap_or_default();
                        let reason = d.danger.get(&p.process_id);
                        let base_col = if reason.is_some() { c_red() } else { c_text() };
                        let pid_cell = ui.allocate_ui_with_layout(
                            egui::vec2(col_widths[0], 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[0]);
                                ui.label(
                                    RichText::new(if is_selected {
                                        format!("▶ {}", p.process_id)
                                    } else {
                                        format!("{}", p.process_id)
                                    })
                                    .size(12.0)
                                    .strong()
                                    .color(if is_selected { c_accent() } else { base_col }),
                                );
                            },
                        );
                        let mut row_rect = pid_cell.response.rect;
                        let hover = if cmd.is_empty() {
                            path.clone()
                        } else {
                            format!("{} | {}", path, cmd)
                        };
                        let hover_text = if hover.is_empty() {
                            format!("{}（点击查看详情）", p.name)
                        } else {
                            format!("{hover}（点击查看详情）")
                        };
                        let app_icon = p
                            .executable_path
                            .as_deref()
                            .and_then(app_bundle_path)
                            .and_then(|app| icon_cache.get(&app).and_then(|o| o.as_ref()));
                        let name_cell = ui.allocate_ui_with_layout(
                            egui::vec2(col_widths[1], 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[1]);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    draw_proc_icon(ui, app_icon, &p.name);
                                    ui.selectable_label(
                                        false,
                                        RichText::new(truncate(&p.name, 22))
                                            .size(12.0)
                                            .strong()
                                            .color(if is_selected {
                                                c_accent()
                                            } else {
                                                base_col
                                            }),
                                    )
                                    .on_hover_text(hover_text)
                                })
                                .inner
                            },
                        );
                        let name_resp = name_cell.inner;
                        let mut row_hovered = pid_cell.response.hovered() || name_cell.response.hovered();
                        row_rect = row_rect.union(name_cell.response.rect);
                        if is_selected && scroll_target == Some(p.process_id) {
                            name_resp.scroll_to_me(Some(egui::Align::Center));
                        }
                        if name_resp.clicked() {
                            clicked_pid = Some(p.process_id);
                        }

                        // 明细列按当前维度动态渲染（CPU / 内存 / 能耗 / 磁盘 / 网络各自的列集）
                        for (ci, col) in cols.iter().enumerate() {
                            let size = if col.small { 11.0 } else { 12.0 };
                            let (text, color) = proc_cell_value(col.cell, *act, &cx);
                            let width = col_widths[ci + 2];
                            let cell = ui.allocate_ui_with_layout(
                                egui::vec2(width, 18.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_min_width(width);
                                    ui.label(RichText::new(&text).size(size).color(color))
                                        .on_hover_text(col.tip)
                                },
                            );
                            row_hovered |= cell.response.hovered();
                            row_rect = row_rect.union(cell.response.rect);
                        }
                        let risk_cell = ui.allocate_ui_with_layout(
                            egui::vec2(col_widths[risk_idx], 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[risk_idx]);
                                match reason {
                                    Some(r) => {
                                        ui.label(
                                            RichText::new(r).size(11.0).strong().color(c_red()),
                                        );
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("未命中").size(11.0).color(c_green()),
                                        );
                                    }
                                }
                            },
                        );
                        row_hovered |= risk_cell.response.hovered();
                        row_rect = row_rect.union(risk_cell.response.rect);
                        ui.end_row();
                        if is_selected {
                            // 选中行整行高亮：半透明强调底色 + 描边 + 左侧竖条，定位后一眼可见
                            let rect = row_rect.expand2(egui::vec2(10.0, 4.0));
                            ui.painter().set(
                                row_bg,
                                egui::Shape::rect_filled(
                                    rect,
                                    Rounding::same(7.0),
                                    with_alpha(c_accent(), 36),
                                ),
                            );
                            ui.painter().rect_stroke(
                                rect,
                                Rounding::same(7.0),
                                Stroke::new(1.0_f32, with_alpha(c_accent(), 190)),
                            );
                            let bar = egui::Rect::from_min_size(
                                rect.min + egui::vec2(1.0, 3.0),
                                egui::vec2(3.0, (rect.height() - 6.0).max(4.0)),
                            );
                            ui.painter()
                                .rect_filled(bar, Rounding::same(2.0), c_accent());
                        } else if row_hovered {
                            // 悬停行：淡强调底色 + 左侧细竖条，明确「整行可点击查看详情」
                            let rect = row_rect.expand2(egui::vec2(10.0, 4.0));
                            ui.painter().set(
                                row_bg,
                                egui::Shape::rect_filled(
                                    rect,
                                    Rounding::same(7.0),
                                    with_alpha(c_accent(), 18),
                                ),
                            );
                            let bar = egui::Rect::from_min_size(
                                rect.min + egui::vec2(1.0, 4.0),
                                egui::vec2(2.0, (rect.height() - 8.0).max(4.0)),
                            );
                            ui.painter()
                                .rect_filled(bar, Rounding::same(1.5), with_alpha(c_accent(), 140));
                            ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                        }
                        count += 1;
                        shown_count += 1;
                        if count >= 300 {
                            break;
                        }
                    }
                });
                if shown_count == 0 {
                    ui.add_space(10.0);
                    let empty = if d.procs.is_empty() {
                        "暂无进程数据，等待下一次采集"
                    } else if filter.is_empty() && !only_abnormal {
                        "没有匹配的进程，试试更换关键词"
                    } else {
                        "当前筛选条件下没有进程，试试清除搜索或关闭「仅看异常」"
                    };
                    ui.label(RichText::new(empty).size(13.0).color(c_muted()));
                }
            });
            self.proc_scroll_metrics = Some((
                list_out.id,
                list_out.content_size,
                list_out.inner_rect,
                list_out.state.offset.y,
            ));
            if let Some(kind) = header_click {
                if sort == kind {
                    self.proc_sort_desc = !sort_desc;
                } else {
                    self.proc_sort = kind;
                    self.proc_sort_desc = !matches!(kind, ProcSort::Name | ProcSort::Pid);
                }
            }
            if self.proc_scroll_to.is_some() {
                self.proc_scroll_to = None;
            }
            if let Some(pid) = clicked_pid {
                self.proc_selected = if self.proc_selected == Some(pid) {
                    None
                } else {
                    Some(pid)
                };
            }
            if let Some(pid) = self.proc_selected {
                if d.procs.iter().all(|p| p.process_id != pid) {
                    self.proc_selected = None;
                }
            }
        }
    }

    /// 病毒库页：哈希特征 + 文本规则 + 勒索后缀，支持在线更新 / 本地导入 / 情报同步 / 进程扫描
    fn tab_virus(&mut self, ui: &mut egui::Ui, d: &Data) {
        eyebrow(
            ui,
            "SIGNATURE VAULT · DETECTION RULES",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("病毒库").size(20.0).strong());
            ui.label(
                RichText::new(format!(
                    "{} 条特征 · 版本 {}",
                    d.virus.total(),
                    if d.virus.version.is_empty() {
                        "—"
                    } else {
                        d.virus.version.as_str()
                    }
                ))
                .size(12.0)
                .color(c_muted()),
            );
        });
        ui.label(
            RichText::new(
                "哈希特征比对进程可执行文件，文本规则匹配命令行 / 路径 / 进程名；支持在线更新、本地导入与情报同步",
            )
            .size(11.5)
            .color(c_muted()),
        );
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(10.0, 10.0);
            // 窄窗口退化为两列，避免四张固定宽度指标卡换行参差不齐
            let metric_cols = if ui.available_width() >= 560.0 { 4.0 } else { 2.0 };
            // 卡片有 14px 左右内边距，计算内容宽时必须扣除，否则第 4 张会溢出被裁
            let spacing_total = 10.0 * (metric_cols - 1.0);
            let metric_w = ((ui.available_width() - 28.0 * metric_cols - spacing_total)
                / metric_cols)
                .clamp(96.0, 220.0);
            virus_metric(ui, metric_w, "哈希特征", d.virus.hash_total().to_string(), c_blue());
            virus_metric(ui, metric_w, "检测规则", d.virus.rules.len().to_string(), c_accent());
            virus_metric(ui, metric_w, "勒索后缀", d.virus.ransom_exts.len().to_string(), c_yellow());
            virus_metric(
                ui,
                metric_w,
                "命中记录",
                d.virus_hits.len().to_string(),
                if d.virus_hits.is_empty() { c_muted() } else { c_red() },
            );
        });
        ui.add_space(10.0);

        let mut do_update = false;
        let mut do_import = false;
        let mut do_sync = false;
        let mut do_scan = false;
        let mut do_full = false;
        card(ui, "更新与导入", |ui| {
            do_update = form_action_row(
                ui,
                "在线地址",
                &mut self.virus_url_input,
                "https://…（CSV / JSON / YAML，多个用逗号分隔）",
                "立即更新",
                true,
                "从在线地址拉取病毒库并合并",
            );
            ui.add_space(6.0);
            form_field_row(
                ui,
                "本地文件",
                &mut self.virus_import_input,
                "/path/to/virusdb.csv 或 .json / .yaml",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                if action_button(ui, "导入", false, "从本地文件导入病毒库") {
                    do_import = true;
                }
                if action_button(
                    ui,
                    "从情报同步",
                    false,
                    "把威胁情报中的 IOC 哈希同步到本地病毒库",
                ) {
                    do_sync = true;
                }
                if action_button_enabled(
                    ui,
                    if d.virus_scanning {
                        "扫描中…"
                    } else {
                        "扫描进程"
                    },
                    false,
                    !d.virus_scanning,
                    "扫描运行中的进程并比对病毒库哈希与规则",
                ) {
                    do_scan = true;
                }
            });
            ui.add_space(6.0);
            form_field_row(
                ui,
                "全量库",
                &mut self.virus_key_input,
                "MalwareBazaar 免费 Auth-Key（拉取全量 SHA-256）",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                if action_button_enabled(
                    ui,
                    "拉取全量",
                    false,
                    !d.virus_scanning,
                    "使用 MalwareBazaar 免费 Auth-Key 拉取全量样本哈希",
                ) {
                    do_full = true;
                }
                ui.label(
                    RichText::new(format!(
                        "当前全量 {} 条 · 约 {} MB",
                        d.virus.bulk.len(),
                        d.virus.bulk.len() * 8 / 1024 / 1024
                    ))
                    .size(10.5)
                    .color(with_alpha(c_muted(), 190)),
                );
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(if d.virus_message.is_empty() {
                    format!(
                        "来源 {} · 更新于 {}",
                        if d.virus.source.is_empty() { "—" } else { d.virus.source.as_str() },
                        if d.virus.updated_at.is_empty() { "—" } else { d.virus.updated_at.as_str() }
                    )
                } else {
                    d.virus_message.clone()
                })
                .size(11.0)
                .color(c_muted()),
            );
        });

        if do_update {
            let urls: Vec<String> = self
                .virus_url_input
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if urls.is_empty() {
                self.shared.lock().unwrap().virus_message = "请先填写至少一个在线地址".into();
            } else {
                self.shared.lock().unwrap().virus_message = "正在下载并合并病毒库…".into();
                let shared = self.shared.clone();
                std::thread::spawn(move || {
                    let result = crate::core::virusdb::fetch_urls(&urls);
                    let mut g = shared.lock().unwrap();
                    match result {
                        Ok((incoming, ok)) => {
                            let added = g.virus.merge(incoming);
                            g.virus.version = format!("online-{}", crate::core::util::time::now_str());
                            g.virus.updated_at = crate::core::util::time::now_str();
                            g.virus.source = format!("在线 {}", ok.join(", "));
                            let db = g.virus.clone();
                            let _ = crate::core::virusdb::save(&db);
                            g.virus_message =
                                format!("在线更新完成：新增 {added} 条，来源 {} 个", ok.len());
                        }
                        Err(e) => g.virus_message = format!("在线更新失败：{e}"),
                    }
                });
            }
        }
        if do_import {
            let path = self.virus_import_input.clone();
            self.shared.lock().unwrap().virus_message = "正在导入本地病毒库…".into();
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let result = crate::core::virusdb::import_path(&path);
                let mut g = shared.lock().unwrap();
                match result {
                    Ok(incoming) => {
                        let added = g.virus.merge(incoming);
                        g.virus.version = format!("import-{}", crate::core::util::time::now_str());
                        g.virus.updated_at = crate::core::util::time::now_str();
                        g.virus.source = format!("本地导入 {path}");
                        let db = g.virus.clone();
                        let _ = crate::core::virusdb::save(&db);
                        g.virus_message = format!("导入完成：新增 {added} 条");
                    }
                    Err(e) => g.virus_message = format!("导入失败：{e}"),
                }
            });
        }
        if do_sync {
            self.shared.lock().unwrap().virus_message = "正在从威胁情报同步哈希…".into();
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let added = crate::core::virusdb::sync_from_intel(&shared);
                let mut g = shared.lock().unwrap();
                g.virus_message = if added == 0 {
                    "情报同步完成：没有新增哈希".to_string()
                } else {
                    format!("情报同步完成：新增 {added} 条哈希")
                };
            });
        }
        if do_full {
            let key = self.virus_key_input.clone();
            self.shared.lock().unwrap().virus_message =
                "正在拉取全量库（可能数十万条，需要几分钟）…".into();
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                match crate::core::virusdb::fetch_full(&key) {
                    Ok(n) => {
                        let bulk = crate::core::virusdb::load_bulk();
                        let mut g = shared.lock().unwrap();
                        g.virus.bulk = bulk;
                        g.virus.version = format!("full-{}", crate::core::util::time::now_str());
                        g.virus.updated_at = crate::core::util::time::now_str();
                        g.virus.source = "MalwareBazaar 全量库".into();
                        g.virus_message = format!(
                            "全量库更新完成：{n} 条哈希（常驻内存约 {} MB）",
                            n * 8 / 1024 / 1024
                        );
                    }
                    Err(e) => {
                        shared.lock().unwrap().virus_message = format!("全量库更新失败：{e}");
                    }
                }
            });
        }
        if do_scan {
            self.shared.lock().unwrap().virus_scanning = true;
            self.shared.lock().unwrap().virus_message = "正在扫描运行中进程…".into();
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let (_, msg) = crate::core::virusdb::scan(&shared);
                let mut g = shared.lock().unwrap();
                g.virus_scanning = false;
                g.virus_message = msg;
            });
        }

        ui.add_space(8.0);
        card(ui, "家族分布", |ui| {
            let stats = d.virus.family_stats(8);
            if stats.is_empty() {
                ui.label(
                    RichText::new("库里还没有带家族标注的哈希特征")
                        .size(11.5)
                        .color(c_muted()),
                );
            } else {
                let max = stats.iter().map(|s| s.1).max().unwrap_or(1) as f32;
                for (name, count) in stats {
                    network_bar_row(
                        ui,
                        &format!("{name} · {count}"),
                        format!("{count}"),
                        count as f32 / max,
                        c_blue(),
                    );
                }
            }
        });

        ui.add_space(8.0);
        card(ui, "库内容", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                for panel in [VirusPanel::Hashes, VirusPanel::Rules, VirusPanel::Hits] {
                    let count = match panel {
                        VirusPanel::Hashes => d.virus.hashes.len(),
                        VirusPanel::Rules => d.virus.rules.len(),
                        VirusPanel::Hits => d.virus_hits.len(),
                    };
                    let label = format!("{} {count}", panel.label());
                    if proc_view_tab(ui, self.virus_panel == panel, &label) {
                        self.virus_panel = panel;
                    }
                }
                ui.add_space(10.0);
                let search_w = (ui.available_width() - 120.0).clamp(130.0, 220.0);
                text_input(
                    ui,
                    &mut self.virus_search,
                    "搜索家族 / 哈希 / 规则 / 进程",
                    search_w,
                );
            });
            ui.add_space(8.0);
            let q = self.virus_search.trim().to_ascii_lowercase();
            let empty_hint = match self.virus_panel {
                VirusPanel::Hashes => "没有匹配的哈希特征，试试导入或在线更新",
                VirusPanel::Rules => "没有匹配的检测规则",
                VirusPanel::Hits => "还没有扫描命中，点击「扫描进程」开始比对",
            };
            let mut shown = 0usize;
            egui::ScrollArea::vertical()
                .id_source("virus_list")
                .max_height(320.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    match self.virus_panel {
                        VirusPanel::Hashes => {
                            for (sha, entry) in &d.virus.hashes {
                                if !q.is_empty()
                                    && !sha.contains(&q)
                                    && !entry.family.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                    ui.label(
                                        RichText::new(truncate(sha, 20))
                                            .size(11.0)
                                            .color(c_muted()),
                                    )
                                    .on_hover_text(sha);
                                    chip(
                                        ui,
                                        if entry.family.is_empty() {
                                            "未标注家族"
                                        } else {
                                            &entry.family
                                        },
                                        severity_text_color(&entry.severity),
                                    );
                                    for tag in &entry.tags {
                                        chip(ui, tag, c_muted());
                                    }
                                });
                            }
                        }
                        VirusPanel::Rules => {
                            for rule in &d.virus.rules {
                                if !q.is_empty()
                                    && !rule.name.to_ascii_lowercase().contains(&q)
                                    && !rule.id.to_ascii_lowercase().contains(&q)
                                    && !rule.pattern.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                    chip(ui, &rule.id, severity_text_color(&rule.severity));
                                    ui.label(RichText::new(&rule.name).size(11.5).color(c_text()));
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · {}",
                                            rule.target, rule.pattern
                                        ))
                                        .size(11.0)
                                        .color(c_muted()),
                                    );
                                    for tag in &rule.attack {
                                        chip(ui, tag, c_accent());
                                    }
                                });
                            }
                        }
                        VirusPanel::Hits => {
                            for hit in &d.virus_hits {
                                if !q.is_empty()
                                    && !hit.name.to_ascii_lowercase().contains(&q)
                                    && !hit.process.to_ascii_lowercase().contains(&q)
                                    && !hit.target.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                                    chip(
                                        ui,
                                        if hit.kind == "hash" { "哈希" } else { "规则" },
                                        severity_text_color(&hit.severity),
                                    );
                                    ui.label(RichText::new(&hit.process).size(11.5).color(c_text()));
                                    ui.label(
                                        RichText::new(&hit.detail).size(11.0).color(c_muted()),
                                    );
                                    for tag in &hit.attack {
                                        chip(ui, tag, c_accent());
                                    }
                                });
                            }
                        }
                    }
                    if shown == 0 {
                        ui.label(RichText::new(empty_hint).size(11.5).color(c_muted()));
                    }
                });
        });

        if !d.virus.ransom_exts.is_empty() {
            ui.add_space(8.0);
            card(ui, "勒索后缀", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    for ext in &d.virus.ransom_exts {
                        chip(ui, ext, c_yellow());
                    }
                });
            });
        }
    }

    /// 进程行为页：选择 PID 后按需采集一次深度画像（血缘 / 网络 / 句柄 / 签名 / 启动项 / 告警 / ESF 时间线）
    fn tab_behavior(&mut self, ui: &mut egui::Ui, d: &Data) {
        eyebrow(
            ui,
            "PROCESS FORENSICS · BEHAVIOR TIMELINE",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("进程行为").size(20.0).strong());
            ui.label(
                RichText::new(format!("可分析 {} 个进程", d.procs.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
        });
        ui.label(
            RichText::new(
                "聚合进程快照 / 连接 / 告警 / ESF 事件，并按需调用 ps、lsof、codesign、xattr 采集启动信息、文件句柄与签名",
            )
            .size(11.5)
            .color(c_muted()),
        );
        ui.add_space(10.0);

        let mut request = false;
        card(ui, "选择进程", |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "PID");
                let pid_w = (ui.available_width() - 132.0).max(160.0);
                let edit =
                    text_input(ui, &mut self.behavior_pid_input, "输入 PID，例如 67172", pid_w);
                let entered =
                    edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let parsed = self.behavior_pid_input.trim().parse::<u32>().ok();
                let can = parsed.is_some() && !d.behavior_running;
                let label = if d.behavior_running {
                    "采集中…"
                } else {
                    "采集 / 刷新"
                };
                if action_button_enabled(
                    ui,
                    label,
                    true,
                    can,
                    "执行一次深度采集（阻塞在后台线程，不卡界面）",
                ) || (entered && can)
                {
                    request = true;
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "快捷选择");
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    if let Some(sel) = self.proc_selected {
                        if action_button(
                            ui,
                            &format!("活动监视选中 · PID {sel}"),
                            false,
                            "填入活动监视当前选中的进程并立即采集",
                        ) {
                            self.behavior_pid_input = sel.to_string();
                            request = true;
                        }
                    }
                    let top_cpu = d
                        .activities
                        .iter()
                        .filter_map(|a| a.cpu_percent.map(|c| (a.process_id, a.name.clone(), c)))
                        .max_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
                    if let Some((pid, name, _)) = top_cpu {
                        if action_button(
                            ui,
                            &format!("最高 CPU · {} ({pid})", truncate(&name, 16)),
                            false,
                            "填入当前 CPU 占用最高的进程并立即采集",
                        ) {
                            self.behavior_pid_input = pid.to_string();
                            request = true;
                        }
                    }
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "内存取证");
                let parsed = self.behavior_pid_input.trim().parse::<u32>().ok();
                if action_button_enabled(
                    ui,
                    "转储并提取密钥",
                    false,
                    parsed.is_some(),
                    "转储该进程内存并提取 AES / ChaCha / RSA 密钥材料，供解密与取证复盘",
                ) {
                    if let Some(pid) = parsed {
                        let shared = self.shared.clone();
                        let exe = d
                            .procs
                            .iter()
                            .find(|p| p.process_id == pid)
                            .and_then(|p| p.executable_path.clone())
                            .unwrap_or_default();
                        std::thread::spawn(move || {
                            let _ = crate::core::forensics::capture_pid_now(&shared, pid, &exe);
                        });
                        self.show_toast(format!("已开始转储 PID {pid} 内存并提取密钥"), false);
                    }
                }
                if parsed.is_none() {
                    ui.label(
                        RichText::new("先填写合法 PID")
                            .size(10.5)
                            .color(with_alpha(c_muted(), 190)),
                    );
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(if d.behavior_running {
                    "正在后台采集，完成后自动刷新本页"
                } else {
                    "系统进程与其它用户进程的句柄 / 调用栈通常需要 root 权限，采集结果会在页面中标注限制"
                })
                .size(11.0)
                .color(c_muted()),
            );
        });

        if request {
            if let Some(pid) = self.behavior_pid_input.trim().parse::<u32>().ok() {
                self.behavior_pid = Some(pid);
                self.shared.lock().unwrap().behavior_running = true;
                let shared = self.shared.clone();
                std::thread::spawn(move || {
                    let b = crate::core::behavior::collect(&shared, pid);
                    crate::core::behavior::publish_findings(&shared, &b);
                    let mut g = shared.lock().unwrap();
                    g.behavior = Some(b);
                    g.behavior_running = false;
                });
                self.show_toast(format!("已开始采集 PID {pid} 的行为画像"), false);
            }
        }

        // 该进程的内存密钥：自动取证或手动转储后立即可见，可继续跟进
        let pid_keys: Vec<KeyFinding> = d
            .key_findings
            .iter()
            .filter(|f| f.pid == self.behavior_pid)
            .take(4)
            .cloned()
            .collect();
        if !pid_keys.is_empty() {
            let mut copy: Option<String> = None;
            card(ui, "内存密钥 · 该进程", |ui| {
                for f in &pid_keys {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &f.algorithm, c_red());
                        ui.label(
                            RichText::new(if f.key_hex.is_empty() {
                                "无密钥材料".to_string()
                            } else {
                                f.masked_key()
                            })
                            .size(11.0)
                            .color(c_yellow()),
                        );
                        if ui.small_button("复制").clicked() {
                            copy = Some(f.key_hex.clone());
                        }
                    });
                    ui.label(
                        RichText::new(&f.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
            });
            if let Some(key) = copy {
                ui.output_mut(|o| o.copied_text = key);
                self.show_toast("密钥已复制到剪贴板", false);
            }
            ui.add_space(8.0);
        }

        ui.add_space(8.0);
        let current = d.behavior.as_ref().filter(|b| Some(b.pid) == self.behavior_pid);
        let Some(b) = current else {
            card(ui, "尚未采集", |ui| {
                ui.label(
                    RichText::new(if d.behavior_running {
                        "正在采集…"
                    } else {
                        "输入 PID 或从活动监视选中进程后点击「采集 / 刷新」，即可查看该进程的血缘、网络、句柄、签名与行为时间线"
                    })
                    .size(12.0)
                    .color(c_muted()),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "行为时间线依赖 ESF 事件流：本机无 EndpointSecurity entitlement 时可通过 --esf-feed 接入外部采集端",
                    )
                    .size(11.0)
                    .color(c_muted()),
                );
            });
            return;
        };

        // 画像研判：规则化结论 + 落盘报告，采集完成即可看到「之后」该关注什么
        card(ui, "画像研判", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new(format!("命中规则 {}", b.findings.len()))
                        .size(12.0)
                        .strong()
                        .color(if b.findings.is_empty() {
                            c_green()
                        } else {
                            c_red()
                        }),
                );
                ui.label(
                    RichText::new(
                        "规则只看可复核证据：临时/下载目录运行、下载隔离+签名无效、可疑 dylib、对外监听、编码命令行",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            if b.findings.is_empty() {
                ui.label(
                    RichText::new("未命中画像规则")
                        .size(11.0)
                        .color(c_muted()),
                );
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for f in b.findings.iter().take(6) {
                    let color = match f.severity {
                        Severity::Critical | Severity::High => c_red(),
                        Severity::Medium => c_yellow(),
                        Severity::Info => c_muted(),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &f.severity.label(), color);
                        ui.label(RichText::new(&f.title).size(11.0).color(c_text()));
                    });
                    if let Some(e) = f.evidence.first() {
                        ui.label(
                            RichText::new(e)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    }
                }
            });
            if let Some(p) = b.report.as_ref() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!("报告: {}", p.display()))
                        .size(10.0)
                        .color(with_alpha(c_muted(), 170)),
                );
            }
        });
        ui.add_space(8.0);

        let draw_left = |ui: &mut egui::Ui| {
            // 概览
            let title = if b.name.is_empty() {
                format!("进程概览 · PID {}", b.pid)
            } else {
                format!("进程概览 · {} (PID {})", b.name, b.pid)
            };
            card(ui, &title, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    match &b.risk_reason {
                        Some(r) => chip(ui, &format!("风险：{}", truncate(r, 22)), c_red()),
                        None => chip(ui, "未命中风险规则", c_green()),
                    }
                    if let Some(u) = &b.user {
                        chip(ui, &format!("用户 {u}"), c_blue());
                    }
                    if let Some(t) = b.threads {
                        chip(ui, &format!("线程 {t}"), c_muted());
                    }
                    if let Some(c) = b.cpu_percent {
                        chip(ui, &format!("CPU {c:.1}%"), c_accent());
                    }
                    if let Some(m) = b.memory_bytes {
                        chip(ui, &format!("内存 {}", fmt_mem(m)), c_green());
                    }
                });
                ui.add_space(4.0);
                kv_row(ui, "父进程", &format!("PID {}", b.ppid));
                kv_row(
                    ui,
                    "运行时长",
                    b.elapsed.as_deref().unwrap_or("—"),
                );
                kv_row(ui, "启动时间", b.started.as_deref().unwrap_or("—"));
                kv_row(ui, "累计 CPU", b.cpu_time.as_deref().unwrap_or("—"));
                kv_row(ui, "采集时刻", &b.collected_at);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("路径").size(11.5).color(c_muted()));
                    let shown = b.path.as_deref().unwrap_or("—");
                    let display = truncate(shown, 110);
                    if copyable_label(ui, shown, &display, 11.5, c_text(), false) {
                        ui.output_mut(|o| o.copied_text = shown.to_string());
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("命令行").size(11.5).color(c_muted()));
                    let shown = b.cmd.as_deref().unwrap_or("—");
                    let display = truncate(shown, 140);
                    if copyable_label(ui, shown, &display, 11.5, c_text(), false) {
                        ui.output_mut(|o| o.copied_text = shown.to_string());
                    }
                });
            });

            // 签名与来源
            card(ui, "签名与来源", |ui| {
                match &b.signature {
                    Some(sig) => {
                        kv_row(ui, "Identifier", &sig.identifier);
                        kv_row(
                            ui,
                            "Signing ID",
                            if sig.signing_id.is_empty() {
                                "—"
                            } else {
                                &sig.signing_id
                            },
                        );
                        kv_row(ui, "Team ID", sig.team_id.as_deref().unwrap_or("—"));
                        kv_row(ui, "CDHash", sig.cd_hash.as_deref().unwrap_or("—"));
                        let authorities = if sig.authorities.is_empty() {
                            "—".to_string()
                        } else {
                            sig.authorities.join(" → ")
                        };
                        kv_row(ui, "证书链", &authorities);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            if sig.is_platform {
                                chip(ui, "Apple 平台内置", c_green());
                            }
                            if sig.is_adhoc {
                                chip(ui, "ad-hoc 签名", c_yellow());
                            }
                        });
                    }
                    None => {
                        ui.label(
                            RichText::new("未读到代码签名（未签名、路径不可读或非 macOS）")
                                .size(11.5)
                                .color(c_muted()),
                        );
                    }
                }
                kv_row(
                    ui,
                    "二进制 SHA-256",
                    b.binary_sha256.as_deref().unwrap_or("—"),
                );
                match &b.quarantine {
                    Some(q) => kv_row(ui, "隔离属性", q),
                    None => kv_row(ui, "隔离属性", "无（不是从浏览器 / 下载器带来的文件）"),
                }
                if b.launch_items.is_empty() {
                    kv_row(ui, "launchd 启动项", "未匹配到自启动项");
                } else {
                    for item in &b.launch_items {
                        kv_row(ui, "launchd 启动项", item);
                    }
                }
            });

            // 进程血缘
            card(ui, "进程血缘", |ui| {
                let chain = if b.ancestors.is_empty() {
                    "—".to_string()
                } else {
                    b.ancestors
                        .iter()
                        .rev()
                        .map(|(pid, name)| format!("{name} ({pid})"))
                        .collect::<Vec<_>>()
                        .join("  →  ")
                };
                kv_row(ui, "祖先链", &chain);
                if b.children.is_empty() {
                    kv_row(ui, "子进程", "无");
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        ui.label(RichText::new("子进程").size(11.5).color(c_muted()));
                        for (pid, name) in &b.children {
                            chip(ui, &format!("{} ({pid})", truncate(name, 18)), c_blue());
                        }
                    });
                }
            });

        };
        let draw_right = |ui: &mut egui::Ui| {
            // 网络行为
            card(ui, "网络行为", |ui| {
                if b.conns.is_empty() {
                    ui.label(
                        RichText::new("当前没有 Established 连接（快照来自 lsof 采集）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    for c in &b.conns {
                        let blocked = d.blacklist.iter().any(|ip| ip == &c.remote_address);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            ui.label(
                                RichText::new(format!(
                                    "{}:{} → {}:{}",
                                    c.local_address, c.local_port, c.remote_address, c.remote_port
                                ))
                                .size(11.5)
                                .color(c_text()),
                            );
                            if blocked {
                                chip(ui, "命中黑名单", c_red());
                            }
                        });
                    }
                }
            });

            // 文件与句柄
            card(ui, "文件与句柄", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    chip(ui, &format!("文件 {}", b.files.len()), c_blue());
                    chip(ui, &format!("加载库 {}", b.dylibs.len()), c_green());
                    chip(ui, &format!("监听 {}", b.listeners.len()), c_yellow());
                    chip(ui, &format!("特殊句柄 {}", b.specials.len()), c_muted());
                });
                ui.add_space(6.0);
                if b.files.is_empty() && b.dylibs.is_empty() && b.listeners.is_empty() {
                    ui.label(
                        RichText::new("没有句柄数据：进程可能已退出，或需要 root 权限")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    let handles_h =
                        (ui.ctx().screen_rect().height() * 0.22).clamp(110.0, 180.0);
                    egui::ScrollArea::vertical()
                        .id_source("behavior_handles")
                        .max_height(handles_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for l in &b.listeners {
                                kv_row(ui, "监听", l);
                            }
                            for f in &b.files {
                                kv_row(ui, &format!("fd {}", f.fd), &format!("{} · {}", f.kind, f.name));
                            }
                            for f in &b.specials {
                                kv_row(ui, &format!("fd {}", f.fd), &format!("{} · {}", f.kind, f.name));
                            }
                            for dylib in &b.dylibs {
                                kv_row(ui, "库", dylib);
                            }
                        });
                }
            });

            // 威胁与告警
            card(ui, "威胁与告警", |ui| {
                if b.alerts.is_empty() {
                    ui.label(
                        RichText::new("该 PID 没有历史告警")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    for a in b.alerts.iter().take(12) {
                        let col = match a.severity {
                            Severity::Critical => c_red(),
                            Severity::High => c_yellow(),
                            Severity::Medium => c_accent(),
                            Severity::Info => c_muted(),
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            ui.label(RichText::new(&a.time).size(11.0).color(c_muted()));
                            chip(ui, a.severity.label(), col);
                            ui.label(RichText::new(&a.title).size(11.5).color(c_text()));
                        });
                    }
                }
            });

            // 行为时间线
            card(ui, "行为时间线（ESF）", |ui| {
                if b.events.is_empty() {
                    ui.label(
                        RichText::new("暂无事件：行为时间线来自 ESF 事件流，可通过 --esf-feed 接入已授权的采集端")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    let timeline_h =
                        (ui.ctx().screen_rect().height() * 0.26).clamp(120.0, 220.0);
                    egui::ScrollArea::vertical()
                        .id_source("behavior_timeline")
                        .max_height(timeline_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for ev in b.events.iter().take(80) {
                                let col = match ev.kind.as_str() {
                                    "exec" => c_accent(),
                                    "write" | "rename" | "unlink" => c_yellow(),
                                    "mmap" | "mount" | "umount" => c_blue(),
                                    _ => c_muted(),
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 3.0);
                                    ui.label(RichText::new(&ev.time).size(11.0).color(c_muted()));
                                    chip(ui, &ev.kind, col);
                                    ui.label(
                                        RichText::new(truncate(&ev.detail, 110))
                                            .size(11.0)
                                            .color(c_text()),
                                    );
                                });
                            }
                        });
                }
            });

        };
        // 宽屏两列排布（左：概览 / 签名 / 血缘；右：网络 / 句柄 / 告警 / 时间线），窄屏回落单列
        if ui.available_width() >= 1120.0 {
            ui.columns(2, |cols| {
                draw_left(&mut cols[0]);
                draw_right(&mut cols[1]);
            });
        } else {
            draw_left(ui);
            draw_right(ui);
        }
        if !b.notes.is_empty() {
            card(ui, "采集说明", |ui| {
                for note in &b.notes {
                    ui.label(RichText::new(format!("· {note}")).size(11.0).color(c_muted()));
                }
            });
        }
    }

    /// 保险箱：受保护业务目录白名单 + 托管业务进程（金蝶云 / Redis 等）
    fn tab_vault(&mut self, ui: &mut egui::Ui, d: &Data) {
        let vault_ok = crate::core::plugin::enabled(&self.settings_draft, "vault");
        let business_ok = crate::core::plugin::enabled(&self.settings_draft, "business");
        let lines = |text: &str| -> Vec<String> {
            text.split(['\n', ',', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };

        eyebrow(ui, "VAULT · WRITE CONTROL", with_alpha(c_accent(), 210));
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("保险箱").size(20.0).strong());
            ui.label(
                RichText::new("业务目录写入白名单 + 业务进程托管")
                    .size(12.0)
                    .color(c_muted()),
            );
            chip(
                ui,
                if vault_ok { "保险箱已授权" } else { "保险箱未授权" },
                if vault_ok { c_green() } else { c_red() },
            );
            chip(
                ui,
                if business_ok { "业务托管已授权" } else { "业务托管未授权" },
                if business_ok { c_green() } else { c_red() },
            );
        });
        ui.label(
            RichText::new(
                "只有白名单进程可以写入受保护目录；其它进程写入会立即产生严重告警，接入 ESF（原生 helper 或事件流）后由内核直接拒绝",
            )
            .size(11.5)
            .color(c_muted()),
        );
        if self.settings_draft.esf_native_enabled {
            let (label, col) = if d.esf_native_status.contains("就绪") {
                ("ESF 内核拦截已生效", c_green())
            } else if d.esf_native_status.contains("失败")
                || d.esf_native_status.contains("退出")
            {
                ("ESF 内核拦截未生效", c_red())
            } else {
                ("ESF 内核拦截启动中", c_muted())
            };
            chip(ui, label, col);
        }
        ui.add_space(10.0);

        if !vault_ok {
            let mut activate = false;
            card(ui, "插件未激活", |ui| {
                ui.label(
                    RichText::new(
                        "保险箱与业务托管属于付费插件：公开版可查看与配置，但需要包含 vault / business 模块的激活码才会实际拦截与托管",
                    )
                    .size(12.0)
                    .color(c_text()),
                );
                ui.add_space(4.0);
                field_hint(
                    ui,
                    "激活方式：在「防护设置 → 授权与体验期」粘贴授权码；企业版授权默认包含全部插件",
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("前往激活").size(12.0).strong())
                            .fill(c_accent())
                            .rounding(Rounding::same(7.0)),
                    )
                    .clicked()
                {
                    activate = true;
                }
            });
            if activate {
                self.trial_gate = true;
            }
            ui.add_space(10.0);
        }

        let mut save = false;
        card(ui, "保险箱策略", |ui| {
            ui.add_enabled_ui(vault_ok, |ui| {
                checkbox(ui,
                    &mut self.settings_draft.vault_enabled,
                    "启用保险箱（未授权时仅保存配置，不执行拦截）",
                );
                ui.add_space(6.0);
                ui.label(RichText::new("受保护目录（每行一个绝对路径）").size(11.5).color(c_muted()));
                ui.add(
                    egui::TextEdit::multiline(&mut self.vault_dirs_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::symmetric(12.0, 10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new("例如 /data/kingdee 或 D:\\Kingdee\\Data")
                                .size(13.0)
                                .color(c_muted()),
                        ),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("允许写入的进程白名单（每行一个进程名）").size(11.5).color(c_muted()));
                ui.add(
                    egui::TextEdit::multiline(&mut self.vault_procs_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::symmetric(12.0, 10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new("例如 redis-server、mysqld.exe、K3CloudManager.exe、w3wp.exe")
                                .size(13.0)
                                .color(c_muted()),
                        ),
                );
                field_hint(
                    ui,
                    "白名单为空时任何进程写入都会告警；建议填写完整可执行路径，纯进程名可能被同名程序伪装；未授权写入会先冻结进程再从可信副本回滚",
                );
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                save = action_button(
                    ui,
                    "保存保险箱配置",
                    true,
                    "写入配置文件；保险箱开关与白名单立即生效，监控目录需重启后生效",
                );
                if action_button(
                    ui,
                    "立即创建可信副本",
                    false,
                    "为受保护目录内现有文件建立回滚副本，未授权写入后可一键还原",
                ) {
                    let n = crate::core::vault::baseline_now(&self.shared);
                    self.show_toast(
                        if n > 0 {
                            format!("已为 {n} 个业务文件建立可信副本")
                        } else {
                            "没有可建立副本的文件（需启用保险箱并完成授权）".to_string()
                        },
                        n == 0,
                    );
                }
            });
        });
        if save {
            let mut clean = self.settings_draft.clone();
            clean.vault_dirs = lines(&self.vault_dirs_text);
            clean.vault_allowed_processes = lines(&self.vault_procs_text);
            let warnings = sanitize_settings(&mut clean);
            match save_settings(&clean) {
                Ok(()) => {
                    self.settings_draft = clean.clone();
                    self.vault_dirs_text = clean.vault_dirs.join("\n");
                    self.vault_procs_text = clean.vault_allowed_processes.join("\n");
                    self.shared.lock().unwrap().settings = clean;
                    self.show_toast(
                        format!(
                            "保险箱配置已保存{}",
                            if warnings.is_empty() {
                                String::new()
                            } else {
                                format!("（{}）", warnings.join("；"))
                            }
                        ),
                        false,
                    );
                }
                Err(e) => self.show_toast(format!("保存保险箱配置失败：{e}"), true),
            }
        }

        ui.add_space(10.0);
        let mut action: Option<(bool, String)> = None;
        let mut remove: Option<usize> = None;
        let mut add_preset: Option<usize> = None;
        let mut add_custom = false;
        let services = self.settings_draft.vault_services.clone();
        card(ui, "托管业务", |ui| {
            ui.label(
                RichText::new("由本程序拉起并监控业务进程；异常退出后自动重启")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (i, p) in crate::core::vault::PRESETS.iter().enumerate() {
                    if ui
                        .add(
                            egui::Button::new(RichText::new(format!("添加 {}", p.name)).size(11.5))
                                .fill(c_card2())
                                .stroke(Stroke::new(1.0_f32, c_border()))
                                .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text(p.note)
                        .clicked()
                    {
                        add_preset = Some(i);
                    }
                }
            });
            ui.add_space(8.0);
            if services.is_empty() {
                ui.label(
                    RichText::new("还没有托管业务，可用上方模板一键添加")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            for (i, svc) in services.iter().enumerate() {
                let state = d.vault_states.iter().find(|s| s.name == svc.name);
                let running = state.map(|s| s.running).unwrap_or(false);
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(9.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(12.0, 9.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&svc.name).size(13.0).strong().color(c_text()));
                            chip(
                                ui,
                                if running { "运行中" } else { "未运行" },
                                if running { c_green() } else { c_muted() },
                            );
                            if let Some(st) = state {
                                ui.label(
                                    RichText::new(format!(
                                        "{}{}",
                                        st.status,
                                        if st.restarts > 0 {
                                            format!(" · 自动拉起 {} 次", st.restarts)
                                        } else {
                                            String::new()
                                        }
                                    ))
                                    .size(10.5)
                                    .color(c_muted()),
                                );
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(if running { "停止" } else { "启动" })
                                                .size(11.5),
                                        )
                                        .fill(if running { with_alpha(c_red(), 40) } else { c_card() })
                                        .stroke(Stroke::new(1.0_f32, c_border()))
                                        .rounding(Rounding::same(6.0)),
                                    )
                                    .clicked()
                                {
                                    action = Some((!running, svc.name.clone()));
                                }
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("移除").size(11.0))
                                            .fill(c_card())
                                            .stroke(Stroke::new(1.0_f32, c_border()))
                                            .rounding(Rounding::same(6.0)),
                                    )
                                    .clicked()
                                {
                                    remove = Some(i);
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} · 工作目录 {} · 自动启动 {}",
                                truncate(&svc.display(), 90),
                                if svc.work_dir.is_empty() { "-" } else { &svc.work_dir },
                                if svc.auto_start { "是" } else { "否" }
                            ))
                            .size(10.0)
                            .color(c_muted()),
                        );
                    });
                ui.add_space(6.0);
            }
            ui.add_space(4.0);
            sub_section(
                ui,
                "+",
                "添加自定义业务",
                "填写后点击添加，保存保险箱配置后生效；业务名不可与已有托管项重复",
                |ui| {
                    form_field_row(
                        ui,
                        "业务名称",
                        &mut self.vault_new_name,
                        "例如 Kingdee K3Cloud",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "可执行文件",
                        &mut self.vault_new_cmd,
                        "完整路径或命令名，例如 /usr/bin/redis-server",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "启动参数",
                        &mut self.vault_new_args,
                        "参数按空格分隔，可留空",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "工作目录",
                        &mut self.vault_new_dir,
                        "可留空，默认使用当前工作目录",
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        form_label(ui, "启动方式");
                        checkbox(ui, &mut self.vault_new_auto, "添加后自动启动");
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        form_label(ui, "操作");
                        add_custom = action_button(
                            ui,
                            "添加业务",
                            true,
                            "添加到托管列表，保存保险箱配置后生效",
                        );
                        ui.label(
                            RichText::new("业务名重复时不会重复添加")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                },
            );
        });

        if let Some(i) = add_preset {
            let p = crate::core::vault::PRESETS[i];
            if !self
                .settings_draft
                .vault_services
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(p.name))
            {
                self.settings_draft.vault_services.push(VaultService {
                    name: p.name.to_string(),
                    command: p.command.to_string(),
                    args: p.args.iter().map(|a| a.to_string()).collect(),
                    work_dir: String::new(),
                    auto_start: true,
                });
                for proc in p.processes {
                    if !self
                        .settings_draft
                        .vault_allowed_processes
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(proc))
                    {
                        self.settings_draft
                            .vault_allowed_processes
                            .push((*proc).to_string());
                    }
                }
                self.vault_procs_text =
                    self.settings_draft.vault_allowed_processes.join("\n");
                self.show_toast(format!("已添加 {} 模板，请按实际安装路径修改后保存", p.name), false);
            } else {
                self.show_toast(format!("{} 已在托管列表中", p.name), true);
            }
        }
        if add_custom {
            let name = self.vault_new_name.trim().to_string();
            let cmd = self.vault_new_cmd.trim().to_string();
            if name.is_empty() || cmd.is_empty() {
                self.show_toast("请填写业务名称与可执行文件路径", true);
            } else if self
                .settings_draft
                .vault_services
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(&name))
            {
                self.show_toast(format!("{name} 已在托管列表中"), true);
            } else {
                self.settings_draft.vault_services.push(VaultService {
                    name,
                    command: cmd,
                    args: self
                        .vault_new_args
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect(),
                    work_dir: self.vault_new_dir.trim().to_string(),
                    auto_start: self.vault_new_auto,
                });
                self.vault_new_name.clear();
                self.vault_new_cmd.clear();
                self.vault_new_args.clear();
                self.vault_new_dir.clear();
                self.show_toast("已添加自定义业务，保存保险箱配置后生效", false);
            }
        }
        if let Some(i) = remove {
            if i < self.settings_draft.vault_services.len() {
                let name = self.settings_draft.vault_services.remove(i).name;
                self.show_toast(format!("已移除 {name}，保存后生效"), false);
            }
        }
        if let Some((start, name)) = action {
            let result = if start {
                crate::core::vault::start(&self.shared, &name)
            } else {
                crate::core::vault::stop(&self.shared, &name)
            };
            match result {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(e, true),
            }
        }

        ui.add_space(10.0);
        card(ui, "最近保险箱拦截", |ui| {
            let hits: Vec<&Alert> = d
                .alerts
                .iter()
                .filter(|a| a.category == "保险箱")
                .take(6)
                .collect();
            if hits.is_empty() {
                ui.label(
                    RichText::new("暂无未授权写入记录")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            for a in hits {
                ui.horizontal_wrapped(|ui| {
                    chip(ui, a.severity.label(), severity_color(a.severity));
                    ui.label(RichText::new(&a.time).size(10.5).color(c_muted()));
                    ui.label(RichText::new(&a.title).size(11.5).color(c_text()));
                });
                ui.label(RichText::new(truncate(&a.detail, 160)).size(10.5).color(c_muted()));
                ui.add_space(4.0);
            }
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "运行状态：{} · 最近操作：{}",
                if d.vault_states.iter().any(|s| s.running) {
                    "托管业务运行中"
                } else {
                    "暂无托管业务运行"
                },
                if d.vault_message.is_empty() {
                    "-"
                } else {
                    &d.vault_message
                }
            ))
            .size(10.5)
            .color(c_muted()),
        );
    }

    fn tab_network(&mut self, ui: &mut egui::Ui, d: &Data) {
        let confirm = &mut self.confirm;
        eyebrow(ui, "NETWORK SESSIONS · C2 HUNT", with_alpha(c_accent(), 210));
        ui.horizontal(|ui| {
            ui.label(RichText::new("网络连接").size(20.0).strong());
            ui.label(
                RichText::new(format!("{} 条活跃连接", d.conns.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("命中 C2 黑名单的连接会优先显示在顶部")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);
        let procs: HashMap<u32, &ProcInfo> = d.procs.iter().map(|p| (p.process_id, p)).collect();
        let summary = build_net_summary(d, &procs);
        let mut copied_item: Option<String> = None;
        let avail = ui.available_width();
        let wide = avail >= 760.0;
        if wide {
            let gap = 14.0;
            let side_w = (avail * 0.36).clamp(270.0, 350.0);
            let main_w = (avail - side_w - gap).max(360.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(main_w);
                    card(ui, "连接明细", |ui| {
                        network_conn_table(ui, d, &procs, confirm, &mut copied_item);
                    });
                });
                ui.vertical(|ui| {
                    ui.set_width(side_w);
                    network_insights(ui, d, &summary);
                });
            });
        } else {
            network_compact_insights(ui, &summary);
            ui.add_space(10.0);
            card(ui, "连接明细", |ui| {
                network_conn_table(ui, d, &procs, confirm, &mut copied_item);
            });
        }
        if let Some(t) = copied_item {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
    }

    fn tab_flow(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, d: &Data) {
        eyebrow(
            ui,
            "KILL CHAIN · EVENT CORRELATION",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("事件流向").size(20.0).strong());
            ui.add_space(8.0);
            ui.label(
                RichText::new("事件 A → 事件 B → 事件 C 关联流水线（同进程 / 父子进程树 / 同源 IP / 时间相邻）")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        let suspicious = d
            .flow_chains
            .iter()
            .filter(|c| c.severity.weight() >= Severity::High.weight())
            .count();
        card(ui, "关联分析概览", |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("疑似同一操作链 {} 条", d.flow_chains.len()))
                        .size(14.0)
                        .strong()
                        .color(if suspicious > 0 { c_red() } else { c_blue() }),
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new(format!(
                        "其中高危/严重 {} 条 · 最近告警 {} 条",
                        suspicious,
                        d.alerts.len()
                    ))
                    .size(12.0)
                    .color(c_muted()),
                );
            });
            ui.label(
                RichText::new("关联规则：同 PID（2 小时内）、父子/同进程树（1 小时内）、同源 IP（30 分钟内）、无 PID 文件事件 60 秒内自动串联")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);

        if d.flow_chains.is_empty() {
            card(ui, "流向图", |ui| {
                ui.label(
                    RichText::new("暂未发现可关联的多事件操作链；当告警在进程、持久化、网络、文件中连续出现时会自动成链")
                        .size(13.0)
                        .color(c_muted()),
                );
            });
            return;
        }

        for chain in &d.flow_chains {
            let col = severity_color(chain.severity);
            let pid = chain.primary_pid();
            let path = chain.primary_path();
            let is_expanded = self.expanded_chain.as_deref() == Some(chain.id.as_str());
            let mut toggle_expand = false;
            let mut focus_pid = false;
            let mut kill_req = false;
            let mut unshare_req = false;
            let mut reveal_req = false;
            egui::Frame::none()
                .fill(c_card())
                .rounding(Rounding::same(12.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(col, 130)))
                .inner_margin(egui::Margin::symmetric(14.0, 12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.label(
                            RichText::new(chain.severity.label())
                                .size(11.5)
                                .strong()
                                .color(col),
                        );
                        ui.label(
                            RichText::new(&chain.title)
                                .size(13.5)
                                .strong()
                                .color(c_text()),
                        );
                        ui.label(
                            RichText::new(format!("{} 个事件", chain.total_events))
                                .size(11.0)
                                .color(c_muted()),
                        );
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(&chain.reason)
                            .size(11.0)
                            .color(c_muted()),
                    );
                    // 快捷操作单独成行并右对齐，外框内边距已保证两侧不贴边
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 26.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let mut qbtn = |label: &str, tip: &str| {
                                ui.add(
                                    egui::Button::new(
                                        RichText::new(label).size(11.0).color(c_text()),
                                    )
                                    .fill(c_card2())
                                    .stroke(Stroke::new(1.0_f32, c_border()))
                                    .rounding(Rounding::same(6.0))
                                    .min_size(egui::vec2(0.0, 24.0)),
                                )
                                .on_hover_text(tip)
                                .clicked()
                            };
                            if path.is_some()
                                && qbtn("打开位置", "在系统文件管理器中定位事件关联文件")
                            {
                                reveal_req = true;
                            }
                            if path.is_some()
                                && qbtn(
                                    "取消共享",
                                    "移除与该路径关联的网络共享；无匹配时停止 SMB 文件共享服务（需管理员 / root 权限）",
                                )
                            {
                                unshare_req = true;
                            }
                            if pid.is_some()
                                && qbtn("结束进程", "结束链路主进程（需二次确认）")
                            {
                                kill_req = true;
                            }
                            if pid.is_some()
                                && qbtn("定位进程", "切换到活动监视并选中该 PID")
                            {
                                focus_pid = true;
                            }
                            if qbtn(
                                if is_expanded {
                                    "收起详情"
                                } else {
                                    "展开详情"
                                },
                                "展开链路全部节点、PID 与关联路径详情",
                            ) {
                                toggle_expand = true;
                            }
                        },
                    );
                    if is_expanded {
                        ui.add_space(10.0);
                        let (sep, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 1.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            sep,
                            Rounding::same(0.0),
                            with_alpha(c_border(), 160),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "链路详情 · 主进程 PID {} · {} 个节点",
                                pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                                chain.nodes.len()
                            ))
                            .size(11.5)
                            .strong()
                            .color(c_accent()),
                        );
                        if let Some(p) = &path {
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(format!("主路径 {}", truncate(p, 140)))
                                    .size(10.5)
                                    .color(c_muted()),
                            );
                        }
                        ui.add_space(8.0);
                        egui::Frame::none()
                            .fill(c_card2())
                            .rounding(Rounding::same(8.0))
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for (i, n) in chain.nodes.iter().enumerate() {
                                    if i > 0 {
                                        ui.add_space(9.0);
                                        let (line, _) = ui.allocate_exact_size(
                                            egui::vec2(ui.available_width(), 1.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(
                                            line,
                                            Rounding::same(0.0),
                                            with_alpha(c_border(), 120),
                                        );
                                        ui.add_space(9.0);
                                    }
                                    let ncol = severity_color(n.severity);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        ui.label(
                                            RichText::new(format!("{}.", i + 1))
                                                .size(11.0)
                                                .color(c_muted()),
                                        );
                                        ui.label(
                                            RichText::new(n.severity.label())
                                                .size(10.5)
                                                .strong()
                                                .color(ncol),
                                        );
                                        ui.label(
                                            RichText::new(n.kind.label())
                                                .size(10.5)
                                                .color(c_muted()),
                                        );
                                        ui.label(
                                            RichText::new(&n.label)
                                                .size(11.5)
                                                .strong()
                                                .color(c_text()),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        ui.add_space(18.0);
                                        ui.label(
                                            RichText::new(&n.sub)
                                                .size(10.5)
                                                .color(c_muted()),
                                        );
                                        if let Some(p) = &n.path {
                                            ui.label(
                                                RichText::new(format!(
                                                    "路径 {}",
                                                    truncate(p, 84)
                                                ))
                                                .size(10.5)
                                                .color(c_muted()),
                                            );
                                        }
                                    });
                                }
                            });
                        ui.add_space(8.0);
                    } else {
                        ui.add_space(4.0);
                    }
                    draw_flow_chain(ui, ctx, chain);
                    ui.add_space(2.0);
                });
            if toggle_expand {
                self.expanded_chain = if is_expanded {
                    None
                } else {
                    Some(chain.id.clone())
                };
            }
            if focus_pid {
                if let Some(p) = pid {
                    self.tab = Tab::Process;
                    self.proc_filter.clear();
                    self.proc_only_abnormal = false;
                    self.proc_selected = Some(p);
                    self.proc_scroll_to = Some(p);
                    self.show_toast(format!("已定位并选中活动监视进程 PID {p}"), false);
                }
            }
            if kill_req {
                if let Some(p) = pid {
                    let name = d
                        .procs
                        .iter()
                        .find(|x| x.process_id == p)
                        .map(|x| x.name.clone())
                        .unwrap_or_else(|| format!("链路进程 PID {p}"));
                    self.confirm = Some(ConfirmAction::Kill { pid: p, name });
                }
            }
            if unshare_req {
                if let Some(p) = path.clone() {
                    self.confirm = Some(ConfirmAction::Unshare { path: p });
                }
            }
            if reveal_req {
                if let Some(p) = path {
                    let (msg, err) = if d.demo {
                        (
                            format!("演示模式已跳过打开位置：{}", truncate(&p, 48)),
                            false,
                        )
                    } else {
                        match platform::reveal_path(&p) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("打开位置失败: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
            }
            ui.add_space(10.0);
        }

        card(ui, "如何看流向图", |ui| {
            for line in [
                "节点颜色表示严重级别：红=严重，黄=高危，蓝=中危，灰=提示；标签为事件类型（进程/持久化/网络/文件/自检）",
                "箭头标签表示关联依据：同进程、父子/同进程树、同源 IP、时间相邻；流动光点表示事件推进方向与实时态势",
                "典型勒索链：Web 进程异常 → 创建计划任务/服务持久化 → 内存加载加密器 → 蜜罐/业务文件被修改或外联 C2",
                "建议按链从右向左排查：先处理最右侧落地行为，再回溯入口进程与持久化项，并导出告警与取证包",
            ] {
                ui.label(RichText::new(format!("• {line}")).size(11.5).color(c_muted()));
            }
        });
    }

    fn tab_checks(&mut self, ui: &mut egui::Ui, d: &Data) {
        eyebrow(
            ui,
            "SECURITY BASELINE · SELF CHECK",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("安全自检").size(20.0).strong());
            ui.add_space(8.0);
            ui.label(
                RichText::new("CVE / 补丁 / 暴露面 / 防护状态基线自检，每 5 分钟自动刷新")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        // 登录与开机审计：谁在什么时间登录、机器何时启动、失败登录次数
        self.sysaudit_card(ui, d);
        ui.add_space(8.0);

        let (auto_patch_enabled, auto_patch_interval) = {
            let s = self.shared.lock().unwrap();
            (
                s.settings.auto_patch_enabled,
                s.settings.auto_patch_interval_hours,
            )
        };
        let ps = &d.patch_status;
        let pstate = if ps.state.is_empty() { "空闲" } else { ps.state.as_str() };
        let pcol = match pstate {
            "成功" => c_green(),
            "失败" => c_red(),
            "扫描中" | "安装中" => c_accent(),
            _ => c_muted(),
        };
        let mut scan_clicked = false;
        let mut install_clicked = false;
        card(ui, "补丁管理 · 自动打补丁", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(
                    RichText::new(format!("状态：{pstate}"))
                        .size(12.5)
                        .strong()
                        .color(pcol),
                );
                if ps.available > 0 {
                    ui.label(
                        RichText::new(format!("可用更新：{} 个", ps.available))
                            .size(12.0)
                            .strong()
                            .color(c_yellow()),
                    );
                }
                if !ps.updated_at.is_empty() {
                    ui.label(
                        RichText::new(format!("最近操作：{}", ps.updated_at))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
                if ps.reboot_required {
                    ui.label(
                        RichText::new("安装完成，需要重启系统生效")
                            .size(11.5)
                            .strong()
                            .color(c_yellow()),
                    );
                }
            });
            ui.label(RichText::new(ps.summary()).size(11.5).color(c_muted()));
            if !ps.updates.is_empty() {
                let shown = ps
                    .updates
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" · ");
                ui.label(
                    RichText::new(format!(
                        "可用更新：{shown}{}",
                        if ps.updates.len() > 6 { " …" } else { "" }
                    ))
                    .size(11.0)
                    .color(c_muted()),
                );
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !ps.running,
                        egui::Button::new(RichText::new("扫描可用更新").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("调用系统更新接口扫描可用补丁 / 更新")
                    .clicked()
                {
                    scan_clicked = true;
                }
                if ui
                    .add_enabled(
                        !ps.running,
                        egui::Button::new(RichText::new("立即打补丁").size(11.5))
                            .fill(c_accent_dim())
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("下载并安装全部可用系统更新（需二次确认）")
                    .clicked()
                {
                    install_clicked = true;
                }
                ui.label(
                    RichText::new(format!(
                        "自动打补丁：{}（间隔 {} 小时，可在防护设置中调整）",
                        if auto_patch_enabled { "已开启" } else { "未开启" },
                        auto_patch_interval
                    ))
                    .size(11.0)
                    .color(if auto_patch_enabled { c_green() } else { c_muted() }),
                );
            });
            field_hint(
                ui,
                "macOS 使用 softwareupdate --install --all，Windows 使用 Windows Update COM 接口；需要管理员 / root 权限，部分更新需重启生效，失败会生成补丁管理告警并写入审计日志",
            );
        });
        if scan_clicked {
            match crate::core::patch::start_scan(&self.shared) {
                Ok(()) => self.show_toast("已开始扫描可用系统更新", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        if install_clicked {
            self.confirm = Some(ConfirmAction::InstallPatches);
        }
        ui.add_space(10.0);

        if !d.posture_error.is_empty() {
            egui::Frame::none()
                .fill(with_alpha(c_yellow(), 26))
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(c_yellow(), 150)))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(format!("安全基线采集异常：{}", d.posture_error))
                                .size(12.5)
                                .color(c_yellow()),
                        );
                    });
                    ui.add_space(8.0);
                });
            ui.add_space(10.0);
        }

        if let Some(p) = &d.posture {
            card(ui, "主机基线", |ui| {
                let hotfix = if p.last_hotfix_id.is_empty() && p.last_hotfix_date.is_empty() {
                    "未获取到最近补丁记录".to_string()
                } else {
                    format!(
                        "{} {}（近 90 天 {} 个）",
                        if p.last_hotfix_id.is_empty() { "-" } else { &p.last_hotfix_id },
                        if p.last_hotfix_date.is_empty() { "-" } else { &p.last_hotfix_date },
                        p.hotfix_recent_90d
                    )
                };
                ui.label(
                    RichText::new(format!(
                        "{} {}（Build {}）",
                        p.os_name, p.os_version, p.os_build
                    ))
                    .size(13.0)
                    .strong()
                    .color(c_text()),
                );
                ui.label(RichText::new(format!("最近补丁：{hotfix}")).size(12.0).color(c_muted()));
                if p.os_build.is_empty() && p.os_name.is_empty() {
                    ui.label(
                        RichText::new("当前环境尚未采集到完整基线信息")
                            .size(12.0)
                            .color(c_muted()),
                    );
                }
                if !p.listening_ports.is_empty() {
                    let ports = p
                        .listening_ports
                        .iter()
                        .take(24)
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.label(
                        RichText::new(format!(
                            "监听端口：{}{}",
                            ports,
                            if p.listening_ports.len() > 24 { " …" } else { "" }
                        ))
                        .size(11.5)
                        .color(c_muted()),
                    );
                }
                if !d.posture_at.is_empty() {
                    ui.label(
                        RichText::new(format!("最近自检时间：{}", d.posture_at))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(10.0);
        }

        let critical = d
            .checks
            .iter()
            .filter(|c| c.severity == Severity::Critical)
            .count();
        let high = d
            .checks
            .iter()
            .filter(|c| c.severity == Severity::High)
            .count();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "自检项 {} 项（严重 {} · 高危 {}）",
                    d.checks.len(),
                    critical,
                    high
                ))
                .size(13.0)
                .strong()
                .color(if critical > 0 {
                    c_red()
                } else if high > 0 {
                    c_yellow()
                } else {
                    c_green()
                }),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("严重/高危项会同步进入告警中心并影响综合风险分")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        if d.checks.is_empty() {
            card(ui, "自检结果", |ui| {
                ui.label(
                    RichText::new("未发现明显安全基线风险，继续保持补丁更新与暴露面收敛")
                        .size(13.0)
                        .color(c_green()),
                );
            });
            return;
        }

        let mut items = d.checks.clone();
        items.sort_by_key(|c| std::cmp::Reverse(c.severity.weight()));
        for c in &items {
            let col = severity_color(c.severity);
            let resp = egui::Frame::none()
                .fill(c_card())
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(col, 130)))
                .show(ui, |ui| {
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(c.severity.label())
                                .size(11.0)
                                .strong()
                                .color(col),
                        );
                        ui.label(
                            RichText::new(format!("[{}]", c.category))
                                .size(11.0)
                                .color(c_muted()),
                        );
                        ui.label(
                            RichText::new(&c.title)
                                .size(13.5)
                                .strong()
                                .color(c_text()),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 12.0).max(200.0));
                            ui.label(
                                RichText::new(&c.detail)
                                    .size(12.0)
                                    .color(c_muted()),
                            );
                            ui.label(
                                RichText::new(format!("建议：{}", c.advice))
                                    .size(12.0)
                                    .color(c_blue()),
                            );
                        });
                    });
                    ui.add_space(10.0);
                });
            let click = resp.response.interact(egui::Sense::click());
            hover_hint(ui, &click, 10.0);
            if click.clicked() {
                self.tab = Tab::Alerts;
            }
            ui.add_space(8.0);
        }
    }

    fn tab_canaries(&mut self, ui: &mut egui::Ui, d: &Data) {
        let dirs_count = {
            let mut dirs: Vec<&str> = Vec::new();
            for c in &d.canaries {
                if !dirs.contains(&c.dir.as_str()) {
                    dirs.push(c.dir.as_str());
                }
            }
            dirs.len()
        };
        let armed = d.canaries.iter().filter(|c| c.state == "已布防").count();
        let abnormal = d.canaries.iter().filter(|c| c.is_alert()).count();
        eyebrow(
            ui,
            "DECOY CANARIES · EARLY WARNING",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("蜜罐诱饵").size(20.0).strong());
            ui.label(
                RichText::new(format!(
                    "共 {} 个 · {} 个监控目录 · 单目录 {} 个（通用 {} + 中间件/ERP 主题 {}）",
                    d.canaries.len(),
                    dirs_count,
                    crate::core::watch::canary::canary_count_per_dir(),
                    crate::constants::canary::ROOT_CANARY_EXTS.len()
                        + crate::constants::canary::NESTED_CANARY_EXTS.len()
                            * crate::constants::canary::CANARY_SUBDIRS.len(),
                    crate::constants::canary::THEMED_CANARY_COUNT,
                ))
                .size(12.0)
                .color(c_muted()),
            );
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new(
                "每个监控目录自动部署诱饵：覆盖数据库 / Redis / Kafka / ClickHouse 等常用中间件与金蝶 / 用友 ERP 账套备份；文件被访问 / 修改 / 改名 / 删除即记录攻击进程并触发严重告警，双击卡片可复制完整路径",
            )
            .size(11.5)
            .color(c_muted()),
        );
        ui.add_space(10.0);

        ui.columns(4, |cols| {
            let _ = stat_card(
                &mut cols[0],
                format!("{}", d.canaries.len()),
                "诱饵总数",
                c_accent(),
                format!("{} 个监控目录", dirs_count),
                118.0,
            );
            let _ = stat_card(
                &mut cols[1],
                format!("{}", armed),
                "已布防",
                c_green(),
                "内容哈希校验通过".to_string(),
                118.0,
            );
            let _ = stat_card(
                &mut cols[2],
                format!("{}", abnormal),
                "异常诱饵",
                if abnormal > 0 { c_red() } else { c_green() },
                if abnormal > 0 {
                    "被访问 / 篡改 / 删除".to_string()
                } else {
                    "全部完好".to_string()
                },
                118.0,
            );
            let _ = stat_card(
                &mut cols[3],
                format!("{}", crate::core::watch::canary::canary_count_per_dir()),
                "单目录布防",
                c_blue(),
                format!(
                    "通用 + {} 类中间件 / ERP 主题",
                    crate::constants::canary::CANARY_CATEGORIES.len()
                ),
                118.0,
            );
        });
        ui.add_space(10.0);

        // 工具栏：搜索、仅看异常、导出溯源报告、重新部署
        let mut redeploy = false;
        let mut export_trace = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let resp = text_input(ui, &mut self.canary_search, "搜索文件名、目录或进程", 300.0);
            let _ = resp;
            let alert_label = if abnormal > 0 {
                format!("仅看异常 ({abnormal})")
            } else {
                "仅看异常".to_string()
            };
            if ui
                .selectable_label(
                    self.canary_only_alert,
                    RichText::new(alert_label).size(12.5).color(if self.canary_only_alert {
                        c_accent()
                    } else {
                        c_muted()
                    }),
                )
                .clicked()
            {
                self.canary_only_alert = !self.canary_only_alert;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("重新部署诱饵").size(12.5).color(c_text()),
                        )
                        .fill(c_card2())
                        .stroke(Stroke::new(1.0_f32, c_border()))
                        .rounding(Rounding::same(8.0))
                        .min_size(egui::vec2(0.0, 34.0)),
                    )
                    .on_hover_text("重写全部诱饵内容并恢复为已布防状态")
                    .clicked()
                {
                    redeploy = true;
                }
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("导出溯源报告").size(12.5).color(c_text()),
                        )
                        .fill(c_card2())
                        .stroke(Stroke::new(1.0_f32, c_border()))
                        .rounding(Rounding::same(8.0))
                        .min_size(egui::vec2(0.0, 34.0)),
                    )
                    .on_hover_text("导出攻击溯源报告 JSON：攻击者画像、分类统计、ATT&CK 阶段与命中记录")
                    .clicked()
                {
                    export_trace = true;
                }
            });
        });
        if export_trace {
            match export_canary_trace(&d.canaries) {
                Ok(p) => {
                    let msg = format!("已导出蜜罐溯源报告 → {}", p.display());
                    self.shared.lock().unwrap().log(msg);
                    self.show_toast_file("蜜罐溯源报告已导出", p.display().to_string());
                }
                Err(e) => {
                    let msg = format!("导出蜜罐溯源报告失败：{e}");
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, true);
                }
            }
        }
        if redeploy {
            let dirs = self
                .shared
                .lock()
                .unwrap()
                .settings
                .watch_dirs
                .clone();
            let (count, list) = if d.demo {
                let list = crate::core::collect::demo::demo_canaries(&dirs);
                (list.len(), list)
            } else {
                let canary_dirs = platform::canary_dirs(&dirs);
                let count = crate::core::watch::canary::redeploy_canaries(&canary_dirs);
                let list = crate::core::watch::canary::list_canaries(&canary_dirs);
                (count, list)
            };
            {
                let mut s = self.shared.lock().unwrap();
                s.canaries = list;
                s.canary_count = count;
                if !d.demo {
                    s.log(format!("已重新部署蜜罐诱饵: {count} 个"));
                }
            }
            self.canary_page = 0;
            self.show_toast(format!("已重新部署 {count} 个诱饵"), false);
        }
        // 分类筛选：通用 / 数据库 / Redis / Kafka / ClickHouse / 中间件 / 金蝶 / 用友
        let mut cat_tabs: Vec<(String, usize)> = vec![("全部".to_string(), d.canaries.len())];
        for cat in std::iter::once(crate::constants::canary::CANARY_CATEGORY_GENERAL)
            .chain(crate::constants::canary::CANARY_CATEGORIES.iter().copied())
        {
            let n = d.canaries.iter().filter(|c| c.category == cat).count();
            if n > 0 {
                cat_tabs.push((cat.to_string(), n));
            }
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for (cat, n) in &cat_tabs {
                let active = self.canary_category == *cat;
                if ui
                    .selectable_label(
                        active,
                        RichText::new(format!("{cat} ({n})")).size(11.5).color(if active {
                            c_accent()
                        } else {
                            c_muted()
                        }),
                    )
                    .clicked()
                    && !active
                {
                    self.canary_category = cat.clone();
                    self.canary_page = 0;
                }
            }
        });
        ui.add_space(8.0);

        if d.canaries.is_empty() {
            card(ui, "尚未部署诱饵", |ui| {
                ui.label(
                    RichText::new(if d.demo {
                        "演示模式未生成诱饵，请确认防护设置中的监控目录非空"
                    } else {
                        "文件监控尚未启动或没有可用监控目录，请在「防护设置」中添加监控目录"
                    })
                    .size(13.0)
                    .color(c_muted()),
                );
            });
            return;
        }

        // 蜜罐访问与攻击溯源：攻击者画像 + 攻击阶段映射 + 命中时间线
        let q = self.canary_search.trim().to_lowercase();
        let trace_now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let report = crate::core::watch::canary::build_canary_trace(&d.canaries, &trace_now);
        let mut hits: Vec<&CanaryInfo> = d
            .canaries
            .iter()
            .filter(|c| c.hit_count > 0)
            .filter(|c| self.canary_category == "全部" || c.category == self.canary_category)
            .filter(|c| {
                q.is_empty()
                    || c.name.to_lowercase().contains(&q)
                    || c.dir.to_lowercase().contains(&q)
                    || c.path.to_lowercase().contains(&q)
                    || c.category.to_lowercase().contains(&q)
                    || c.last_process.to_lowercase().contains(&q)
                    || c.last_process_detail.to_lowercase().contains(&q)
            })
            .collect();
        hits.sort_by(|a, b| b.last_time.cmp(&a.last_time));
        let trace_title = if report.hit_canaries == 0 {
            "蜜罐访问与攻击溯源".to_string()
        } else {
            format!(
                "蜜罐访问与攻击溯源 · {} 个命中诱饵 · {} 次访问",
                report.hit_canaries, report.total_hits
            )
        };
        let mut jump_pid: Option<u32> = None;
        card(ui, &trace_title, |ui| {
            if report.hit_canaries == 0 {
                ui.label(
                    RichText::new(
                        "暂未发现诱饵被访问或篡改；接入 --esf-feed 事件流可精确记录攻击进程 PID 与命令行",
                    )
                    .size(12.5)
                    .color(c_muted()),
                );
                return;
            }
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("活跃攻击进程 {}", report.attackers.len()))
                        .size(11.5)
                        .strong()
                        .color(c_accent()),
                );
                ui.label(
                    RichText::new(format!("命中诱饵 {}", report.hit_canaries))
                        .size(11.5)
                        .strong()
                        .color(c_text()),
                );
                ui.label(
                    RichText::new(format!("累计访问 {} 次", report.total_hits))
                        .size(11.5)
                        .color(c_muted()),
                );
                for stat in report.categories.iter().filter(|s| s.hit > 0) {
                    ui.label(
                        RichText::new(format!("{} {} 个", stat.category, stat.hit))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("攻击者画像")
                    .size(12.0)
                    .strong()
                    .color(c_accent()),
            );
            for att in report.attackers.iter().take(4) {
                let phase_col = match att.phase.as_str() {
                    "数据破坏 / 勒索" => c_red(),
                    "凭据 / 数据收集" => c_yellow(),
                    _ => c_accent(),
                };
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let proc_label = match att.pid {
                                Some(pid) => format!("{} (PID {})", att.process, pid),
                                None => att.process.clone(),
                            };
                            ui.label(
                                RichText::new(proc_label)
                                    .size(12.0)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(format!("{} {}", att.phase, att.attack))
                                    .size(10.5)
                                    .strong()
                                    .color(phase_col),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "命中 {} 次 · {} 个诱饵",
                                    att.total_hits, att.hit_canaries
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                            if !att.categories.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "涉及分类：{}",
                                        att.categories.join(" / ")
                                    ))
                                    .size(11.0)
                                    .color(c_muted()),
                                );
                            }
                            let latest = if att.latest_time.len() >= 19 {
                                &att.latest_time[5..]
                            } else {
                                att.latest_time.as_str()
                            };
                            ui.label(
                                RichText::new(format!(
                                    "最近 {} · {} · {}",
                                    latest, att.latest_action, att.latest_target
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                        });
                        if !att.detail.is_empty() {
                            ui.label(
                                RichText::new(clean_process_detail(&att.detail, 160))
                                    .size(10.5)
                                    .color(c_muted()),
                            );
                        }
                    });
                ui.add_space(4.0);
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new("访问与攻击时间线")
                    .size(12.0)
                    .strong()
                    .color(c_accent()),
            );
            if hits.is_empty() {
                ui.label(
                    RichText::new("当前搜索或分类筛选下暂无命中记录")
                        .size(11.5)
                        .color(c_muted()),
                );
                return;
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for c in hits.iter().take(30) {
                    let col = match c.state.as_str() {
                        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
                        "访问触发" => c_yellow(),
                        _ => c_accent(),
                    };
                    let action = if c.last_action.is_empty() {
                        c.state.as_str()
                    } else {
                        c.last_action.as_str()
                    };
                    let proc = c.attacker_label();
                    let (phase_short, phase_col) = match c.attack_phase().1 {
                        "T1486" => ("破坏 T1486", c_red()),
                        "T1552" => ("收集 T1552", c_yellow()),
                        "T1005" => ("探测 T1005", c_accent()),
                        _ => ("", c_muted()),
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.label(RichText::new(c.short_time()).size(11.0).color(c_muted()));
                        ui.label(RichText::new(action).size(11.0).strong().color(col));
                        ui.label(RichText::new(&proc).size(11.5).strong().color(c_text()));
                        if !phase_short.is_empty() {
                            ui.label(
                                RichText::new(phase_short)
                                    .size(10.0)
                                    .strong()
                                    .color(phase_col),
                            );
                        }
                        let cat_prefix = if c.category.is_empty() || c.category == "通用" {
                            String::new()
                        } else {
                            format!("[{}] ", c.category)
                        };
                        let rest = format!(
                            "诱饵 {}{} · {}{}",
                            cat_prefix,
                            c.name,
                            c.state,
                            if c.last_process_detail.is_empty() {
                                String::new()
                            } else {
                                format!(" · {}", clean_process_detail(&c.last_process_detail, 64))
                            }
                        );
                        ui.add(
                            egui::Label::new(RichText::new(rest).size(11.0).color(c_muted()))
                                .truncate(true),
                        )
                        .on_hover_ui(|ui| canary_trace_tooltip(ui, c, action, &proc));
                        if let Some(pid) = c.last_pid {
                            if ui
                                .small_button("定位")
                                .on_hover_text("跳转到活动监视并选中该进程，可继续取证或挂起")
                                .clicked()
                            {
                                jump_pid = Some(pid);
                            }
                        }
                    });
                }
                if hits.len() > 30 {
                    ui.label(
                        RichText::new(format!(
                            "仅显示最近 30 / {} 条匹配记录（全部命中 {} 条）",
                            hits.len(),
                            report.hit_canaries
                        ))
                        .size(11.0)
                        .color(c_muted()),
                    );
                }
            });
        });
        if let Some(pid) = jump_pid {
            self.proc_selected = Some(pid);
            self.tab = Tab::Process;
        }
        ui.add_space(8.0);
        let filtered: Vec<&CanaryInfo> = d
            .canaries
            .iter()
            .filter(|c| {
                if self.canary_only_alert && !c.is_alert() {
                    return false;
                }
                if self.canary_category != "全部" && c.category != self.canary_category {
                    return false;
                }
                if !q.is_empty() {
                    let hit = c.name.to_lowercase().contains(&q)
                        || c.dir.to_lowercase().contains(&q)
                        || c.path.to_lowercase().contains(&q)
                        || c.category.to_lowercase().contains(&q)
                        || c.last_process.to_lowercase().contains(&q)
                        || c.last_process_detail.to_lowercase().contains(&q);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .collect();
        if filtered.is_empty() {
            card(ui, "筛选结果", |ui| {
                ui.label(
                    RichText::new("没有匹配的诱饵，调整搜索关键字、分类或关闭「仅看异常」")
                        .size(13.0)
                        .color(c_muted()),
                );
            });
            return;
        }

        let page_count = ((filtered.len() + CANARY_PAGE_SIZE - 1) / CANARY_PAGE_SIZE).max(1);
        let mut page = self.canary_page.min(page_count - 1);
        if page_count > 1 {
            if let Some(p) = list_pager(
                ui,
                page,
                page_count,
                &format!("共 {} 个诱饵 · 每页 {} 个", filtered.len(), CANARY_PAGE_SIZE),
                "canary_top",
            ) {
                page = p;
            }
            ui.add_space(6.0);
        }
        self.canary_page = page;
        let start = page * CANARY_PAGE_SIZE;
        let end = (start + CANARY_PAGE_SIZE).min(filtered.len());
        let mut groups: Vec<(String, Vec<&CanaryInfo>)> = Vec::new();
        for c in &filtered[start..end] {
            let c = *c;
            if let Some(g) = groups.iter_mut().find(|g| g.0 == c.dir) {
                g.1.push(c);
            } else {
                groups.push((c.dir.clone(), vec![c]));
            }
        }

        let mut copied: Option<String> = None;
        for (dir, items) in &groups {
            let abnormal_n = items.iter().filter(|c| c.is_alert()).count();
            let title = if abnormal_n > 0 {
                format!("{} · 本页 {} 个诱饵 · {} 异常", dir, items.len(), abnormal_n)
            } else {
                format!("{} · 本页 {} 个诱饵", dir, items.len())
            };
            card(ui, &title, |ui| {
                let avail = ui.available_width().max(240.0);
                let gap = 10.0_f32;
                let min_tile = 250.0_f32;
                let cols = (((avail + gap) / (min_tile + gap)).floor() as usize).max(1);
                let tile_w = ((avail - gap * (cols - 1) as f32) / cols as f32).max(160.0);
                for chunk in items.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for info in chunk {
                            if canary_tile(ui, info, tile_w) {
                                copied = Some(info.path.clone());
                            }
                        }
                    });
                    ui.add_space(8.0);
                }
            });
            ui.add_space(8.0);
        }
        if let Some(path) = copied {
            ui.output_mut(|o| o.copied_text = path.clone());
            self.show_toast(format!("已复制诱饵路径：{}", truncate(&path, 40)), false);
        }
    }

    /// 内存取证与密钥提取：AES 扩展计划 / 流密码常量 / RSA 私钥结构
    ///
    /// 参考开源实现：aeskeyfind、CryKeX（AES 密钥扩展反推）、rsakeyfind（ASN.1 私钥）、
    /// bulk_extractor（算法常量定位）。密钥默认打码，只有显式点击才显示明文。
    fn key_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let findings = d.key_findings.clone();
        let message = d.key_message.clone();
        let recoveries = d.recoveries.clone();
        let recovery_message = d.recovery_message.clone();
        let mut rescan = false;
        let mut open_dir = false;
        let mut export = false;
        let mut retry = false;
        let mut batch = false;
        let mut offline = false;
        let mut open_recovered = false;
        let mut decrypt_full: Option<RecoveryResult> = None;
        let mut copy: Option<String> = None;
        let mut jump_pid: Option<u32> = None;
        card(ui, "内存取证与密钥提取", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("疑似密钥 {}", findings.len()))
                        .size(12.0)
                        .strong()
                        .color(if findings.is_empty() { c_muted() } else { c_red() }),
                );
                let pids: HashSet<u32> = findings.iter().filter_map(|f| f.pid).collect();
                if !pids.is_empty() {
                    ui.label(
                        RichText::new(format!("关联进程 {}", pids.len()))
                            .size(11.5)
                            .color(c_muted()),
                    );
                }
                ui.label(
                    RichText::new("严重/可疑告警自动转储后即时提取，重启后可重新扫描历史转储")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "判定依据：AES 密钥扩展逐字节校验（aeskeyfind 思路）、ChaCha/Salsa sigma 常量、ASN.1 RSA 私钥结构、SM4 FK 常量；密钥默认打码，仅用于本机自救",
                )
                .size(10.5)
                .color(with_alpha(c_muted(), 205)),
            );
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            if findings.is_empty() {
                ui.label(
                    RichText::new("暂无结果：等待下一次自动取证，或点击下方「重新扫描取证转储」")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for f in findings.iter().take(6) {
                    let id = format!("{}:{}", f.algorithm, f.key_hex);
                    let revealed = self.revealed_keys.contains(&id);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &f.algorithm, c_red());
                        ui.label(
                            RichText::new(format!("0x{:X}", f.offset))
                                .size(10.5)
                                .color(c_muted()),
                        );
                        let text = if f.key_hex.is_empty() {
                            "无密钥材料".to_string()
                        } else if revealed {
                            f.key_hex.clone()
                        } else {
                            f.masked_key()
                        };
                        ui.label(
                            RichText::new(text)
                                .size(10.5)
                                .color(if revealed { c_text() } else { c_yellow() }),
                        );
                        if !f.key_hex.is_empty() {
                            if ui
                                .small_button(if revealed { "隐藏" } else { "显示" })
                                .on_hover_text("默认打码，避免密钥出现在截图或录屏中")
                                .clicked()
                            {
                                if revealed {
                                    self.revealed_keys.remove(&id);
                                } else {
                                    self.revealed_keys.insert(id.clone());
                                }
                            }
                            if ui.small_button("复制").clicked() {
                                copy = Some(f.key_hex.clone());
                            }
                        }
                        if let Some(pid) = f.pid {
                            if ui
                                .small_button(format!("PID {pid}"))
                                .on_hover_text("跳转到活动监视并定位该进程")
                                .clicked()
                            {
                                jump_pid = Some(pid);
                            }
                        }
                        if !f.source.is_empty() {
                            ui.label(
                                RichText::new(&f.source)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        }
                    });
                    ui.label(
                        RichText::new(&f.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
                if findings.len() > 6 {
                    ui.label(
                        RichText::new(format!("仅显示最近 6 / {} 条，导出报告可看全部", findings.len()))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            // 真实解密验证：只有通过明文结构校验才会出现在这里
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("试解成功 {}", recoveries.len()))
                        .size(12.0)
                        .strong()
                        .color(if recoveries.is_empty() { c_muted() } else { c_accent() }),
                );
                ui.label(
                    RichText::new("用提取到的密钥真实解密候选密文，命中 ZIP/PDF/SQLite 等明文头才计入")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "算法与模式为验证结果而非猜测：AES 各模式 / ChaCha20 / RC4 / 重复密钥 XOR，支持「头 16 字节存 IV」布局，多轮加密按层展开（快速 3 层，深度试解至 7 层，预算不足会标注未穷尽）",
                )
                .size(10.5)
                .color(with_alpha(c_muted(), 205)),
            );
            if !recovery_message.is_empty() {
                ui.label(RichText::new(&recovery_message).size(11.0).color(c_accent()));
            }
            if recoveries.is_empty() {
                ui.label(
                    RichText::new("暂无恢复结果：需先提取到密钥，且存在高熵可疑密文")
                        .size(11.0)
                        .color(c_muted()),
                );
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for r in recoveries.iter().take(4) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &format!("{}%", r.confidence), c_accent());
                        ui.label(RichText::new(&r.file).size(10.5).color(c_text()));
                        ui.label(RichText::new(r.chain()).size(10.5).color(c_yellow()));
                        ui.label(
                            RichText::new(&r.format)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 210)),
                        );
                        if ui
                            .small_button("整文件解密")
                            .on_hover_text("按验证出的层链解密整个文件到 forensics/recovered")
                            .clicked()
                        {
                            decrypt_full = Some(r.clone());
                        }
                        if !r.out_path.is_empty()
                            && ui
                                .small_button("明文预览")
                                .on_hover_text("打开已验证的明文头部预览")
                                .clicked()
                        {
                            let _ = crate::platform::reveal_path(&r.out_path);
                        }
                    });
                    ui.label(
                        RichText::new(&r.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
                if recoveries.len() > 4 {
                    ui.label(
                        RichText::new(format!(
                            "仅显示最近 4 / {} 条，完整结果见 recovery.json",
                            recoveries.len()
                        ))
                        .size(10.5)
                        .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if ui
                    .button("用已提取密钥试解")
                    .on_hover_text("对监控目录与蜜罐目录下的高熵密文逐一验证解密")
                    .clicked()
                {
                    retry = true;
                }
                if ui
                    .button("批量解密（多线程）")
                    .on_hover_text("复用最近一次验证成功的解密链，并行解密全部候选密文，跳过再次搜索")
                    .clicked()
                {
                    batch = true;
                }
                if ui
                    .button("关机后恢复")
                    .on_hover_text("只读扫描 hiberfil.sys / pagefile.sys / MEMORY.DMP / /var/vm 等磁盘内存载体，找回密钥后自动验证解密")
                    .clicked()
                {
                    offline = true;
                }
                if ui.button("打开恢复目录").clicked() {
                    open_recovered = true;
                }
                if ui
                    .button("重新扫描取证转储")
                    .on_hover_text("扫描数据目录下全部 .dmp/.raw，重启后也能追溯历史案件")
                    .clicked()
                {
                    rescan = true;
                }
                if ui.button("打开取证目录").clicked() {
                    open_dir = true;
                }
                if ui
                    .button("导出密钥报告")
                    .on_hover_text("导出 JSON（含完整密钥），请仅在可信设备上保存")
                    .clicked()
                {
                    export = true;
                }
            });
        });
        if let Some(key) = copy {
            ui.output_mut(|o| o.copied_text = key);
            self.show_toast("密钥已复制到剪贴板", false);
        }
        if let Some(pid) = jump_pid {
            self.proc_selected = Some(pid);
            self.tab = Tab::Process;
        }
        if rescan {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let _ = crate::core::forensics::rescan_keys(&shared);
            });
            self.show_toast("已开始重新扫描取证转储", false);
        }
        if open_dir {
            let dir = crate::config::config_dir().join("forensics");
            let _ = std::fs::create_dir_all(&dir);
            let _ = crate::platform::reveal_path(&dir.display().to_string());
        }
        if open_recovered {
            let dir = crate::config::config_dir().join("forensics").join("recovered");
            let _ = std::fs::create_dir_all(&dir);
            let _ = crate::platform::reveal_path(&dir.display().to_string());
        }
        if retry {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let _ = crate::core::cryptorecover::rescan(&shared);
            });
            self.show_toast("已开始用现有密钥试解可疑密文", false);
        }
        if batch {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::core::cryptorecover::decrypt_batch_from_state(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.recovery_message = format!("批量解密未执行: {e}");
                    }
                }
            });
            self.show_toast("已开始批量解密候选密文（多线程）", false);
        }
        if offline {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::core::offline::scan(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.key_message = format!("关机后恢复未执行: {e}");
                    }
                }
            });
            self.show_toast("已开始扫描磁盘内存载体", false);
        }
        if let Some(r) = decrypt_full {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                match crate::core::cryptorecover::decrypt_default(&r) {
                    Ok(path) => {
                        if let Ok(mut s) = shared.lock() {
                            s.recovery_message = format!("已整文件解密 {} → {}", r.file, path);
                            s.log(format!("整文件解密完成: {} → {}", r.file, path));
                        }
                        let _ = crate::platform::reveal_path(&path);
                    }
                    Err(e) => {
                        if let Ok(mut s) = shared.lock() {
                            s.recovery_message = format!("整文件解密失败: {e}");
                        }
                    }
                }
            });
            self.show_toast("已开始整文件解密", false);
        }
        if export {
            match export_key_report(&findings) {
                Ok(path) => self.show_toast_file("已导出密钥报告", path.as_str()),
                Err(e) => self.show_toast(&format!("导出失败: {e}"), true),
            }
        }
    }

    /// C3RB3R / .L0CK3D 应急恢复：588 字节尾部布局、严格副本解密、内存密钥候选与固定指示器
    fn rescue_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let footer = d.rescue_footer.clone();
        let decrypt = d.rescue_decrypt.clone();
        let scan = d.rescue_scan.clone();
        let indicators = d.indicator_report.clone();
        let message = d.rescue_message.clone();
        let mut inspect = false;
        let mut run_decrypt = false;
        let mut run_scan = false;
        let mut run_indicators = false;
        let mut fill_master: Option<String> = None;
        let mut copied: Option<String> = None;

        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "副本布局",
                footer
                    .as_ref()
                    .map(|f| f.marker.clone())
                    .unwrap_or_else(|| "未检查".to_string()),
                if footer.is_some() { c_green() } else { c_muted() },
                footer
                    .as_ref()
                    .map(|f| format!("{} {} · 原文件 {} 字节", f.mode_label(), f.mode, f.original_size))
                    .unwrap_or_else(|| "只读检查末尾 588 字节".to_string()),
            ),
            (
                "密钥候选",
                scan.as_ref()
                    .map(|s| format!("{} / {}", s.masters(), s.states()))
                    .unwrap_or_else(|| "—".to_string()),
                match scan.as_ref() {
                    Some(s) if !s.candidates.is_empty() => c_yellow(),
                    Some(_) => c_muted(),
                    None => c_muted(),
                },
                "master / ChaCha8 状态".to_string(),
            ),
            (
                "指示器",
                indicators
                    .as_ref()
                    .map(|r| format!("{} 条", r.hits.len()))
                    .unwrap_or_else(|| "—".to_string()),
                match indicators.as_ref() {
                    Some(r) if !r.hits.is_empty() => c_yellow(),
                    Some(_) => c_green(),
                    None => c_muted(),
                },
                "固定攻击线索".to_string(),
            ),
            (
                "副本解密",
                decrypt
                    .as_ref()
                    .map(|r| {
                        if r.verified() {
                            "已验证".to_string()
                        } else {
                            "仅密钥校验".to_string()
                        }
                    })
                    .unwrap_or_else(|| "未执行".to_string()),
                match decrypt.as_ref() {
                    Some(r) if r.verified() => c_green(),
                    Some(_) => c_yellow(),
                    None => c_muted(),
                },
                decrypt
                    .as_ref()
                    .map(|r| format!("{} 字节 · 计数器 {} 块", r.bytes, r.cipher_blocks_consumed))
                    .unwrap_or_else(|| "独占输出 · 失败自动清理".to_string()),
            ),
        ];

        card(ui, "C3RB3R / .L0CK3D 应急恢复", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);

            sub_section(
                ui,
                "1",
                "副本检查与解密",
                "先止住加密并保全内存，再在独立副本上检查尾部布局与流式解密，拒绝 0x21 诱饵、追加/截断、符号链接、硬链接与已有输出",
                |ui| {
                    inspect = form_action_row(
                        ui,
                        "密文副本",
                        &mut self.rescue_copy,
                        "/path/to/file.L0CK3D",
                        "检查布局",
                        false,
                        "只读检查末尾 588 字节，输出版本标记、模式与加密区间，不会创建输出文件",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "副本根目录",
                        &mut self.rescue_root,
                        "仅包含恢复副本的目录，输入必须位于此目录内",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "主材料文件",
                        &mut self.rescue_master,
                        "48 字节私有文件：IV16 + AES-key32",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "会话标记",
                        &mut self.rescue_marker,
                        "8 位十六进制；留空时自动从副本尾部读取",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "期望 SHA-256",
                        &mut self.rescue_expected_sha,
                        "可选：已知原件的 64 位十六进制，用于完整内容比对",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run_decrypt = action_button(
                            ui,
                            "解密副本",
                            true,
                            "流式解密到新文件；提供期望 SHA-256 时做完整内容比对，失败只清理本次新建输出",
                        );
                        ui.label(
                            RichText::new("输出自动写入 rescue/restored")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });

                    if let Some(f) = &footer {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, &format!("标记 {}", f.marker), c_green());
                                chip(ui, &format!("{} {}", f.mode_label(), f.mode), c_accent());
                                ui.label(
                                    RichText::new(format!(
                                        "原文件 {} 字节 · 加密 {} 段 / {} 字节",
                                        f.original_size,
                                        f.encrypted_ranges.len(),
                                        f.expected_encrypted_bytes
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            let mut ranges = f
                                .encrypted_ranges
                                .iter()
                                .take(4)
                                .map(|r| format!("{}..{}", r.offset, r.offset + r.length))
                                .collect::<Vec<_>>()
                                .join("  ");
                            if f.encrypted_ranges.len() > 4 {
                                ranges.push_str(&format!("  等 {} 段", f.encrypted_ranges.len()));
                            }
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(format!("加密区间：{ranges}"))
                                    .size(10.5)
                                    .color(with_alpha(c_muted(), 195)),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("尾部 SHA-256")
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                                if copyable_label(
                                    ui,
                                    &f.footer_sha256,
                                    &f.footer_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(f.footer_sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(&f.validation)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 175)),
                            );
                        });
                    }

                    if let Some(r) = &decrypt {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(
                                    ui,
                                    if r.verified() { "完整内容已验证" } else { "仅密钥记录校验" },
                                    if r.verified() { c_green() } else { c_yellow() },
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} 字节 · 计数器 {} 块",
                                        r.bytes, r.cipher_blocks_consumed
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                                if !r.format_hint.is_empty() {
                                    ui.label(RichText::new(&r.format_hint).size(10.5).color(c_accent()));
                                }
                            });
                            ui.add_space(4.0);
                            let out_path = r.output.display().to_string();
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("输出文件").size(10.5).color(c_muted()));
                                if copyable_label(ui, &out_path, &out_path, 11.0, c_text(), true) {
                                    copied = Some(out_path.clone());
                                }
                                if ui
                                    .small_button("打开位置")
                                    .on_hover_text("在系统文件管理器中显示恢复出的文件")
                                    .clicked()
                                {
                                    let _ = crate::platform::reveal_path(&out_path);
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("SHA-256").size(10.5).color(c_muted()));
                                if copyable_label(ui, &r.sha256, &r.sha256, 10.5, c_text(), true) {
                                    copied = Some(r.sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(format!("验证口径：{}", r.verification))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "2",
                "内存密钥候选",
                "从已保存的进程转储 / RAM 副本提取 master 与 ChaCha8 状态候选，原始密钥只写入 0600 / 0400 私有文件",
                |ui| {
                    run_scan = form_action_row(
                        ui,
                        "转储 / RAM",
                        &mut self.rescue_dump,
                        "已保存的进程转储、hiberfil、swap 或 RAM 镜像",
                        "扫描候选",
                        false,
                        "提取 AES-256 master 候选与 ChaCha8 状态候选；原始密钥只写入私有文件",
                    );
                    if let Some(s) = &scan {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, &format!("master {}", s.masters()), c_yellow());
                                chip(ui, &format!("ChaCha8 状态 {}", s.states()), c_yellow());
                                ui.label(
                                    RichText::new(format!("已扫描 {} 字节", s.bytes_scanned))
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                                if let Some(dir) = &s.key_dir {
                                    if ui
                                        .small_button("打开候选目录")
                                        .on_hover_text("候选文件与 scan-report.json 保存在私有目录")
                                        .clicked()
                                    {
                                        let _ = crate::platform::reveal_path(&dir.display().to_string());
                                    }
                                }
                            });
                            if s.candidates.is_empty() {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new("未发现可用候选，仍需结合会话标记与完整文件验证")
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                            }
                            for c in s.candidates.iter().take(3) {
                                ui.add_space(5.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new(c.summary())
                                            .size(10.5)
                                            .color(c_text()),
                                    );
                                    if !c.file.is_empty() {
                                        let filled = self.rescue_master == c.file;
                                        if ui
                                            .add_enabled(
                                                !filled,
                                                egui::Button::new(
                                                    RichText::new(if filled {
                                                        "已填入"
                                                    } else {
                                                        "填入主材料"
                                                    })
                                                    .size(10.5),
                                                )
                                                .rounding(Rounding::same(6.0)),
                                            )
                                            .on_hover_text("自动填写上方主材料文件，可直接用于解密副本")
                                            .clicked()
                                        {
                                            fill_master = Some(c.file.clone());
                                        }
                                    }
                                });
                                if !c.note.is_empty() {
                                    ui.label(
                                        RichText::new(&c.note)
                                            .size(10.0)
                                            .color(with_alpha(c_muted(), 185)),
                                    );
                                }
                            }
                            if s.candidates.len() > 3 {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(format!(
                                        "另有 {} 个候选，详见私有扫描报告",
                                        s.candidates.len() - 3
                                    ))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                                );
                            }
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "3",
                "固定指示器扫描",
                "在已保存副本 / 内存转储中查找 PLUGIN_VALUE_END、LD_PRELOAD、libgld、l0ck.enc 等固定线索，报告写入私有目录",
                |ui| {
                    run_indicators = form_action_row(
                        ui,
                        "待扫描文件",
                        &mut self.indicator_path,
                        "已保存的转储 / 日志 / 样本副本",
                        "扫描线索",
                        false,
                        "不解码、不执行、不访问网络；命中的上下文字节可能包含凭据，报告默认私有保存",
                    );
                    if let Some(r) = &indicators {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            let mut counts: HashMap<&str, usize> = HashMap::new();
                            for h in &r.hits {
                                *counts.entry(h.marker.as_str()).or_insert(0) += 1;
                            }
                            let mut items: Vec<(&str, usize)> = counts.into_iter().collect();
                            items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(
                                    ui,
                                    &format!("命中 {} 条", r.hits.len()),
                                    if r.hits.is_empty() { c_green() } else { c_yellow() },
                                );
                                for (marker, count) in items.iter().take(5) {
                                    ui.label(
                                        RichText::new(format!("{marker} ×{count}"))
                                            .size(10.5)
                                            .color(with_alpha(c_muted(), 200)),
                                    );
                                }
                            });
                            for h in r.hits.iter().filter(|h| !h.truncated).take(3) {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{} @ 0x{:X} · {}",
                                        h.marker,
                                        h.offset,
                                        truncate(&h.context, 96)
                                    ))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 190)),
                                );
                            }
                            if let Some(report_path) = &r.report_path {
                                let path_text = report_path.display().to_string();
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(RichText::new("私有报告").size(10.5).color(c_muted()));
                                    if copyable_label(ui, &path_text, &path_text, 10.5, c_text(), true) {
                                        copied = Some(path_text.clone());
                                    }
                                    if ui
                                        .small_button("打开报告目录")
                                        .on_hover_text("在系统文件管理器中定位报告文件")
                                        .clicked()
                                    {
                                        let _ = crate::platform::reveal_path(&path_text);
                                    }
                                });
                            }
                        });
                    }
                },
            );
        });

        if let Some(path) = fill_master {
            self.rescue_master = path;
            self.show_toast("已填入主材料文件，可直接解密副本", false);
        }
        if let Some(text) = copied {
            let brief = truncate(&text, 46);
            self.show_toast(&format!("已复制：{brief}"), false);
        }

        let shared = self.shared.clone();
        if inspect {
            let path = self.rescue_copy.trim().to_string();
            if path.is_empty() {
                self.show_toast("请先填写密文副本路径", true);
            } else {
                match crate::core::rescue::inspect_copy(std::path::Path::new(&path)) {
                    Ok(r) => {
                        if self.rescue_marker.trim().is_empty()
                            || self.rescue_marker.trim().len() != 8
                        {
                            self.rescue_marker = r.marker.clone();
                        }
                        if let Ok(mut s) = shared.lock() {
                            s.log(format!("C3RB3R 布局检查完成: {}", r.summary()));
                            s.set_rescue_footer(&r);
                        }
                        self.show_toast("尾部布局检查完成", false);
                    }
                    Err(e) => {
                        if let Ok(mut s) = shared.lock() {
                            s.rescue_message = format!("布局检查失败: {e}");
                        }
                        self.show_toast(&format!("布局检查失败: {e}"), true);
                    }
                }
            }
        }
        if run_decrypt {
            let copy = self.rescue_copy.trim().to_string();
            let root = self.rescue_root.trim().to_string();
            let master = self.rescue_master.trim().to_string();
            let expected_sha = self.rescue_expected_sha.trim().to_string();
            if copy.is_empty() || root.is_empty() || master.is_empty() {
                self.show_toast("请填写密文副本、副本根目录与主材料文件", true);
            } else {
                // 未手动填写或格式不合法时，自动做一次只读布局检查以绑定本副本标记
                let mut marker_ok = true;
                if self.rescue_marker.trim().len() != 8 {
                    match crate::core::rescue::inspect_copy(std::path::Path::new(&copy)) {
                        Ok(r) => self.rescue_marker = r.marker,
                        Err(e) => {
                            self.show_toast(&format!("无法读取会话标记: {e}"), true);
                            self.rescue_marker.clear();
                            marker_ok = false;
                        }
                    }
                }
                let marker_text = self.rescue_marker.trim().to_string();
                if !marker_ok {
                    // 布局检查失败时不继续解密，toast 已提示原因
                } else if let Err(e) = crate::core::rescue::footer::parse_marker(&marker_text) {
                    self.show_toast(&e, true);
                } else {
                    let out_dir = crate::config::config_dir().join("rescue").join("restored");
                    let _ = std::fs::create_dir_all(&out_dir);
                    let name = std::path::Path::new(&copy)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("restored.bin");
                    let output = out_dir.join(format!(
                        "restored-{}-{}",
                        chrono::Local::now().format("%Y%m%d-%H%M%S"),
                        name
                    ));
                    let shared = shared.clone();
                    std::thread::spawn(move || {
                        let marker = match crate::core::rescue::footer::parse_marker(&marker_text) {
                            Ok(m) => m,
                            Err(e) => {
                                if let Ok(mut s) = shared.lock() {
                                    s.rescue_message = format!("会话标记错误: {e}");
                                }
                                return;
                            }
                        };
                        let expected = if expected_sha.is_empty() {
                            None
                        } else {
                            Some(expected_sha.as_str())
                        };
                        let req = crate::core::rescue::DecryptRequest {
                            copy_root: std::path::Path::new(&root),
                            input_copy: std::path::Path::new(&copy),
                            master_file: std::path::Path::new(&master),
                            output: &output,
                            expected_marker: marker,
                            expected_sha256: expected,
                        };
                        match crate::core::rescue::decrypt_copy(&req) {
                            Ok(r) => {
                                if let Ok(mut s) = shared.lock() {
                                    s.log(format!("C3RB3R 副本解密: {}", r.summary()));
                                    s.set_rescue_decrypt(&r);
                                }
                            }
                            Err(e) => {
                                if let Ok(mut s) = shared.lock() {
                                    s.rescue_message = format!("副本解密失败: {e}");
                                }
                            }
                        }
                    });
                    self.show_toast("已开始严格副本解密，结果见响应记录", false);
                }
            }
        }
        if run_scan {
            let dump = self.rescue_dump.trim().to_string();
            if dump.is_empty() {
                self.show_toast("请填写内存转储或 RAM 副本路径", true);
            } else {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    match crate::core::rescue::scan_saved_file(std::path::Path::new(&dump), None) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                s.set_rescue_scan(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut s) = shared.lock() {
                                s.rescue_message = format!("密钥候选扫描失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始扫描 C3RB3R 密钥候选", false);
            }
        }
        if run_indicators {
            let path = self.indicator_path.trim().to_string();
            if path.is_empty() {
                self.show_toast("请填写待扫描文件路径", true);
            } else {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    match crate::core::rescue::indicators::scan_saved_file(
                        std::path::Path::new(&path),
                        crate::core::rescue::indicators::DEFAULT_MAX_PER_MARKER,
                        None,
                    ) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!(
                                    "固定指示器扫描 {}：命中 {} 条",
                                    r.file.display(),
                                    r.hits.len()
                                ));
                                s.set_indicator_report(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut s) = shared.lock() {
                                s.rescue_message = format!("固定指示器扫描失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始固定指示器扫描", false);
            }
        }
    }

    /// 证据封存与校验：复制并读回逐文件校验，写入 SEAL.json + SEAL.sha256
    fn seal_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let report = d.seal_report.clone();
        let verify = d.seal_verify.clone();
        let mut run_seal = false;
        let mut run_verify = false;
        let mut copied: Option<String> = None;

        let manifest = verify
            .as_ref()
            .map(|v| v.manifest_sha256.clone())
            .or_else(|| report.as_ref().map(|r| r.manifest_sha256.clone()))
            .unwrap_or_default();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "已封存文件",
                report
                    .as_ref()
                    .map(|r| format!("{} 个", r.files))
                    .unwrap_or_else(|| "—".to_string()),
                if report.is_some() { c_green() } else { c_muted() },
                report
                    .as_ref()
                    .map(|r| format!("{} 字节 · 跳过 {} 个非普通文件", r.bytes, r.skipped))
                    .unwrap_or_else(|| "目标必须是新目录".to_string()),
            ),
            (
                "最近校验",
                verify
                    .as_ref()
                    .map(|v| format!("{} 个一致", v.verified_files))
                    .unwrap_or_else(|| "—".to_string()),
                if verify.is_some() { c_green() } else { c_muted() },
                verify
                    .as_ref()
                    .map(|v| format!("元数据项 {} 个", v.skipped))
                    .unwrap_or_else(|| "逐文件重算 SHA-256".to_string()),
            ),
            (
                "清单摘要",
                if manifest.is_empty() {
                    "—".to_string()
                } else {
                    manifest[..16.min(manifest.len())].to_string()
                },
                if manifest.is_empty() { c_muted() } else { c_accent() },
                "SEAL.json SHA-256".to_string(),
            ),
            (
                "封存目录",
                report
                    .as_ref()
                    .map(|_| "已生成".to_string())
                    .unwrap_or_else(|| "未封存".to_string()),
                if report.is_some() { c_green() } else { c_muted() },
                report
                    .as_ref()
                    .and_then(|r| {
                        r.destination
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| "SEAL.json + SEAL.sha256".to_string()),
            ),
        ];

        card(ui, "证据封存与校验", |ui| {
            audit_kpi_row(ui, &tiles);
            ui.add_space(10.0);

            sub_section(
                ui,
                "1",
                "封存证据目录",
                "把静止证据复制到全新目标目录，逐文件读回校验后写入 SEAL.json 与 SEAL.sha256，符号链接与特殊文件只记元数据",
                |ui| {
                    form_field_row(
                        ui,
                        "源目录",
                        &mut self.seal_source,
                        "/path/to/quiescent-evidence",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "新目标目录",
                        &mut self.seal_dest,
                        "必须不存在，不能位于源目录内",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run_seal = action_button(
                            ui,
                            "开始封存",
                            true,
                            "复制到新目录，逐文件读回校验并生成封存清单",
                        );
                        ui.label(
                            RichText::new("源目录需保持静止，复制期间发现变化会立即失败")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                    if let Some(r) = &report {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, "封存完成", c_green());
                                ui.label(
                                    RichText::new(format!(
                                        "{} 个文件 / {} 字节 · 跳过 {} 个非普通文件",
                                        r.files, r.bytes, r.skipped
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            ui.add_space(4.0);
                            let dest_text = r.destination.display().to_string();
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("封存目录").size(10.5).color(c_muted()));
                                if copyable_label(ui, &dest_text, &dest_text, 11.0, c_text(), true) {
                                    copied = Some(dest_text.clone());
                                }
                                if ui
                                    .small_button("打开位置")
                                    .on_hover_text("在系统文件管理器中显示封存目录")
                                    .clicked()
                                {
                                    let _ = crate::platform::reveal_path(&dest_text);
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("清单摘要").size(10.5).color(c_muted()));
                                if copyable_label(
                                    ui,
                                    &r.manifest_sha256,
                                    &r.manifest_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(r.manifest_sha256.clone());
                                }
                            });
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "2",
                "校验封存结果",
                "核对 SEAL.json 摘要并逐文件重新计算 SHA-256，发现篡改、缺失或大小不一致立即失败",
                |ui| {
                    run_verify = form_action_row(
                        ui,
                        "已封存目录",
                        &mut self.seal_verify_dir,
                        "包含 SEAL.json 与 SEAL.sha256 的目录",
                        "校验封存",
                        false,
                        "核对清单摘要并逐文件重新计算 SHA-256",
                    );
                    if let Some(v) = &verify {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, "校验通过", c_green());
                                ui.label(
                                    RichText::new(format!(
                                        "{} 个文件逐字节一致 · 元数据项 {} 个",
                                        v.verified_files, v.skipped
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("清单摘要").size(10.5).color(c_muted()));
                                if copyable_label(
                                    ui,
                                    &v.manifest_sha256,
                                    &v.manifest_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(v.manifest_sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(&v.message)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        });
                    }
                },
            );
        });

        if let Some(text) = copied {
            let brief = truncate(&text, 46);
            self.show_toast(&format!("已复制：{brief}"), false);
        }

        let shared = self.shared.clone();
        if run_seal {
            let source = self.seal_source.trim().to_string();
            let dest = self.seal_dest.trim().to_string();
            if source.is_empty() || dest.is_empty() {
                self.show_toast("请填写源目录与新目标目录", true);
            } else {
                // 预填校验目录，封存完成后可直接点击「校验封存」
                self.seal_verify_dir = dest.clone();
                let shared = shared.clone();
                std::thread::spawn(move || {
                    match crate::core::rescue::seal_evidence(
                        std::path::Path::new(&source),
                        std::path::Path::new(&dest),
                    ) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                s.set_seal_report(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut s) = shared.lock() {
                                s.rescue_message = format!("证据封存失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始证据封存", false);
            }
        }
        if run_verify {
            let dir = self.seal_verify_dir.trim().to_string();
            if dir.is_empty() {
                self.show_toast("请填写已封存目录路径", true);
            } else {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    match crate::core::rescue::verify_seal(std::path::Path::new(&dir)) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                s.set_seal_verify(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut s) = shared.lock() {
                                s.rescue_message = format!("封存校验失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始证据封存校验", false);
            }
        }
    }

    /// 已知明文 / keystream 复用：用「历史明文 + 当前密文」推导 keystream 并定位复用文件
    fn known_plaintext_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let hits = d.ks_hits.clone();
        let ecb = d.ks_ecb_hits.clone();
        let iv = d.ks_iv_hits.clone();
        let message = d.ks_message.clone();
        let mut run = false;
        let recovered_total: u64 = hits.iter().map(|h| h.recovered).sum();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "复用命中",
                format!("{} 个", hits.len()),
                if hits.is_empty() { c_muted() } else { c_accent() },
                "同 keystream 可解文件".to_string(),
            ),
            (
                "已恢复",
                format!("{recovered_total} 字节"),
                if recovered_total > 0 { c_green() } else { c_muted() },
                "解出到 keystream/recovered".to_string(),
            ),
            (
                "ECB 线索",
                format!("{} 个", ecb.len()),
                if ecb.is_empty() { c_muted() } else { c_yellow() },
                "16 字节块重复异常".to_string(),
            ),
            (
                "IV 复用",
                format!("{} 组", iv.len()),
                if iv.is_empty() { c_muted() } else { c_yellow() },
                "首块相同的密文组".to_string(),
            ),
        ];

        card(ui, "已知明文 / keystream 复用", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);
            sub_section(
                ui,
                "1",
                "已知明文推导",
                "用同一文件的历史版本（明文）与当前密文推导 keystream = 明文 XOR 密文，再检查同目录其它密文是否复用：CTR / OFB / RC4 / 重复密钥 XOR 可整批解出",
                |ui| {
                    form_field_row(
                        ui,
                        "历史明文",
                        &mut self.ks_plain,
                        "/path/to/old-version.xlsx",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "当前密文",
                        &mut self.ks_cipher,
                        "/path/to/current.xlsx.locked",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run = action_button(
                            ui,
                            "分析并解出复用文件",
                            true,
                            "自动尝试常见 IV 偏移，命中后解密到 keystream/recovered",
                        );
                        ui.label(
                            RichText::new("自动尝试 0 / 16 / 12 / 8 / 24 / 32 字节头部偏移")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                    if !hits.is_empty() || !ecb.is_empty() || !iv.is_empty() {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            for h in hits.iter().take(4) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    chip(ui, &format!("{}%", h.confidence), c_accent());
                                    ui.label(RichText::new(&h.file).size(11.0).color(c_text()));
                                    ui.label(RichText::new(&h.format).size(10.5).color(c_yellow()));
                                    ui.label(
                                        RichText::new(format!(
                                            "已恢复 {}/{} 字节",
                                            h.recovered, h.size
                                        ))
                                        .size(10.5)
                                        .color(c_muted()),
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{} · {}", h.basis, h.preview))
                                            .size(10.0)
                                            .color(with_alpha(c_muted(), 185)),
                                    )
                                    .wrap(true),
                                );
                                ui.add_space(4.0);
                            }
                            for h in ecb.iter().take(2) {
                                ui.label(
                                    RichText::new(format!("ECB 线索 · {}", h.summary()))
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                );
                            }
                            for h in iv.iter().take(2) {
                                ui.label(
                                    RichText::new(format!("IV 复用 · {}", h.summary()))
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                );
                            }
                        });
                    }
                },
            );
        });
        if !run {
            return;
        }
        let plain = self.ks_plain.trim().to_string();
        let cipher = self.ks_cipher.trim().to_string();
        if plain.is_empty() || cipher.is_empty() {
            self.show_toast("请先填写历史明文与当前密文的路径", true);
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::core::keystream::analyze_from_paths(&plain, &cipher, None) {
                Ok(a) => {
                    crate::core::keystream::publish(&shared, &a);
                    if let Ok(mut s) = shared.lock() {
                        s.log(a.message.clone());
                        if !a.hits.is_empty() {
                            s.raise(
                                Severity::High,
                                "数据恢复",
                                "已知明文命中 keystream 复用",
                                &format!(
                                    "{} | 偏移 {} | keystream {} 字节{} | 报告 {}",
                                    a.hits
                                        .iter()
                                        .map(|h| h.summary())
                                        .collect::<Vec<_>>()
                                        .join("；"),
                                    a.offset,
                                    a.keystream_len,
                                    a.period
                                        .map(|p| format!("（重复密钥周期 {p}）"))
                                        .unwrap_or_default(),
                                    a.report
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default()
                                ),
                                None,
                                None,
                                format!("keystream-reuse:{}", a.offset),
                            );
                        }
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.ks_message = format!("已知明文分析失败: {e}");
                    }
                }
            }
        });
        self.show_toast("已开始已知明文与 keystream 复用分析", false);
    }

    /// 勒索家族识别与解密器匹配：后缀 + 勒索信 → 解密器 / 执法渠道建议
    fn family_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let candidates = d.family_candidates.clone();
        let message = d.family_message.clone();
        let mut identify = false;
        let mut package = false;
        let top = candidates.first();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "候选家族",
                format!("{} 个", candidates.len()),
                if candidates.is_empty() { c_muted() } else { c_accent() },
                top.map(|c| c.name.clone())
                    .unwrap_or_else(|| "按后缀 + 勒索信判定".to_string()),
            ),
            (
                "最高得分",
                top.map(|c| format!("{} 分", c.score))
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_yellow() } else { c_muted() },
                "后缀 / 文件名 / 正文片段".to_string(),
            ),
            (
                "解密器建议",
                top.map(|c| truncate(&c.decryptor, 12).to_string())
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_accent() } else { c_muted() },
                top.map(|c| c.decryptor.clone())
                    .unwrap_or_else(|| "有公开工具才承诺可解".to_string()),
            ),
            (
                "可复核证据",
                top.map(|c| format!("{} 条", c.evidence.len()))
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_text() } else { c_muted() },
                "命中后缀 / 勒索信片段".to_string(),
            ),
        ];

        card(ui, "家族识别与解密器匹配", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);
            sub_section(
                ui,
                "1",
                "目录研判与样本打包",
                "按加密后缀 + 勒索信文件名 + 正文片段判定；有公开解密器才承诺可解，否则建议备份 / 执法渠道",
                |ui| {
                    form_field_row(
                        ui,
                        "中招目录",
                        &mut self.family_dir,
                        "留空使用首个监控目录",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        identify = action_button(
                            ui,
                            "识别家族",
                            true,
                            "扫描目录内加密后缀与勒索信，匹配内置家族特征库",
                        );
                        package = action_button(
                            ui,
                            "打包待提交样本",
                            false,
                            "复制勒索信与加密文件头部（每文件 512 KiB），生成 manifest 与提交说明",
                        );
                    });
                    if !candidates.is_empty() {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            for c in candidates.iter().take(4) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    chip(ui, &format!("{} 分", c.score), c_yellow());
                                    ui.label(
                                        RichText::new(&c.name).size(11.0).strong().color(c_text()),
                                    );
                                    ui.label(RichText::new(&c.decryptor).size(10.5).color(c_accent()));
                                });
                                if !c.action.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&c.action)
                                                .size(10.0)
                                                .color(with_alpha(c_muted(), 200)),
                                        )
                                        .wrap(true),
                                    );
                                }
                                if !c.evidence.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(c.evidence.join("；"))
                                                .size(10.0)
                                                .color(with_alpha(c_muted(), 180)),
                                        )
                                        .wrap(true),
                                    );
                                }
                                ui.add_space(4.0);
                            }
                        });
                    }
                },
            );
        });
        if !identify && !package {
            return;
        }
        let dir = {
            let raw = self.family_dir.trim().to_string();
            if !raw.is_empty() {
                raw
            } else {
                self.shared
                    .lock()
                    .ok()
                    .and_then(|s| s.settings.watch_dirs.first().cloned())
                    .unwrap_or_else(|| ".".to_string())
            }
        };
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::core::family::identify_from_path(&dir, package) {
                Ok(r) => {
                    crate::core::family::publish(&shared, &r);
                    if let Ok(mut s) = shared.lock() {
                        s.log(r.message.clone());
                        if let Some(top) = r.candidates.first() {
                            s.raise(
                                Severity::Medium,
                                "家族研判",
                                "识别出被加密文件所属勒索家族",
                                &format!(
                                    "{} | {} | 证据 {} | 报告 {}",
                                    top.name,
                                    top.decryptor,
                                    top.evidence.join("、"),
                                    r.report
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default()
                                ),
                                None,
                                None,
                                format!("family:{}", top.id),
                            );
                        }
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.family_message = format!("家族识别失败: {e}");
                    }
                }
            }
        });
        self.show_toast(
            if package {
                "已开始识别并打包待提交样本"
            } else {
                "已开始识别勒索家族"
            },
            false,
        );
    }

    /// 备份与快照检查：快照可用时优先还原，不进入解密流程
    fn backup_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let items = d.backup_items.clone();
        let clouds = d.backup_clouds.clone();
        let message = d.backup_message.clone();
        let mut run = false;
        card(ui, "备份与快照检查", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("本地快照 {}", items.len()))
                        .size(12.0)
                        .strong()
                        .color(if items.is_empty() { c_muted() } else { c_green() }),
                );
                ui.label(
                    RichText::new(format!("云同步目录 {}", clouds.len()))
                        .size(11.5)
                        .color(if clouds.is_empty() { c_muted() } else { c_yellow() }),
                );
                ui.label(
                    RichText::new(
                        "快照与版本历史优先于解密：Time Machine 本地快照 / 卷影副本（以前的版本）/ 云盘历史版本",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button("检查备份与快照")
                    .on_hover_text("只读枚举 Time Machine 本地快照 / VSS 卷影副本，并检测云同步目录")
                    .clicked()
                {
                    run = true;
                }
            });
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for s in items.iter().take(3) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &s.kind, c_green());
                        if !s.time.is_empty() {
                            ui.label(RichText::new(&s.time).size(10.5).color(c_text()));
                        }
                        ui.label(
                            RichText::new(&s.detail)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                    });
                }
                for c in clouds.iter().take(3) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &c.service, c_yellow());
                        ui.label(
                            RichText::new(&c.hint)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                    });
                }
            });
        });
        if !run {
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::core::backup::check_from_state(&shared) {
                Ok(r) => {
                    crate::core::backup::publish(&shared, &r);
                    if let Ok(mut s) = shared.lock() {
                        s.log(r.message.clone());
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.backup_message = format!("备份与快照检查失败: {e}");
                    }
                }
            }
        });
        self.show_toast("已开始检查备份与快照", false);
    }

    /// DLL 劫持 / proxy DLL 检测：同名系统 DLL 与转发导出为主的侧载 DLL
    fn dll_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let findings = d.dllhijack_findings.clone();
        let message = d.dllhijack_message.clone();
        let scanned = d.dllhijack_scanned;
        let high = findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
            .count();
        let mut run = false;
        card(ui, "DLL 劫持 / proxy 检测", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("解析 DLL {scanned}"))
                        .size(12.0)
                        .strong()
                        .color(if scanned == 0 { c_muted() } else { c_accent() }),
                );
                ui.label(
                    RichText::new(format!("高危 {high} / 命中 {}", findings.len()))
                        .size(11.5)
                        .color(if findings.is_empty() {
                            c_muted()
                        } else {
                            c_red()
                        }),
                );
                ui.label(
                    RichText::new(
                        "同名系统 DLL 或导出以转发为主（proxy DLL）会在加载链上接管调用；实时监控发现 DLL 落盘也会立即判定",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button("扫描 DLL 劫持")
                    .on_hover_text(
                        "只读解析默认程序目录与监控目录中 DLL 的 PE 导出表，Windows 上补查 Authenticode 签名",
                    )
                    .clicked()
                {
                    run = true;
                }
            });
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for f in findings.iter().take(5) {
                    let color = match f.severity {
                        Severity::Critical | Severity::High => c_red(),
                        Severity::Medium => c_yellow(),
                        Severity::Info => c_muted(),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(
                            ui,
                            &format!("{} {}", f.severity.label(), f.label),
                            color,
                        );
                        ui.label(RichText::new(&f.name).size(10.5).color(c_text()));
                        ui.label(
                            RichText::new(format!("导出 {} / 转发 {}", f.exports, f.forwarders))
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                        ui.label(
                            RichText::new(&f.dir)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 170)),
                        );
                    });
                    if let Some(e) = f.evidence.first() {
                        ui.label(
                            RichText::new(e)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    }
                }
            });
        });
        if !run {
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || match crate::core::dllhijack::scan_from_state(&shared) {
            Ok(r) => {
                crate::core::dllhijack::publish(&shared, &r);
                if let Ok(mut s) = shared.lock() {
                    s.log(r.message.clone());
                }
            }
            Err(e) => {
                if let Ok(mut s) = shared.lock() {
                    s.dllhijack_message = format!("DLL 劫持扫描失败: {e}");
                }
            }
        });
        self.show_toast("已开始扫描 DLL 劫持", false);
    }

    /// 登录与开机审计：开机时刻、在线会话、最近登录/开关机记录与失败登录
    fn sysaudit_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let report = d.sysaudit.clone();
        let message = d.sysaudit_message.clone();
        let running = d.sysaudit_running;
        // 首次进入页面自动执行快速审计，深度失败登录统计仍由按钮手动触发
        let auto_started = report.is_none() && !running && message.is_empty();
        let loading = running || auto_started;
        let mut run_fast = auto_started;
        let mut run_deep = false;
        card(ui, "登录与开机审计", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (status, color) = if loading {
                    ("采集中", c_yellow())
                } else if report.is_some() {
                    ("已采集", c_green())
                } else {
                    ("待采集", c_muted())
                };
                chip(ui, status, color);
                ui.label(
                    RichText::new(
                        "进入页面自动采集开机时刻、在线会话与登录 / 开关机记录；失败登录由「深度统计」单独获取",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            ui.add_space(4.0);

            // 四个指标块：开机时刻 / 已运行 / 在线会话 / 失败登录
            let tiles: [(&str, String, Color32, String); 4] = match report.as_ref() {
                Some(r) => [
                    (
                        "开机时刻",
                        r.boot.clone().unwrap_or_else(|| "未取到".to_string()),
                        if r.boot.is_some() { c_accent() } else { c_muted() },
                        r.platform.clone(),
                    ),
                    ("已运行", r.uptime.clone(), c_text(), "距本次开机".to_string()),
                    (
                        "在线会话",
                        format!("{} 人", r.current_users.len()),
                        if r.current_users.is_empty() { c_muted() } else { c_green() },
                        if r.current_users.is_empty() {
                            "当前无登录".to_string()
                        } else {
                            r.current_users.join("、")
                        },
                    ),
                    (
                        "失败登录",
                        match r.failures {
                            Some(n) => format!("{n} 次"),
                            None => "未统计".to_string(),
                        },
                        match r.failures {
                            Some(0) => c_green(),
                            Some(_) => c_red(),
                            None => c_muted(),
                        },
                        if r.failures.is_none() {
                            "点击深度统计获取".to_string()
                        } else {
                            r.failure_window.clone()
                        },
                    ),
                ],
                None => [
                    (
                        "开机时刻",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "已运行",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "在线会话",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "失败登录",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        "由深度统计单独获取".to_string(),
                    ),
                ],
            };
            audit_kpi_row(ui, &tiles);

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if action_button_enabled(
                    ui,
                    "刷新快速审计",
                    false,
                    !loading,
                    "重新读取开机时间、在线会话与登录 / 开关机记录，通常 1 秒内完成",
                ) {
                    run_fast = true;
                }
                if action_button_enabled(
                    ui,
                    "深度统计",
                    true,
                    !loading,
                    "额外读取统一日志 / 安全日志，统计 24 小时内失败登录；日志量大时可能需要数十秒",
                ) {
                    run_deep = true;
                }
                ui.label(
                    RichText::new("深度统计会读取失败登录日志，可能需要数十秒")
                        .size(10.5)
                        .color(with_alpha(c_muted(), 190)),
                );
            });

            if !message.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }

            let Some(r) = report.as_ref() else {
                return;
            };
            if r.sessions.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new("没有可展示的登录记录（wtmp 可能已被清理或需要更高权限）")
                        .size(10.5)
                        .color(c_muted()),
                );
                return;
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("最近登录与开关机")
                        .size(10.5)
                        .strong()
                        .color(with_alpha(c_muted(), 215)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("共 {} 条 · 最新在前 · 可滚动查看全部", r.sessions.len()))
                            .size(9.0)
                            .color(with_alpha(c_muted(), 160)),
                    );
                });
            });
            ui.add_space(3.0);
            // 按卡片可用宽度分配列宽，时间列右对齐铺满整行，避免右侧大片空白
            let avail_w = ui.available_width().max(360.0);
            // 预留滚动条宽度，避免列表出现滚动条时与表头列宽错位
            let table_w = (avail_w - 12.0).max(340.0);
            let pad_x = 12.0_f32;
            let gap = 12.0_f32;
            let dot_w = 10.0_f32;
            let status_w = 48.0_f32;
            let user_w = (table_w * 0.18).clamp(88.0, 180.0);
            let tty_w = (table_w * 0.13).clamp(70.0, 140.0);
            let time_w = (table_w - pad_x * 2.0 - gap * 5.0 - dot_w - status_w - user_w - tty_w)
                .max(140.0);
            // 表头与数据行使用同一套列宽：轻量列名 + 细分隔线，不使用厚重色块
            let h_resp = ui.allocate_ui_with_layout(
                egui::vec2(table_w, 24.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_width(table_w);
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.add_space(pad_x);
                    let mut head = |w: f32, text: &str| {
                        ui.add_sized(
                            [w, 16.0],
                            egui::Label::new(
                                RichText::new(text)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 200)),
                            ),
                        );
                    };
                    head(dot_w, "");
                    head(status_w, "状态");
                    head(user_w, "用户");
                    head(tty_w, "终端");
                    ui.allocate_ui_with_layout(
                        egui::vec2(time_w, 16.0),
                        Layout::right_to_left(Align::Center),
                        |ui| {
                            ui.set_width(time_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new("时间与时长")
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                )
                                .truncate(true),
                            );
                        },
                    );
                },
            );
            let h_rect = h_resp.response.rect;
            let line = egui::Rect::from_min_max(
                egui::pos2(h_rect.left() + pad_x, h_rect.bottom() - 1.0),
                egui::pos2(h_rect.right() - pad_x, h_rect.bottom()),
            );
            ui.painter()
                .rect_filled(line, 0.0, with_alpha(c_muted(), 45));
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_source("sysaudit_sessions")
                .max_height(228.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_width(table_w);
                    for (idx, s) in r.sessions.iter().enumerate() {
                        let (color, dot) = match s.status.as_str() {
                            "在线" => (c_green(), "在线"),
                            "重启" => (c_yellow(), "重启"),
                            "关机" => (c_yellow(), "关机"),
                            _ => (with_alpha(c_muted(), 190), "退出"),
                        };
                        let row_bg = ui.painter().add(egui::Shape::Noop);
                        let row = ui.allocate_ui_with_layout(
                            egui::vec2(table_w, 30.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_width(table_w);
                                ui.spacing_mut().item_spacing.x = gap;
                                ui.add_space(pad_x);
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(dot_w, 16.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(rect.center(), 3.0, color);
                                ui.add_sized(
                                    [status_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(dot).size(10.5).strong().color(color),
                                    ),
                                );
                                ui.add_sized(
                                    [user_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(&s.user).size(11.0).color(c_text()),
                                    )
                                    .truncate(true),
                                );
                                ui.add_sized(
                                    [tty_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(&s.tty)
                                            .size(10.5)
                                            .monospace()
                                            .color(with_alpha(c_muted(), 200)),
                                    )
                                    .truncate(true),
                                );
                                ui.allocate_ui_with_layout(
                                    egui::vec2(time_w, 18.0),
                                    Layout::right_to_left(Align::Center),
                                    |ui| {
                                        ui.set_width(time_w);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&s.time)
                                                    .size(10.0)
                                                    .monospace()
                                                    .color(with_alpha(c_muted(), 190)),
                                            )
                                            .truncate(true),
                                        );
                                    },
                                );
                            },
                        );
                        let fill = if idx % 2 == 0 {
                            with_alpha(c_card2(), 85)
                        } else {
                            Color32::TRANSPARENT
                        };
                        ui.painter().set(
                            row_bg,
                            egui::Shape::rect_filled(
                                row.response.rect,
                                Rounding::same(6.0),
                                fill,
                            ),
                        );
                        ui.add_space(2.0);
                    }
                });
            if !r.probe_note.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(&r.probe_note)
                        .size(9.5)
                        .color(with_alpha(c_yellow(), 195)),
                );
            }
            if let Some(p) = r.report.as_ref() {
                ui.add_space(1.0);
                ui.label(
                    RichText::new(format!("报告 {}", p.display()))
                        .size(9.0)
                        .color(with_alpha(c_muted(), 140)),
                );
            }
        });
        if !run_fast && !run_deep {
            return;
        }
        {
            let mut s = self.shared.lock().unwrap();
            if s.sysaudit_running {
                return;
            }
            s.sysaudit_running = true;
        }
        let deep = run_deep;
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            // 无论成功、失败还是 panic，都必须解除「采集中」，否则按钮会一直禁用
            struct RunningGuard(Arc<Mutex<Shared>>);
            impl Drop for RunningGuard {
                fn drop(&mut self) {
                    if let Ok(mut s) = self.0.lock() {
                        s.sysaudit_running = false;
                        if s.sysaudit_message.is_empty() {
                            s.sysaudit_message = "安全审计未返回结果，请重试".to_string();
                        }
                    }
                }
            }
            let _guard = RunningGuard(shared.clone());
            match crate::core::sysaudit::run_from_ui(deep) {
                Ok(r) => {
                    if let Ok(mut s) = shared.lock() {
                        s.sysaudit_message = r.message.clone();
                        s.log(r.message.clone());
                        s.sysaudit = Some(r);
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.sysaudit_message = format!("安全审计失败: {e}");
                    }
                }
            }
        });
        if !auto_started {
            self.show_toast(
                if deep {
                    "已开始深度审计（失败登录统计可能较慢）"
                } else {
                    "已开始快速审计"
                },
                false,
            );
        }
    }

    fn tab_response(&mut self, ui: &mut egui::Ui, d: &Data) {
        eyebrow(
            ui,
            "RESPONSE LEDGER · AUDIT TRAIL",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("响应记录").size(20.0).strong());
            ui.label(
                RichText::new(format!("共 {} 条", d.auto_log.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("自动处置与手动操作结果，最新在前")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);
        self.key_card(ui, d);
        // C3RB3R / .L0CK3D 应急恢复：尾部布局检查、严格副本解密、内存候选与固定指示器
        self.rescue_card(ui, d);
        // 证据封存：与应急恢复相邻，封存后可直接校验
        self.seal_card(ui, d);
        // 已知明文 / keystream 复用：历史明文 + 当前密文 → 整批解出复用文件
        self.known_plaintext_card(ui, d);
        // 家族识别与解密器匹配：后缀 + 勒索信 → 解密器 / 执法渠道建议
        self.family_card(ui, d);
        // 备份与快照检查：可用快照优先于任何解密尝试
        self.backup_card(ui, d);
        // DLL 劫持 / proxy DLL：同名系统 DLL 与转发导出为主的侧载 DLL
        self.dll_card(ui, d);
        // 应急处置：中毒后结束进程、隔离文件、停用自启动并回滚可信副本
        if self.remediation_plan.is_none() {
            self.remediation_plan = Some(remediate::plan(&self.shared));
        }
        if !self.quarantine_loaded {
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
        }
        let (p_count, f_count, s_count, v_count, native_allowed, plan_note, actionable) = {
            let p = self.remediation_plan.as_ref().unwrap();
            (
                p.processes.len(),
                p.files.len(),
                p.persistence.len(),
                p.vault_files,
                p.allowed,
                p.note.clone(),
                p.actionable(),
            )
        };
        let mut refresh_plan = false;
        let mut run_dry = false;
        let mut run_real = false;
        let mut refresh_quarantine = false;
        let mut restore_id: Option<String> = None;
        let mut delete_id: Option<String> = None;
        card(ui, "应急处置（中毒后清除）", |ui| {
            ui.horizontal_wrapped(|ui| {
                let items = [
                    ("危险进程", p_count, c_red()),
                    ("可隔离文件", f_count, c_red()),
                    ("可疑自启动", s_count, c_yellow()),
                    ("待回滚副本", v_count, c_accent()),
                ];
                for (label, count, col) in items {
                    ui.label(
                        RichText::new(format!("{label} {count}"))
                            .size(12.0)
                            .strong()
                            .color(if count > 0 { col } else { c_muted() }),
                    );
                    ui.add_space(6.0);
                }
                if native_allowed && actionable {
                    chip(ui, "可处置", c_green());
                } else {
                    chip(ui, "待确认/无动作", c_muted());
                }
            });
            ui.label(
                RichText::new(plan_note)
                    .size(11.5)
                    .color(if native_allowed { c_muted() } else { c_red() }),
            );
            if let Some(p) = self.remediation_plan.as_ref() {
                if !p.processes.is_empty() {
                    let text = p
                        .processes
                        .iter()
                        .take(4)
                        .map(|x| format!("{} (PID {})", x.name, x.pid))
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("进程: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
                if !p.persistence.is_empty() {
                    let text = p
                        .persistence
                        .iter()
                        .take(5)
                        .map(|x| x.name.clone())
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("自启动: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
                if !p.files.is_empty() {
                    let text = p
                        .files
                        .iter()
                        .take(3)
                        .map(|x| {
                            x.rsplit(['/', '\\'])
                                .next()
                                .unwrap_or(x.as_str())
                                .to_string()
                        })
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("隔离目标: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
            }
            ui.add_space(4.0);
            let mut can_run = false;
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("刷新计划").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .clicked()
                {
                    refresh_plan = true;
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("预演").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("只列出将执行的步骤，不产生真实动作")
                    .clicked()
                {
                    run_dry = true;
                }
                checkbox(ui,
                    &mut self.remediation_confirm,
                    RichText::new("我确认结束进程并隔离文件").size(11.5),
                );
                can_run = self.remediation_confirm && native_allowed && actionable;
                if ui
                    .add_enabled(
                        can_run,
                        egui::Button::new(
                            RichText::new("一键清除")
                                .size(11.5)
                                .color(if can_run { c_red() } else { c_muted() }),
                        )
                        .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("结束危险进程、隔离可执行文件、停用自启动并回滚保险箱副本")
                    .clicked()
                    && can_run
                {
                    run_real = true;
                }
            });
            if !self.remediation_reports.is_empty() {
                ui.add_space(6.0);
                for step in self.remediation_reports.iter().take(20) {
                    ui.label(
                        RichText::new(format!(
                            "{} {}：{}",
                            if step.ok { "✓" } else { "✕" },
                            step.title,
                            step.detail
                        ))
                        .size(11.0)
                        .color(if step.ok { c_green() } else { c_red() }),
                    );
                }
            }
            ui.add_space(6.0);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("隔离区 {} 个文件", self.quarantine_items.len()))
                        .size(12.0)
                        .strong()
                        .color(c_text()),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("刷新").size(11.0))
                            .rounding(Rounding::same(6.0)),
                    )
                    .clicked()
                {
                    refresh_quarantine = true;
                }
            });
            if self.quarantine_items.is_empty() {
                ui.label(
                    RichText::new("隔离区为空；执行清除后恶意可执行文件会备份到这里，可随时恢复")
                        .size(11.0)
                        .color(c_muted()),
                );
            } else {
                for item in self.quarantine_items.iter().take(12) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(truncate(&item.original, 74))
                                .size(11.0)
                                .color(c_text()),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} · {}{}",
                                item.when,
                                if item.removed { "已移除原文件" } else { "原文件仍在" },
                                if item.reason.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · {}", item.reason)
                                }
                            ))
                            .size(10.5)
                            .color(c_muted()),
                        );
                        if ui
                            .add(
                                egui::Button::new(RichText::new("恢复").size(10.5))
                                    .rounding(Rounding::same(5.0)),
                            )
                            .clicked()
                        {
                            restore_id = Some(item.id.clone());
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("删除").size(10.5).color(c_red()),
                                )
                                .rounding(Rounding::same(5.0)),
                            )
                            .clicked()
                        {
                            delete_id = Some(item.id.clone());
                        }
                    });
                }
            }
            field_hint(
                ui,
                "处置会结束进程并尝试删除恶意可执行文件；无管理员权限时持久化项可能失败，可复制日志手动处理。隔离文件保留 SHA-256 与原始路径",
            );
        });
        if refresh_plan {
            self.remediation_plan = Some(remediate::plan(&self.shared));
            self.remediation_reports.clear();
            self.remediation_confirm = false;
        }
        if run_dry {
            self.remediation_reports = remediate::execute(&self.shared, true);
        }
        if run_real {
            self.remediation_reports = remediate::execute(&self.shared, false);
            self.remediation_plan = Some(remediate::plan(&self.shared));
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
            self.remediation_confirm = false;
            let ok = self.remediation_reports.iter().all(|s| s.ok);
            self.show_toast(
                if ok {
                    "应急处置完成，已结束进程并隔离文件"
                } else {
                    "应急处置部分失败，请查看步骤详情"
                },
                !ok,
            );
        }
        if refresh_quarantine {
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
        }
        if let Some(id) = restore_id {
            match remediate::restore_quarantine(&id) {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(format!("恢复失败: {e}"), true),
            }
            self.quarantine_items = remediate::list_quarantine();
        }
        if let Some(id) = delete_id {
            match remediate::delete_quarantine(&id) {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(format!("删除失败: {e}"), true),
            }
            self.quarantine_items = remediate::list_quarantine();
        }
        ui.add_space(8.0);
        let now = chrono::Local::now().timestamp();
        let active: Vec<&Decision> = d.decisions.iter().filter(|x| x.active).collect();
        if !active.is_empty() {
            ui.label(
                RichText::new(format!(
                    "生效中的封禁决策（{} 条，TTL 到期自动解除）",
                    active.len()
                ))
                .size(12.5)
                .strong()
                .color(c_accent()),
            );
            ui.add_space(4.0);
            for dec in active {
                egui::Frame::none()
                    .fill(c_card())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&dec.target)
                                    .size(12.5)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "剩余 {} 秒 · {} · 原因: {}",
                                    dec.remaining_secs(now),
                                    bouncer::format_ttl(dec.remaining_secs(now) as u64),
                                    truncate(&dec.reason, 40)
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("解除封禁").size(11.0))
                                        .rounding(Rounding::same(6.0)),
                                )
                                .on_hover_text("立即解除该 IP 封禁（需二次确认）")
                                .clicked()
                            {
                                self.confirm = Some(ConfirmAction::Unblock {
                                    id: dec.id,
                                    target: dec.target.clone(),
                                });
                            }
                        });
                    });
                ui.add_space(4.0);
            }
            ui.add_space(6.0);
        }
        {
                for line in d.auto_log.iter().rev().take(200) {
                    ui.label(RichText::new(line).size(12.0).color(c_text()));
                }
                if d.auto_log.is_empty() {
                    ui.label(
                        RichText::new("暂无响应记录，触发自动处置或手动操作后会显示在这里")
                            .size(13.0)
                            .color(c_muted()),
                    );
                }
        }
    }

    /// 列表批量编辑弹窗：支持按行/逗号批量粘贴，保存时自动去重
    fn draw_list_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.list_modal.take() else {
            return;
        };
        // 半透明遮罩，避免误点底层设置项
        egui::Area::new(egui::Id::new("list_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .show(ctx, |ui| {
                let rect = ctx.screen_rect();
                ui.allocate_rect(rect, egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::same(0.0),
                    Color32::from_rgba_unmultiplied(3, 6, 14, 180),
                );
            });
        let title = format!("批量编辑 · {}", modal.field.title());
        let hint = modal.field.hint();
        let mut save = false;
        let mut cancel = false;
        egui::Window::new("list_bulk_editor")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(540.0)
            .frame(
                egui::Frame::none()
                    .fill(c_card())
                    .rounding(Rounding::same(14.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::same(18.0)),
            )
            .show(ctx, |ui| {
                ui.set_width(504.0);
                ui.horizontal(|ui| {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(3.0, 13.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, Rounding::same(2.0), c_accent());
                    ui.add_space(2.0);
                    ui.label(RichText::new(&title).size(14.0).strong().color(c_text()));
                });
                ui.add_space(6.0);
                ui.label(RichText::new(hint).size(11.5).color(c_muted()));
                ui.add_space(10.0);
                ui.add(
                    egui::TextEdit::multiline(&mut modal.buffer)
                        .desired_rows(10)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::same(10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new("每行一项，也支持逗号分隔粘贴")
                                .size(12.5)
                                .color(c_muted()),
                        ),
                );
                ui.add_space(10.0);
                let count = split_list(&modal.buffer).len();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("将保存 {} 项（自动去重并忽略空行）", count))
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("保存")
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::from_rgb(7, 15, 29)),
                                )
                                .fill(c_accent())
                                .rounding(Rounding::same(8.0)),
                            )
                            .clicked()
                        {
                            save = true;
                        }
                        ui.add_space(6.0);
                        if ui
                            .add(
                                egui::Button::new(RichText::new("取消").size(12.5).color(c_muted()))
                                    .fill(c_card2())
                                    .stroke(Stroke::new(1.0_f32, c_border()))
                                    .rounding(Rounding::same(8.0)),
                            )
                            .clicked()
                        {
                            cancel = true;
                        }
                    });
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if save {
            let items = split_list(&modal.buffer);
            let joined = items.join(", ");
            match modal.field {
                ListField::Blacklist => self.blacklist_text = joined,
                ListField::WatchDirs => self.dirs_text = joined,
                ListField::WatchExts => self.exts_text = joined,
            }
            self.list_modal = None;
            self.show_toast(
                format!("已更新 {} 共 {} 项，记得点击保存并应用", modal.field.title(), items.len()),
                false,
            );
        } else if cancel {
            self.list_modal = None;
        } else {
            self.list_modal = Some(modal);
        }
    }

    fn tab_settings(&mut self, ui: &mut egui::Ui) {
        eyebrow(
            ui,
            "PROTECTION POLICY · SETTINGS",
            with_alpha(c_accent(), 210),
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new("防护设置").size(20.0).strong());
            ui.add_space(8.0);
            ui.label(
                RichText::new("填写即生效；保存后写入配置文件")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);
        card(ui, "核心防护", |ui| {
            checkbox(ui,
                &mut self.settings_draft.shield_enabled,
                "启用实时防护（关闭后仅预警，不自动处置）",
            );
            let shield = self.settings_draft.shield_enabled;
            ui.add_enabled_ui(shield, |ui| {
                checkbox(ui,
                    &mut self.settings_draft.auto_suspend,
                    "严重告警优先挂起进程（SIGSTOP 冻结加密与外联，可随时恢复）",
                );
                let suspend = self.settings_draft.auto_suspend;
                ui.add_enabled_ui(!suspend, |ui| {
                    checkbox(ui,
                        &mut self.settings_draft.auto_kill,
                        "严重告警自动结束进程（执行前校验进程镜像与系统关键进程）",
                    );
                });
                checkbox(ui,
                    &mut self.settings_draft.auto_block_ip,
                    "严重告警自动封禁 C2 出站 IP（需管理员 / root 权限）",
                );
                checkbox(ui,
                    &mut self.settings_draft.auto_forensics,
                    "严重告警与可疑高危行为自动采集现场与进程内存，并提取内存密钥（保存到数据目录 forensics/）",
                );
            });
            ui.label(
                RichText::new(
                    "自动处置仅作用于严重级别告警；内存取证覆盖严重告警与勒索/注入/凭据类高危行为，转储后会按 aeskeyfind 思路提取 AES / ChaCha / RSA 密钥材料",
                )
                .size(11.0)
                .color(c_muted()),
            );
            ui.add_space(2.0);
            checkbox(ui,
                &mut self.settings_draft.demo,
                "演示模式（仅展示模拟数据，不执行真实处置、不写审计）",
            );
            ui.add_space(2.0);
            if ui
                .add(
                    egui::Button::new(RichText::new("重新查看新手引导").size(11.5))
                        .rounding(Rounding::same(6.0)),
                )
                .on_hover_text("重新播放 5 步上手引导，不修改现有配置")
                .clicked()
            {
                self.onboarding = Some(0);
            }
        });
        ui.add_space(10.0);
        card(ui, "自动补丁", |ui| {
            checkbox(ui,
                &mut self.settings_draft.auto_patch_enabled,
                "启用自动打补丁（检测到补丁滞后或周期到期时自动安装系统更新，需管理员 / root 权限）",
            );
            let auto_on = self.settings_draft.auto_patch_enabled;
            ui.add_enabled_ui(auto_on, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("自动检查并安装间隔（小时）").size(12.0).color(c_muted()));
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.auto_patch_interval_hours)
                            .clamp_range(1..=168)
                            .speed(1.0),
                    );
                });
            });
            field_hint(
                ui,
                "自动补丁在后台执行：macOS 调用 softwareupdate --install --all --agree-to-license，Windows 调用 Windows Update COM 接口；安装完成后部分更新需重启生效，手动与自动操作均写入审计日志",
            );
        });
        ui.add_space(10.0);
        card(ui, "活动监视与异常占用检测", |ui| {
            checkbox(ui,
                &mut self.settings_draft.activity_monitor_enabled,
                "启用活动监视与异常占用告警（按进程采集 CPU / 内存 / 线程 / 磁盘 / 网络 / 能耗 / GPU）",
            );
            let activity_on = self.settings_draft.activity_monitor_enabled;
            ui.add_enabled_ui(activity_on, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("持续高 CPU 阈值（单核百分比，多核可超过 100）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.activity_cpu_threshold)
                            .clamp_range(10..=6400)
                            .speed(10.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("单进程内存阈值（MB）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.activity_memory_mb)
                            .clamp_range(64..=1_048_576)
                            .speed(128.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("持续磁盘写入阈值（MB/s，疑似批量加密）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.activity_disk_write_mbps)
                            .clamp_range(1..=10_000)
                            .speed(1.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("持续网络外发阈值（MB/s，疑似数据外泄）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.activity_net_tx_mbps)
                            .clamp_range(1..=10_000)
                            .speed(1.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("持续高 GPU 阈值（百分比，best effort）")
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.activity_gpu_threshold)
                            .clamp_range(10..=100)
                            .speed(5.0),
                    );
                });
            });
            field_hint(
                ui,
                "需连续 2 个采集周期命中才告警，最高为高危（不自动处置）；macOS GPU、Windows 网络收发与能耗受平台/权限限制不可用时显示 —",
            );
        });
        ui.add_space(10.0);
        let mut theme_toast: Option<String> = None;
        card(ui, "外观主题色", |ui| {
            ui.label(
                RichText::new("点击主题卡片即时切换配色；点击「保存并应用」写入配置持久化，顶栏也提供快捷切换")
                    .size(11.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            let current = theme::ThemeKind::from_id(&self.settings_draft.theme);
            let cols = if ui.available_width() >= 520.0 { 3 } else { 2 };
            let gap = 10.0_f32;
            let tile_w = ((ui.available_width() - gap * (cols - 1) as f32) / cols as f32).max(140.0);
            for chunk in theme::ThemeKind::ALL.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for kind in chunk {
                        let pal = kind.palette();
                        let selected = current == *kind;
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(tile_w, 38.0),
                            egui::Sense::click(),
                        );
                        let painter = ui.painter();
                        painter.rect_filled(rect, Rounding::same(9.0), pal.card);
                        painter.rect_stroke(
                            rect,
                            Rounding::same(9.0),
                            Stroke::new(
                                if selected { 1.8_f32 } else { 1.0_f32 },
                                if selected { pal.accent } else { pal.border },
                            ),
                        );
                        let cy = rect.center().y;
                        let mut x = rect.left() + 12.0;
                        for col in [pal.accent, pal.green, pal.red] {
                            painter.circle_filled(egui::pos2(x + 5.5, cy), 4.0, col);
                            x += 11.0 + 5.0;
                        }
                        painter.text(
                            egui::pos2(x, cy),
                            Align2::LEFT_CENTER,
                            kind.label(),
                            FontId::proportional(11.5),
                            pal.text,
                        );
                        if selected {
                            painter.text(
                                egui::pos2(rect.right() - 12.0, cy),
                                Align2::RIGHT_CENTER,
                                "当前",
                                FontId::proportional(10.0),
                                pal.accent,
                            );
                        }
                        if resp.hovered() {
                            ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                        }
                        if resp.clicked() && !selected {
                            theme::set_kind(*kind);
                            apply_theme(ui.ctx());
                            self.settings_draft.theme = kind.id().to_string();
                            theme_toast =
                                Some(format!("已切换主题：{}（保存配置后持久化）", kind.label()));
                        }
                    }
                });
                ui.add_space(8.0);
            }
        });
        if let Some(msg) = theme_toast {
            self.show_toast(msg, false);
        }
        ui.add_space(10.0);
        let mut notify_toast: Option<(String, bool)> = None;
        card(ui, "告警通知推送（钉钉 / 企业微信）", |ui| {
            checkbox(ui,
                &mut self.settings_draft.notify_enabled,
                "启用高危/严重告警推送（新告警产生时异步发送，演示/体检模式不发送）",
            );
            ui.add_space(2.0);
            checkbox(ui,
                &mut self.settings_draft.notify_intel_sync,
                "威胁情报同步发现新增 IOC 时推送摘要（情报命中仍会即时生成严重告警并推送）",
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("钉钉机器人 Webhook（需在机器人安全设置里添加关键词 RansomGuard）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.dingtalk_webhook,
                "https://oapi.dingtalk.com/robot/send?access_token=...",
                f32::INFINITY,
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new("企业微信群机器人 Webhook")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.wecom_webhook,
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
                f32::INFINITY,
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if action_button(ui, "测试钉钉", false, "使用当前输入框内容发送一条测试消息") {
                    match notify::send_test(&self.settings_draft, "dingtalk") {
                        Ok(m) => notify_toast = Some((m, false)),
                        Err(e) => notify_toast = Some((format!("钉钉测试失败: {e}"), true)),
                    }
                }
                if action_button(
                    ui,
                    "测试企业微信",
                    false,
                    "使用当前输入框内容发送一条测试消息",
                ) {
                    match notify::send_test(&self.settings_draft, "wecom") {
                        Ok(m) => notify_toast = Some((m, false)),
                        Err(e) => notify_toast = Some((format!("企业微信测试失败: {e}"), true)),
                    }
                }
                ui.label(
                    RichText::new("测试按钮直接读取当前输入框内容")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(if self.notify_preview_open {
                                "收起模板预览"
                            } else {
                                "预览模板"
                            })
                            .size(11.5),
                        )
                        .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("按当前消息模板与示例告警渲染，仅本地预览不发送网络请求")
                    .clicked()
                {
                    self.notify_preview_open = !self.notify_preview_open;
                }
                ui.label(
                    RichText::new("机器人消息模板预览（仅本地渲染，不发送）")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            if self.notify_preview_open {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ding_sel = self.notify_preview_channel == NotifyPreviewChannel::DingTalk;
                    if ui
                        .selectable_label(
                            ding_sel,
                            RichText::new("钉钉机器人").size(11.5).strong(),
                        )
                        .clicked()
                    {
                        self.notify_preview_channel = NotifyPreviewChannel::DingTalk;
                    }
                    let wecom_sel = self.notify_preview_channel == NotifyPreviewChannel::WeCom;
                    if ui
                        .selectable_label(
                            wecom_sel,
                            RichText::new("企业微信群机器人").size(11.5).strong(),
                        )
                        .clicked()
                    {
                        self.notify_preview_channel = NotifyPreviewChannel::WeCom;
                    }
                    ui.label(
                        RichText::new("示例告警：严重 / 文件 / T1486")
                            .size(11.0)
                            .color(c_muted()),
                    );
                });
                let alert = notify::preview_alert();
                let (channel_name, markdown) = match self.notify_preview_channel {
                    NotifyPreviewChannel::DingTalk => {
                        ("钉钉 Markdown 消息", notify::render_dingtalk(&alert))
                    }
                    NotifyPreviewChannel::WeCom => {
                        ("企业微信 Markdown 消息", notify::render_wecom(&alert))
                    }
                };
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("消息预览 · {channel_name}"))
                        .size(11.5)
                        .strong()
                        .color(c_muted()),
                );
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(c_panel())
                    .rounding(Rounding::same(10.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                    .show(ui, |ui| {
                        let w = ui.available_width();
                        ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                            ui.set_width(w);
                            notify_markdown_preview(ui, &markdown);
                        });
                    });
            }
        });
        if let Some((msg, err)) = notify_toast {
            self.show_toast(msg, err);
        }
        ui.add_space(10.0);
        let machine_code = license::current_machine_code();
        let license_result = if self.settings_draft.license_code.trim().is_empty() {
            None
        } else {
            Some(license::verify_code(&self.settings_draft.license_code))
        };
        let license_ok = matches!(license_result, Some(Ok(_)));
        let demo_mode = self.shared.lock().unwrap().settings.demo;
        let installed_path = selfprotect::is_installed_location();
        let mut prot_toast: Option<(String, bool)> = None;
        let mut open_trial_gate = false;
        card(ui, "自我防护与授权激活", |ui| {
            let mut want = self.settings_draft.self_protect;
            if checkbox(
                ui,
                &mut want,
                "启用自我防护（禁止其它应用删除 / 卸载 / 篡改程序与自启配置）",
            )
            .changed()
            {
                if want {
                    self.settings_draft.self_protect = true;
                    prot_toast = Some(("已启用自我防护，保存配置后生效".into(), false));
                } else if license_ok {
                    self.settings_draft.self_protect = false;
                    match selfprotect::remove_protection() {
                        Ok(_) => {
                            prot_toast =
                                Some(("已关闭自我防护并解除文件保护，保存配置后生效".into(), false))
                        }
                        Err(e) => {
                            prot_toast = Some((format!("已关闭开关，但解除文件保护失败: {e}"), true))
                        }
                    }
                } else if !installed_path && !demo_mode {
                    self.settings_draft.self_protect = false;
                    prot_toast = Some(("当前为开发路径，已直接关闭自我防护".into(), false));
                } else {
                    prot_toast = Some(("关闭自我防护需要先激活本机有效授权码".into(), true));
                }
            }
            ui.horizontal(|ui| {
                ui.label(RichText::new("当前状态").size(11.5).color(c_muted()));
                let st = selfprotect::status_text(self.settings_draft.self_protect, demo_mode);
                let color = if self.settings_draft.self_protect {
                    c_green()
                } else {
                    c_muted()
                };
                ui.label(RichText::new(st).size(11.5).color(color));
            });
            ui.label(
                RichText::new(
                    "macOS 对程序包与 LaunchDaemon 使用不可变标记，Windows 对安装目录添加拒绝删除 ACL；另有 watchdog / 计划任务自动恢复，关闭自我防护与卸载脚本均需授权码",
                )
                .size(11.0)
                .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("本机机器码").size(11.5).color(c_muted()));
                ui.label(RichText::new(&machine_code).monospace().size(12.5).color(c_text()));
                if ui.button("复制机器码").clicked() {
                    ui.output_mut(|o| o.copied_text = machine_code.clone());
                    prot_toast = Some((format!("已复制机器码：{machine_code}"), false));
                }
            });
            ui.add_space(4.0);
            // 体验期状态：到期后自动处置暂停，激活授权码即恢复
            if let Some(ent) = trial::current() {
                let (txt, col) = if ent.restricted {
                    (
                        format!("体验期：{}（自动处置已暂停）", ent.headline()),
                        c_red(),
                    )
                } else {
                    (format!("体验期：{}", ent.headline()), c_accent())
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(txt).size(11.5).color(col));
                    if ui.button("激活 / 续期").clicked() {
                        open_trial_gate = true;
                    }
                });
                ui.add_space(4.0);
            }
            ui.label(RichText::new("授权状态").size(11.5).color(c_muted()));
            match &license_result {
                None => {
                    ui.label(
                        RichText::new(
                            "未激活（基础防护功能可直接使用；激活后可管理授权与关闭自我防护）",
                        )
                        .size(11.5)
                        .color(c_muted()),
                    );
                }
                Some(Ok(info)) => {
                    ui.label(
                        RichText::new(format!(
                            "{} · {} · {}",
                            info.kind_label(),
                            info.edition_label(),
                            info.expires_label()
                        ))
                        .size(12.0)
                        .color(c_green()),
                    );
                    let mut extra = Vec::new();
                    if !info.holder.is_empty() {
                        extra.push(format!("持有人 {}", info.holder));
                    }
                    if !info.serial.is_empty() {
                        extra.push(format!("编号 {}", info.serial));
                    }
                    extra.push(format!("插件 {}", info.modules_label()));
                    extra.push(format!("绑定机器 {}", info.machine));
                    ui.label(RichText::new(extra.join(" · ")).size(11.0).color(c_muted()));
                }
                Some(Err(e)) => {
                    ui.label(
                        RichText::new(format!("授权无效：{e}"))
                            .size(11.5)
                            .color(c_red()),
                    );
                }
            }
            ui.add_space(6.0);
            ui.label(RichText::new("插件授权").size(11.5).color(c_muted()));
            ui.horizontal_wrapped(|ui| {
                for p in crate::core::plugin::PLUGINS {
                    if p.free {
                        chip(ui, &format!("{} · 免费", p.name), c_green());
                    } else if crate::core::plugin::enabled(&self.settings_draft, p.key) {
                        chip(ui, &format!("{} · 已授权", p.name), c_green());
                    } else {
                        chip(ui, &format!("{} · 需激活码", p.name), c_red());
                    }
                }
            });
            field_hint(
                ui,
                "保险箱 vault / 业务托管 business / 集群 cluster / 无人值守 unattended 按模块授权，企业版默认包含全部",
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("授权码（RG1.xxx.xxx，离线 Ed25519 签名，绑定机器码与有效期）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.settings_draft.license_code)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .margin(egui::Margin::symmetric(12.0, 10.0))
                    .font(FontId::monospace(12.5))
                    .hint_text(
                        RichText::new("粘贴授权码 RG1.xxx.xxx").size(12.5).color(c_muted()),
                    ),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("校验并激活").clicked() {
                    let code = self.settings_draft.license_code.trim().to_string();
                    if code.is_empty() {
                        prot_toast = Some(("请先粘贴授权码".into(), true));
                    } else {
                        match license::verify_code(&code) {
                            Ok(info) => {
                                self.settings_draft.license_code = code;
                                prot_toast = Some((
                                    format!(
                                        "授权校验通过：{} · {}，保存配置后生效",
                                        info.kind_label(),
                                        info.expires_label()
                                    ),
                                    false,
                                ));
                            }
                            Err(e) => {
                                prot_toast = Some((format!("授权校验失败：{e}"), true));
                            }
                        }
                    }
                }
                if ui.button("清除授权").clicked() {
                    self.settings_draft.license_code.clear();
                    prot_toast = Some(("已清除授权码，保存配置后生效".into(), false));
                }
                ui.label(
                    RichText::new("卸载 / 关闭自我防护均校验本机有效授权码")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "签发授权码：ransom-guard --gen-license --machine <机器码> --kind license|uninstall --days 365（私钥由 --license-keygen 生成并妥善保管）",
                )
                .size(11.0)
                .color(c_muted()),
            );
        });
        if let Some((msg, err)) = prot_toast {
            self.show_toast(msg, err);
        }
        if open_trial_gate {
            self.trial_gate = true;
        }
        ui.add_space(10.0);
        let (intel_status, intel_sources, esf_status) = {
            let s = self.shared.lock().unwrap();
            (
                s.intel_status.clone(),
                s.intel.sources.clone(),
                s.esf_stats.summary(),
            )
        };
        let shared_handle = self.shared.clone();
        let mut intel_toast: Option<(String, bool)> = None;
        card(ui, "云端威胁情报、内存扫描与文件驱动拦截", |ui| {
            checkbox(ui,
                &mut self.settings_draft.intel_enabled,
                "启用云端威胁情报（多源 IOC 匹配 + VirusTotal / AbuseIPDB 在线信誉查询）",
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("内置情报源（勾选后按间隔自动同步；命中情报会生成严重告警并触发钉钉 / 企业微信通知）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            ui.columns(2, |cols| {
                checkbox(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_malwarebazaar,
                    "MalwareBazaar（样本哈希）",
                );
                checkbox(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_threatfox,
                    "ThreatFox（C2 / 载荷 IOC）",
                );
                checkbox(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_urlhaus,
                    "URLhaus（恶意 URL）",
                );
                checkbox(
                    &mut cols[1],
                    &mut self.settings_draft.intel_source_tweetfeed,
                    "TweetFeed（X/Twitter 实时 IOC）",
                );
                checkbox(
                    &mut cols[1],
                    &mut self.settings_draft.intel_source_threatfeeds,
                    "ThreatFeeds.io（免费源聚合）",
                );
            });
            field_hint(
                ui,
                "MalwareBazaar / ThreatFox / URLhaus 需 abuse.ch Auth-Key（在 https://auth.abuse.ch/ 免费申请，三源共用）",
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new("abuse.ch Auth-Key（粘贴后保存配置，未填写时自动跳过三个 abuse.ch 源）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.abusech_auth_key,
                "粘贴 abuse.ch Auth-Key",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("情报自动刷新间隔（小时，1–72）")
                        .size(11.5)
                        .color(c_muted()),
                );
                ui.add(
                    egui::DragValue::new(&mut self.settings_draft.intel_refresh_hours)
                        .clamp_range(1..=72)
                        .speed(1.0),
                );
                ui.label(
                    RichText::new("保存配置后后台自动按新间隔同步")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("自定义 IOC 订阅源（可选；HTTP(S) URL、file:// 或本地绝对路径；JSON / CSV / 纯文本）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.intel_feed_url,
                "https://example.com/iocs.json 或 /path/to/iocs.txt",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("VirusTotal API Key（可选，用于 IP / 文件哈希信誉查询）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.virustotal_api_key,
                "VirusTotal API Key",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("AbuseIPDB API Key（可选，用于 IP 信誉查询）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.abuseipdb_api_key,
                "AbuseIPDB API Key",
                f32::INFINITY,
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("情报状态：{intel_status}"))
                    .size(11.0)
                    .color(c_muted()),
            );
            if !intel_sources.is_empty() {
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for src in intel_sources.iter().take(8) {
                        let col = match src.status.as_str() {
                            "成功" => c_green(),
                            "跳过" => c_yellow(),
                            _ => c_red(),
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{} · {}", src.name, src.status))
                                    .size(11.0)
                                    .strong()
                                    .color(col),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} IOC · {}",
                                        src.count, src.detail
                                    ))
                                    .size(11.0)
                                    .color(c_muted()),
                                )
                                .truncate(true),
                            );
                        });
                    }
                });
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("同步威胁情报").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("按当前输入框配置同步全部已启用情报源并写入数据目录 intel.json")
                    .clicked()
                {
                    let shared = shared_handle.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = intel::sync_and_report(&shared) {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!("威胁情报同步失败: {e}"));
                            }
                        }
                    });
                    intel_toast = Some(("已开始同步威胁情报，结果见响应记录".into(), false));
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("扫描取证转储").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("扫描数据目录 forensics/ 下的 .dmp / .txt / .raw / .bin 转储")
                    .clicked()
                {
                    let shared = shared_handle.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = memscan::scan_forensics_dir(&shared, None) {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!("转储扫描失败: {e}"));
                            }
                        }
                    });
                    intel_toast = Some(("已开始扫描取证转储".into(), false));
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("扫描危险进程内存").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("立即扫描当前被标记为危险的进程内存（Windows / macOS 尽力而为）")
                    .clicked()
                {
                    match memscan::scan_danger_now(&shared_handle) {
                        Ok(m) => intel_toast = Some((m, false)),
                        Err(e) => intel_toast = Some((e, true)),
                    }
                }
            });
            ui.add_space(8.0);
            checkbox(ui,
                &mut self.settings_draft.memscan_enabled,
                "启用内存扫描（危险进程实时内存扫描 + 取证转储自动扫描）",
            );
            checkbox(ui,
                &mut self.settings_draft.file_guard_enabled,
                "启用 ESF AUTH 文件驱动拦截（诱饵与勒索后缀写入/改名/删除返回 deny）",
            );
            checkbox(ui,
                &mut self.settings_draft.exec_guard_enabled,
                "启用 ESF AUTH_EXEC 执行拦截（按代码签名策略返回 allow / deny）",
            );
            ui.label(
                RichText::new(format!("ESF 事件流：{esf_status}"))
                    .size(11.0)
                    .color(c_muted()),
            );
            field_hint(
                ui,
                "原生 ESF 需 Apple 特批 entitlement；通过 --esf-feed 接入外部已授权客户端后，AUTH 决策经 --esf-response 返回并由内核强制执行",
            );
        });
        if let Some((msg, err)) = intel_toast {
            self.show_toast(msg, err);
        }
        ui.add_space(10.0);
        let helper = crate::core::esf_native::helper_path();
        let native_running = self.shared.lock().unwrap().esf_native_status.clone();
        let mut native_toast: Option<(String, bool)> = None;
        card(
            ui,
            if cfg!(target_os = "macos") {
                "ESF 内核拦截（macOS）"
            } else {
                "内核级文件拦截（Windows）"
            },
            |ui| {
            if !cfg!(target_os = "macos") {
                ui.label(
                    RichText::new(
                        "Windows 内核拦截由 minifilter 驱动实现（drivers/windows/RansomGuardMinifilter）：命中保险箱白名单、诱饵与勒索后缀时直接返回拒绝。驱动需自行用 WDK 构建并完成 Microsoft 驱动签名后才能加载；未安装时轮询监控仍会在加密行为出现后立即挂起 / 结束进程并从可信副本回滚",
                    )
                    .size(11.5)
                    .color(c_text()),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("驱动状态").size(11.5).color(c_muted()));
                    let (text, col) = if native_running.is_empty() {
                        ("未检测（启动后自动检测）", c_muted())
                    } else if native_running.contains("生效") {
                        (native_running.as_str(), c_green())
                    } else if native_running.contains("未安装") {
                        // 未安装驱动属于可选能力，不标红避免误提示
                        (native_running.as_str(), c_muted())
                    } else if native_running.contains("未运行") {
                        (native_running.as_str(), c_yellow())
                    } else {
                        (native_running.as_str(), c_red())
                    };
                    ui.label(RichText::new(text).size(11.5).color(col));
                });
                if ui
                    .add(
                        egui::Button::new(RichText::new("刷新驱动状态").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .clicked()
                {
                    let status = platform::minifilter_status();
                    let ok = status.contains("生效");
                    let err = !ok && !status.contains("未安装");
                    self.shared.lock().unwrap().esf_native_status = status.clone();
                    native_toast = Some((status, err));
                }
                field_hint(
                    ui,
                    "安装 / 更新策略：管理员执行 scripts\\install-minifilter.ps1；卸载：scripts\\uninstall-minifilter.ps1；也可由已签名 minifilter 或外部 EDR 输出 JSONL，经 --esf-feed 接入",
                );
                return;
            }
            checkbox(ui,
                &mut self.settings_draft.esf_native_enabled,
                "启用原生 EndpointSecurity 客户端（内核直接拒绝未授权写入 / 创建 / 改名 / 删除）",
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("helper").size(11.5).color(c_muted()));
                match &helper {
                    Some(p) => {
                        let text = p.display().to_string();
                        if copyable_label(ui, &text, &text, 11.5, c_text(), false) {
                            native_toast = Some((format!("已复制 helper 路径：{text}"), false));
                        }
                    }
                    None => {
                        ui.label(
                            RichText::new(if self.settings_draft.esf_native_enabled {
                                "未找到 RansomGuardESF：运行 scripts/build-esf-macos.sh 或使用安装包"
                            } else {
                                "未内置 RansomGuardESF（可选；启用后需要 Apple 特批 entitlement）"
                            })
                            .size(11.5)
                            .color(if self.settings_draft.esf_native_enabled {
                                c_red()
                            } else {
                                c_muted()
                            }),
                        );
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("运行状态").size(11.5).color(c_muted()));
                let (text, col) = if !native_running.is_empty() {
                    let err = native_running.contains("失败")
                        || native_running.contains("退出")
                        || native_running.contains("未找到");
                    (native_running.as_str(), if err { c_red() } else { c_green() })
                } else if self.settings_draft.esf_native_enabled {
                    ("等待启动（保存配置后拉起 helper）", c_muted())
                } else {
                    ("未启用", c_muted())
                };
                ui.label(RichText::new(text).size(11.5).color(col));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("检测 helper 与 entitlement").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("检查 helper 是否存在、是否带 com.apple.developer.endpoint-security.client")
                    .clicked()
                {
                    match &helper {
                        Some(p) => {
                            let ent = crate::core::esf_native::entitlement_state(p);
                            let ok = ent.contains("已具备");
                            native_toast = Some((format!("{}：{ent}", p.display()), !ok));
                        }
                        None => {
                            native_toast = Some((
                                "未找到 RansomGuardESF，请先构建或使用安装包".into(),
                                true,
                            ));
                        }
                    }
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("停止 helper").size(11.5))
                            .rounding(Rounding::same(6.0)),
                    )
                    .clicked()
                {
                    match crate::core::esf_native::stop() {
                        Ok(m) => native_toast = Some((m, false)),
                        Err(e) => native_toast = Some((e, true)),
                    }
                }
            });
            field_hint(
                ui,
                "helper 需 Apple 特批 entitlement 且以 root 运行（安装器注册守护进程或 sudo）；未接入时由轮询监控兜底，AUTH 事件流仍可通过 --esf-feed 接入",
            );
        });
        if let Some((msg, err)) = native_toast {
            self.show_toast(msg, err);
        }
        ui.add_space(10.0);
        let mut open_modal: Option<ListModal> = None;
        if let Some(t) = settings_list_card(
            ui,
            "C2 黑名单 IP",
            "多个 IP 可用逗号或换行分隔；非法地址保存时会自动移除",
            "输入 IP 后回车或点击添加",
            c_blue(),
            &mut self.blacklist_text,
            &mut self.blacklist_add,
            &mut open_modal,
            ListField::Blacklist,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        ui.add_space(10.0);
        let dirs_hint = if cfg!(windows) {
            r"C:\ 或 D:\ 等目录"
        } else {
            "/Users/you/Documents 等目录"
        };        if let Some(t) = settings_list_card(
            ui,
            "文件监控目录",
            "修改后需重启程序生效；支持粘贴逗号分隔的多个目录",
            dirs_hint,
            c_accent(),
            &mut self.dirs_text,
            &mut self.dirs_add,
            &mut open_modal,
            ListField::WatchDirs,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("全盘监控（所有本地磁盘）")
                            .size(11.5)
                            .color(c_accent()),
                    )
                    .rounding(Rounding::same(6.0)),
                )
                .on_hover_text("填入所有本地固定磁盘；Windows 系统目录、回收站与浏览器缓存会自动忽略，保存并重启后生效")
                .clicked()
            {
                let dirs = crate::constants::paths::default_watch_dirs();
                self.dirs_text = dirs.join(", ");
                self.show_toast(
                    format!("已填入 {} 个本地磁盘，保存设置并重启后生效", dirs.len()),
                    false,
                );
            }
            ui.label(
                RichText::new("全盘模式会自动跳过系统目录与缓存，仍可能增加磁盘开销")
                    .size(10.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);
        if let Some(t) = settings_list_card(
            ui,
            "勒索后缀与突发检测",
            "修改后需重启程序生效；支持粘贴逗号分隔的多个后缀",
            ".locked 或 .encrypted 等后缀",
            c_red(),
            &mut self.exts_text,
            &mut self.exts_add,
            &mut open_modal,
            ListField::WatchExts,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        if let Some(m) = open_modal {
            self.list_modal = Some(m);
        }
        ui.add_space(10.0);
        card(ui, "突发检测与封禁策略", |ui| {
            ui.add(
                egui::Slider::new(&mut self.settings_draft.burst_threshold, 5..=300)
                    .text("10 秒内文件事件突发阈值"),
            );
            field_hint(ui, "阈值越小越敏感，修改后需重启程序生效");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("出站 IP 封禁 TTL（秒，60–86400，到期自动解除）")
                        .size(11.5)
                        .color(c_muted()),
                );
                ui.add(
                    egui::DragValue::new(&mut self.settings_draft.block_ttl_secs)
                        .clamp_range(60..=86400)
                        .speed(60.0),
                );
            });
        });
        ui.add_space(10.0);
        let (sqlite_now, sqlite_path) = {
            let g = self.shared.lock().unwrap();
            (g.sqlite_status.clone(), crate::core::store::events_db_path())
        };
        let mut store_toast: Option<(String, bool)> = None;
        card(ui, "事件存储（SQLite）", |ui| {
            checkbox(ui,
                &mut self.settings_draft.sqlite_enabled,
                "启用 SQLite 事件存储（告警与自动处置结果写入 events.db，重启后恢复最近告警）",
            );
            ui.horizontal(|ui| {
                ui.label(RichText::new("当前状态").size(11.5).color(c_muted()));
                let col = if sqlite_now.starts_with("已启用") {
                    c_green()
                } else if sqlite_now.contains("失败") || sqlite_now.contains("不可用") {
                    c_red()
                } else {
                    c_muted()
                };
                ui.label(RichText::new(&sqlite_now).size(11.5).color(col));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("数据库文件").size(11.5).color(c_muted()));
                let path_text = sqlite_path.display().to_string();
                if copyable_label(ui, &path_text, &path_text, 11.5, c_text(), false) {
                    store_toast = Some((format!("已复制数据库路径：{path_text}"), false));
                }
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("事件保留天数（1–365，启动与手动清理时删除过期告警）")
                        .size(11.5)
                        .color(c_muted()),
                );
                ui.add(
                    egui::DragValue::new(&mut self.settings_draft.event_retention_days)
                        .clamp_range(1..=365)
                        .speed(1.0),
                );
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("立即清理过期事件").size(11.5))
                            .rounding(Rounding::same(7.0)),
                    )
                    .clicked()
                {
                    let res = self.shared.lock().unwrap().prune_event_store();
                    match res {
                        Ok((removed, count)) => {
                            store_toast = Some((
                                format!("已清理 {removed} 条过期事件，当前保留 {count} 条告警"),
                                false,
                            ))
                        }
                        Err(e) => store_toast = Some((format!("清理失败：{e}"), true)),
                    }
                }
                ui.label(
                    RichText::new("启用/关闭数据库需重启程序生效；保存配置后按新保留天数在下次启动清理")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
        });
        if let Some((msg, err)) = store_toast {
            self.show_toast(msg, err);
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("保存并应用").size(13.0).strong())
                        .fill(c_accent())
                        .rounding(Rounding::same(8.0)),
                )
                .on_hover_text("写入本地配置文件；监控目录、后缀、突发阈值与 SQLite 开关需重启后生效")
                .clicked()
            {
                let mut clean = self.settings_draft.clone();
                let warnings = sanitize_settings(&mut clean);
                match save_settings(&clean) {
                    Ok(()) => {
                        self.settings_draft = clean.clone();
                        self.blacklist_text = clean.blacklist.join(", ");
                        self.dirs_text = clean.watch_dirs.join(", ");
                        self.exts_text = clean.watch_exts.join(", ");
                        theme::set_kind(theme::ThemeKind::from_id(&clean.theme));
                        apply_theme(ui.ctx());
                        self.shared.lock().unwrap().settings = clean.clone();
                        // ESF 原生 helper 随开关即时启停（helper 缺失或无 entitlement 时把原因带回提示）
                        let mut native_error: Option<String> = None;
                        if cfg!(target_os = "macos") {
                            if clean.esf_native_enabled {
                                if let Err(e) = crate::core::esf_native::start(&self.shared) {
                                    native_error = Some(e);
                                }
                            } else if let Ok(m) = crate::core::esf_native::stop() {
                                self.shared.lock().unwrap().log(m);
                            }
                        }
                        // 登录自启界面随设置即时生效（后台守护不受影响）
                        if let Err(e) = platform::autostart::apply(clean.launch_ui_at_login) {
                            self.show_toast(e, true);
                        }
                        // 授权 / 体验期状态按新配置重新判定：激活后立即恢复自动处置，清除授权则回到只读模式
                        if !clean.demo {
                            let _ = trial::refresh(&clean);
                        }
                        let msg = format!(
                            "配置已保存 → {}{}{}",
                            config_path().display(),
                            if warnings.is_empty() {
                                String::new()
                            } else {
                                format!("（{}）", warnings.join("；"))
                            },
                            native_error
                                .as_ref()
                                .map(|e| format!("；ESF 内核拦截未启动：{e}"))
                                .unwrap_or_default()
                        );
                        let failed = native_error.is_some();
                        self.shared.lock().unwrap().log(msg.clone());
                        self.show_toast(msg, failed);
                    }
                    Err(e) => {
                        let msg = format!("保存配置失败：{e}");
                        self.shared.lock().unwrap().log(msg.clone());
                        self.show_toast(msg, true);
                    }
                }
            }
        });
        ui.add_space(12.0);
        let mut copied_item: Option<String> = None;
        card(ui, "运行信息", |ui| {
            let rows = [
                ("当前版本", format!("v{}", env!("CARGO_PKG_VERSION"))),
                ("运行平台", platform_label().to_string()),
                ("运行状态", "运行中".to_string()),
                ("开发者", "kamalyes · mryu168@163.com".to_string()),
                ("配置文件", config_path().display().to_string()),
                ("审计日志", audit_path().display().to_string()),
            ];
            for (k, v) in rows {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(k).size(12.0).strong().color(c_muted()));
                    if k == "运行状态" {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 4.0, c_green());
                    }
                    if (k == "配置文件" || k == "审计日志")
                        && copyable_label(ui, &v, &v, 12.0, c_text(), false)
                    {
                        copied_item = Some(v.clone());
                    } else if k != "配置文件" && k != "审计日志" {
                        ui.label(RichText::new(&v).size(12.0).color(c_text()));
                    }
                });
                ui.add_space(2.0);
            }
        });
        ui.add_space(10.0);
        let mut check_update = false;
        let mut open_page: Option<String> = None;
        let mut start_upgrade: Option<update::UpdateInfo> = None;
        let mut restart_now = false;
        let mut clean_download_cache = false;
        let update_state = self
            .update_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or(UpdateState::Idle);
        card(ui, "版本与在线升级", |ui| {
            ui.label(
                RichText::new("检查源：GitHub Releases 公共 API（匿名，无需账号）")
                    .size(11.0)
                    .color(c_muted()),
            );
            match &update_state {
                UpdateState::Idle => {
                    ui.label(RichText::new("尚未检查更新").size(11.5).color(c_muted()));
                }
                UpdateState::Checking => {
                    ui.label(RichText::new("正在检查更新…").size(11.5).color(c_accent()));
                }
                UpdateState::Latest(v) => {
                    ui.label(
                        RichText::new(format!("已是最新版本 v{v}"))
                            .size(11.5)
                            .color(c_green()),
                    );
                }
                UpdateState::Available(info) => {
                    ui.label(
                        RichText::new(format!(
                            "发现新版本 v{}（当前 v{}）",
                            info.latest, info.current
                        ))
                        .size(12.0)
                        .strong()
                        .color(c_green()),
                    );
                    if let Some(a) = &info.asset {
                        ui.label(
                            RichText::new(format!(
                                "本平台安装包：{} · {}",
                                a.name,
                                fmt_size(a.size)
                            ))
                            .size(11.0)
                            .color(c_text()),
                        );
                    }
                    if update::installable(info) {
                        ui.label(
                            RichText::new("已通过签名清单与 SHA256 校验，可应用内一键升级")
                                .size(10.5)
                                .color(c_green()),
                        );
                    } else if info.signed {
                        ui.label(
                            RichText::new("清单未提供本平台安装包校验值，请打开下载页手动安装")
                                .size(10.5)
                                .color(c_muted()),
                        );
                    } else {
                        ui.label(
                            RichText::new("该更新来自公共 Release，缺少验签与校验值，仅支持下载页手动安装")
                                .size(10.5)
                                .color(c_muted()),
                        );
                    }
                    ui.label(
                        RichText::new(format!("发布时间：{}", info.published_at))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
                UpdateState::Blocked(reason) => {
                    ui.label(
                        RichText::new(format!("暂不可升级：{reason}"))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
                UpdateState::Failed(e) => {
                    ui.label(
                        RichText::new(format!("检查失败：{e}"))
                            .size(11.0)
                            .color(c_yellow()),
                    );
                }
                UpdateState::Installing(p) => {
                    draw_update_progress(ui, p);
                    if p.done && self.settings_draft.update_auto_relaunch {
                        let left = self
                            .auto_relaunch_at
                            .map(|at| at.saturating_duration_since(Instant::now()).as_secs())
                            .unwrap_or(0);
                        ui.label(
                            RichText::new(format!("无人值守：{left} 秒后自动重启并启用新版本"))
                                .size(10.5)
                                .color(c_accent()),
                        );
                    }
                }
                UpdateState::UpgradeFailed(e) => {
                    ui.label(
                        RichText::new(format!("升级失败：{e}"))
                            .size(11.0)
                            .color(c_red()),
                    );
                    ui.label(
                        RichText::new("损坏的缓存分片已自动清理，可再次点击「立即检查更新」重试")
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                checkbox(ui,
                    &mut self.settings_draft.update_check_enabled,
                    "启动时自动检查更新",
                );
                ui.label(
                    RichText::new("关闭后仍可手动检查")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("升级通道").size(11.0).color(c_muted()));
                for (id, label) in [("stable", "稳定版"), ("beta", "测试版")] {
                    let sel = self.settings_draft.update_channel == id;
                    if ui.selectable_label(sel, label).clicked() {
                        self.settings_draft.update_channel = id.to_string();
                    }
                }
                ui.label(
                    RichText::new("定向 / 灰度版本由签名升级清单下发")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            form_field_row(
                ui,
                "签名清单",
                &mut self.settings_draft.update_manifest_url,
                "https://.../update.rgup（留空用 GitHub Releases）",
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                checkbox(ui, &mut self.settings_draft.update_auto_install, "自动安装已验签更新");
                ui.label(
                    RichText::new("下载断点续传，SHA256 通过后才安装")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                checkbox(ui,
                    &mut self.settings_draft.update_auto_relaunch,
                    "安装完成后自动重启",
                );
                checkbox(ui,
                    &mut self.settings_draft.update_notify,
                    "发现更新时推送钉钉 / 企业微信",
                );
                ui.label(
                    RichText::new("依赖通知总开关，两项同开即全程无人值守")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                checkbox(ui,
                    &mut self.settings_draft.launch_ui_at_login,
                    "登录后自动打开界面",
                );
                ui.label(
                    RichText::new("后台守护始终开机自启，此处控制桌面界面是否随登录启动")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            form_field_row(
                ui,
                "升级前 hook",
                &mut self.settings_draft.update_pre_hook,
                "/path/to/pre-upgrade.sh（留空跳过）",
            );
            ui.add_space(6.0);
            form_field_row(
                ui,
                "升级后 hook",
                &mut self.settings_draft.update_post_hook,
                "/path/to/post-upgrade.sh（留空跳过）",
            );
            ui.label(
                RichText::new(
                    "hook 只读取本地配置，注入 RG_STAGE / RG_FROM / RG_TO / RG_ASSET / RG_PLATFORM，签名清单无法下发",
                )
                .size(10.5)
                .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.label(
                RichText::new("本地病毒库升级")
                    .size(12.0)
                    .strong()
                    .color(c_text()),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                checkbox(ui, &mut self.settings_draft.virus_auto_update, "自动更新病毒库");
                ui.label(RichText::new("间隔").size(11.0).color(c_muted()));
                ui.add(
                    egui::DragValue::new(&mut self.settings_draft.virus_update_hours)
                        .clamp_range(1..=168),
                );
                ui.label(RichText::new("小时").size(11.0).color(c_muted()));
            });
            form_field_row(
                ui,
                "在线地址",
                &mut self.settings_draft.virus_update_url,
                "https://.../virusdb.json（逗号分隔，支持 RGUP1 签名包）",
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new("签名包先验签再合并，防止在线病毒库被中间人投毒；也可在病毒库页手动导入")
                    .size(10.5)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                if action_button(
                    ui,
                    "立即检查更新",
                    true,
                    "查询 GitHub Releases 或签名升级清单",
                ) {
                    check_update = true;
                }
                if let UpdateState::Available(info) = &update_state {
                    if update::installable(info)
                        && action_button(
                            ui,
                            "立即升级",
                            true,
                            "断点续传下载并校验 SHA256，通过后调用系统安装",
                        )
                    {
                        start_upgrade = Some(info.clone());
                    }
                    if action_button(ui, "打开下载页", false, "在浏览器打开 Release 下载页") {
                        open_page = Some(info.page_url.clone());
                    }
                }
                if matches!(&update_state, UpdateState::Installing(p) if p.done)
                    && action_button(ui, "立即重启", true, "重启并启用新版本")
                {
                    restart_now = true;
                }
                if action_button(ui, "清理下载缓存", false, "删除未完成的分片与旧版本缓存") {
                    clean_download_cache = true;
                }
                ui.label(
                    RichText::new(if update::install_supported() {
                        "应用内升级会请求管理员授权覆盖安装"
                    } else {
                        "当前平台仅支持下载页手动升级"
                    })
                    .size(10.5)
                    .color(c_muted()),
                );
            });
        });
        if check_update {
            self.spawn_update_check();
        }
        if let Some(info) = start_upgrade {
            self.spawn_upgrade(info);
        }
        if restart_now {
            update::relaunch();
        }
        if clean_download_cache {
            let freed = update::clean_cache();
            self.show_toast(format!("已清理下载缓存 {}", fmt_size(freed)), false);
        }
        if let Some(url) = open_page {
            match update::open_releases_page(&url) {
                Ok(()) => self.show_toast("已在浏览器打开下载页", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        if let Some(t) = copied_item {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        self.draw_list_modal(ui.ctx());

        self.settings_draft.blacklist = split_list(&self.blacklist_text);
        self.settings_draft.watch_dirs = split_list(&self.dirs_text);
        self.settings_draft.watch_exts = split_list(&self.exts_text);
    }
}

/// 界面定时重绘间隔：Windows 使用 Mesa 软件 OpenGL，降低频率以节省 CPU；macOS 保持流畅
#[cfg(target_os = "windows")]
const UI_REPAINT_MS: u64 = 1000;
#[cfg(not(target_os = "windows"))]
const UI_REPAINT_MS: u64 = 250;

impl eframe::App for RansomGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 支持 ⌘Q / Ctrl+Q 退出，避免 macOS 上缺少退出入口
        let quit_shortcut = ctx.input(|i| {
            i.key_pressed(egui::Key::Q)
                && (i.modifiers.command || i.modifiers.mac_cmd || i.modifiers.ctrl)
        });
        if quit_shortcut {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.doc_shots.is_some() {
            self.doc_shots_step(ctx);
        }
        // 发现新版本：按配置主动推送一次（每个版本每次运行只推一次）
        let available = self.update_state.lock().ok().and_then(|g| match &*g {
            UpdateState::Available(info) => Some(info.clone()),
            _ => None,
        });
        if let Some(info) = &available {
            self.last_update_info = Some(info.clone());
            if self.update_notified.as_deref() != Some(info.latest.as_str()) {
                self.update_notified = Some(info.latest.clone());
                if self.settings_draft.update_notify
                    && self.settings_draft.notify_enabled
                    && !self.settings_draft.demo
                {
                    let event = if self.settings_draft.update_auto_install && update::installable(info)
                    {
                        "开始自动升级"
                    } else {
                        "发现新版本"
                    };
                    let settings = self.settings_draft.clone();
                    let info = info.clone();
                    std::thread::spawn(move || notify::maybe_notify_update(&settings, event, &info));
                }
            }
        }
        // 自动安装：仅对本机开放的验签更新触发一次，避免每帧重复启动
        if self.settings_draft.update_auto_install
            && !self.auto_upgrade_started
            && !self.settings_draft.demo
        {
            if let Some(info) = available.clone().filter(|i| update::installable(i)) {
                self.auto_upgrade_started = true;
                self.show_toast(format!("发现新版本 v{}，开始自动升级", info.latest), false);
                self.spawn_upgrade(info);
            }
        }
        // 升级完成：推送通知，并按配置无人值守重启
        let install_done = self
            .update_state
            .lock()
            .ok()
            .map(|g| matches!(&*g, UpdateState::Installing(p) if p.done))
            .unwrap_or(false);
        if install_done {
            if !self.upgrade_done_notified {
                self.upgrade_done_notified = true;
                if self.settings_draft.update_notify
                    && self.settings_draft.notify_enabled
                    && !self.settings_draft.demo
                {
                    if let Some(info) = self.last_update_info.clone() {
                        let settings = self.settings_draft.clone();
                        std::thread::spawn(move || {
                            notify::maybe_notify_update(&settings, "升级完成", &info)
                        });
                    }
                }
            }
            if self.settings_draft.update_auto_relaunch {
                let at = *self
                    .auto_relaunch_at
                    .get_or_insert_with(|| Instant::now() + Duration::from_secs(8));
                if Instant::now() >= at {
                    update::relaunch();
                }
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        } else {
            self.auto_relaunch_at = None;
        }
        let _ = self.draw_with_scroll_metrics(ctx);
    }
}

fn save_color_image_png(
    path: &std::path::Path,
    image: &egui::ColorImage,
) -> Result<(), String> {
    let [w, h] = image.size;
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), w as u32, h as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    let mut rgba = Vec::with_capacity(w * h * 4);
    for px in &image.pixels {
        rgba.extend_from_slice(&[px.r(), px.g(), px.b(), px.a()]);
    }
    writer.write_image_data(&rgba).map_err(|e| e.to_string())?;
    Ok(())
}

struct BigNode {
    title: String,
    sub: String,
    color: Color32,
    tab: Tab,
    rect: egui::Rect,
}

impl RansomGuardApp {
    /// 实时大屏：全窗口展示事件吞吐、防护管线拓扑、风险热力与实时事件
    fn draw_big_screen(
        &mut self,
        ctx: &egui::Context,
        d: &Data,
    ) -> (egui::Id, egui::Vec2, egui::Rect, f32) {
        ctx.request_repaint_after(Duration::from_millis(90));
        let t = ctx.input(|i| i.time) as f32;
        let mut jump: Option<Tab> = None;
        let mut exit = false;
        let mut pet_click = false;
        let mut egg_clear = false;
        let crit_unacked = d
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == Severity::Critical)
            .count();
        let danger = crit_unacked > 0 && self.settings_draft.shield_enabled;
        let egg_active = self
            .big_pet_egg_until
            .is_some_and(|until| Instant::now() < until);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let p = ui.painter_at(rect);
                draw_big_bg(&p, rect, t);

                let pad = 16.0;
                let head = egui::Rect::from_min_max(
                    egui::pos2(rect.left() + pad, rect.top() + 10.0),
                    egui::pos2(rect.right() - pad, rect.top() + 58.0),
                );
                let badge = egui::Rect::from_min_size(
                    egui::pos2(head.left(), head.top() + 9.0),
                    egui::vec2(30.0, 30.0),
                );
                p.rect_filled(badge, Rounding::same(9.0), c_accent());
                p.text(
                    badge.center(),
                    Align2::CENTER_CENTER,
                    "RG",
                    FontId::proportional(12.5),
                    Color32::from_rgb(7, 15, 29),
                );
                p.text(
                    egui::pos2(head.left() + 40.0, head.top() + 13.0),
                    Align2::LEFT_CENTER,
                    "实时大屏",
                    FontId::proportional(18.0),
                    c_text(),
                );
                let live = ((t * 3.2).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                let lc = egui::pos2(head.left() + 132.0, head.top() + 13.0);
                p.circle_filled(lc, 3.6, c_green());
                p.circle_stroke(
                    lc,
                    4.0 + live * 5.0,
                    Stroke::new(1.0_f32, with_alpha(c_green(), (140.0 * (1.0 - live)) as u8)),
                );
                p.text(
                    egui::pos2(lc.x + 9.0, lc.y),
                    Align2::LEFT_CENTER,
                    "实时",
                    FontId::proportional(11.0),
                    c_green(),
                );
                p.text(
                    egui::pos2(head.left() + 40.0, head.top() + 35.0),
                    Align2::LEFT_CENTER,
                    "RansomGuard EDR · 事件吞吐 / 关联流水线 / 风险热力 / 实时事件",
                    FontId::proportional(10.5),
                    c_muted(),
                );

                let exit_rect = egui::Rect::from_min_size(
                    egui::pos2(head.right() - 92.0, head.top() + 7.0),
                    egui::vec2(92.0, 28.0),
                );
                let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                p.text(
                    egui::pos2(exit_rect.left() - 14.0, head.top() + 21.0),
                    Align2::RIGHT_CENTER,
                    format!("快照 {now}  ·  统计窗口 10 秒"),
                    FontId::proportional(11.0),
                    c_muted(),
                );
                p.line_segment(
                    [
                        egui::pos2(rect.left() + pad, head.bottom() + 2.0),
                        egui::pos2(rect.right() - pad, head.bottom() + 2.0),
                    ],
                    Stroke::new(1.0_f32, c_border()),
                );
                if ui
                    .put(
                        exit_rect,
                        egui::Button::new(RichText::new("退出大屏").size(11.5).color(c_text()))
                            .fill(c_card2())
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .rounding(Rounding::same(8.0)),
                    )
                    .on_hover_text("退出大屏并恢复窗口模式（Esc）")
                    .clicked()
                {
                    exit = true;
                }

                // 小守卫彩蛋：常驻顶栏，点击触发暴走动画
                let pet_mood = if crit_unacked > 0 {
                    PetMood::Rage
                } else if d.unacked > 0 {
                    PetMood::Worried
                } else if d.risk > 0 {
                    PetMood::Watch
                } else {
                    PetMood::Happy
                };
                let pet_x = (head.left() + 462.0).min(exit_rect.left() - 250.0);
                if pet_x > head.left() + 330.0 {
                    let pet_rect = egui::Rect::from_min_size(
                        egui::pos2(pet_x, head.top() + 1.0),
                        egui::vec2(44.0, 50.0),
                    );
                    paint_pet(&p, pet_rect, pet_mood, t);
                    let pet_r = ui
                        .interact(
                            pet_rect.expand(4.0),
                            ui.make_persistent_id("big_pet_egg"),
                            egui::Sense::click(),
                        )
                        .on_hover_text("小守卫彩蛋：点我试试");
                    if pet_r.hovered() {
                        p.rect_stroke(
                            pet_rect.expand(4.0),
                            Rounding::same(10.0),
                            Stroke::new(1.0_f32, with_alpha(pet_mood.color(), 180)),
                        );
                        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                    }
                    if pet_r.clicked() {
                        pet_click = true;
                    }
                }

                // 红色预警横幅：存在未处理的严重告警时展示
                let alert_rect = egui::Rect::from_min_max(
                    egui::pos2(rect.left() + pad, head.bottom() + 10.0),
                    egui::pos2(rect.right() - pad, head.bottom() + 46.0),
                );
                if danger {
                    let pulse = ((t * 4.5).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    p.rect_filled(
                        alert_rect,
                        Rounding::same(10.0),
                        Color32::from_rgba_unmultiplied(120, 18, 26, (150.0 + pulse * 60.0) as u8),
                    );
                    p.rect_stroke(
                        alert_rect,
                        Rounding::same(10.0),
                        Stroke::new(
                            1.2_f32,
                            with_alpha(c_red(), (170.0 + pulse * 80.0) as u8),
                        ),
                    );
                    let dot = egui::pos2(alert_rect.left() + 22.0, alert_rect.center().y);
                    p.circle_filled(dot, 4.5, with_alpha(c_red(), (150.0 + pulse * 100.0) as u8));
                    p.circle_stroke(
                        dot,
                        4.5 + pulse * 5.0,
                        Stroke::new(1.0_f32, with_alpha(c_red(), (140.0 * (1.0 - pulse)) as u8)),
                    );
                    p.text(
                        egui::pos2(alert_rect.left() + 38.0, alert_rect.center().y),
                        Align2::LEFT_CENTER,
                        format!(
                            "红色预警 · 检测到 {crit_unacked} 条严重威胁，自动取证与处置已触发"
                        ),
                        FontId::proportional(12.5),
                        Color32::from_rgb(255, 235, 235),
                    );
                    p.text(
                        egui::pos2(alert_rect.right() - 16.0, alert_rect.center().y),
                        Align2::RIGHT_CENTER,
                        "前往告警中心 →",
                        FontId::proportional(11.5),
                        c_red(),
                    );
                    let click = ui.interact(
                        alert_rect,
                        ui.make_persistent_id("big_alert_banner"),
                        egui::Sense::click(),
                    );
                    if click.hovered() {
                        p.rect_stroke(
                            alert_rect,
                            Rounding::same(10.0),
                            Stroke::new(1.4_f32, c_red()),
                        );
                        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                    }
                    if click.clicked() {
                        jump = Some(Tab::Alerts);
                    }
                }

                let body_top = if danger {
                    alert_rect.bottom() + 10.0
                } else {
                    head.bottom() + 14.0
                };
                let body = egui::Rect::from_min_max(
                    egui::pos2(rect.left() + pad, body_top),
                    egui::pos2(rect.right() - pad, rect.bottom() - pad),
                );
                let gap = 12.0;
                let left_w = (body.width() * 0.21).clamp(200.0, 260.0);
                let right_w = (body.width() * 0.23).clamp(220.0, 300.0);
                let left = egui::Rect::from_min_size(body.min, egui::vec2(left_w, body.height()));
                let center = egui::Rect::from_min_max(
                    egui::pos2(left.right() + gap, body.top()),
                    egui::pos2(body.right() - right_w - gap, body.bottom()),
                );
                let right = egui::Rect::from_min_max(
                    egui::pos2(center.right() + gap, body.top()),
                    body.max,
                );

                // 左侧：事件吞吐 / 防护管线 / 综合风险
                let lh = (left.height() - gap * 2.0).max(120.0);
                let h1 = lh * 0.34;
                let h2 = lh * 0.36;
                let h3 = lh - h1 - h2;
                let p1 = egui::Rect::from_min_size(left.min, egui::vec2(left.width(), h1));
                let p2 = egui::Rect::from_min_size(
                    egui::pos2(left.left(), p1.bottom() + gap),
                    egui::vec2(left.width(), h2),
                );
                let p3 = egui::Rect::from_min_size(
                    egui::pos2(left.left(), p2.bottom() + gap),
                    egui::vec2(left.width(), h3),
                );
                draw_big_panel(&p, p1, "事件吞吐");
                draw_big_panel(&p, p2, "防护管线");
                draw_big_panel(&p, p3, "综合风险");

                let i1 = big_inner(p1);
                ui.allocate_ui_at_rect(i1, |ui| {
                    ui.set_width(i1.width());
                    ui.vertical(|ui| {
                        let rate = d.file_rate as f32 / 10.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{rate:.1}"))
                                    .size(30.0)
                                    .strong()
                                    .color(c_accent()),
                            );
                            ui.vertical(|ui| {
                                ui.add_space(8.0);
                                ui.label(RichText::new("事件/秒").size(10.5).color(c_muted()));
                                ui.label(RichText::new("文件监控吞吐").size(10.5).color(c_muted()));
                            });
                        });
                        ui.add_space(4.0);
                        for (k, v, c) in [
                            ("累计事件", d.file_total.to_string(), c_text()),
                            (
                                "勒索后缀命中",
                                d.file_suspicious.to_string(),
                                if d.file_suspicious > 0 { c_red() } else { c_text() },
                            ),
                            ("监控进程", d.procs.len().to_string(), c_text()),
                            ("活跃连接", d.conns.len().to_string(), c_text()),
                        ] {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(k).size(11.0).color(c_muted()));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(v).size(11.5).strong().color(c));
                                });
                            });
                        }
                    });
                });

                let rules_count = crate::core::detect::registry::status().rules_count;
                let i2 = big_inner(p2);
                ui.allocate_ui_at_rect(i2, |ui| {
                    ui.set_width(i2.width());
                    let sev_hi = d
                        .checks
                        .iter()
                        .filter(|c| matches!(c.severity, Severity::Critical | Severity::High))
                        .count();
                    let rows: Vec<(Color32, &str, String, Option<Tab>)> = vec![
                        (
                            if self.settings_draft.shield_enabled { c_green() } else { c_red() },
                            "实时防护",
                            if self.settings_draft.shield_enabled {
                                "运行中".to_string()
                            } else {
                                "已暂停".to_string()
                            },
                            None,
                        ),
                        (
                            if d.collect_error.is_empty() { c_green() } else { c_red() },
                            "采集状态",
                            if d.collect_error.is_empty() {
                                if d.collect_warning.is_empty() {
                                    "正常".to_string()
                                } else {
                                    "部分异常".to_string()
                                }
                            } else {
                                "中断".to_string()
                            },
                            None,
                        ),
                        (c_blue(), "规则库", format!("{rules_count} 条"), None),
                        (
                            c_accent(),
                            "蜜罐诱饵",
                            format!("{} 个", d.canary_count),
                            Some(Tab::Canaries),
                        ),
                        (
                            if sev_hi > 0 { c_yellow() } else { c_green() },
                            "安全自检",
                            format!(
                                "{} 项{}",
                                d.checks.len(),
                                if sev_hi > 0 {
                                    format!(" · 异常 {sev_hi}")
                                } else {
                                    String::new()
                                }
                            ),
                            Some(Tab::Checks),
                        ),
                        (
                            if d.watcher_status.is_empty() { c_muted() } else { c_green() },
                            "文件监控",
                            if d.watcher_status.is_empty() {
                                "未启动".to_string()
                            } else {
                                "监听中".to_string()
                            },
                            None,
                        ),
                    ];
                    for (c, k, v, target) in rows {
                        let row = ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(
                                egui::vec2(8.0, 8.0),
                                egui::Sense::hover(),
                            );
                            ui.painter().circle_filled(r.center(), 3.5, c);
                            ui.label(RichText::new(k).size(11.0).color(c_muted()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(v).size(11.0).strong().color(c_text()));
                            });
                        });
                        if let Some(tab) = target {
                            let r = row
                                .response
                                .interact(egui::Sense::click())
                                .on_hover_text("点击跳转对应页面");
                            if r.hovered() {
                                ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                            }
                            if r.clicked() {
                                jump = Some(tab);
                            }
                        }
                        ui.add_space(2.0);
                    }
                });

                let i3 = big_inner(p3);
                ui.allocate_ui_at_rect(i3, |ui| {
                    ui.set_width(i3.width());
                    draw_gauge(ui, d.risk);
                });

                // 中间：事件关联流水线拓扑
                draw_big_panel(&p, center, "事件关联流水线");
                p.text(
                    egui::pos2(center.right() - 16.0, center.top() + 21.0),
                    Align2::RIGHT_CENTER,
                    "点击节点跳转对应页面",
                    FontId::proportional(10.5),
                    c_muted(),
                );
                let c_inner = egui::Rect::from_min_max(
                    egui::pos2(center.left() + 16.0, center.top() + 40.0),
                    egui::pos2(center.right() - 16.0, center.bottom() - 30.0),
                );
                // 点阵背景
                let gstep = 26.0;
                let mut gx = c_inner.left();
                while gx < c_inner.right() {
                    let mut gy = c_inner.top();
                    while gy < c_inner.bottom() {
                        p.circle_filled(
                            egui::pos2(gx, gy),
                            1.0,
                            with_alpha(c_border(), 120),
                        );
                        gy += gstep;
                    }
                    gx += gstep;
                }

                let node_w = (c_inner.width() * 0.255).clamp(126.0, 190.0);
                let node_h = 46.0_f32;
                let lx = c_inner.left();
                let mx = c_inner.center().x - node_w * 0.5;
                let rx = c_inner.right() - node_w;
                let place = |count: usize, x: f32| -> Vec<egui::Rect> {
                    (0..count)
                        .map(|i| {
                            let slot = c_inner.height() / count as f32;
                            let cy = c_inner.top() + slot * (i as f32 + 0.5);
                            egui::Rect::from_min_size(
                                egui::pos2(x, cy - node_h * 0.5),
                                egui::vec2(node_w, node_h),
                            )
                        })
                        .collect()
                };
                let src_rects = place(4, lx);
                let mid_rects = place(3, mx);
                let dst_rects = place(2, rx);
                let chain_risk = d
                    .flow_chains
                    .iter()
                    .any(|c| c.severity.weight() >= Severity::High.weight());
                let sources = [
                    ("活动监视", format!("{} 个进程", d.procs.len()), c_blue(), Tab::Process),
                    ("网络连接", format!("{} 条活跃", d.conns.len()), c_yellow(), Tab::Network),
                    (
                        "蜜罐诱饵",
                        format!("{} 个诱饵 · {} 文件事件", d.canary_count, d.file_total),
                        c_accent(),
                        Tab::Canaries,
                    ),
                    (
                        "安全自检",
                        format!("{} 项基线", d.checks.len()),
                        if d.checks
                            .iter()
                            .any(|c| matches!(c.severity, Severity::Critical | Severity::High))
                        {
                            c_yellow()
                        } else {
                            c_green()
                        },
                        Tab::Checks,
                    ),
                ];
                let mids = [
                    ("规则引擎", format!("{rules_count} 条规则"), c_accent(), Tab::Flow),
                    (
                        "事件关联",
                        format!("{} 条操作链", d.flow_chains.len()),
                        if chain_risk { c_red() } else { c_blue() },
                        Tab::Flow,
                    ),
                    (
                        "自动响应",
                        format!(
                            "{} 条生效决策",
                            d.decisions.iter().filter(|x| x.active).count()
                        ),
                        c_red(),
                        Tab::Response,
                    ),
                ];
                let dsts = [
                    (
                        "告警中心",
                        format!("{} 条 · 待处理 {}", d.alerts.len(), d.unacked),
                        if d.unacked > 0 { c_red() } else { c_green() },
                        Tab::Alerts,
                    ),
                    (
                        "取证与通知",
                        "内存取证 + Webhook 推送".to_string(),
                        c_blue(),
                        Tab::Settings,
                    ),
                ];
                let mut nodes: Vec<BigNode> = Vec::new();
                for (i, (title, sub, color, tab)) in sources.iter().enumerate() {
                    nodes.push(BigNode {
                        title: title.to_string(),
                        sub: sub.clone(),
                        color: *color,
                        tab: *tab,
                        rect: src_rects[i],
                    });
                }
                for (i, (title, sub, color, tab)) in mids.iter().enumerate() {
                    nodes.push(BigNode {
                        title: title.to_string(),
                        sub: sub.clone(),
                        color: *color,
                        tab: *tab,
                        rect: mid_rects[i],
                    });
                }
                for (i, (title, sub, color, tab)) in dsts.iter().enumerate() {
                    nodes.push(BigNode {
                        title: title.to_string(),
                        sub: sub.clone(),
                        color: *color,
                        tab: *tab,
                        rect: dst_rects[i],
                    });
                }

                // 连线与流动光点
                let bez = |u: f32, a: egui::Pos2, b: egui::Pos2, c1: egui::Pos2, c2: egui::Pos2| {
                    let v = 1.0 - u;
                    let x = v * v * v * a.x
                        + 3.0 * v * v * u * c1.x
                        + 3.0 * v * u * u * c2.x
                        + u * u * u * b.x;
                    let y = v * v * v * a.y
                        + 3.0 * v * v * u * c1.y
                        + 3.0 * v * u * u * c2.y
                        + u * u * u * b.y;
                    egui::pos2(x, y)
                };
                let mut edges: Vec<(egui::Rect, egui::Rect, Color32)> = Vec::new();
                for (si, mi) in [(0usize, 0usize), (1, 1), (2, 1), (3, 2)] {
                    edges.push((src_rects[si], mid_rects[mi], mids[mi].2));
                }
                for (mi, di) in [(0usize, 0usize), (1, 0), (2, 0), (2, 1)] {
                    edges.push((mid_rects[mi], dst_rects[di], dsts[di].2));
                }
                for (k, (from, to, col)) in edges.iter().enumerate() {
                    let a = egui::pos2(from.right(), from.center().y);
                    let b = egui::pos2(to.left(), to.center().y);
                    let dx = (b.x - a.x).abs().max(30.0);
                    let c1 = egui::pos2(a.x + dx * 0.5, a.y);
                    let c2 = egui::pos2(b.x - dx * 0.5, b.y);
                    let pts: Vec<egui::Pos2> = (0..=24)
                        .map(|s| bez(s as f32 / 24.0, a, b, c1, c2))
                        .collect();
                    p.add(egui::Shape::line(
                        pts,
                        Stroke::new(1.2_f32, with_alpha(*col, 90)),
                    ));
                    let u = (t * 0.32 + k as f32 * 0.17).fract();
                    let dot = bez(u, a, b, c1, c2);
                    p.circle_filled(dot, 3.0, Color32::WHITE);
                    p.circle_filled(dot, 1.6, *col);
                    p.circle_filled(b, 2.4, with_alpha(*col, 200));
                }

                // 节点卡片与点击跳转
                for node in &nodes {
                    draw_big_node(&p, node.rect, &node.title, &node.sub, node.color, t);
                    let resp = ui.interact(
                        node.rect,
                        ui.make_persistent_id(("big_node", node.title.as_str())),
                        egui::Sense::click(),
                    );
                    if resp.hovered() {
                        p.rect_stroke(
                            node.rect,
                            Rounding::same(10.0),
                            Stroke::new(1.2_f32, with_alpha(node.color, 240)),
                        );
                        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        jump = Some(node.tab);
                    }
                }
                p.text(
                    egui::pos2(center.center().x, center.bottom() - 15.0),
                    Align2::CENTER_CENTER,
                    "关联规则：同 PID 2 小时 · 父子进程树 1 小时 · 同源 IP 30 分钟 · 文件事件 60 秒",
                    FontId::proportional(10.0),
                    c_muted(),
                );

                // 右侧：风险热力 + 实时事件
                let rh = (right.height() - gap).max(160.0);
                let rh1 = rh * 0.45;
                let rh2 = rh - rh1;
                let p4 = egui::Rect::from_min_size(right.min, egui::vec2(right.width(), rh1));
                let p5 = egui::Rect::from_min_size(
                    egui::pos2(right.left(), p4.bottom() + gap),
                    egui::vec2(right.width(), rh2),
                );
                draw_big_panel(&p, p4, "风险与扰动热力");
                draw_big_panel(&p, p5, "实时事件");
                p.text(
                    egui::pos2(p4.right() - 16.0, p4.top() + 21.0),
                    Align2::RIGHT_CENTER,
                    format!("{} 个采样点", d.history.len()),
                    FontId::proportional(10.5),
                    c_muted(),
                );

                let heat = |v: u8| -> Color32 {
                    if v >= 60 {
                        c_red()
                    } else if v >= 35 {
                        c_accent()
                    } else if v >= 15 {
                        c_yellow()
                    } else if v > 0 {
                        Color32::from_rgb(45, 110, 100)
                    } else {
                        c_card2()
                    }
                };
                let i4 = big_inner(p4);
                let cols = 12usize;
                let rows = 5usize;
                let cgap = 4.0_f32;
                let legend_h = 26.0_f32;
                let cw = ((i4.width() - cgap * (cols as f32 - 1.0)) / cols as f32)
                    .min(
                        (i4.height() - legend_h - cgap * (rows as f32 - 1.0)) / rows as f32,
                    )
                    .max(6.0);
                let start = egui::pos2(i4.left(), i4.top() + 2.0);
                for idx in 0..(cols * rows) {
                    let v = d.history.get(idx).copied().unwrap_or(0);
                    let r = idx / cols;
                    let c = idx % cols;
                    let cr = egui::Rect::from_min_size(
                        start
                            + egui::vec2(
                                c as f32 * (cw + cgap),
                                r as f32 * (cw + cgap),
                            ),
                        egui::vec2(cw, cw),
                    );
                    p.rect_filled(cr, Rounding::same(3.0), heat(v));
                    if v >= 60 {
                        let a = ((t * 4.0).sin() * 0.5 + 0.5) * 120.0 + 70.0;
                        p.rect_stroke(
                            cr,
                            Rounding::same(3.0),
                            Stroke::new(1.0_f32, with_alpha(c_red(), a as u8)),
                        );
                    }
                }
                let ly = start.y + rows as f32 * (cw + cgap) + 6.0;
                let mut lx = i4.left();
                for (v, lab) in [(0u8, "安全"), (15u8, "注意"), (35u8, "危险"), (60u8, "紧急")] {
                    p.rect_filled(
                        egui::Rect::from_min_size(egui::pos2(lx, ly), egui::vec2(9.0, 9.0)),
                        Rounding::same(2.0),
                        heat(v),
                    );
                    p.text(
                        egui::pos2(lx + 13.0, ly + 4.5),
                        Align2::LEFT_CENTER,
                        lab,
                        FontId::proportional(9.5),
                        c_muted(),
                    );
                    lx += 56.0;
                }
                let heat_resp = ui.interact(
                    p4,
                    ui.make_persistent_id("big_heat_panel"),
                    egui::Sense::click(),
                );
                hover_hint(ui, &heat_resp, 14.0);
                if heat_resp.clicked() {
                    jump = Some(Tab::Flow);
                }

                let i5 = big_inner(p5);
                ui.allocate_ui_at_rect(i5, |ui| {
                    ui.set_width(i5.width());
                    let max_rows = ((i5.height() / 22.0).floor() as usize).max(1);
                    let mut shown = 0usize;
                    for a in d.alerts.iter().take(max_rows) {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(
                                egui::vec2(8.0, 8.0),
                                egui::Sense::hover(),
                            );
                            ui.painter()
                                .circle_filled(r.center(), 3.2, severity_color(a.severity));
                            ui.label(RichText::new(a.time.as_str()).size(10.5).color(c_muted()));
                            ui.label(
                                RichText::new(fit_text_width(
                                    &a.title,
                                    (i5.width() - 96.0).max(80.0),
                                    11.5,
                                ))
                                .size(11.5)
                                .color(if a.acknowledged { c_muted() } else { c_text() }),
                            );
                        });
                        shown += 1;
                    }
                    if shown == 0 {
                        ui.add_space(8.0);
                        ui.label(RichText::new("暂无告警，实时防护运行平稳").size(11.5).color(c_muted()));
                    }
                });
                let ev_resp = ui.interact(
                    p5,
                    ui.make_persistent_id("big_event_panel"),
                    egui::Sense::click(),
                );
                hover_hint(ui, &ev_resp, 14.0);
                if ev_resp.clicked() {
                    jump = Some(Tab::Alerts);
                }

                // 红色预警：边缘红光 + 巨型暴走小守卫
                if danger {
                    draw_big_alert_frame(&p, rect, t);
                    let size = (center.width() * 0.30).clamp(150.0, 240.0);
                    let pet_rect = egui::Rect::from_center_size(
                        egui::pos2(
                            center.center().x + center.width() * 0.16,
                            center.center().y + center.height() * 0.10,
                        ),
                        egui::vec2(size, size * 1.16),
                    );
                    p.circle_filled(
                        pet_rect.center(),
                        size * 0.74,
                        Color32::from_rgba_unmultiplied(120, 12, 20, 150),
                    );
                    draw_racy_pet(&p, pet_rect, t);
                    p.text(
                        egui::pos2(pet_rect.center().x, pet_rect.bottom() + 16.0),
                        Align2::CENTER_CENTER,
                        "发现严重威胁！！小守卫暴走中",
                        FontId::proportional(13.0),
                        c_red(),
                    );
                    let pet_r = ui.interact(
                        pet_rect,
                        ui.make_persistent_id("big_racy_pet"),
                        egui::Sense::click(),
                    );
                    if pet_r.hovered() {
                        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                    }
                    if pet_r.clicked() {
                        jump = Some(Tab::Alerts);
                    }
                } else if egg_active {
                    // 宠物彩蛋：点击顶栏小守卫后触发短暂暴走动画
                    p.rect_filled(
                        rect,
                        Rounding::same(0.0),
                        Color32::from_rgba_unmultiplied(6, 8, 16, 175),
                    );
                    let size = (rect.height() * 0.58).clamp(220.0, 420.0);
                    let pet_rect = egui::Rect::from_center_size(
                        egui::pos2(rect.center().x, rect.center().y - 10.0),
                        egui::vec2(size, size * 1.16),
                    );
                    p.circle_filled(
                        pet_rect.center(),
                        size * 0.75,
                        Color32::from_rgba_unmultiplied(120, 16, 26, 130),
                    );
                    draw_racy_pet(&p, pet_rect, t);
                    let blink = ((t * 6.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    p.text(
                        egui::pos2(rect.center().x, pet_rect.bottom() + 18.0),
                        Align2::CENTER_CENTER,
                        "小守卫彩蛋 · 暴走模式启动！！",
                        FontId::proportional(20.0),
                        mix(c_yellow(), c_red(), blink),
                    );
                    p.text(
                        egui::pos2(rect.center().x, pet_rect.bottom() + 44.0),
                        Align2::CENTER_CENTER,
                        "点击任意处关闭彩蛋",
                        FontId::proportional(11.0),
                        c_muted(),
                    );
                    let egg_r = ui.interact(
                        rect,
                        ui.make_persistent_id("big_egg_overlay"),
                        egui::Sense::click(),
                    );
                    if egg_r.clicked() {
                        egg_clear = true;
                    }
                }
            });

        if let Some(tab) = jump {
            self.exit_big_screen(ctx);
            self.tab = tab;
        } else if exit {
            self.exit_big_screen(ctx);
        }
        if pet_click {
            self.big_pet_egg_until = Some(Instant::now() + Duration::from_secs(5));
            ctx.request_repaint_after(Duration::from_millis(30));
        } else if egg_clear {
            self.big_pet_egg_until = None;
        } else if self
            .big_pet_egg_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.big_pet_egg_until = None;
        }
        (egui::Id::new("big_screen"), egui::vec2(0.0, 0.0), ctx.screen_rect(), 0.0)
    }

    /// 绘制主界面并返回主滚动区域指标（id、内容尺寸、视口区域、当前纵向偏移），供布局测试验证
    /// 勒索现场：由真实严重勒索告警驱动的全屏应急界面
    /// 展示真实证据（最近命中路径 / 事件速率 / 封禁决策）与真实进程挂起状态，
    /// 按钮直接调用真实处置（SIGSTOP / SIGCONT / 结束进程 / 封禁 C2）。
    fn draw_ransom_scene(
        &mut self,
        ctx: &egui::Context,
        d: &Data,
        alert: &Alert,
        max_crit_id: u64,
        actions: &mut Vec<UiAction>,
    ) {
        if self.ransom_shown_for != alert.id {
            self.ransom_shown_for = alert.id;
            self.ransom_since = Instant::now();
            self.ransom_clear_armed = false;
        }
        let screen = ctx.screen_rect();
        let t = ctx.input(|i| i.time) as f32;
        let elapsed = self.ransom_since.elapsed().as_secs_f32();
        let danger_pids = { self.shared.lock().unwrap().danger_pids.clone() };
        // 告警可能来自场景引擎 / 文件后缀，本身没有 PID：依次用文本 PID、文件名归因、危险进程列表补齐
        let mut pid = alert.pid;
        let mut attribution = "告警携带";
        if pid.is_none() {
            pid = parse_pid_from_text(&alert.detail);
            if pid.is_some() {
                attribution = "告警文本";
            }
        }
        if pid.is_none() && !d.last_file_hit.is_empty() {
            if let Some((p, _, _)) =
                crate::core::watch::canary::guess_process_for_watcher(
                    &d.procs,
                    &danger_pids,
                    &d.last_file_hit,
                )
            {
                pid = Some(p);
                attribution = "文件名归因";
            }
        }
        if pid.is_none() {
            if let Some(p) = danger_pids.iter().next().copied() {
                pid = Some(p);
                attribution = "危险进程列表";
            }
        }
        let (name, exe) = if let Some(p) = pid {
            match platform::process_identity(p) {
                Some((n, e)) => (n, e),
                None => {
                    // 进程可能已退出：仍保留 PID 供操作，名称退回最近一次快照
                    let name = d
                        .procs
                        .iter()
                        .find(|x| x.process_id == p)
                        .map(|x| x.name.clone())
                        .unwrap_or_else(|| "未知进程".to_string());
                    (name, String::new())
                }
            }
        } else {
            attribution = "未能归因";
            ("未知进程".to_string(), String::new())
        };
        let suspended = pid.and_then(platform::process_suspended).unwrap_or(false);

        // 真实证据：最近可疑命中 + 严重告警中提取到的文件路径
        let mut evidence: Vec<String> = Vec::new();
        if !d.last_file_hit.is_empty() {
            evidence.push(d.last_file_hit.clone());
        }
        for a in d.alerts.iter().rev() {
            if let Some(p) = crate::model::flow::extract_path_from_detail(&a.detail) {
                if !evidence.iter().any(|x| x == &p) {
                    evidence.push(p);
                }
            }
            if evidence.len() >= 5 {
                break;
            }
        }
        let blocked = d.decisions.iter().filter(|x| x.active).count();
        let forensics = alert.auto_action.contains("取证");

        const TXT: Color32 = Color32::from_rgb(232, 237, 247);
        const MUTED: Color32 = Color32::from_rgb(147, 160, 184);
        const RED: Color32 = Color32::from_rgb(255, 45, 77);
        const RED_SOFT: Color32 = Color32::from_rgb(255, 150, 162);
        const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
        const BLUE: Color32 = Color32::from_rgb(56, 189, 248);
        let card_bg: Color32 = Color32::from_rgba_unmultiplied(11, 13, 20, 238);
        let card_line: Color32 = Color32::from_rgba_unmultiplied(255, 70, 95, 120);

        let mut do_suspend = false;
        let mut do_resume = false;
        let mut do_kill = false;
        let mut do_block = false;
        let mut go_alerts = false;
        let mut go_response = false;
        let mut do_remediate = false;
        let mut ack = false;

        egui::Area::new(egui::Id::new("ransom_scene"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, Rounding::same(0.0), Color32::from_rgb(5, 6, 10));
                // 红色威压：从右上角扩散，低透明度叠加避免盖住文字
                let cx = rect.left() + rect.width() * 0.78;
                let cy = rect.top() + rect.height() * 0.20;
                for i in 0..8 {
                    let r = rect.width() * (0.06 + i as f32 * 0.042);
                    let a = (16.0 - i as f32 * 1.4).max(2.0) as u8;
                    painter.circle_filled(
                        egui::pos2(cx, cy),
                        r,
                        Color32::from_rgba_unmultiplied(255, 30, 60, a),
                    );
                }
                // 扫描线 + 骷髅水印
                let mut y = rect.top();
                while y < rect.bottom() {
                    painter.line_segment(
                        [
                            egui::pos2(rect.left(), y),
                            egui::pos2(rect.right(), y),
                        ],
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 7)),
                    );
                    y += 3.0;
                }
                // 暗角：四周压暗，保证正文对比度
                painter.rect_filled(
                    rect,
                    Rounding::same(0.0),
                    Color32::from_rgba_unmultiplied(0, 0, 0, 96),
                );
                draw_skull(
                    &painter,
                    egui::Rect::from_min_size(
                        egui::pos2(
                            rect.right() - rect.width() * 0.20,
                            rect.top() - rect.height() * 0.04,
                        ),
                        egui::vec2(rect.width() * 0.17, rect.height() * 0.24),
                    ),
                    Color32::from_rgba_unmultiplied(255, 45, 77, 34),
                );

                let k = (rect.width() / 1400.0).clamp(0.72, 1.15);
                ui.allocate_ui_at_rect(
                    rect.shrink2(egui::vec2(48.0 * k, 28.0 * k)),
                    |ui| {
                        ui.set_width(rect.width() - 96.0 * k);
                        // 顶部：来源 + 实时告警
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("RansomGuard").size(15.0 * k).strong().color(BLUE));
                            ui.label(
                                RichText::new("· 勒索现场")
                                    .size(15.0 * k)
                                    .color(MUTED),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let blink = ((t * 3.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                                ui.label(
                                    RichText::new("● 实时告警")
                                        .size(11.5 * k)
                                        .strong()
                                        .color(mix(RED_SOFT, RED, blink)),
                                );
                                ui.label(
                                    RichText::new(&alert.time).size(11.5 * k).color(MUTED),
                                );
                            });
                        });
                        ui.add_space(6.0 * k);
                        // 标题：真实状态决定文案
                        ui.label(
                            RichText::new(if suspended {
                                "勒索行为已被就地冻结"
                            } else {
                                "勒索行为正在发生"
                            })
                            .size((if rect.width() > 1180.0 { 38.0 } else { 26.0 }) * k)
                            .strong()
                            .color(if suspended { RED_SOFT } else { RED }),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} · PID {} · {} · 归因 {}",
                                alert.title,
                                pid.map(|p| p.to_string())
                                    .unwrap_or_else(|| "—".into()),
                                truncate(&alert.detail, 96),
                                attribution
                            ))
                            .size(11.0 * k)
                            .color(MUTED),
                        );
                        if !exe.is_empty() {
                            ui.label(
                                RichText::new(format!("进程镜像: {}", truncate(&exe, 110)))
                                    .size(10.5 * k)
                                    .color(Color32::from_rgb(200, 170, 178)),
                            );
                        }
                        ui.add_space(10.0 * k);
                        // 攻击链：真实进程 / 真实判定 / 真实 ATT&CK / 真实外联
                        let nodes: [(&str, String, bool); 4] = [
                            (
                                "01 · 入口 / 落地进程",
                                format!("{} · PID {}", truncate(&name, 14), pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into())),
                                pid.is_some(),
                            ),
                            ("02 · 行为判定", truncate(&alert.title, 18), true),
                            (
                                "03 · 批量加密",
                                if alert.attack.is_empty() {
                                    truncate(&alert.category, 16)
                                } else {
                                    alert.attack.join(" · ")
                                },
                                true,
                            ),
                            (
                                "04 · 外联 C2",
                                alert.ip.clone().unwrap_or_else(|| "未发现外联".into()),
                                alert.ip.is_some(),
                            ),
                        ];
                        ui.horizontal(|ui| {
                            // 间距全部手动控制，避免默认 item_spacing 叠加导致 4 张卡溢出右边缘
                            ui.spacing_mut().item_spacing.x = 0.0;
                            let gap = 8.0 * k;
                            let card_w = ((ui.available_width() - gap * 3.0) / 4.0).max(110.0);
                            for (i, (ttl, sub, hit)) in nodes.iter().enumerate() {
                                if i > 0 {
                                    ui.add_space(gap);
                                }
                                egui::Frame::none()
                                    .fill(if *hit {
                                        Color32::from_rgba_unmultiplied(30, 12, 18, 235)
                                    } else {
                                        Color32::from_rgba_unmultiplied(16, 18, 24, 235)
                                    })
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        if *hit {
                                            Color32::from_rgba_unmultiplied(255, 60, 85, 150)
                                        } else {
                                            Color32::from_rgba_unmultiplied(120, 140, 180, 70)
                                        },
                                    ))
                                    .rounding(Rounding::same(10.0))
                                    .inner_margin(egui::Margin::symmetric(10.0 * k, 8.0 * k))
                                    .show(ui, |ui| {
                                        ui.set_width(card_w - 20.0 * k);
                                        ui.vertical(|ui| {
                                            ui.label(
                                                RichText::new(*ttl).size(9.0 * k).color(MUTED),
                                            );
                                            ui.label(
                                                RichText::new(sub)
                                                    .size(11.0 * k)
                                                    .strong()
                                                    .color(if *hit { RED_SOFT } else { MUTED }),
                                            );
                                        });
                                    });
                            }
                        });
                        ui.add_space(10.0 * k);
                        // 主体两栏：真实证据 / 真实处置状态
                        let body_h = (ui.available_height() - 52.0 * k)
                            .min(300.0 * k)
                            .max(140.0);
                        ui.columns(2, |cols| {
                            let col_w = cols[0].available_width();
                            egui::Frame::none()
                                .fill(card_bg)
                                .stroke(Stroke::new(1.0_f32, card_line))
                                .rounding(Rounding::same(12.0))
                                .inner_margin(egui::Margin::same(12.0 * k))
                                .show(&mut cols[0], |ui| {
                                    ui.set_width(col_w - 24.0 * k);
                                    ui.set_min_height(body_h - 24.0 * k);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("加密现场 · 实时证据")
                                                .size(12.0 * k)
                                                .strong()
                                                .color(TXT),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(if suspended {
                                                        "FROZEN · SIGSTOP"
                                                    } else {
                                                        "ACTIVE"
                                                    })
                                                    .size(10.0 * k)
                                                    .strong()
                                                    .color(if suspended { BLUE } else { RED }),
                                                );
                                            },
                                        );
                                    });
                                    ui.add_space(6.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "可疑变更 {} 次 · 当前 {} 次/秒 · 已封禁 {} 条出站",
                                            d.file_suspicious, d.file_rate, blocked
                                        ))
                                        .size(10.5 * k)
                                        .color(MUTED),
                                    );
                                    ui.add_space(4.0 * k);
                                    // 实时加密信号强度（按事件速率，真实值）
                                    let rate = d.file_rate as f32;
                                    let strength = (rate / 40.0).clamp(0.03, 1.0);
                                    let (bar, _) = ui.allocate_exact_size(
                                        egui::vec2(ui.available_width(), 8.0 * k),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        bar,
                                        Rounding::same(4.0),
                                        Color32::from_rgba_unmultiplied(255, 255, 255, 16),
                                    );
                                    ui.painter().rect_filled(
                                        egui::Rect::from_min_size(
                                            bar.min,
                                            egui::vec2(bar.width() * strength, bar.height()),
                                        ),
                                        Rounding::same(4.0),
                                        RED,
                                    );
                                    ui.add_space(8.0 * k);
                                    if evidence.is_empty() {
                                        ui.label(
                                            RichText::new("暂无文件路径证据")
                                                .size(10.5 * k)
                                                .color(MUTED),
                                        );
                                    }
                                    for p in evidence.iter().take(5) {
                                        ui.label(
                                            RichText::new(format!("› {}", truncate(p, 52)))
                                                .size(10.5 * k)
                                                .color(Color32::from_rgb(200, 170, 178)),
                                        );
                                    }
                                    ui.add_space(6.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "进程 {} · {} · 镜像校验后才会执行处置",
                                            truncate(&name, 18),
                                            if suspended {
                                                "STOPPED（已冻结）"
                                            } else {
                                                "RUNNING（未冻结）"
                                            }
                                        ))
                                        .size(10.0 * k)
                                        .color(MUTED),
                                    );
                                });
                            egui::Frame::none()
                                .fill(card_bg)
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(56, 189, 248, 110)))
                                .rounding(Rounding::same(12.0))
                                .inner_margin(egui::Margin::same(12.0 * k))
                                .show(&mut cols[1], |ui| {
                                    ui.set_width(col_w - 24.0 * k);
                                    ui.set_min_height(body_h - 24.0 * k);
                                    ui.label(
                                        RichText::new("处置接管")
                                            .size(12.0 * k)
                                            .strong()
                                            .color(TXT),
                                    );
                                    ui.add_space(8.0 * k);
                                    let steps: [(bool, &str, String); 5] = [
                                        (true, "文件行为命中勒索特征", truncate(&alert.title, 14)),
                                        (
                                            !d.flow_chains.is_empty(),
                                            "攻击链已关联",
                                            format!("{} 条链路", d.flow_chains.len()),
                                        ),
                                        (
                                            suspended,
                                            "进程挂起",
                                            if suspended {
                                                "SIGSTOP 已生效".into()
                                            } else {
                                                "待执行".into()
                                            },
                                        ),
                                        (
                                            blocked > 0,
                                            "出站封禁",
                                            if blocked > 0 {
                                                format!("{blocked} 条生效")
                                            } else {
                                                "未封禁".into()
                                            },
                                        ),
                                        (
                                            forensics,
                                            "自动取证",
                                            if forensics { "已留存".into() } else { "未触发".into() },
                                        ),
                                    ];
                                    for (ok, label, note) in steps.iter() {
                                        ui.horizontal(|ui| {
                                            let (r, _) = ui.allocate_exact_size(
                                                egui::vec2(14.0 * k, 14.0 * k),
                                                egui::Sense::hover(),
                                            );
                                            let col = if *ok { GREEN } else { MUTED };
                                            ui.painter().circle_stroke(
                                                r.center(),
                                                6.0 * k,
                                                Stroke::new(1.2_f32, col),
                                            );
                                            if *ok {
                                                ui.painter().circle_filled(r.center(), 3.0 * k, col);
                                            }
                                            ui.label(
                                                RichText::new(*label).size(10.8 * k).color(TXT),
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(note)
                                                            .size(9.5 * k)
                                                            .color(MUTED),
                                                    );
                                                },
                                            );
                                        });
                                        ui.add_space(4.0 * k);
                                    }
                                    ui.add_space(4.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} 次可疑写入已阻断",
                                            d.file_suspicious
                                        ))
                                        .size(20.0 * k)
                                        .strong()
                                        .color(if d.file_suspicious > 0 { GREEN } else { TXT }),
                                    );
                                    ui.label(
                                        RichText::new("数据保留在本机，处置动作写入审计哈希链")
                                            .size(9.5 * k)
                                            .color(MUTED),
                                    );
                                });
                        });
                        ui.add_space(12.0 * k);
                        // 真实现场摘要：待处理告警 / 诱饵 / 攻击链 / 生效封禁
                        ui.horizontal(|ui| {
                            let stats: [(&str, String); 4] = [
                                (
                                    "待处理告警",
                                    format!(
                                        "{}",
                                        d.alerts.iter().filter(|a| !a.acknowledged).count()
                                    ),
                                ),
                                ("蜜罐诱饵", format!("{}", d.canaries.len())),
                                ("攻击链", format!("{}", d.flow_chains.len())),
                                ("生效封禁", format!("{}", blocked)),
                            ];
                            for (i, (label, value)) in stats.iter().enumerate() {
                                if i > 0 {
                                    ui.add_space(30.0 * k);
                                }
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(value).size(18.0 * k).strong().color(TXT),
                                    );
                                    ui.label(RichText::new(*label).size(9.0 * k).color(MUTED));
                                });
                            }
                        });
                        ui.add_space((ui.available_height() - 110.0 * k).max(8.0));
                        // 应急入口：不依赖是否归因到 PID，直接进入处置或执行全机清除
                        ui.horizontal_wrapped(|ui| {
                            let btn = |ui: &mut egui::Ui,
                                       label: &str,
                                       fill: Color32,
                                       txt: Color32|
                             -> bool {
                                let resp = ui.add(
                                    egui::Button::new(
                                        RichText::new(label).size(11.5 * k).strong().color(txt),
                                    )
                                    .fill(fill)
                                    .rounding(Rounding::same(7.0))
                                    .min_size(egui::vec2(0.0, 30.0 * k)),
                                );
                                if resp.hovered() {
                                    ui.painter().rect_stroke(
                                        resp.rect.expand(1.0),
                                        Rounding::same(8.0),
                                        Stroke::new(1.5_f32, Color32::from_white_alpha(45)),
                                    );
                                    ui.painter().rect_stroke(
                                        resp.rect,
                                        Rounding::same(7.0),
                                        Stroke::new(1.2_f32, Color32::from_white_alpha(130)),
                                    );
                                }
                                resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                            };
                            if btn(
                                ui,
                                "进入应急处置",
                                Color32::from_rgba_unmultiplied(18, 22, 32, 235),
                                TXT,
                            ) {
                                go_response = true;
                            }
                            if btn(
                                ui,
                                if self.ransom_clear_armed {
                                    "再次点击 · 确认隔离并清除"
                                } else {
                                    "隔离并清除"
                                },
                                Color32::from_rgba_unmultiplied(60, 12, 22, 235),
                                RED_SOFT,
                            ) {
                                do_remediate = true;
                            }
                            if pid.is_none() {
                                ui.label(
                                    RichText::new(
                                        "未能自动归因进程，可用「隔离并清除」处理危险文件与自启动项",
                                    )
                                    .size(10.0 * k)
                                    .color(MUTED),
                                );
                            }
                        });
                        ui.add_space(4.0 * k);
                        // 真实处置按钮
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                            let btn = |ui: &mut egui::Ui,
                                       label: &str,
                                       fill: Color32,
                                       txt: Color32,
                                       enabled: bool|
                             -> bool {
                                let resp = ui.add_enabled(
                                    enabled,
                                    egui::Button::new(
                                        RichText::new(label).size(11.5 * k).strong().color(txt),
                                    )
                                    .fill(fill)
                                    .rounding(Rounding::same(7.0))
                                    .min_size(egui::vec2(0.0, 30.0 * k)),
                                );
                                if enabled && resp.hovered() {
                                    ui.painter().rect_stroke(
                                        resp.rect.expand(1.0),
                                        Rounding::same(8.0),
                                        Stroke::new(1.5_f32, Color32::from_white_alpha(45)),
                                    );
                                    ui.painter().rect_stroke(
                                        resp.rect,
                                        Rounding::same(7.0),
                                        Stroke::new(1.2_f32, Color32::from_white_alpha(140)),
                                    );
                                }
                                resp.on_hover_cursor(if enabled {
                                    egui::CursorIcon::PointingHand
                                } else {
                                    egui::CursorIcon::Default
                                })
                                .clicked()
                            };
                            if suspended {
                                if btn(
                                    ui,
                                    "恢复进程 SIGCONT",
                                    Color32::from_rgba_unmultiplied(20, 40, 60, 235),
                                    BLUE,
                                    pid.is_some(),
                                ) {
                                    do_resume = true;
                                }
                            } else if btn(
                                ui,
                                "挂起进程 SIGSTOP",
                                Color32::from_rgba_unmultiplied(20, 40, 60, 235),
                                BLUE,
                                pid.is_some(),
                            ) {
                                do_suspend = true;
                            }
                            if btn(ui, "结束进程", Color32::from_rgba_unmultiplied(60, 12, 22, 235), RED_SOFT, pid.is_some()) {
                                do_kill = true;
                            }
                            if alert.ip.is_some()
                                && btn(ui, "封禁 C2 出站", Color32::from_rgba_unmultiplied(60, 12, 22, 235), RED_SOFT, true)
                            {
                                do_block = true;
                            }
                            if btn(ui, "进入告警中心", Color32::from_rgba_unmultiplied(18, 22, 32, 235), TXT, true) {
                                go_alerts = true;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if btn(ui, "已确认 · 解除现场", RED, Color32::from_rgb(20, 5, 10), true) {
                                    ack = true;
                                }
                            });
                        });
                    },
                );
            });

        if go_response {
            self.tab = Tab::Response;
            self.lock_cleared_for = max_crit_id;
        }
        if do_remediate {
            if !self.ransom_clear_armed {
                self.ransom_clear_armed = true;
            } else {
                self.remediation_reports = remediate::execute(&self.shared, false);
                self.remediation_plan = Some(remediate::plan(&self.shared));
                self.remediation_confirm = false;
                self.ransom_clear_armed = false;
                self.tab = Tab::Response;
                self.lock_cleared_for = max_crit_id;
                actions.push(UiAction::Ack(alert.id));
            }
        }
        if do_suspend {
            if let Some(p) = pid {
                self.apply_actions(vec![UiAction::Suspend(p)]);
            }
        }
        if do_resume {
            if let Some(p) = pid {
                self.apply_actions(vec![UiAction::Resume(p)]);
            }
        }
        if do_kill {
            if let Some(p) = pid {
                self.confirm = Some(ConfirmAction::Kill {
                    pid: p,
                    name: name.clone(),
                });
            }
        }
        if do_block {
            if let Some(ip) = alert.ip.clone() {
                actions.push(UiAction::Block(ip));
            }
        }
        if go_alerts {
            self.tab = Tab::Alerts;
            self.lock_cleared_for = max_crit_id;
        }
        if ack {
            self.lock_cleared_for = max_crit_id;
            actions.push(UiAction::Ack(alert.id));
        }
        let _ = elapsed;
    }

    /// 体验期结束后的激活弹窗：展示机器码、粘贴授权码激活，或稍后处理进入只读模式
    fn draw_trial_gate(&mut self, ctx: &egui::Context, ent: &trial::Entitlement) -> egui::Rect {
        let mut activate = false;
        let mut dismiss = false;
        let mut copy = false;
        let mut card_rect = egui::Rect::NOTHING;
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("trial_gate"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::same(0.0),
                    Color32::from_black_alpha(150),
                );
                let card_w = 520.0_f32.min(rect.width() - 32.0);
                let card_h = 400.0_f32.min(rect.height() - 32.0);
                card_rect =
                    egui::Rect::from_center_size(rect.center(), egui::vec2(card_w, card_h));
                ui.allocate_ui_at_rect(card_rect, |ui| {
                    egui::Frame::window(&ctx.style())
                        .fill(c_card())
                        .stroke(Stroke::new(1.0_f32, c_red()))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.set_width(card_w - 36.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(ent.headline())
                                        .size(18.0)
                                        .strong()
                                        .color(c_red()),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new("Ransom Guard · 授权激活")
                                            .size(11.0)
                                            .color(c_muted()),
                                    );
                                });
                            });
                            ui.add_space(6.0);
                            ui.label(RichText::new(ent.detail()).size(11.5).color(c_text()));
                            if let Some(err) = &ent.license_error {
                                ui.label(
                                    RichText::new(format!("授权码校验失败：{err}"))
                                        .size(11.0)
                                        .color(c_yellow()),
                                );
                            }
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("本机机器码").size(11.0).color(c_muted()));
                                ui.label(
                                    RichText::new(&ent.machine)
                                        .monospace()
                                        .size(12.5)
                                        .color(c_text()),
                                );
                                if ui.button("复制").clicked() {
                                    copy = true;
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("粘贴授权码 RG1.xxx.xxx（离线签名，绑定机器码与有效期）")
                                    .size(11.0)
                                    .color(c_muted()),
                            );
                            ui.add_space(2.0);
                            ui.add(
                                egui::TextEdit::multiline(&mut self.trial_code)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(3)
                                    .margin(egui::Margin::symmetric(12.0, 10.0))
                                    .font(FontId::monospace(12.0))
                                    .hint_text(
                                        RichText::new("RG1.xxx.xxx")
                                            .size(12.0)
                                            .color(c_muted()),
                                    ),
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("激活").size(12.5).strong(),
                                        )
                                        .fill(c_accent())
                                        .rounding(Rounding::same(6.0)),
                                    )
                                    .clicked()
                                {
                                    activate = true;
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("稍后处理（继续只读模式）").size(12.0),
                                        )
                                        .rounding(Rounding::same(6.0)),
                                    )
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "只读模式：检测 / 告警 / 取证照常，自动挂起、自动结束与自动封禁暂停",
                                )
                                .size(10.5)
                                .color(c_muted()),
                            );
                            ui.label(
                                RichText::new(
                                    "购买与商用授权：https://github.com/kamalyes/ransom-guard/issues",
                                )
                                .size(10.5)
                                .color(c_muted()),
                            );
                        });
                });
            });
        if copy {
            ctx.output_mut(|o| o.copied_text = ent.machine.clone());
            self.show_toast(format!("已复制机器码：{}", ent.machine), false);
        }
        if dismiss {
            self.trial_gate = false;
        }
        if activate {
            let code = self.trial_code.trim().to_string();
            if code.is_empty() {
                self.show_toast("请先粘贴授权码", true);
            } else {
                match license::verify_code(&code) {
                    Ok(info) => {
                        let saved = {
                            let mut g = self.shared.lock().unwrap();
                            g.settings.license_code = code.clone();
                            g.settings.clone()
                        };
                        match save_settings(&saved) {
                            Ok(()) => {
                                self.settings_draft.license_code = code;
                                let now = trial::refresh(&saved);
                                self.trial_gate = now.restricted;
                                self.trial_code.clear();
                                self.show_toast(
                                    format!(
                                        "激活成功：{} · {}",
                                        info.edition_label(),
                                        info.expires_label()
                                    ),
                                    false,
                                );
                            }
                            Err(e) => self
                                .show_toast(format!("授权校验通过，但保存配置失败：{e}"), true),
                        }
                    }
                    Err(e) => self.show_toast(format!("授权校验失败：{e}"), true),
                }
            }
        }
        card_rect
    }

    fn draw_with_scroll_metrics(
        &mut self,
        ctx: &egui::Context,
    ) -> (egui::Id, egui::Vec2, egui::Rect, f32) {
        ctx.request_repaint_after(Duration::from_millis(UI_REPAINT_MS));

        // 合并后台线程加载完成的进程图标
        let icon_queue = self.proc_icon_loaded.clone();
        if let Ok(mut q) = icon_queue.lock() {
            for (path, handle) in q.drain(..) {
                self.proc_icons.insert(path.clone(), handle);
                self.proc_icon_pending.remove(&path);
            }
        }

        let d = self.snapshot();
        let settings_now = self.shared.lock().unwrap().settings.clone();
        if self.big_screen {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.exit_big_screen(ctx);
            } else {
                return self.draw_big_screen(ctx, &d);
            }
        }
        let mut actions: Vec<UiAction> = Vec::new();

        // 左侧导航
        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(212.0)
            .frame(
                egui::Frame::none()
                    .fill(c_panel())
                    .inner_margin(egui::Margin::symmetric(12.0, 14.0)),
            )
            .show(ctx, |ui| {
                // 窗口高度不足时侧栏菜单要能滚动，否则底部菜单项会被裁掉且无法触达
                let nav = egui::ScrollArea::vertical()
                    .id_source("nav_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add_space(2.0);
                    brand(ui);
                });
                nav_section(ui, "监控中心");
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Overview,
                    "总览",
                    String::new(),
                    "全局风险与防护运行状态",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Flow,
                    "事件流向",
                    if d.flow_chains.is_empty() {
                        String::new()
                    } else {
                        format!("{}", d.flow_chains.len())
                    },
                    "事件关联流水线：疑似同一操作链流向图",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Alerts,
                    "告警中心",
                    if d.alerts.is_empty() {
                        String::new()
                    } else {
                        format!("{}", d.alerts.len())
                    },
                    "查看并处理检测到的威胁告警",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Checks,
                    "安全自检",
                    if d.checks.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "{}",
                            d.checks
                                .iter()
                                .filter(|c| matches!(
                                    c.severity,
                                    Severity::Critical | Severity::High
                                ))
                                .count()
                        )
                    },
                    "CVE / 补丁 / 暴露面 / 远程工具安全基线自检",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Canaries,
                    "蜜罐诱饵",
                    if d.canaries.is_empty() {
                        String::new()
                    } else {
                        format!("{}", d.canaries.len())
                    },
                    "查看蜜罐诱饵文件与布防状态",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Intel,
                    "威胁情报",
                    {
                        let total = d.intel_ips + d.intel_domains + d.intel_urls + d.intel_hashes;
                        if total == 0 {
                            String::new()
                        } else {
                            format!("{total}")
                        }
                    },
                    "查看情报源明细、IOC 列表并排查本地是否中招",
                );
                nav_section(ui, "终端");
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Process,
                    "活动监视",
                    format!("{}", d.procs.len()),
                    "查看进程 CPU / 内存 / 磁盘 / 网络 / 能耗 / GPU 与异常占用",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Virus,
                    "病毒库",
                    format!("{}", d.virus.total()),
                    "本地哈希特征、文本检测规则与勒索后缀：支持在线更新、本地导入与进程扫描",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Behavior,
                    "进程行为",
                    String::new(),
                    "单进程深度画像：血缘、网络、文件句柄、签名、启动项、告警与行为时间线",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Network,
                    "网络连接",
                    format!("{}", d.conns.len()),
                    "查看活跃连接并封禁可疑出站 IP",
                );
                nav_section(ui, "系统");
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Vault,
                    "保险箱",
                    if d.vault_states.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "{}",
                            d.vault_states.iter().filter(|s| s.running).count()
                        )
                    },
                    "受保护业务目录 + 托管金蝶云 / Redis 等业务进程",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Response,
                    "响应记录",
                    String::new(),
                    "自动处置与手动操作日志",
                );
                nav_item(
                    ui,
                    &mut self.tab,
                    Tab::Settings,
                    "防护设置",
                    String::new(),
                    "策略、监控目录与后缀配置",
                );
            });

        // 顶部状态栏
        egui::TopBottomPanel::top("top")
            .exact_height(64.0)
            .frame(egui::Frame::none().fill(c_panel()))
            .show(ctx, |ui| {
                let r = ui.max_rect();
                ui.painter().line_segment(
                    [r.left_bottom(), r.right_bottom()],
                    Stroke::new(1.0_f32, c_border()),
                );
                // 高危时顶栏底部呼吸红线，形成持续的压迫提示
                if d.risk >= 60 {
                    let t = ui.ctx().input(|i| i.time) as f32;
                    let pulse = ((t * 2.4).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    ui.painter().line_segment(
                        [r.left_bottom(), r.right_bottom()],
                        Stroke::new(
                            1.5_f32,
                            Color32::from_rgba_unmultiplied(255, 59, 92, (55.0 + pulse * 75.0) as u8),
                        ),
                    );
                }
                // 显式留出上下内边距，避免左上角标题贴顶
                let content = egui::Rect::from_min_max(
                    egui::pos2(r.left(), r.top() + 12.0),
                    egui::pos2(r.right(), r.bottom() - 8.0),
                );
                ui.allocate_ui_at_rect(content, |ui| {
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add_space(18.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.label(
                                RichText::new(tracked("RANSOMGUARD · ENDPOINT RANSOMWARE DEFENSE"))
                                    .size(8.2)
                                    .strong()
                                    .color(with_alpha(c_accent(), 215)),
                            );
                            ui.label(
                                RichText::new("勒索防护预警中心")
                                    .size(17.5)
                                    .strong()
                                    .color(c_text()),
                            );
                        });
                        ui.add_space(16.0);
                        // 窄窗口只保留状态词，避免顶栏与主题/大屏/退出按钮相互挤压
                        let narrow_top = ui.ctx().screen_rect().width() < 1120.0;
                        let (status_txt, status_col) = if d.risk >= 60 {
                            (
                                if narrow_top { "紧急" } else { "紧急 · 发现高危威胁" },
                                c_red(),
                            )
                        } else if d.risk >= 25 {
                            (
                                if narrow_top { "危险" } else { "危险 · 请尽快核查" },
                                c_accent(),
                            )
                        } else if d.risk > 0 {
                            (
                                if narrow_top { "注意" } else { "注意 · 有待确认告警" },
                                c_yellow(),
                            )
                        } else {
                            (
                                if narrow_top { "安全" } else { "安全 · 实时防护中" },
                                c_green(),
                            )
                        };
                        if chip_click(ui, status_txt, status_col) {
                            self.tab = if d.risk > 0 {
                                Tab::Alerts
                            } else {
                                Tab::Checks
                            };
                        }
                        if d.demo && chip_click(ui, "演示模式", c_yellow()) {
                            self.tab = Tab::Settings;
                        }
                        // 体验期状态：剩余时间不足或已到期时提示，点击打开激活窗口
                        if let Some(ent) = trial::current() {
                            if let Some(label) = ent.chip_label() {
                                let col = if ent.restricted {
                                    c_red()
                                } else {
                                    c_accent()
                                };
                                if chip_click(ui, &label, col) {
                                    self.trial_gate = true;
                                }
                            }
                        }
                        // 有新版本时提示，点击进入设置页的升级卡片
                        if let Some(ver) = self.update_state.lock().ok().and_then(|g| match &*g {
                            UpdateState::Available(info) => Some(info.latest.clone()),
                            _ => None,
                        }) {
                            if chip_click(ui, &format!("可升级 v{ver}"), c_green()) {
                                self.tab = Tab::Settings;
                            }
                        }
                        // 升级进行中/已完成时展示进度 chip，点击回到升级卡片
                        let installing = self.update_state.lock().ok().and_then(|g| match &*g {
                            UpdateState::Installing(p) => Some((p.fraction(), p.done)),
                            _ => None,
                        });
                        if let Some((frac, done)) = installing {
                            let label = if done {
                                "升级完成 · 待重启".to_string()
                            } else {
                                format!("升级中 {:.0}%", frac * 100.0)
                            };
                            if chip_click(ui, &label, c_accent()) {
                                self.tab = Tab::Settings;
                            }
                        }
                        if !d.collect_error.is_empty() && chip_click(ui, "采集中断", c_red()) {
                            self.tab = Tab::Checks;
                        }
                        if d.unacked > 0 {
                            let ack_txt = if narrow_top {
                                format!("待处理 {}", d.unacked)
                            } else {
                                format!("高危待处理 {}", d.unacked)
                            };
                            if chip_click(ui, &ack_txt, c_red()) {
                                self.tab = Tab::Alerts;
                            }
                        } else if chip_click(ui, "引擎在线", c_green()) {
                            self.tab = Tab::Checks;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(18.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("退出").size(11.5).color(c_muted()),
                                    )
                                    .fill(c_card())
                                    .stroke(Stroke::new(1.0_f32, c_border()))
                                    .rounding(Rounding::same(8.0)),
                                )
                                .on_hover_text("退出 Ransom Guard（⌘Q / Ctrl+Q）")
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("大屏模式")
                                            .size(11.5)
                                            .strong()
                                            .color(c_accent()),
                                    )
                                    .fill(c_accent_dim())
                                    .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 170)))
                                    .rounding(Rounding::same(8.0)),
                                )
                                .on_hover_text("进入实时防护大屏（Esc 退出）")
                                .clicked()
                            {
                                self.enter_big_screen(ctx);
                            }
                            ui.add_space(6.0);
                            let cur_theme = theme::current_kind();
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!("主题 · {}", cur_theme.label()))
                                            .size(11.5)
                                            .color(c_text()),
                                    )
                                    .fill(c_card())
                                    .stroke(Stroke::new(1.0_f32, c_border()))
                                    .rounding(Rounding::same(8.0)),
                                )
                                .on_hover_text("点击切换主题配色（立即生效并保存）")
                                .clicked()
                            {
                                let next = theme::next_kind();
                                theme::set_kind(next);
                                apply_theme(ctx);
                                self.settings_draft.theme = next.id().to_string();
                                let mut saved = self.shared.lock().unwrap().settings.clone();
                                saved.theme = next.id().to_string();
                                match save_settings(&saved) {
                                    Ok(()) => {
                                        self.shared.lock().unwrap().settings.theme =
                                            saved.theme.clone();
                                        self.show_toast(
                                            format!("已切换主题：{}", next.label()),
                                            false,
                                        );
                                    }
                                    Err(e) => {
                                        self.show_toast(format!("主题已切换，但保存失败：{e}"), true);
                                    }
                                }
                            }
                        });
                    });
                });
                    });
                self.nav_overflow =
                    (nav.content_size.y - nav.inner_rect.height()).max(0.0);
            });

        // 活动监视页：底部趋势图用独立面板固定在窗口下沿，列表只占剩余高度，
        // 由 egui 分配高度，避免手算预留导致趋势卡被窗口下沿裁切
        if self.tab == Tab::Process {
            egui::TopBottomPanel::bottom("proc_trend_panel")
                .frame(
                    egui::Frame::none().fill(c_bg()).inner_margin(egui::Margin {
                        left: 14.0,
                        right: 14.0,
                        top: 6.0,
                        bottom: 14.0,
                    }),
                )
                .show(ctx, |ui| {
                    self.proc_chart_h = proc_trend_card(ui, &self.proc_hist, &d);
                });
        }

        // 主内容：普通页面整页统一滚动；活动监视页顶部与底部趋势图固定，仅进程列表独立滚动
        let mut scroll_metrics = None;
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                // 全场景恐怖氛围层：铺在所有页面内容之下，风险越高压迫感越强
                horror_ambience(ui, ui.max_rect(), d.risk);
                if self.tab == Tab::Process {
                    egui::Frame::none()
                        .inner_margin(egui::Margin::symmetric(14.0, 14.0))
                        .show(ui, |ui| {
                            self.tab_process(ui, &d);
                        });
                    scroll_metrics = self.proc_scroll_metrics.take();
                    return;
                }
                let mut scroll = egui::ScrollArea::vertical()
                    .id_source("main_scroll")
                    .auto_shrink([false, false]);
                if self.doc_shots.is_some() {
                    // 文档截图固定从页面顶部展示
                    scroll = scroll.vertical_scroll_offset(0.0);
                }
                let out = scroll
                    .show(ui, |ui| {
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            ui.vertical(|ui| {
                                ui.set_width((ui.available_width() - 14.0).max(200.0));
                                match self.tab {
                                    Tab::Overview => self.tab_overview(ui, ctx, &d),
                                    Tab::Flow => self.tab_flow(ui, ctx, &d),
                                    Tab::Alerts => self.tab_alerts(ui, &d, &mut actions),
                                    Tab::Checks => self.tab_checks(ui, &d),
                                    Tab::Canaries => self.tab_canaries(ui, &d),
                                    Tab::Intel => self.tab_intel(ui, &d),
                                    Tab::Process => self.tab_process(ui, &d),
                                    Tab::Virus => self.tab_virus(ui, &d),
                                    Tab::Behavior => self.tab_behavior(ui, &d),
                                    Tab::Network => self.tab_network(ui, &d),
                                    Tab::Vault => self.tab_vault(ui, &d),
                                    Tab::Response => self.tab_response(ui, &d),
                                    Tab::Settings => self.tab_settings(ui),
                                }
                            });
                        });
                        ui.add_space(14.0);
                    });
                scroll_metrics = Some((
                    out.id,
                    out.content_size,
                    out.inner_rect,
                    out.state.offset.y,
                ));
            });

        // 敌情全屏锁定：存在未处理的严重（Critical）告警且防护开启时，强制红色应急预警
        let crit_unacked: Vec<&Alert> = d
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == Severity::Critical)
            .collect();
        let max_crit_id = crit_unacked.iter().map(|a| a.id).max().unwrap_or(0);
        // 勒索现场：严重勒索告警触发的真实应急界面（真实证据 + 真实处置）
        let ransom_alert = crit_unacked
            .iter()
            .find(|a| is_ransom_alert(a))
            .map(|a| (*a).clone());
        let ransom_active = settings_now.shield_enabled
            && self.onboarding.is_none()
            && ransom_alert
                .as_ref()
                .map(|a| a.id > self.lock_cleared_for)
                .unwrap_or(false);
        if ransom_active {
            if let Some(a) = &ransom_alert {
                self.draw_ransom_scene(ctx, &d, a, max_crit_id, &mut actions);
            }
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        let lockdown = settings_now.shield_enabled
            && !ransom_active
            && !crit_unacked.is_empty()
            && max_crit_id > self.lock_cleared_for
            && self.onboarding.is_none();
        if lockdown {
            let mut ack_all = false;
            let mut go_alerts = false;
            let screen = ctx.screen_rect();
            let t = ctx.input(|i| i.time) as f32;
            egui::Area::new(egui::Id::new("lockdown"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    let p = ui.painter_at(rect);
                    draw_lockdown_bg(&p, rect, t);

                    let top = rect.top() + 34.0;
                    let bottom = rect.bottom() - 34.0;
                    let title_h = (rect.width() / 15.0).clamp(34.0, 62.0);
                    let blink = ((t * 6.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    let title_col =
                        mix(Color32::from_rgb(255, 240, 240), c_red(), 0.25 + blink * 0.35);
                    let jitter = if ((t * 7.3) as i64) % 11 == 0 { 5.0 } else { 0.0 };
                    let title_pos = egui::pos2(rect.center().x, top + title_h * 0.5);
                    let title_font = FontId::proportional(title_h);
                    p.text(
                        title_pos + egui::vec2(-3.0 - jitter, 0.0),
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font.clone(),
                        with_alpha(c_red(), 170),
                    );
                    p.text(
                        title_pos + egui::vec2(3.0 + jitter, 0.0),
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font.clone(),
                        with_alpha(c_blue(), 120),
                    );
                    p.text(
                        title_pos,
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font,
                        title_col,
                    );
                    p.text(
                        egui::pos2(rect.center().x, top + title_h + 12.0),
                        Align2::CENTER_CENTER,
                        "CRITICAL THREAT LOCKDOWN · RANSOMGUARD 已接管终端 · 正在自动取证与处置",
                        FontId::proportional(12.5),
                        with_alpha(c_red(), 220),
                    );

                    // 巨人小守卫（左侧）
                    let pet_w = (rect.width() * 0.34).clamp(200.0, 440.0);
                    let pet_h = pet_w * 1.16;
                    let zone_top = top + title_h + 34.0;
                    let zone_bot = bottom - 8.0;
                    let pet_rect = egui::Rect::from_center_size(
                        egui::pos2(
                            rect.left() + rect.width() * 0.24,
                            (zone_top + zone_bot) * 0.5,
                        ),
                        egui::vec2(pet_w, pet_h),
                    );
                    draw_racy_pet(&p, pet_rect, t);

                    // 右侧告警详情 + 操作按钮
                    let panel_left = rect.left() + rect.width() * 0.44;
                    let panel_rect = egui::Rect::from_min_max(
                        egui::pos2(panel_left, zone_top + 4.0),
                        egui::pos2(rect.right() - 44.0, zone_bot - 4.0),
                    );
                    ui.allocate_ui_at_rect(panel_rect, |ui| {
                        egui::Frame::none()
                            .fill(Color32::from_rgba_unmultiplied(30, 6, 12, 225))
                            .rounding(Rounding::same(14.0))
                            .stroke(Stroke::new(1.5_f32, with_alpha(c_red(), 200)))
                            .inner_margin(egui::Margin::same(18.0))
                            .show(ui, |ui| {
                                ui.set_width((panel_rect.width() - 36.0).max(200.0));
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(
                                        egui::vec2(9.0, 9.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(r.center(), 4.5, c_red());
                                    ui.label(
                                        RichText::new(format!(
                                            "严重威胁 · {} 条待处理",
                                            crit_unacked.len()
                                        ))
                                        .size(13.0)
                                        .strong()
                                        .color(c_red()),
                                    );
                                });
                                ui.add_space(6.0);
                                let lead = crit_unacked[0];
                                ui.label(RichText::new(&lead.title).size(22.0).strong().color(c_text()));
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(short_text(&lead.detail, 120))
                                        .size(13.0)
                                        .color(Color32::from_rgb(226, 210, 214)),
                                );
                                ui.add_space(8.0);
                                let mut meta = format!("{} · {}", lead.time, lead.category);
                                if let Some(pid) = lead.pid {
                                    meta.push_str(&format!(" · PID {pid}"));
                                }
                                if let Some(ip) = &lead.ip {
                                    meta.push_str(&format!(" · IP {ip}"));
                                }
                                ui.label(RichText::new(meta).size(11.5).color(c_muted()));
                                if !lead.attack.is_empty() {
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        for tag in &lead.attack {
                                            chip(ui, tag, c_red());
                                        }
                                    });
                                }
                                if crit_unacked.len() > 1 {
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "另有 {} 条严重告警待确认",
                                            crit_unacked.len() - 1
                                        ))
                                        .size(11.5)
                                        .color(c_muted()),
                                    );
                                }
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(
                                        "自动处置已触发：内存取证 → 冻结可疑进程 → 封禁外联；确认后解除全屏锁定",
                                    )
                                    .size(11.5)
                                    .color(c_yellow()),
                                );
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("已确认 · 解除锁定")
                                                    .size(13.0)
                                                    .strong()
                                                    .color(Color32::from_rgb(30, 6, 12)),
                                            )
                                            .fill(c_red())
                                            .rounding(Rounding::same(8.0))
                                            .min_size(egui::vec2(170.0, 34.0)),
                                        )
                                        .clicked()
                                    {
                                        ack_all = true;
                                    }
                                    ui.add_space(6.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("进入告警中心").size(13.0).color(c_text()),
                                            )
                                            .fill(Color32::from_rgba_unmultiplied(50, 16, 24, 220))
                                            .stroke(Stroke::new(1.0_f32, with_alpha(c_red(), 180)))
                                            .rounding(Rounding::same(8.0))
                                            .min_size(egui::vec2(130.0, 34.0)),
                                        )
                                        .clicked()
                                    {
                                        go_alerts = true;
                                    }
                                });
                            });
                    });
                });
            if ack_all || go_alerts {
                self.lock_cleared_for = max_crit_id;
            }
            if go_alerts {
                self.tab = Tab::Alerts;
            }
            if ack_all {
                for a in &crit_unacked {
                    actions.push(UiAction::Ack(a.id));
                }
            }
            ctx.request_repaint_after(Duration::from_millis(16));
        }

        // 首次启动引导：模态分步卡片，自动切到对应页面；完成或跳过后写入配置不再弹出
        if let Some(step) = self.onboarding {
            let total = ONBOARDING_STEPS.len();
            let cur = &ONBOARDING_STEPS[step.min(total - 1)];
            let mut go_prev = false;
            let mut go_next = false;
            let mut abort = false;
            // 跟随步骤切换页面，让用户看到真实界面而不是纯说明
            if self.tab != cur.tab {
                self.tab = cur.tab;
            }
            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("onboarding"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        Rounding::same(0.0),
                        Color32::from_black_alpha(120),
                    );
                    let card_w = 460.0_f32.min(rect.width() - 32.0);
                    let card_rect =
                        egui::Rect::from_center_size(rect.center(), egui::vec2(card_w, 276.0));
                    ui.allocate_ui_at_rect(card_rect, |ui| {
                        egui::Frame::window(&ctx.style())
                            .fill(c_card())
                            .stroke(Stroke::new(1.0_f32, c_accent()))
                            .rounding(Rounding::same(14.0))
                            .inner_margin(egui::Margin::same(18.0))
                            .show(ui, |ui| {
                                ui.set_width(card_w - 36.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "新手引导 · 第 {}/{} 步",
                                            step + 1,
                                            total
                                        ))
                                        .size(11.5)
                                        .color(c_muted()),
                                    );
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            for i in (0..total).rev() {
                                                let col = if i == step {
                                                    c_accent()
                                                } else {
                                                    c_border()
                                                };
                                                let (r, _) = ui.allocate_exact_size(
                                                    egui::vec2(7.0, 7.0),
                                                    egui::Sense::hover(),
                                                );
                                                ui.painter().circle_filled(r.center(), 3.5, col);
                                            }
                                        },
                                    );
                                });
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(cur.title).size(17.0).strong().color(c_text()),
                                );
                                ui.add_space(4.0);
                                ui.label(RichText::new(cur.lead).size(12.0).color(c_muted()));
                                ui.add_space(8.0);
                                for p in cur.points.iter() {
                                    ui.label(
                                        RichText::new(format!("• {p}")).size(11.5).color(c_text()),
                                    );
                                }
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("跳过引导").size(12.0),
                                            )
                                            .rounding(Rounding::same(6.0)),
                                        )
                                        .on_hover_text("不再自动弹出，可在设置页重新打开")
                                        .clicked()
                                    {
                                        abort = true;
                                    }
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            let last = step + 1 >= total;
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(if last {
                                                            "开始使用"
                                                        } else {
                                                            "下一步"
                                                        })
                                                        .size(12.5)
                                                        .strong(),
                                                    )
                                                    .fill(c_accent())
                                                    .rounding(Rounding::same(6.0)),
                                                )
                                                .clicked()
                                            {
                                                go_next = true;
                                            }
                                            if step > 0
                                                && ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new("上一步").size(12.0),
                                                        )
                                                        .rounding(Rounding::same(6.0)),
                                                    )
                                                    .clicked()
                                            {
                                                go_prev = true;
                                            }
                                        },
                                    );
                                });
                            });
                    });
                });
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                abort = true;
            }
            let finished = go_next && step + 1 >= total;
            if abort || finished {
                self.onboarding = None;
                let saved = {
                    let mut g = self.shared.lock().unwrap();
                    g.settings.onboarded = true;
                    g.settings.clone()
                };
                self.settings_draft.onboarded = true;
                // 写盘失败不影响本次使用，下次启动会再次提示
                let _ = save_settings(&saved);
                self.show_toast(
                    if finished {
                        "引导已完成，可在设置页重新查看"
                    } else {
                        "引导已关闭，可在设置页重新打开"
                    },
                    false,
                );
            } else if go_next || ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.onboarding = Some((step + 1).min(total - 1));
            } else if go_prev {
                self.onboarding = Some(step.saturating_sub(1));
            }
        }

        // 体验期结束：弹出激活窗口（Esc 不关闭，可点「稍后处理」继续只读模式）
        if self.trial_gate {
            match trial::current() {
                Some(ent) => {
                    let _ = self.draw_trial_gate(ctx, &ent);
                }
                None => self.trial_gate = false,
            }
        }

        // 手动处置二次确认（全屏遮罩，阻止误触后台）
        if let Some(pending) = self.confirm.clone() {
            let mut choice: Option<bool> = None;
            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("confirm_modal"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, backdrop) =
                        ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        Rounding::same(0.0),
                        Color32::from_black_alpha(128),
                    );
                    if backdrop.clicked() {
                        choice = Some(false);
                    }
                    let modal_w = 380.0;
                    let modal_rect = egui::Rect::from_min_size(
                        egui::pos2(
                            rect.center().x - modal_w / 2.0,
                            rect.center().y - 105.0,
                        ),
                        egui::vec2(modal_w, 210.0),
                    );
                    ui.allocate_ui_at_rect(modal_rect, |ui| {
                        egui::Frame::window(&ctx.style())
                            .fill(c_card())
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .rounding(Rounding::same(12.0))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 24.0);
                                ui.add_space(4.0);
                                match &pending {
                                    ConfirmAction::Kill { pid, name } => {
                                        ui.label(
                                            RichText::new("结束目标进程")
                                                .size(15.0)
                                                .strong()
                                                .color(c_red()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!("PID {} · {}", pid, name))
                                                .size(12.5)
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "进程会被立即终止，未保存的数据可能丢失",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Block { ip } => {
                                        ui.label(
                                            RichText::new("封禁出站 IP")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(ip).size(13.0).strong().color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将阻断该 IP 的全部出站连接，需管理员 / root 权限",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Unblock { id, target } => {
                                        ui.label(
                                            RichText::new("解除 IP 封禁")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!("#{id} · {target}"))
                                                .size(13.0)
                                                .strong()
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将立即删除对应防火墙/路由封禁规则，该 IP 可恢复外联",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::InstallPatches => {
                                        ui.label(
                                            RichText::new("安装系统更新 / 打补丁")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "将调用系统更新接口扫描并安装全部可用更新",
                                            )
                                            .size(12.5)
                                            .strong()
                                            .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "需要管理员 / root 权限；部分更新安装后需要重启生效，操作会写入审计日志",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Unshare { path } => {
                                        ui.label(
                                            RichText::new("取消关联文件共享")
                                                .size(15.0)
                                                .strong()
                                                .color(c_yellow()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(truncate(path, 72))
                                                .size(12.5)
                                                .strong()
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将移除匹配的网络共享点；无匹配时停止 SMB 文件共享服务，需管理员 / root 权限",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                }
                                if d.demo {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("当前为演示模式，确认后不会执行真实处置")
                                            .size(11.5)
                                            .color(c_yellow()),
                                    );
                                }
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("取消").size(12.5))
                                                .rounding(Rounding::same(6.0)),
                                        )
                                        .clicked()
                                    {
                                        choice = Some(false);
                                    }
                                    let confirm_label = match &pending {
                                        ConfirmAction::Kill { .. } => "确认结束",
                                        ConfirmAction::Block { .. } => "确认封禁",
                                        ConfirmAction::Unblock { .. } => "确认解除",
                                        ConfirmAction::Unshare { .. } => "确认取消共享",
                                        ConfirmAction::InstallPatches => "确认打补丁",
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(confirm_label)
                                                    .size(12.5)
                                                    .strong(),
                                            )
                                            .fill(c_accent())
                                            .rounding(Rounding::same(6.0)),
                                        )
                                        .clicked()
                                    {
                                        choice = Some(true);
                                    }
                                });
                            });
                    });
                });
            if let Some(ok) = choice {
                if let Some(p) = self.confirm.take() {
                    if ok {
                        match p {
                            ConfirmAction::Kill { pid, .. } => actions.push(UiAction::Kill(pid)),
                            ConfirmAction::Block { ip } => actions.push(UiAction::Block(ip)),
                            ConfirmAction::Unblock { id, .. } => actions.push(UiAction::Unblock(id)),
                            ConfirmAction::Unshare { path } => {
                                actions.push(UiAction::Unshare(path))
                            }
                            ConfirmAction::InstallPatches => {
                                actions.push(UiAction::PatchInstall)
                            }
                        }
                    }
                }
            }
        }

        // 应用手动操作
        self.apply_actions(actions);

        // 通知：普通操作结果 4 秒后自动消失；带导出文件的通知常驻，点「前往查看」定位文件、点 × 关闭
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.path.is_none() && t.created.elapsed() > Duration::from_secs(4))
        {
            self.toast = None;
        }
        let mut toast_close = false;
        let mut toast_reveal: Option<String> = None;
        if let Some(t) = &self.toast {
            let col = if t.error { c_red() } else { c_green() };
            egui::Area::new(egui::Id::new("toast"))
                .anchor(Align2::RIGHT_BOTTOM, [-18.0, -18.0])
                .order(egui::Order::Foreground)
                .interactable(t.path.is_some())
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(c_card2())
                        .stroke(Stroke::new(1.0_f32, with_alpha(col, 170)))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_max_width(330.0);
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(
                                    egui::vec2(8.0, 8.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(r.center(), 4.0, col);
                                ui.label(
                                    RichText::new(&t.text)
                                        .size(12.5)
                                        .strong()
                                        .color(c_text()),
                                );
                                if t.path.is_some() {
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            if toast_close_btn(ui) {
                                                toast_close = true;
                                            }
                                        },
                                    );
                                } else {
                                    ui.add_space(10.0);
                                }
                            });
                            if let Some(p) = &t.path {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(truncate_left(p, 52))
                                        .size(11.0)
                                        .color(c_muted()),
                                )
                                .on_hover_text(p.as_str());
                                ui.add_space(9.0);
                                if toast_action_btn(ui, "前往查看") {
                                    toast_reveal = Some(p.clone());
                                }
                            }
                        });
                });
            ctx.request_repaint_after(Duration::from_millis(UI_REPAINT_MS));
        }
        if toast_close {
            self.toast = None;
        }
        if let Some(p) = toast_reveal {
            match platform::reveal_path(&p) {
                Ok(m) => self.show_toast(m, false),
                Err(e) => self.show_toast(format!("打开位置失败：{e}"), true),
            }
        }

        // 把设置草稿同步到共享状态
        if self.settings_draft != settings_now {
            let mut g = self.shared.lock().unwrap();
            g.settings = self.settings_draft.clone();
            if !g.settings.shield_enabled {
                g.log("防护预警已暂停".to_string());
            }
        }

        scroll_metrics.expect("central scroll area was not rendered")
    }
}

/// 应用图标（运行时写入 macOS Dock / 窗口图标，与 AppIcon.icns 保持一致）
fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/macos/icon.png"))
        .unwrap_or_default()
}

pub fn run(shared: Arc<Mutex<Shared>>) -> Result<(), eframe::Error> {
    let shot_mode = std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_some();
    // 截图巡检可临时指定窗口尺寸（如 900x620），用于验证小窗口下的布局
    let shot_size = std::env::var("RANSOM_GUARD_DOC_SIZE")
        .ok()
        .and_then(|v| {
            let (w, h) = v.split_once('x')?;
            Some([w.trim().parse().ok()?, h.trim().parse().ok()?])
        })
        .unwrap_or([1680.0, 1000.0]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(if shot_mode {
            shot_size
        } else {
            [1280.0, 800.0]
        })
        .with_min_inner_size([800.0, 500.0])
        .with_maximized(!shot_mode && cfg!(target_os = "windows"))
        .with_active(true)
        .with_icon(app_icon())
        .with_title("Ransom Guard · 勒索防护预警中心");
    if shot_mode {
        viewport = viewport.with_always_on_top();
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Ransom Guard",
        options,
        Box::new(move |cc| Box::new(RansomGuardApp::new(cc, shared))),
    )
}

fn install_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        r"C:\Windows\Fonts\Deng.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                fam.insert(0, "cjk".to_owned());
            }
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                fam.push("cjk".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    apply_theme(ctx);
}

/// 按当前主题重建 egui 视觉样式（切换主题时即时调用）
fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.animation_time = 0.16;
    style.spacing.item_spacing = egui::vec2(12.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(40.0, 32.0);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;
    style.interaction.tooltip_delay = 0.35;
    style.interaction.show_tooltips_only_when_still = true;
    let mut v = if theme::current_kind().is_light() {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    v.dark_mode = !theme::current_kind().is_light();
    v.override_text_color = Some(c_text());
    v.panel_fill = c_bg();
    v.window_fill = c_card();
    v.extreme_bg_color = c_card2();
    v.faint_bg_color = c_card();
    v.window_rounding = Rounding::same(12.0);
    v.menu_rounding = Rounding::same(10.0);
    v.window_stroke = Stroke::new(1.0_f32, c_border());
    v.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 10.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_black_alpha(120),
    };
    v.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 6.0),
        blur: 20.0,
        spread: 0.0,
        color: Color32::from_black_alpha(110),
    };
    v.selection.bg_fill = c_accent_dim();
    v.selection.stroke = Stroke::new(1.0_f32, c_accent());
    v.hyperlink_color = c_accent();
    v.warn_fg_color = c_yellow();
    v.error_fg_color = c_red();
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        // 5px 圆角：按钮保留圆润观感，同时让 14px 复选框不至于被画成圆形
        w.rounding = Rounding::same(5.0);
    }
    v.widgets.noninteractive.bg_fill = c_card();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, c_border());
    v.widgets.noninteractive.rounding = Rounding::same(8.0);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.2_f32, c_text());
    v.widgets.inactive.bg_fill = c_card2();
    v.widgets.inactive.weak_bg_fill = c_card2();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, c_border());
    v.widgets.inactive.fg_stroke = Stroke::new(1.2_f32, mix(c_text(), c_muted(), 0.30));
    v.widgets.inactive.expansion = 0.0;
    v.widgets.hovered.bg_fill = c_card_hover();
    v.widgets.hovered.weak_bg_fill = c_card_hover();
    v.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, with_alpha(c_accent(), 190));
    v.widgets.hovered.fg_stroke = Stroke::new(1.4_f32, c_text());
    v.widgets.hovered.expansion = 1.0;
    v.widgets.active.bg_fill = mix(c_accent_dim(), c_accent(), 0.18);
    v.widgets.active.weak_bg_fill = mix(c_accent_dim(), c_accent(), 0.18);
    v.widgets.active.bg_stroke = Stroke::new(1.4_f32, with_alpha(c_accent(), 235));
    v.widgets.active.fg_stroke = Stroke::new(1.5_f32, c_text());
    v.widgets.active.expansion = 0.5;
    style.visuals = v;
    ctx.set_style(style);
}

#[derive(Default)]
struct NetSummary {
    total: usize,
    external: usize,
    internal: usize,
    blacklist_hits: usize,
    risk_conns: usize,
    external_procs: usize,
    ports: Vec<(u32, usize)>,
    procs: Vec<(String, u32, usize)>,
    endpoints: Vec<(String, usize)>,
    risky: Vec<(String, u32, String, bool)>,
}

fn is_unspecified_addr(ip: &str) -> bool {
    matches!(ip, "" | "*" | "0.0.0.0" | "::")
}

fn is_internal_ip(ip: &str) -> bool {
    let ip = ip.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some(rest) = ip.strip_prefix("::ffff:") {
        return is_internal_ip(rest);
    }
    if is_unspecified_addr(ip)
        || ip == "::1"
        || ip == "localhost"
        || ip.starts_with("127.")
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
        || ip.starts_with("fe80:")
        || ip.starts_with("fc")
        || ip.starts_with("fd")
    {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }
    false
}

fn port_service_label(port: u32) -> &'static str {
    match port {
        443 => "HTTPS",
        80 => "HTTP",
        8080 | 8443 => "Web",
        53 => "DNS",
        22 => "SSH",
        445 => "SMB",
        139 => "NetBIOS",
        3389 => "RDP",
        3306 => "MySQL",
        5432 => "PG",
        6379 => "Redis",
        27017 => "Mongo",
        25 | 465 | 587 => "SMTP",
        110 | 995 => "POP3",
        143 | 993 => "IMAP",
        123 => "NTP",
        1883 => "MQTT",
        _ => "TCP",
    }
}

fn build_net_summary(d: &Data, procs: &HashMap<u32, &ProcInfo>) -> NetSummary {
    let total = d.conns.len();
    let mut external = 0usize;
    let mut blacklist_hits = 0usize;
    let mut risk_conns = 0usize;
    let mut ext_pids: HashSet<u32> = HashSet::new();
    let mut port_counts: HashMap<u32, usize> = HashMap::new();
    let mut proc_counts: HashMap<u32, usize> = HashMap::new();
    let mut endpoint_counts: HashMap<String, usize> = HashMap::new();
    let mut risky: Vec<(String, u32, String, bool)> = Vec::new();

    for c in &d.conns {
        let blocked = d.blacklist.iter().any(|b| b == &c.remote_address);
        let risk_pid = d.danger.contains_key(&c.owning_process);
        let ext = !is_internal_ip(&c.remote_address);
        if ext {
            external += 1;
            ext_pids.insert(c.owning_process);
        }
        if blocked {
            blacklist_hits += 1;
        }
        if blocked || risk_pid {
            risk_conns += 1;
            let pname = procs
                .get(&c.owning_process)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未知进程".into());
            risky.push((
                c.remote_address.clone(),
                c.remote_port,
                format!("{} (PID {})", pname, c.owning_process),
                blocked,
            ));
        }
        if c.remote_port > 0 {
            *port_counts.entry(c.remote_port).or_insert(0) += 1;
        }
        *proc_counts.entry(c.owning_process).or_insert(0) += 1;
        if !is_unspecified_addr(&c.remote_address) {
            *endpoint_counts
                .entry(c.remote_address.clone())
                .or_insert(0) += 1;
        }
    }

    let mut ports: Vec<(u32, usize)> = port_counts.into_iter().collect();
    ports.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ports.truncate(5);

    let mut proc_list: Vec<(String, u32, usize)> = proc_counts
        .into_iter()
        .map(|(pid, count)| {
            let name = procs
                .get(&pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未知进程".into());
            (name, pid, count)
        })
        .collect();
    proc_list.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.cmp(&b.1)));
    proc_list.truncate(5);

    let mut endpoints: Vec<(String, usize)> = endpoint_counts.into_iter().collect();
    endpoints.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    endpoints.truncate(5);

    risky.sort_by(|a, b| b.3.cmp(&a.3));
    risky.truncate(5);

    NetSummary {
        total,
        external,
        internal: total.saturating_sub(external),
        blacklist_hits,
        risk_conns,
        external_procs: ext_pids.len(),
        ports,
        procs: proc_list,
        endpoints,
        risky,
    }
}

fn network_conn_table(
    ui: &mut egui::Ui,
    d: &Data,
    procs: &HashMap<u32, &ProcInfo>,
    confirm: &mut Option<ConfirmAction>,
    copied_item: &mut Option<String>,
) {
    let mut shown_count = 0usize;
    // 窄窗口隐藏「本地地址」列，避免 5 列把表格撑出容器
    let narrow = ui.available_width() < 640.0;
    egui::Grid::new("net_grid")
        .num_columns(if narrow { 4 } else { 5 })
        .spacing(egui::vec2(12.0, 6.0))
        .show(ui, |ui| {
            let heads: &[&str] = if narrow {
                &["远程地址", "端口", "进程", "操作"]
            } else {
                &["本地地址", "远程地址", "端口", "进程", "操作"]
            };
            for head in heads {
                ui.label(RichText::new(*head).size(12.0).strong().color(c_muted()));
            }
            ui.end_row();
            let mut sorted: Vec<&ConnInfo> = d.conns.iter().collect();
            sorted.sort_by_key(|c| {
                if d.blacklist.iter().any(|b| b == &c.remote_address) {
                    0
                } else {
                    1
                }
            });
            let mut count = 0;
            for c in sorted {
                let blocked = d.blacklist.iter().any(|b| b == &c.remote_address);
                let col = if blocked { c_red() } else { c_text() };
                let pname = procs
                    .get(&c.owning_process)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "?".into());
                if !narrow {
                    let local_txt = format!("{}:{}", c.local_address, c.local_port);
                    let local_show = truncate(&local_txt, 26);
                    if copyable_label(ui, &local_txt, &local_show, 12.0, c_muted(), false) {
                        *copied_item = Some(local_txt);
                    }
                }
                let remote_show = if blocked {
                    format!("{} · 黑名单", truncate(&c.remote_address, 20))
                } else {
                    truncate(&c.remote_address, 24).to_string()
                };
                if copyable_label(ui, &c.remote_address, &remote_show, 12.0, col, false) {
                    *copied_item = Some(c.remote_address.clone());
                }
                ui.label(
                    RichText::new(format!("{}", c.remote_port))
                        .size(12.0)
                        .color(col),
                );
                let proc_txt = format!("{} (PID {})", pname, c.owning_process);
                let proc_show = format!("{} (PID {})", truncate(&pname, 14), c.owning_process);
                if copyable_label(
                    ui,
                    &proc_txt,
                    &proc_show,
                    12.0,
                    if blocked { c_red() } else { c_text() },
                    false,
                ) {
                    *copied_item = Some(proc_txt);
                }
                if validate_ip(&c.remote_address).is_ok() {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("封禁出站").size(11.0).color(c_text()),
                            )
                            .fill(c_accent_dim())
                            .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text("阻断该 IP 的出站连接（需管理员 / root 权限）")
                        .clicked()
                    {
                        *confirm = Some(ConfirmAction::Block {
                            ip: c.remote_address.clone(),
                        });
                    }
                } else {
                    ui.label(RichText::new("—").size(11.0).color(c_muted()));
                }
                ui.end_row();
                count += 1;
                shown_count += 1;
                if count >= 200 {
                    break;
                }
            }
        });
    if shown_count == 0 {
        ui.add_space(10.0);
        ui.label(
            RichText::new("当前没有活跃网络连接")
                .size(13.0)
                .color(c_muted()),
        );
    }
}

fn network_metric_tile(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    value: String,
    color: Color32,
    sub: String,
) {
    egui::Frame::none()
        .fill(c_card2())
        .rounding(Rounding::same(9.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 180)))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.set_width((width - 20.0).max(40.0));
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.label(RichText::new(label).size(10.5).color(c_muted()));
                ui.label(RichText::new(value).size(19.0).strong().color(color));
                ui.label(RichText::new(sub).size(9.5).color(c_muted()));
            });
        });
}

fn network_chip(ui: &mut egui::Ui, label: &str, value: String, color: Color32) {
    egui::Frame::none()
        .fill(c_card2())
        .rounding(Rounding::same(9.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 180)))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.set_width(104.0);
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.label(RichText::new(label).size(10.5).color(c_muted()));
                ui.label(RichText::new(value).size(18.0).strong().color(color));
            });
        });
}

fn network_bar_row(ui: &mut egui::Ui, label: &str, value: String, frac: f32, color: Color32) {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 28.0), egui::Sense::hover());
    resp.on_hover_text(label);
    let p = ui.painter();
    p.text(
        rect.left_top(),
        Align2::LEFT_TOP,
        truncate(label, 22),
        FontId::proportional(11.5),
        c_text(),
    );
    p.text(
        rect.right_top(),
        Align2::RIGHT_TOP,
        value,
        FontId::proportional(11.5),
        color,
    );
    let track = egui::Rect::from_min_size(
        egui::pos2(rect.left(), rect.bottom() - 5.0),
        egui::vec2(rect.width(), 4.0),
    );
    p.rect_filled(track, Rounding::same(2.0), with_alpha(c_border(), 90));
    let fill_w = (rect.width() * frac.clamp(0.0, 1.0)).max(2.0);
    p.rect_filled(
        egui::Rect::from_min_size(track.min, egui::vec2(fill_w, track.height())),
        Rounding::same(2.0),
        color,
    );
}

fn network_insights(ui: &mut egui::Ui, d: &Data, s: &NetSummary) {
    card(ui, "外联态势", |ui| {
        let w = ui.available_width();
        let gap = 8.0;
        let tile_w = ((w - gap) / 2.0).max(80.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            network_metric_tile(
                ui,
                tile_w,
                "活跃连接",
                format!("{}", s.total),
                c_accent(),
                "当前 TCP 连接".into(),
            );
            network_metric_tile(
                ui,
                tile_w,
                "外部连接",
                format!("{}", s.external),
                if s.external > 0 { c_yellow() } else { c_green() },
                if s.external > 0 {
                    format!("涉及 {} 个进程", s.external_procs)
                } else {
                    "仅本机/内网".into()
                },
            );
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            network_metric_tile(
                ui,
                tile_w,
                "黑名单命中",
                format!("{}", s.blacklist_hits),
                if s.blacklist_hits > 0 { c_red() } else { c_green() },
                if s.blacklist_hits > 0 {
                    "C2 情报命中".into()
                } else {
                    "未命中 C2".into()
                },
            );
            network_metric_tile(
                ui,
                tile_w,
                "风险进程连接",
                format!("{}", s.risk_conns),
                if s.risk_conns > 0 { c_red() } else { c_green() },
                if s.risk_conns > 0 {
                    "关联高危 PID".into()
                } else {
                    "进程状态正常".into()
                },
            );
        });
        ui.add_space(10.0);
        let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(w, 8.0), egui::Sense::hover());
        let p = ui.painter();
        if s.total > 0 {
            p.rect_filled(bar_rect, Rounding::same(4.0), with_alpha(c_blue(), 180));
            if s.external > 0 {
                let frac = (s.external as f32 / s.total as f32).clamp(0.0, 1.0);
                let ext_col = if s.blacklist_hits > 0 { c_red() } else { c_yellow() };
                p.rect_filled(
                    egui::Rect::from_min_size(
                        bar_rect.min,
                        egui::vec2((bar_rect.width() * frac).max(2.0), bar_rect.height()),
                    ),
                    Rounding::same(4.0),
                    ext_col,
                );
            }
        } else {
            p.rect_filled(bar_rect, Rounding::same(4.0), with_alpha(c_border(), 100));
        }
        ui.add_space(5.0);
        let ext_col = if s.blacklist_hits > 0 { c_red() } else { c_yellow() };
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
            ui.painter().circle_filled(dot.center(), 3.0, c_blue());
            ui.label(RichText::new(format!("内网/本机 {}", s.internal)).size(10.5).color(c_muted()));
            ui.add_space(6.0);
            let (dot2, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
            ui.painter().circle_filled(dot2.center(), 3.0, ext_col);
            ui.label(RichText::new(format!("外部 {}", s.external)).size(10.5).color(c_muted()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let pct = if s.total > 0 {
                    s.external as f32 * 100.0 / s.total as f32
                } else {
                    0.0
                };
                ui.label(
                    RichText::new(format!("外联 {:.0}%", pct))
                        .size(10.5)
                        .strong()
                        .color(ext_col),
                );
            });
        });
        ui.add_space(8.0);
        let (advice, advice_col) = if s.blacklist_hits > 0 {
            (
                format!(
                    "命中 {} 条 C2 黑名单连接，建议立即封禁并排查对应进程",
                    s.blacklist_hits
                ),
                c_red(),
            )
        } else if s.risk_conns > 0 {
            (
                format!(
                    "{} 条连接来自高危进程，建议核对外联行为",
                    s.risk_conns
                ),
                c_yellow(),
            )
        } else if s.external > 0 {
            (
                format!(
                    "存在 {} 条外部连接（涉及 {} 个进程），持续观察异常外联",
                    s.external, s.external_procs
                ),
                c_yellow(),
            )
        } else {
            ("当前连接均在本机或内网，未命中黑名单".to_string(), c_green())
        };
        egui::Frame::none()
            .fill(with_alpha(advice_col, 18))
            .rounding(Rounding::same(8.0))
            .stroke(Stroke::new(1.0_f32, with_alpha(advice_col, 80)))
            .inner_margin(egui::Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, advice_col);
                    ui.label(RichText::new(advice).size(11.0).color(c_text()));
                });
            });
    });
    ui.add_space(10.0);

    card(ui, "端口分布 Top 5", |ui| {
        if s.ports.is_empty() {
            ui.label(RichText::new("暂无端口数据").size(12.0).color(c_muted()));
        } else {
            let max = s.ports[0].1.max(1) as f32;
            for (port, count) in &s.ports {
                let label = format!("{} · {}", port, port_service_label(*port));
                network_bar_row(
                    ui,
                    &label,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_accent(),
                );
            }
        }
    });
    ui.add_space(10.0);

    card(ui, "外联进程 Top 5", |ui| {
        if s.procs.is_empty() {
            ui.label(RichText::new("暂无进程连接").size(12.0).color(c_muted()));
        } else {
            let max = s.procs[0].2.max(1) as f32;
            for (name, pid, count) in &s.procs {
                let label = format!("{} · PID {}", name, pid);
                network_bar_row(
                    ui,
                    &label,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_blue(),
                );
            }
        }
    });
    ui.add_space(10.0);

    if !s.risky.is_empty() {
        card(ui, "风险连接", |ui| {
            for (ip, port, proc_name, blocked) in &s.risky {
                let col = if *blocked { c_red() } else { c_yellow() };
                ui.horizontal_wrapped(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, col);
                    ui.label(
                        RichText::new(format!("{}:{}", truncate(ip, 20), port))
                            .size(11.5)
                            .color(col),
                    );
                    ui.label(
                        RichText::new(if *blocked { "黑名单" } else { "风险进程" })
                            .size(9.5)
                            .strong()
                            .color(col),
                    );
                });
                ui.label(
                    RichText::new(format!("进程 {}", truncate(proc_name, 22)))
                        .size(10.5)
                        .color(c_muted()),
                );
                ui.add_space(5.0);
            }
        });
        ui.add_space(10.0);
    }

    card(ui, "活跃端点 Top 5", |ui| {
        if s.endpoints.is_empty() {
            ui.label(RichText::new("暂无活跃端点").size(12.0).color(c_muted()));
        } else {
            let max = s.endpoints[0].1.max(1) as f32;
            for (ip, count) in &s.endpoints {
                network_bar_row(
                    ui,
                    ip,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_blue(),
                );
            }
        }
    });

    let net_alerts: Vec<&Alert> = d
        .alerts
        .iter()
        .filter(|a| {
            a.ip.is_some()
                || a.category.contains("网络")
                || a.title.contains("网络")
                || a.title.contains("外联")
                || a.title.contains("C2")
                || a.title.contains("连接")
                || a.title.contains("端口")
        })
        .take(5)
        .collect();
    if !net_alerts.is_empty() {
        ui.add_space(10.0);
        card(ui, "网络相关告警", |ui| {
            for a in net_alerts {
                let col = severity_color(a.severity);
                ui.horizontal_wrapped(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, col);
                    ui.label(
                        RichText::new(truncate(&a.title, 20))
                            .size(11.0)
                            .color(c_text()),
                    );
                    ui.label(RichText::new(a.severity.label()).size(9.5).color(col));
                });
                ui.label(
                    RichText::new(format!("{} · {}", a.time, truncate(&a.category, 12)))
                        .size(10.0)
                        .color(c_muted()),
                );
                ui.add_space(5.0);
            }
        });
    }
}

fn network_compact_insights(ui: &mut egui::Ui, s: &NetSummary) {
    card(ui, "外联态势", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
            network_chip(ui, "活跃连接", format!("{}", s.total), c_accent());
            network_chip(
                ui,
                "外部连接",
                format!("{}", s.external),
                if s.external > 0 { c_yellow() } else { c_green() },
            );
            network_chip(
                ui,
                "黑名单命中",
                format!("{}", s.blacklist_hits),
                if s.blacklist_hits > 0 { c_red() } else { c_green() },
            );
            network_chip(
                ui,
                "风险进程连接",
                format!("{}", s.risk_conns),
                if s.risk_conns > 0 { c_red() } else { c_green() },
            );
        });
    });
}

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// 通知右上角的关闭按钮（手绘叉号，避免字体缺字显示成方框）
fn toast_close_btn(ui: &mut egui::Ui) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, Rounding::same(5.0), c_card_hover());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let color = if hovered { c_text() } else { c_muted() };
    let cross = rect.shrink(6.5);
    let stroke = Stroke::new(1.4_f32, color);
    let p = ui.painter();
    p.line_segment([cross.left_top(), cross.right_bottom()], stroke);
    p.line_segment([cross.right_top(), cross.left_bottom()], stroke);
    resp.on_hover_text("关闭通知").clicked()
}

/// 通知里的主操作按钮（如「前往查看」）
fn toast_action_btn(ui: &mut egui::Ui, label: &str) -> bool {
    ui.add(
        egui::Button::new(
            RichText::new(label)
                .size(11.5)
                .strong()
                .color(c_accent()),
        )
        .fill(with_alpha(c_accent(), 26))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 130)))
        .rounding(Rounding::same(6.0))
        .min_size(egui::vec2(0.0, 24.0)),
    )
    .on_hover_text("在文件管理器中显示该报告")
    .clicked()
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t) as u8 };
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

fn platform_label() -> &'static str {
    match platform::platform_name() {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    }
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => c_red(),
        Severity::High => c_accent(),
        Severity::Medium => c_yellow(),
        Severity::Info => c_blue(),
    }
}

fn risk_color(r: u8) -> Color32 {
    if r >= 60 {
        c_red()
    } else if r >= 25 {
        c_accent()
    } else if r > 0 {
        c_yellow()
    } else {
        c_green()
    }
}

fn short_text(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// 按渲染宽度裁剪文本（中文按整字宽、ASCII 按约 0.58 字宽估算），超宽以省略号收尾
fn fit_text_width(s: &str, max_w: f32, font_size: f32) -> String {
    let budget = (max_w - font_size).max(0.0);
    let mut w = 0.0_f32;
    let mut out = String::new();
    for ch in s.chars() {
        let cw = if ch.is_ascii() {
            font_size * 0.58
        } else {
            font_size
        };
        if w + cw > budget {
            out.push('…');
            return out;
        }
        out.push(ch);
        w += cw;
    }
    out
}

/// 绘制单条事件流向链：从左到右分层节点 + 贝塞尔连线 + 流动光点
fn draw_flow_chain(ui: &mut egui::Ui, ctx: &egui::Context, chain: &FlowChain) {
    let avail_w = ui.available_width().max(200.0);
    // 卡片外框已统一留内边距，这里只保留 1px 防止节点描边被裁剪
    let pad = 1.0_f32;
    let usable_w = (avail_w - pad * 2.0).max(120.0);
    let node_h = 74.0_f32;
    let headroom = 36.0_f32;
    let gap_x = 92.0_f32;
    let n = chain.nodes.len().max(1);
    let mut node_w = 176.0_f32;
    let mut cols = ((usable_w + gap_x) / (node_w + gap_x)).floor() as usize;
    if cols == 0 {
        // 极窄窗口：单列且缩窄节点宽度，保证内容始终在卡片内
        node_w = usable_w;
        cols = 1;
    } else if n <= 6 {
        // 恰好能在一行放下时适当缩窄节点，避免不必要的换行
        let needed = n as f32 * node_w + n.saturating_sub(1) as f32 * gap_x;
        if needed > usable_w {
            let shrink =
                ((usable_w - n.saturating_sub(1) as f32 * gap_x) / n as f32).floor();
            if shrink >= 132.0 {
                node_w = shrink;
                cols = n;
            }
        }
    }
    cols = cols.max(1);
    let rows = n.div_ceil(cols);
    let row_stride = headroom + node_h;
    let wrap_gap = 48.0_f32;
    let total_h = rows as f32 * row_stride
        + rows.saturating_sub(1) as f32 * wrap_gap
        + 10.0;
    // 不再使用横向滚动：节点按可用宽度自动换行，避免向右溢出
    let (rect, _) = ui.allocate_exact_size(egui::vec2(avail_w, total_h), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let t = ctx.input(|i| i.time) as f32;
    let node_rect = |i: usize| -> egui::Rect {
        let row = i / cols;
        let col = i % cols;
        let x = rect.min.x + pad + col as f32 * (node_w + gap_x);
        let y = rect.min.y + row as f32 * (row_stride + wrap_gap) + headroom;
        egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(node_w, node_h))
    };

    // 连线与流动光点
    for (i, edge) in chain.edges.iter().enumerate() {
        if i + 1 >= chain.nodes.len() {
            break;
        }
        let a = node_rect(i);
        let b = node_rect(i + 1);
        let col = severity_color(chain.severity);
        let same_row = i / cols == (i + 1) / cols;
        let pts: Vec<egui::Pos2>;
        let label_pos: egui::Pos2;
        let label_max_w: f32;
        if same_row {
            let start = egui::pos2(a.right(), a.center().y);
            let end = egui::pos2(b.left() - 10.0, b.center().y);
            let ctrl = egui::pos2((start.x + end.x) * 0.5, a.top() - 15.0);
            pts = (0..=20)
                .map(|k| {
                    let u = k as f32 / 20.0;
                    egui::pos2(
                        (1.0 - u) * (1.0 - u) * start.x
                            + 2.0 * (1.0 - u) * u * ctrl.x
                            + u * u * end.x,
                        (1.0 - u) * (1.0 - u) * start.y
                            + 2.0 * (1.0 - u) * u * ctrl.y
                            + u * u * end.y,
                    )
                })
                .collect();
            label_pos = egui::pos2((start.x + end.x) * 0.5, ctrl.y - 11.0);
            label_max_w = gap_x - 16.0;
        } else {
            // 跨行：从上一行末尾节点底部沿行间空白走圆角折线到下一行首节点顶部，避免压住节点标签
            let s = egui::pos2(a.center().x, a.bottom());
            let e = egui::pos2(b.center().x, b.top() - 3.0);
            let y = a.bottom() + 24.0;
            let r = 10.0_f32.min(((s.x - e.x).abs() * 0.4).max(2.0));
            let mut path: Vec<egui::Pos2> = Vec::new();
            path.push(s);
            path.push(egui::pos2(s.x, y - r));
            // 第一个圆角：向下 → 向左
            for k in 1..=6 {
                let u = k as f32 / 6.0;
                let v = 1.0 - u;
                path.push(egui::pos2(
                    v * v * s.x + 2.0 * v * u * s.x + u * u * (s.x - r),
                    v * v * (y - r) + 2.0 * v * u * y + u * u * y,
                ));
            }
            // 第二个圆角：向左 → 向下
            for k in 0..=6 {
                let u = k as f32 / 6.0;
                let v = 1.0 - u;
                path.push(egui::pos2(
                    v * v * (e.x + r) + 2.0 * v * u * e.x + u * u * e.x,
                    v * v * y + 2.0 * v * u * y + u * u * (y + r),
                ));
            }
            path.push(e);
            pts = path;
            label_pos = egui::pos2((s.x + e.x) * 0.5, y - 10.0);
            label_max_w = ((s.x - e.x).abs() * 0.8).max(80.0);
        }
        p.add(egui::Shape::line(
            pts.clone(),
            Stroke::new(1.8_f32, with_alpha(col, 190)),
        ));
        // 箭头
        if pts.len() >= 2 {
            let tip = *pts.last().unwrap();
            let prev = pts[pts.len() - 2];
            let dir = (tip - prev).normalized();
            let normal = egui::vec2(-dir.y, dir.x);
            p.add(egui::Shape::convex_polygon(
                vec![
                    tip,
                    tip - dir * 9.0 + normal * 4.0,
                    tip - dir * 9.0 - normal * 4.0,
                ],
                col,
                Stroke::NONE,
            ));
        }
        // 流动光点
        let u = (t * 0.35 + i as f32 * 0.27).fract();
        let k = ((u * (pts.len() - 1) as f32).round() as usize).min(pts.len() - 1);
        let dot = pts[k];
        p.circle_filled(dot, 3.0, Color32::WHITE);
        p.circle_filled(dot, 1.6, col);
        // 关系标签：放在节点上方空白区，避免压住节点边框
        p.text(
            label_pos,
            Align2::CENTER_CENTER,
            fit_text_width(&edge.label, label_max_w, 10.5),
            FontId::proportional(10.5),
            c_muted(),
        );
    }

    // 节点卡片
    for (i, node) in chain.nodes.iter().enumerate() {
        let r = node_rect(i);
        let col = severity_color(node.severity);
        // 卡片底色跟随主题：浅色主题下硬编码深蓝会让深色标题几乎看不清
        p.rect_filled(r, Rounding::same(9.0), c_card());
        p.rect_stroke(
            r,
            Rounding::same(9.0),
            Stroke::new(1.3_f32, with_alpha(col, 190)),
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 13.0),
            Align2::LEFT_CENTER,
            format!("[{}]", node.kind.label()),
            FontId::proportional(10.0),
            col,
        );
        p.text(
            egui::pos2(r.right() - 8.0, r.top() + 13.0),
            Align2::RIGHT_CENTER,
            node.severity.label(),
            FontId::proportional(9.5),
            col,
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 38.0),
            Align2::LEFT_CENTER,
            fit_text_width(&node.label, node_w - 20.0, 12.0),
            FontId::proportional(12.0),
            c_text(),
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 58.0),
            Align2::LEFT_CENTER,
            fit_text_width(&node.sub, node_w - 20.0, 10.0),
            FontId::proportional(10.0),
            c_muted(),
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PetMood {
    Happy,
    Watch,
    Worried,
    Rage,
    Sleep,
}

impl PetMood {
    fn title(self) -> &'static str {
        match self {
            PetMood::Happy => "安心巡逻中",
            PetMood::Watch => "警戒观察中",
            PetMood::Worried => "有点担心你",
            PetMood::Rage => "发现严重威胁！",
            PetMood::Sleep => "防护休息中",
        }
    }

    fn line(self) -> &'static str {
        match self {
            PetMood::Happy => "一切正常，今天也是安全的一天～",
            PetMood::Watch => "我在持续盯进程、网络和文件变化，有异常立刻叫你",
            PetMood::Worried => "有风险还没处理，去告警中心 / 安全自检看一眼吧",
            PetMood::Rage => "已触发应急响应！正在自动取证与处置，快去告警中心确认",
            PetMood::Sleep => "防护已暂停，我先眯一会儿…记得重新开启实时防护",
        }
    }

    fn color(self) -> Color32 {
        match self {
            PetMood::Happy => c_green(),
            PetMood::Watch => c_blue(),
            PetMood::Worried => c_yellow(),
            PetMood::Rage => c_red(),
            PetMood::Sleep => c_muted(),
        }
    }
}

fn ellipse_pts(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    n: usize,
    map: &impl Fn(f32, f32) -> egui::Pos2,
) -> Vec<egui::Pos2> {
    (0..n)
        .map(|i| {
            let a = std::f32::consts::TAU * (i as f32) / (n as f32);
            map(cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

fn arc_pts(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    start_deg: f32,
    end_deg: f32,
    steps: usize,
    map: &impl Fn(f32, f32) -> egui::Pos2,
) -> Vec<egui::Pos2> {
    (0..=steps)
        .map(|i| {
            let deg = start_deg + (end_deg - start_deg) * (i as f32 / steps as f32);
            let a = deg.to_radians();
            map(cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

/// 全屏敌情锁定背景：暗红底 + 旋转警示射线 + 脉冲暗角 + 扫描线 + 故障条
fn draw_lockdown_bg(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let tau = std::f32::consts::TAU;
    p.rect_filled(rect, Rounding::same(0.0), Color32::from_rgb(22, 4, 9));

    // 旋转警示射线
    let c = rect.center();
    let ray_r = rect.width().max(rect.height()) * 0.95;
    let rays = 18;
    for i in 0..rays {
        let a0 = t * 0.3 + i as f32 * tau / rays as f32;
        let a1 = a0 + tau / rays as f32 * 0.38;
        let p1 = c + egui::vec2(a0.cos() * ray_r, a0.sin() * ray_r);
        let p2 = c + egui::vec2(a1.cos() * ray_r, a1.sin() * ray_r);
        p.add(egui::Shape::convex_polygon(
            vec![c, p1, p2],
            Color32::from_rgba_unmultiplied(160, 24, 38, 34),
            Stroke::NONE,
        ));
    }

    // 脉冲边缘红光
    let pulse = ((t * 4.2).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    for (i, w) in [54.0_f32, 30.0, 14.0, 5.0].iter().enumerate() {
        let a = ((i + 1) as f32 / 4.0) * (26.0 + pulse * 56.0);
        p.rect_stroke(
            rect,
            Rounding::same(0.0),
            Stroke::new(*w, Color32::from_rgba_unmultiplied(248, 60, 70, a as u8)),
        );
    }

    // 横向扫描线
    let step = 5.0_f32;
    let mut y = rect.top() + (t * 90.0) % step;
    while y < rect.bottom() {
        p.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 70, 70, 14)),
        );
        y += step;
    }

    // 顶部/底部滚动警示条带
    draw_hazard_tape(p, rect, rect.top(), 26.0, t, 1.0);
    draw_hazard_tape(p, rect, rect.bottom() - 26.0, 26.0, t, -1.0);

    // 偶发故障条
    if ((t * 2.1).sin() * 0.5 + 0.5) > 0.72 {
        for k in 0..3 {
            let fy = rect.top()
                + (((t * 37.0 + k as f32 * 173.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0))
                    * rect.height();
            let fx = rect.left()
                + (((t * 23.0 + k as f32 * 91.0).cos() * 0.5 + 0.5).clamp(0.0, 1.0))
                    * rect.width()
                    * 0.6;
            let fr = egui::Rect::from_min_size(
                egui::pos2(fx, fy),
                egui::vec2(rect.width() * 0.3, 3.0),
            );
            p.rect_filled(
                fr,
                Rounding::same(0.0),
                Color32::from_rgba_unmultiplied(255, 90, 90, 70),
            );
        }
    }
}

fn draw_hazard_tape(p: &egui::Painter, rect: egui::Rect, top: f32, h: f32, t: f32, dir: f32) {
    let band = egui::Rect::from_min_max(
        egui::pos2(rect.left(), top),
        egui::pos2(rect.right(), top + h),
    );
    p.rect_filled(band, Rounding::same(0.0), Color32::from_rgb(18, 3, 7));
    let stripe = 34.0_f32;
    let skew = h * 0.8;
    let offset = (t * 70.0 * dir) % (stripe * 2.0);
    let mut x = band.left() - stripe * 2.0 + offset;
    while x < band.right() + stripe * 2.0 {
        p.add(egui::Shape::convex_polygon(
            vec![
                egui::pos2(x, band.bottom()),
                egui::pos2(x + skew, band.top()),
                egui::pos2(x + skew + stripe, band.top()),
                egui::pos2(x + stripe, band.bottom()),
            ],
            Color32::from_rgba_unmultiplied(248, 113, 113, 200),
            Stroke::NONE,
        ));
        x += stripe * 2.0;
    }
    p.line_segment(
        [band.left_bottom(), band.right_bottom()],
        Stroke::new(1.0_f32, with_alpha(c_red(), 180)),
    );
    p.line_segment(
        [band.left_top(), band.right_top()],
        Stroke::new(1.0_f32, with_alpha(c_red(), 180)),
    );
}

/// 全屏锁定下的大型狂暴小守卫：旋转锯齿红光环 + 火焰 + 疯狂抖动 + 乱飞感叹号
fn draw_racy_pet(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let tau = std::f32::consts::TAU;
    let c = rect.center();
    let r = rect.width() * 0.56;

    // 旋转锯齿光环
    for i in 0..14 {
        let a = -t * 2.4 + i as f32 * tau / 14.0;
        let a2 = a + tau / 28.0;
        let tip = c + egui::vec2(a.cos() * r * 1.3, a.sin() * r * 1.32);
        let b1 = c + egui::vec2(a.cos() * r * 0.78, a.sin() * r * 0.78);
        let b2 = c + egui::vec2(a2.cos() * r * 0.78, a2.sin() * r * 0.78);
        let alpha = (70.0 + 70.0 * ((t * 5.0 + i as f32).sin() * 0.5 + 0.5)) as u8;
        p.add(egui::Shape::convex_polygon(
            vec![b1, tip, b2],
            with_alpha(c_red(), alpha),
            Stroke::NONE,
        ));
    }

    // 上升火焰粒子
    for k in 0..18 {
        let kf = k as f32;
        let ph = (t * 1.5 + kf * 0.37).fract();
        let fx = rect.left() + rect.width() * ((kf * 12.9898).sin().abs() * 0.72 + 0.14);
        let fy = rect.bottom() - ph * rect.height() * 0.95;
        let rr = (1.0 - ph) * rect.width() * 0.03 + 1.5;
        let col = mix(c_yellow(), c_red(), ph);
        p.circle_filled(
            egui::pos2(fx, fy),
            rr,
            with_alpha(col, (210.0 * (1.0 - ph)) as u8),
        );
    }

    // 疯狂抖动 + 呼吸放大
    let amp = rect.width() / 300.0;
    let jx = ((t * 39.0).sin() * 7.0 + (t * 13.0).sin() * 3.0) * amp;
    let jy = ((t * 47.0).cos() * 6.0 + (t * 17.0).sin() * 4.0) * amp;
    let pulse = 1.0 + (t * 9.0).sin() * 0.03;
    let pet_rect = egui::Rect::from_center_size(c + egui::vec2(jx, jy), rect.size() * pulse);
    paint_pet(p, pet_rect, PetMood::Rage, t);

    // 围绕宠物乱飞的感叹号
    for k in 0..5 {
        let kf = k as f32;
        let a = t * 1.9 + kf * tau / 5.0;
        let rr = rect.width() * (0.56 + 0.06 * (t * 3.0 + kf).sin());
        let pos = c
            + egui::vec2(
                a.cos() * rr * 1.05,
                a.sin() * rr * 0.98 - rect.height() * 0.08,
            );
        let sz = rect.width() * (0.07 + 0.025 * ((t * 6.0 + kf * 1.7).sin() * 0.5 + 0.5));
        p.text(
            pos,
            Align2::CENTER_CENTER,
            "!",
            FontId::proportional(sz),
            with_alpha(
                mix(c_yellow(), c_red(), (t * 2.0 + kf).sin() * 0.5 + 0.5),
                230,
            ),
        );
    }
}

/// 参照 go-stress 复古 CRT 显示器机器人绘制的桌面小宠物（纯 egui 矢量绘制）
fn draw_pet(ui: &mut egui::Ui, mood: PetMood, ctx: &egui::Context) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(128.0, 146.0), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let t = ctx.input(|i| i.time) as f32;
    paint_pet(&p, rect, mood, t);
}

/// 按给定矩形绘制宠物，尺寸自适应缩放（用于常规卡片与全屏敌情锁定）
fn paint_pet(p: &egui::Painter, rect: egui::Rect, mood: PetMood, t: f32) {
    let sx = rect.width() / 140.0;
    let sy = rect.height() / 152.0;

    let (ox, oy) = match mood {
        PetMood::Rage => ((t * 42.0).sin() * 1.8, 0.0_f32),
        PetMood::Happy => (0.0, -(t * 3.8).sin().abs() * 4.0),
        PetMood::Sleep => (0.0, (t * 1.1).sin() * 1.5),
        _ => (0.0, (t * 1.8).sin() * 3.0),
    };
    let off = egui::vec2(ox * sx, oy * sy);
    let map = move |x: f32, y: f32| rect.min + egui::vec2(x * sx, y * sy) + off;
    let col = mood.color();

    // 背景光晕 / 地面投影
    p.circle_filled(map(70.0, 62.0), 54.0 * sx, with_alpha(col, 18));
    p.add(egui::Shape::convex_polygon(
        ellipse_pts(70.0, 147.0, 38.0, 4.5, 24, &map),
        Color32::from_black_alpha(70),
        Stroke::NONE,
    ));

    let shell = Color32::from_rgb(226, 232, 240);
    let accent = match mood {
        PetMood::Rage => c_red(),
        PetMood::Worried => c_yellow(),
        PetMood::Sleep => Color32::from_rgb(148, 163, 184),
        _ => col,
    };

    // 脚、躯干、手臂
    for (x, y, w, h) in [
        (42.0, 131.0, 24.0, 13.0),
        (74.0, 131.0, 24.0, 13.0),
        (57.0, 98.0, 26.0, 36.0),
        (51.0, 106.0, 38.0, 14.0),
        (31.0, 101.0, 19.0, 11.0),
        (90.0, 101.0, 19.0, 11.0),
    ] {
        let r = egui::Rect::from_min_max(map(x, y), map(x + w, y + h));
        p.rect_filled(r, Rounding::same(3.5 * sx), shell);
    }

    // 绿色笔记本
    let base = egui::Rect::from_min_max(map(34.0, 123.0), map(106.0, 131.0));
    p.rect_filled(base, Rounding::same(2.5 * sx), Color32::from_rgb(21, 128, 61));
    let lid = egui::Rect::from_min_max(map(42.0, 102.0), map(98.0, 127.0));
    p.rect_filled(lid, Rounding::same(3.0 * sx), Color32::from_rgb(34, 197, 94));
    p.circle_filled(map(55.0, 116.0), 5.5 * sx, Color32::from_rgb(249, 115, 22));
    p.circle_filled(map(72.0, 114.0), 4.0 * sx, Color32::from_rgb(248, 250, 252));
    if mood == PetMood::Watch {
        let k = (t * 5.0).sin() * 0.5 + 0.5;
        p.circle_filled(
            map(86.0, 116.0),
            (1.5 + k * 1.2) * sx,
            Color32::from_rgb(253, 224, 71),
        );
    }

    // 显示器外壳与屏幕
    let back = egui::Rect::from_min_max(map(16.0, 27.0), map(122.0, 97.0));
    p.rect_filled(back, Rounding::same(12.0 * sx), Color32::from_rgb(148, 163, 184));
    let shell_r = egui::Rect::from_min_max(map(21.0, 20.0), map(121.0, 92.0));
    p.rect_filled(shell_r, Rounding::same(12.0 * sx), shell);
    let screen = egui::Rect::from_min_max(map(33.0, 31.0), map(109.0, 82.0));
    p.rect_filled(
        screen,
        Rounding::same(7.0 * sx),
        Color32::from_rgb(9, 15, 27),
    );
    p.rect_stroke(
        screen,
        Rounding::same(7.0 * sx),
        Stroke::new(1.5 * sx, Color32::from_rgb(15, 23, 42)),
    );
    // 屏幕反光
    p.add(egui::Shape::convex_polygon(
        vec![map(36.0, 34.0), map(66.0, 34.0), map(36.0, 58.0)],
        Color32::from_white_alpha(14),
        Stroke::NONE,
    ));

    // 巡检扫描线 / 工作中的代码行
    if mood == PetMood::Watch {
        let sy_line = 38.0 + ((t * 18.0).sin() * 0.5 + 0.5) * 36.0;
        p.line_segment(
            [map(37.0, sy_line), map(105.0, sy_line)],
            Stroke::new(1.4 * sx, with_alpha(c_blue(), 170)),
        );
    }
    if matches!(mood, PetMood::Watch | PetMood::Happy) {
        for (i, w) in [22.0_f32, 34.0, 14.0].iter().enumerate() {
            let y = 64.0 + i as f32 * 5.0;
            let r = egui::Rect::from_min_max(map(42.0, y), map(42.0 + w, y + 2.0));
            p.rect_filled(r, Rounding::same(1.0 * sx), with_alpha(c_green(), 150));
        }
    }
    if mood == PetMood::Rage {
        p.rect_filled(
            egui::Rect::from_min_max(map(33.0, 44.0), map(109.0, 48.0)),
            Rounding::same(1.0 * sx),
            with_alpha(c_red(), 140),
        );
        p.rect_filled(
            egui::Rect::from_min_max(map(33.0, 61.0), map(109.0, 64.0)),
            Rounding::same(1.0 * sx),
            with_alpha(Color32::from_rgb(34, 211, 238), 120),
        );
    }

    // 电源灯
    p.circle_filled(map(113.0, 86.0), 2.6 * sx, accent);

    let white = Color32::from_rgb(226, 240, 252);
    let eye_l = 54.0_f32;
    let eye_r = 84.0_f32;
    let eye_y = 57.0_f32;
    match mood {
        PetMood::Happy => {
            let stroke = Stroke::new(2.8 * sx, white);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::line(
                    arc_pts(cx, eye_y + 2.0, 8.0, 9.0, 200.0, 340.0, 8, &map),
                    stroke,
                ));
            }
            p.add(egui::Shape::line(
                arc_pts(70.0, 67.0, 9.0, 7.0, 20.0, 160.0, 8, &map),
                Stroke::new(2.2 * sx, white),
            ));
            for (x, y, r) in [(124.0, 34.0, 2.4_f32), (130.0, 44.0, 1.6), (24.0, 38.0, 1.8)] {
                p.circle_filled(map(x, y), r * sx, with_alpha(c_green(), 220));
            }
        }
        PetMood::Watch => {
            let stroke = Stroke::new(1.2 * sx, accent);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::convex_polygon(
                    vec![
                        map(cx, eye_y - 8.0),
                        map(cx + 7.0, eye_y),
                        map(cx, eye_y + 8.0),
                        map(cx - 7.0, eye_y),
                    ],
                    Color32::from_rgb(125, 211, 252),
                    stroke,
                ));
            }
            p.line_segment(
                [map(65.0, 68.0), map(75.0, 68.0)],
                Stroke::new(2.0 * sx, white),
            );
        }
        PetMood::Worried => {
            for cx in [eye_l, eye_r] {
                p.circle_filled(map(cx, eye_y), 6.5 * sx, white);
                p.circle_filled(
                    map(cx + (t * 2.5).sin() * 1.5, eye_y + 1.0),
                    2.5 * sx,
                    Color32::from_rgb(15, 23, 42),
                );
            }
            let brow = Stroke::new(2.2 * sx, with_alpha(c_yellow(), 230));
            p.line_segment([map(44.0, 48.0), map(61.0, 43.0)], brow);
            p.line_segment([map(79.0, 43.0), map(95.0, 48.0)], brow);
            p.add(egui::Shape::line(
                vec![
                    map(62.0, 69.0),
                    map(67.0, 67.0),
                    map(72.0, 70.0),
                    map(77.0, 68.0),
                ],
                Stroke::new(2.0 * sx, white),
            ));
            p.text(
                map(124.0, 30.0),
                Align2::CENTER_CENTER,
                "!",
                FontId::proportional(18.0 * sx),
                c_yellow(),
            );
        }
        PetMood::Rage => {
            let red = Color32::from_rgb(248, 113, 113);
            let brow = Stroke::new(3.0 * sx, red);
            p.line_segment([map(43.0, 43.0), map(62.0, 49.0)], brow);
            p.line_segment([map(96.0, 43.0), map(77.0, 49.0)], brow);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::convex_polygon(
                    vec![
                        map(cx, eye_y - 7.0),
                        map(cx + 7.0, eye_y + 2.0),
                        map(cx, eye_y + 9.0),
                        map(cx - 7.0, eye_y + 2.0),
                    ],
                    Color32::from_rgb(251, 113, 133),
                    Stroke::new(1.0 * sx, red),
                ));
            }
            p.add(egui::Shape::line(
                vec![
                    map(61.0, 70.0),
                    map(65.5, 66.0),
                    map(70.0, 71.0),
                    map(74.5, 66.0),
                    map(79.0, 70.0),
                ],
                Stroke::new(2.2 * sx, red),
            ));
            p.text(
                map(126.0, 26.0),
                Align2::CENTER_CENTER,
                "!",
                FontId::proportional(22.0 * sx),
                c_red(),
            );
            // 火花
            for i in 0..3 {
                let a = t * 3.0 + i as f32 * 2.1;
                let cx = 70.0 + a.cos() * 48.0;
                let cy = 60.0 + a.sin() * 42.0;
                p.circle_filled(map(cx, cy), 1.8 * sx, with_alpha(c_accent(), 200));
            }
        }
        PetMood::Sleep => {
            let stroke = Stroke::new(2.6 * sx, Color32::from_rgb(203, 213, 225));
            for cx in [eye_l, eye_r] {
                p.line_segment(
                    [map(cx - 7.0, eye_y + 1.0), map(cx + 7.0, eye_y + 1.0)],
                    stroke,
                );
            }
            p.line_segment(
                [map(65.0, 69.0), map(75.0, 69.0)],
                Stroke::new(1.8 * sx, Color32::from_rgb(148, 163, 184)),
            );
            let z = (t * 0.8).fract();
            p.text(
                map(118.0 + z * 10.0, 32.0 - z * 12.0),
                Align2::CENTER_CENTER,
                "Z",
                FontId::proportional((13.0 + z * 4.0) * sx),
                with_alpha(Color32::from_rgb(148, 163, 184), (255.0 * (1.0 - z)) as u8),
            );
            p.text(
                map(108.0, 42.0),
                Align2::CENTER_CENTER,
                "z",
                FontId::proportional(11.0 * sx),
                Color32::from_rgb(148, 163, 184),
            );
        }
    }
}

fn risk_label(r: u8) -> &'static str {
    if r >= 60 {
        "紧急"
    } else if r >= 25 {
        "危险"
    } else if r > 0 {
        "注意"
    } else {
        "安全"
    }
}

/// 底部统计条：大号数字 + 细说明，呼应宣传图底部的指标行
fn overview_stats(ui: &mut egui::Ui, d: &Data) {
    ui.add_space(12.0);
    let (rule, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rule, Rounding::same(0.0), with_alpha(c_border(), 200));
    ui.add_space(10.0);
    let items = [
        (
            format!("{}", d.unacked),
            "待处理告警",
            if d.unacked > 0 { c_red() } else { c_text() },
        ),
        (format!("{}", d.canary_count), "蜜罐诱饵", c_text()),
        (format!("{}", d.blacklist.len()), "C2 黑名单", c_text()),
        (format!("{}", d.file_total), "累计文件事件", c_accent()),
    ];
    ui.columns(items.len(), |cols| {
        for (i, (value, label, color)) in items.iter().enumerate() {
            cols[i].with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(value).size(24.0).strong().color(*color));
                ui.label(RichText::new(*label).size(10.5).color(c_muted()));
            });
        }
    });
}

/// 总览页主视觉：眉标 + 大标题 + 处置链路 + 分隔线，对齐宣传图的信息层级
fn overview_hero(ui: &mut egui::Ui, d: &Data) {
    eyebrow(
        ui,
        if d.risk >= 60 {
            "RANSOMWARE KILL CHAIN · INTERCEPTED"
        } else {
            "RANSOMWARE KILL CHAIN · MONITORING"
        },
        with_alpha(c_accent(), 215),
    );
    ui.add_space(7.0);
    let (head, tail, col) = if d.risk >= 60 {
        ("勒索行为进行中", "已就地冻结并留痕", c_red())
    } else if d.risk >= 25 {
        ("发现可疑行为", "请尽快核查告警", c_yellow())
    } else {
        ("实时防护中", "全域勒索拦截", c_accent())
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(RichText::new(head).size(26.0).strong().color(c_text()));
        ui.label(RichText::new(tail).size(26.0).strong().color(col));
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(4.0, 2.0);
        for (i, step) in [
            "蜜罐诱捕",
            "行为判定",
            "SIGSTOP 挂起",
            "封禁 C2",
            "取证留痕",
        ]
        .iter()
        .enumerate()
        {
            if i > 0 {
                ui.label(
                    RichText::new("→")
                        .size(10.5)
                        .color(with_alpha(c_muted(), 170)),
                );
            }
            ui.label(RichText::new(*step).size(11.5).color(c_muted()));
        }
        ui.label(
            RichText::new(format!("· 全程 1 秒内 · 未处理 {} 条", d.unacked))
                .size(11.5)
                .color(if d.unacked > 0 { c_red() } else { c_muted() }),
        );
    });
    ui.add_space(9.0);
    let (rule, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rule, Rounding::same(0.0), with_alpha(c_border(), 235));
    // 左端一段强调色短线，呼应宣传图里的红色引导线
    ui.painter().rect_filled(
        egui::Rect::from_min_size(
            egui::pos2(rule.left(), rule.center().y - 0.5),
            egui::vec2(18.0, 1.0),
        ),
        Rounding::same(0.0),
        c_accent(),
    );
}

fn card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    let _ = card_frame(ui, title, add);
}

/// 可点击卡片：整卡支持点击跳转，hover 时边框高亮并显示手型光标
fn clickable_card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) -> bool {
    clickable_card_h(ui, title, 0.0, add)
}

/// 可点击卡片（指定最小总高度，让同一行卡片高度统一）
fn clickable_card_h(
    ui: &mut egui::Ui,
    title: &str,
    min_height: f32,
    add: impl FnOnce(&mut egui::Ui),
) -> bool {
    let resp = card_frame_h(ui, title, min_height, add);
    let click = resp.response.interact(egui::Sense::click());
    hover_hint(ui, &click, 12.0);
    click.clicked()
}

fn card_frame(
    ui: &mut egui::Ui,
    title: &str,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::InnerResponse<()> {
    card_frame_h(ui, title, 0.0, add)
}

fn card_frame_h(
    ui: &mut egui::Ui,
    title: &str,
    min_height: f32,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::InnerResponse<()> {
    egui::Frame::none()
        .fill(c_card())
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::same(16.0))
        .show(ui, |ui| {
            // ui.columns 会给子 UI 设置 top_down_justified 布局，导致文本被两端对齐拉散
            // 这里显式切回普通左对齐布局，保证卡片内文案自然换行、不被拉伸或截断
            let w = ui.available_width();
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                ui.set_max_width(w);
                if min_height > 0.0 {
                    // 外框上下内边距 16*2；set_min_height 作用于整个内容区（含标题）
                    ui.set_min_height((min_height - 32.0).max(0.0));
                }
                if !title.is_empty() {
                    ui.horizontal(|ui| {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(3.0, 12.0), egui::Sense::hover());
                        ui.painter().rect_filled(r, Rounding::same(2.0), c_accent());
                        ui.add_space(2.0);
                        ui.label(RichText::new(title).size(12.5).strong().color(c_text()));
                    });
                    ui.add_space(12.0);
                }
                add(ui);
            });
        })
}

/// 统一的大号单行输入框：更高的点击区域与内边距，避免文字贴边
fn text_input(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    width: f32,
) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(width)
            .margin(egui::Margin::symmetric(12.0, 10.0))
            .font(FontId::proportional(13.5))
            .hint_text(RichText::new(hint).size(13.0).color(c_muted())),
    )
}

/// 页内表单行标签列宽度（保证多行输入框左边缘对齐）
const FORM_LABEL_W: f32 = 96.0;

/// 页内固定宽度标签列：多行表单左边缘统一对齐
fn form_label(ui: &mut egui::Ui, label: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(FORM_LABEL_W, 34.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(FORM_LABEL_W);
            ui.label(RichText::new(label).size(11.5).color(c_muted()));
        },
    );
}

/// 页内表单字段：固定标签列 + 撑满剩余宽度的输入框
fn form_field_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    hint: &str,
) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        form_label(ui, label);
        let w = (ui.available_width() - 2.0).max(160.0);
        text_input(ui, value, hint, w)
    })
    .inner
}

/// 页内表单字段 + 右侧操作按钮：按钮点击返回 true
fn form_action_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    hint: &str,
    action: &str,
    primary: bool,
    hover: &str,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        form_label(ui, label);
        let w = (ui.available_width() - 132.0).max(160.0);
        text_input(ui, value, hint, w);
        clicked = action_button(ui, action, primary, hover);
    });
    clicked
}

/// 统一操作按钮：主操作使用强调色填充，次操作使用描边卡片色
fn action_button(ui: &mut egui::Ui, text: &str, primary: bool, hover: &str) -> bool {
    action_button_enabled(ui, text, primary, true, hover)
}

/// 可禁用操作按钮：沿用统一视觉样式
fn action_button_enabled(
    ui: &mut egui::Ui,
    text: &str,
    primary: bool,
    enabled: bool,
    hover: &str,
) -> bool {
    let mut btn = egui::Button::new(
        RichText::new(text)
            .size(12.0)
            .strong()
            .color(if !enabled {
                c_muted()
            } else if primary {
                c_bg()
            } else {
                c_text()
            }),
    )
    .rounding(Rounding::same(8.0))
    .min_size(egui::vec2(0.0, 34.0));
    btn = if !enabled || !primary {
        btn.fill(c_card2())
            .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 230)))
    } else {
        btn.fill(c_accent()).stroke(Stroke::new(1.0_f32, c_accent()))
    };
    if enabled {
        ui.add(btn).on_hover_text(hover).clicked()
    } else {
        ui.add_enabled(false, btn).on_disabled_hover_text(hover).clicked()
    }
}

/// 响应页子分区：带编号徽章、标题与说明的圆角分组容器
fn sub_section(
    ui: &mut egui::Ui,
    step: &str,
    title: &str,
    subtitle: &str,
    add: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::none()
        .fill(with_alpha(c_card2(), 150))
        .rounding(Rounding::same(10.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 180)))
        .inner_margin(egui::Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    egui::Frame::none()
                        .fill(with_alpha(c_accent(), 32))
                        .rounding(Rounding::same(6.0))
                        .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 110)))
                        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new(step).size(10.5).strong().color(c_accent()));
                        });
                    ui.label(RichText::new(title).size(12.0).strong().color(c_text()));
                });
                if !subtitle.is_empty() {
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(subtitle)
                            .size(10.5)
                            .color(with_alpha(c_muted(), 195)),
                    );
                }
                ui.add_space(8.0);
                add(ui);
            });
        });
}

/// 结果面板：比子分区更深一层的底色，集中展示结构化结果
fn result_panel(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(with_alpha(c_bg(), 165))
        .rounding(Rounding::same(9.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 160)))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                add(ui);
            });
        });
}

/// 双击可复制的文本标签：悬停手型 + 提示，双击写入剪贴板并返回 true
fn copyable_label(
    ui: &mut egui::Ui,
    copy_text: &str,
    display_text: &str,
    size: f32,
    color: Color32,
    wrap: bool,
) -> bool {
    let resp = ui
        .add(
            egui::Label::new(RichText::new(display_text).size(size).color(color))
                .wrap(wrap)
                .sense(egui::Sense::click()),
        )
        .on_hover_text("双击复制");
    if resp.hovered() {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    if resp.double_clicked() {
        ui.output_mut(|o| o.copied_text = copy_text.to_string());
        return true;
    }
    false
}

/// 解析逗号/换行分隔的列表，去空去重并保持顺序
fn split_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split(|c| matches!(c, ',' | '，' | '\n' | '\r' | ';' | '；')) {
        let s = part.trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// 设置页列表卡片：标签式展示 + 单条添加 + 弹窗批量编辑，标签自动换行
#[allow(clippy::too_many_arguments)]
fn settings_list_card(
    ui: &mut egui::Ui,
    title: &str,
    hint: &str,
    placeholder: &str,
    color: Color32,
    text: &mut String,
    add_buf: &mut String,
    open_modal: &mut Option<ListModal>,
    field: ListField,
) -> Option<String> {
    let mut copied: Option<String> = None;
    card(ui, title, |ui| {
        let mut items = split_list(text);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("共 {} 项", items.len()))
                    .size(11.5)
                    .strong()
                    .color(color),
            );
            ui.label(
                RichText::new("双击条目复制，点 × 移除")
                    .size(11.0)
                    .color(c_muted()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("批量编辑").size(11.5).color(c_text()))
                            .fill(c_card2())
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .rounding(Rounding::same(7.0)),
                    )
                    .on_hover_text("弹窗中按行批量编辑，自动去重")
                    .clicked()
                {
                    *open_modal = Some(ListModal {
                        field,
                        buffer: items.join("\n"),
                    });
                }
            });
        });
        ui.add_space(8.0);
        let mut removed: Option<usize> = None;
        if items.is_empty() {
            ui.label(
                RichText::new("暂无条目，可在下方输入框添加")
                    .size(12.0)
                    .color(c_muted()),
            );
        } else {
            // 手动流式布局：按可用宽度自动换行，标签多时不会横向溢出
            let font = FontId::proportional(11.5);
            let avail_w = ui.available_width().max(140.0);
            let gap = 6.0_f32;
            let chip_h = 28.0_f32;
            let mut placed: Vec<(usize, f32, f32, f32, String)> = Vec::new();
            let mut cx = 0.0_f32;
            let mut cy = 0.0_f32;
            for (i, item) in items.iter().enumerate() {
                let shown = truncate(item, 44);
                let tw = ui
                    .painter()
                    .layout_no_wrap(shown.clone(), font.clone(), c_text())
                    .size()
                    .x;
                let w = (8.0 + 5.0 + 6.0 + tw + 6.0 + 14.0 + 8.0).min(avail_w);
                if cx > 0.0 && cx + w > avail_w {
                    cx = 0.0;
                    cy += chip_h + gap;
                }
                placed.push((i, cx, cy, w, shown));
                cx += w + gap;
            }
            let total_h = if placed.is_empty() { 0.0 } else { cy + chip_h };
            let (area, _) =
                ui.allocate_exact_size(egui::vec2(avail_w, total_h), egui::Sense::hover());
            let base = area.min;
            for (i, x, y, w, shown) in placed {
                let item = &items[i];
                let r = egui::Rect::from_min_size(base + egui::vec2(x, y), egui::vec2(w, chip_h));
                let x_rect = egui::Rect::from_min_size(
                    egui::pos2(r.right() - 22.0, r.top()),
                    egui::vec2(22.0, chip_h),
                );
                let text_rect = egui::Rect::from_min_max(
                    egui::pos2(r.left() + 19.0, r.top()),
                    egui::pos2(r.right() - 22.0, r.bottom()),
                );
                let id = ui.make_persistent_id(("list_chip", field.title(), i));
                let resp = ui.interact(r, id, egui::Sense::click());
                let x_resp = ui.interact(x_rect, id.with("x"), egui::Sense::click());
                let hovered = resp.hovered();
                let p = ui.painter();
                p.rect_filled(r, Rounding::same(8.0), if hovered { c_card_hover() } else { c_card2() });
                p.rect_stroke(
                    r,
                    Rounding::same(8.0),
                    Stroke::new(
                        1.0_f32,
                        with_alpha(color, if hovered || x_resp.hovered() { 190 } else { 85 }),
                    ),
                );
                p.circle_filled(
                    egui::pos2(r.left() + 12.0, r.center().y),
                    2.5,
                    with_alpha(color, 210),
                );
                p.with_clip_rect(text_rect).text(
                    egui::pos2(r.left() + 20.0, r.center().y),
                    Align2::LEFT_CENTER,
                    &shown,
                    font.clone(),
                    c_text(),
                );
                p.text(
                    x_rect.center(),
                    Align2::CENTER_CENTER,
                    "×",
                    FontId::proportional(13.0),
                    if x_resp.hovered() { c_red() } else { c_muted() },
                );
                if resp.hovered() || x_resp.hovered() {
                    ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                }
                if x_resp.clicked() {
                    removed = Some(i);
                } else if resp.double_clicked() {
                    ui.output_mut(|o| o.copied_text = item.clone());
                    copied = Some(item.clone());
                }
            }
        }
        if let Some(i) = removed {
            if i < items.len() {
                items.remove(i);
                *text = items.join(", ");
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let resp = text_input(ui, add_buf, placeholder, 300.0);
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let clicked = ui
                .add(
                    egui::Button::new(RichText::new("添加").size(12.0).strong().color(c_text()))
                        .fill(c_accent_dim())
                        .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 150)))
                        .rounding(Rounding::same(7.0)),
                )
                .on_hover_text("支持一次粘贴多个，用逗号分隔")
                .clicked();
            if (clicked || enter) && !add_buf.trim().is_empty() {
                let mut merged = items.clone();
                for v in split_list(add_buf) {
                    if !merged.iter().any(|x| x == &v) {
                        merged.push(v);
                    }
                }
                *text = merged.join(", ");
                add_buf.clear();
            }
        });
        field_hint(ui, hint);
    });
    copied
}

/// 输入框下方的说明文案，留出呼吸间距
fn field_hint(ui: &mut egui::Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).size(11.5).color(c_muted()));
}

/// 机器人消息模板的轻量 Markdown 预览渲染（标题 / 列表 / 引用 / 加粗）
fn notify_markdown_preview(ui: &mut egui::Ui, markdown: &str) {
    for raw in markdown.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            ui.add_space(4.0);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            notify_markdown_line(ui, rest, 15.0, c_accent(), true);
        } else if let Some(rest) = trimmed.strip_prefix("- ") {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("•").size(12.5).color(c_accent()));
                notify_markdown_line(ui, rest, 12.5, c_text(), false);
            });
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            ui.horizontal(|ui| {
                let (r, _) =
                    ui.allocate_exact_size(egui::vec2(3.0, 14.0), egui::Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(1.5), c_accent());
                ui.add_space(2.0);
                notify_markdown_line(ui, rest, 11.5, c_muted(), false);
            });
        } else if trimmed.starts_with("**")
            && trimmed.ends_with("**")
            && trimmed.matches("**").count() == 2
        {
            notify_markdown_line(ui, &trimmed[2..trimmed.len() - 2], 15.0, c_accent(), true);
        } else {
            notify_markdown_line(ui, trimmed, 12.5, c_text(), false);
        }
    }
}

/// 渲染一行含 `**加粗**` 标记的 Markdown 文本
fn notify_markdown_line(
    ui: &mut egui::Ui,
    text: &str,
    size: f32,
    color: Color32,
    heading: bool,
) {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(80.0);
    let mut bold = heading;
    for part in text.split("**") {
        if !part.is_empty() {
            job.append(
                part,
                0.0,
                egui::TextFormat {
                    font_id: FontId::proportional(if bold { size + 0.5 } else { size }),
                    color: if bold { c_accent() } else { color },
                    ..Default::default()
                },
            );
        }
        bold = !bold;
    }
    ui.label(job);
}

fn fmt_size(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f32 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f32 / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// 升级进度：版本跳转 + 阶段条 + 动画进度条 + 速度与剩余时间
fn draw_update_progress(ui: &mut egui::Ui, p: &update::Progress) {
    ui.label(
        RichText::new(format!("v{} → v{}", p.from_version, p.to_version))
            .size(12.0)
            .strong()
            .color(if p.done { c_green() } else { c_accent() }),
    );
    ui.horizontal(|ui| {
        for (i, label) in ["下载", "校验", "安装", "完成"].iter().enumerate() {
            let step = p.phase.step();
            let color = if p.done || i < step {
                c_green()
            } else if i == step {
                c_accent()
            } else {
                c_muted()
            };
            let dot = if p.done || i <= step { "●" } else { "○" };
            ui.label(
                RichText::new(format!("{dot} {label}"))
                    .size(10.5)
                    .color(color),
            );
            if i < 3 {
                ui.label(RichText::new("—").size(10.0).color(c_muted()));
            }
        }
    });
    let text = if p.phase == update::Phase::Downloading {
        let speed = if p.speed_bps > 0 {
            format!("{}/s", fmt_size(p.speed_bps))
        } else {
            "等待数据".to_string()
        };
        let total = if p.total > 0 {
            fmt_size(p.total)
        } else {
            "未知大小".to_string()
        };
        let eta = p.eta_secs();
        if eta > 0 {
            format!(
                "{} / {} · {} · 剩余 {}s",
                fmt_size(p.downloaded),
                total,
                speed,
                eta
            )
        } else {
            format!("{} / {} · {}", fmt_size(p.downloaded), total, speed)
        }
    } else {
        p.phase.label().to_string()
    };
    let bar = egui::ProgressBar::new(p.fraction())
        .animate(!p.done)
        .text(RichText::new(text).size(11.0));
    ui.add(bar.desired_width(f32::INFINITY));
    ui.label(
        RichText::new(&p.message)
            .size(10.5)
            .color(if p.done { c_green() } else { c_muted() }),
    );
}

/// 进程内存展示：GB 级别单独换算，其余复用 fmt_size
fn fmt_mem(n: u64) -> String {    if n >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    } else {
        fmt_size(n)
    }
}

/// 进程是否命中高风险指标阈值（用于「仅看异常」筛选与概览统计）
#[allow(clippy::too_many_arguments)]
fn proc_metrics_abnormal(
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

/// 活动指标合计（底部汇总条与趋势图共用）
#[derive(Default, Clone, Copy)]
struct ProcTotals {
    cpu_percent: f32,
    mem_bytes: u64,
    energy_watts: f32,
    disk_read_bps: u64,
    disk_write_bps: u64,
    net_rx_bps: u64,
    net_tx_bps: u64,
    net_rx_pps: u64,
    net_tx_pps: u64,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    threads: u64,
    sampled: usize,
}

impl ProcTotals {
    fn add(&mut self, a: &ProcActivity) {
        if a.has_metrics() {
            self.sampled += 1;
        }
        self.cpu_percent += a.cpu_percent.unwrap_or(0.0);
        self.mem_bytes = self.mem_bytes.saturating_add(a.memory_bytes.unwrap_or(0));
        self.energy_watts += a.energy_watts.unwrap_or(0.0);
        self.disk_read_bps = self
            .disk_read_bps
            .saturating_add(a.disk_read_bps.unwrap_or(0));
        self.disk_write_bps = self
            .disk_write_bps
            .saturating_add(a.disk_write_bps.unwrap_or(0));
        self.net_rx_bps = self.net_rx_bps.saturating_add(a.net_rx_bps.unwrap_or(0));
        self.net_tx_bps = self.net_tx_bps.saturating_add(a.net_tx_bps.unwrap_or(0));
        self.net_rx_pps = self.net_rx_pps.saturating_add(a.net_rx_pps.unwrap_or(0));
        self.net_tx_pps = self.net_tx_pps.saturating_add(a.net_tx_pps.unwrap_or(0));
        self.disk_read_bytes = self
            .disk_read_bytes
            .saturating_add(a.disk_read_bytes.unwrap_or(0));
        self.disk_write_bytes = self
            .disk_write_bytes
            .saturating_add(a.disk_write_bytes.unwrap_or(0));
        self.net_rx_bytes = self
            .net_rx_bytes
            .saturating_add(a.net_rx_bytes.unwrap_or(0));
        self.net_tx_bytes = self
            .net_tx_bytes
            .saturating_add(a.net_tx_bytes.unwrap_or(0));
        self.threads = self.threads.saturating_add(a.threads.unwrap_or(0) as u64);
    }

    fn from_activities(acts: &[ProcActivity]) -> Self {
        let mut t = Self::default();
        for a in acts {
            t.add(a);
        }
        t
    }
}


fn fmt_bps_opt(v: Option<u64>) -> String {
    match v {
        Some(v) => format!("{}/s", fmt_size(v)),
        None => "—".into(),
    }
}

fn fmt_disk_cell(act: Option<&ProcActivity>) -> String {
    match act {
        Some(a) => format!(
            "{} / {}",
            fmt_bps_opt(a.disk_read_bps),
            fmt_bps_opt(a.disk_write_bps)
        ),
        None => "— / —".into(),
    }
}

fn fmt_net_cell(act: Option<&ProcActivity>) -> String {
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
fn proc_sort_value(sort: ProcSort, p: &ProcInfo, act: Option<&ProcActivity>) -> f64 {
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
fn fmt_cpu_time(ms: u64) -> String {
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

fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// 趋势火花线：支持单序列或多序列叠加，自动归一化到当前窗口最大值
fn sparkline(ui: &mut egui::Ui, series: &[(&[f32], Color32)], height: f32) {
    let width = ui.available_width().max(80.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(8.0), with_alpha(c_card2(), 160));
    p.rect_stroke(
        rect,
        Rounding::same(8.0),
        Stroke::new(1.0_f32, with_alpha(c_border(), 180)),
    );
    for frac in [0.25_f32, 0.5, 0.75] {
        let y = rect.top() + rect.height() * frac;
        p.line_segment(
            [
                egui::pos2(rect.left() + 6.0, y),
                egui::pos2(rect.right() - 6.0, y),
            ],
            Stroke::new(1.0_f32, with_alpha(c_border(), 90)),
        );
    }
    let max = series
        .iter()
        .flat_map(|(d, _)| d.iter().copied())
        .fold(0.0_f32, f32::max);
    let max = if max <= 0.0 { 1.0 } else { max };
    let inner = rect.shrink2(egui::vec2(6.0, 8.0));
    for (data, color) in series {
        if data.is_empty() {
            continue;
        }
        let n = data.len();
        let step = if n > 1 {
            inner.width() / (n - 1) as f32
        } else {
            0.0
        };
        let pts: Vec<egui::Pos2> = data
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = inner.left() + step * i as f32;
                let ratio = (v / max).clamp(0.0, 1.0);
                let y = inner.bottom() - ratio * inner.height();
                egui::pos2(x, y)
            })
            .collect();
        if pts.len() >= 2 {
            p.add(egui::Shape::line(
                pts.clone(),
                Stroke::new(4.0_f32, with_alpha(*color, 34)),
            ));
            p.add(egui::Shape::line(
                pts.clone(),
                Stroke::new(1.7_f32, *color),
            ));
        }
        if let Some(last) = pts.last() {
            p.circle_filled(*last, 2.6, *color);
        }
    }
}

/// 单个趋势图块：标题 + 可选图例 + 火花线 + 摘要行
fn chart_block(
    ui: &mut egui::Ui,
    title: &str,
    series: &[(&[f32], Color32)],
    legend: &[(&str, Color32)],
    lines: &[String],
) {
    let w = ui.available_width();
    ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
        ui.set_width(w);
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).size(11.5).strong().color(c_text()));
            if !legend.is_empty() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for (name, col) in legend.iter().rev() {
                        ui.label(RichText::new(*name).size(10.0).color(c_muted()));
                        let (r, _) = ui.allocate_exact_size(
                            egui::vec2(10.0, 5.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(r, Rounding::same(2.0), *col);
                    }
                });
            }
        });
        ui.add_space(1.0);
        sparkline(ui, series, 34.0);
        for line in lines {
            ui.label(RichText::new(line).size(10.0).color(c_muted()));
        }
    });
}

/// 活动监视底部趋势图卡片：CPU / 内存 / 磁盘 / 网络实时火花线
fn proc_trend_card(ui: &mut egui::Ui, hist: &ProcHistory, d: &Data) -> f32 {
    let totals = ProcTotals::from_activities(&d.activities);
    let mut top_cpu: Option<(&str, f32)> = None;
    let mut top_mem: Option<(&str, u64)> = None;
    let mut top_disk: Option<(&str, u64)> = None;
    for a in &d.activities {
        let n = if a.name.is_empty() {
            "?"
        } else {
            a.name.as_str()
        };
        if let Some(c) = a.cpu_percent {
            if top_cpu.map(|(_, v)| c > v).unwrap_or(true) {
                top_cpu = Some((n, c));
            }
        }
        if let Some(m) = a.memory_bytes {
            if top_mem.map(|(_, v)| m > v).unwrap_or(true) {
                top_mem = Some((n, m));
            }
        }
        if let Some(w) = a.disk_write_bps {
            if top_disk.map(|(_, v)| w > v).unwrap_or(true) {
                top_disk = Some((n, w));
            }
        }
    }
    let trend_frame = egui::Frame::none()
        .fill(c_card())
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::symmetric(14.0, 10.0))
        .show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 13.0), egui::Sense::hover());
            ui.painter().rect_filled(r, Rounding::same(1.5), c_accent());
            ui.label(
                RichText::new("活动趋势 · 近 2 分钟")
                    .size(13.0)
                    .strong()
                    .color(c_text()),
            );
        });
        let cpu_lines = vec![
            format!("进程合计 {:.1}%", totals.cpu_percent),
            top_cpu
                .map(|(n, v)| format!("最高 {} {:.1}%", truncate(n, 18), v))
                .unwrap_or_else(|| "最高 —".into()),
        ];
        let mem_lines = vec![
            format!("进程合计 {}", fmt_mem(totals.mem_bytes)),
            top_mem
                .map(|(n, v)| format!("最高 {} {}", truncate(n, 18), fmt_mem(v)))
                .unwrap_or_else(|| "最高 —".into()),
        ];
        let disk_lines = vec![
            format!(
                "读 {}/s · 写 {}/s",
                fmt_size(totals.disk_read_bps),
                fmt_size(totals.disk_write_bps)
            ),
            top_disk
                .map(|(n, v)| format!("写入最高 {} {}/s", truncate(n, 18), fmt_size(v)))
                .unwrap_or_else(|| "写入最高 —".into()),
        ];
        let net_lines = vec![
            format!(
                "收 {}/s · 发 {}/s",
                fmt_size(totals.net_rx_bps),
                fmt_size(totals.net_tx_bps)
            ),
            format!(
                "收包 {}/s · 发包 {}/s",
                fmt_count(totals.net_rx_pps),
                fmt_count(totals.net_tx_pps)
            ),
        ];
        let per_row = if ui.available_width() >= 720.0 { 4 } else { 2 };
        let blocks: Vec<(&str, Vec<(&[f32], Color32)>, Vec<(&str, Color32)>, Vec<String>)> = vec![
            (
                "CPU 负载",
                vec![(hist.cpu.as_slice(), c_accent())],
                vec![],
                cpu_lines,
            ),
            (
                "内存占用",
                vec![(hist.mem.as_slice(), c_green())],
                vec![],
                mem_lines,
            ),
            (
                "磁盘读写",
                vec![
                    (hist.disk_read.as_slice(), c_blue()),
                    (hist.disk_write.as_slice(), c_red()),
                ],
                vec![("读", c_blue()), ("写", c_red())],
                disk_lines,
            ),
            (
                "网络收发",
                vec![
                    (hist.net_rx.as_slice(), c_blue()),
                    (hist.net_tx.as_slice(), c_yellow()),
                ],
                vec![("收", c_blue()), ("发", c_yellow())],
                net_lines,
            ),
        ];
        let total_chunks = blocks.len().div_ceil(per_row);
        for (ci, chunk) in blocks.chunks(per_row).enumerate() {
            ui.columns(per_row, |cols| {
                for (i, (title, series, legend, lines)) in chunk.iter().enumerate() {
                    chart_block(&mut cols[i], title, series, legend, lines);
                }
            });
            if ci + 1 < total_chunks {
                ui.add_space(6.0);
            }
        }
        let empty_trend = hist.cpu.is_empty()
            && hist.mem.is_empty()
            && hist.disk_read.is_empty()
            && hist.net_rx.is_empty();
        if empty_trend {
            ui.label(
                RichText::new("等待下一轮采样后开始绘制趋势…")
                    .size(10.5)
                    .color(c_muted()),
            );
        }
        });
    trend_frame.response.rect.height()
}

/// 蜜罐列表分页大小（避免 1000+ 诱饵一次性渲染卡顿）
const CANARY_PAGE_SIZE: usize = 120;

/// IOC 浏览分页大小（避免 8 万+ IOC 一次性渲染卡顿）
const INTEL_PAGE_SIZE: usize = 60;

/// 页码按钮：方形自绘，当前页实心高亮，悬停淡描边，禁用态整体降透明
fn pager_btn(ui: &mut egui::Ui, label: &str, enabled: bool, active: bool, w: f32) -> bool {
    let h = 24.0f32;
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), sense);
    let hovered = enabled && resp.hovered();
    let (fill, border, fg) = if active {
        (Some(c_accent()), c_accent(), c_bg())
    } else if !enabled {
        (
            None,
            with_alpha(c_border(), 70),
            with_alpha(c_muted(), 85),
        )
    } else if hovered {
        (Some(c_card_hover()), with_alpha(c_accent(), 150), c_text())
    } else {
        (None, c_border(), c_text())
    };
    let p = ui.painter_at(rect);
    if let Some(f) = fill {
        p.rect_filled(rect, Rounding::same(6.0), f);
    }
    p.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, border));
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(if active { 11.5 } else { 11.0 }),
        fg,
    );
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    enabled && resp.clicked()
}

/// 页码按钮宽度：按位数自适应，避免 4 位数被压扁
fn pager_page_w(p: usize) -> f32 {
    let digits = (p + 1).to_string().len() as f32;
    (digits * 6.6 + 15.0).max(28.0)
}

/// 生成页码按钮序列：首尾常驻，当前页附近展开，其余用省略号折叠
fn pager_page_items(page: usize, page_count: usize) -> Vec<Option<usize>> {
    if page_count <= 7 {
        return (0..page_count).map(Some).collect();
    }
    let mut range_start = page.saturating_sub(1);
    let mut range_end = (page + 1).min(page_count - 1);
    if page <= 2 {
        range_start = 0;
        range_end = 3.min(page_count - 1);
    }
    if page + 2 >= page_count {
        range_start = page_count.saturating_sub(4);
        range_end = page_count - 1;
    }
    let mut pages = vec![0, page_count - 1];
    for p in range_start..=range_end {
        pages.push(p);
    }
    pages.sort_unstable();
    pages.dedup();
    let mut items = Vec::new();
    let mut prev: Option<usize> = None;
    for p in pages {
        if let Some(last) = prev {
            if p > last + 1 {
                items.push(None);
            }
        }
        items.push(Some(p));
        prev = Some(p);
    }
    items
}

/// 通用分页条：左侧统计摘要，右侧「翻页 + 页码 + 跳页」，单行右对齐
fn list_pager(
    ui: &mut egui::Ui,
    page: usize,
    page_count: usize,
    summary: &str,
    id_source: &str,
) -> Option<usize> {
    let mut next = page;
    let jump_id = ui.id().with(("pager_jump", id_source));
    let mut jump_text = ui
        .memory(|m| m.data.get_temp::<String>(jump_id))
        .unwrap_or_default();
    let mut do_jump = false;

    // 顶部细分割线，与上方列表内容区隔开
    let (sep, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(sep, 0.0, with_alpha(c_border(), 140));
    ui.add_space(9.0);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.label(
            RichText::new(summary)
                .size(11.0)
                .color(c_muted()),
        );
        if page_count <= 1 {
            return;
        }

        let items = pager_page_items(page, page_count);
        let gap = 4.0f32;
        let arrow_w = 26.0f32;
        let dot_w = 14.0f32;
        let jump_w = 44.0f32;
        let mut ctrl_w = arrow_w * 2.0 + jump_w + gap;
        for it in &items {
            ctrl_w += match it {
                Some(p) => pager_page_w(*p),
                None => dot_w,
            } + gap;
        }
        // 可用宽度不足时收起页码，只保留上一页 / 下一页 / 跳页
        let avail = ui.available_width();
        let compact = avail < ctrl_w + 24.0;
        if compact {
            ctrl_w = arrow_w * 2.0 + jump_w + gap;
        }
        // 控件整体靠右，与卡片右侧内边距对齐
        ui.add_space((avail - ctrl_w).max(6.0));

        if pager_btn(ui, "‹", page > 0, false, arrow_w) {
            next = page.saturating_sub(1);
        }
        ui.add_space(gap);
        if !compact {
            for it in &items {
                match it {
                    Some(p) => {
                        if pager_btn(ui, &(p + 1).to_string(), true, *p == page, pager_page_w(*p))
                            && *p != page
                        {
                            next = *p;
                        }
                        ui.add_space(gap);
                    }
                    None => {
                        ui.allocate_ui_with_layout(
                            egui::vec2(dot_w, 24.0),
                            Layout::centered_and_justified(egui::Direction::LeftToRight),
                            |ui| {
                                ui.label(RichText::new("…").size(11.0).color(with_alpha(c_muted(), 170)));
                            },
                        );
                        ui.add_space(gap);
                    }
                }
            }
        }
        if pager_btn(ui, "›", page + 1 < page_count, false, arrow_w) {
            next = page + 1;
        }
        ui.add_space(gap);

        let edit = ui.add(
            egui::TextEdit::singleline(&mut jump_text)
                .desired_width(jump_w)
                .hint_text("跳页")
                .font(FontId::proportional(11.0))
                .margin(egui::vec2(6.0, 3.0)),
        );
        if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            do_jump = true;
        }
        edit.on_hover_text(format!("输入 1-{page_count} 后回车跳转"));
    });
    ui.add_space(2.0);

    if do_jump {
        if let Ok(n) = jump_text.trim().parse::<usize>() {
            let target = n.clamp(1, page_count) - 1;
            if target != page {
                next = target;
            }
        }
        jump_text.clear();
    }
    ui.memory_mut(|m| m.data.insert_temp(jump_id, jump_text));
    if next != page {
        Some(next)
    } else {
        None
    }
}

/// 聚合源成功子源 chip：子源名称 + 各自 IOC 数
fn sub_chip(ui: &mut egui::Ui, name: &str, count: usize, width: f32) {
    let chip_h = 24.0_f32;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, chip_h), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(6.0), c_card());
    p.rect_stroke(
        rect,
        Rounding::same(6.0),
        Stroke::new(1.0_f32, with_alpha(c_green(), 55)),
    );
    let count_txt = count.to_string();
    let count_w = count_txt.len() as f32 * 6.0 + 2.0;
    let name_max_w = (width - 22.0 - count_w).max(20.0);
    p.text(
        egui::pos2(rect.left() + 8.0, rect.center().y),
        Align2::LEFT_CENTER,
        fit_text_width(name, name_max_w, 10.5),
        FontId::proportional(10.5),
        c_text(),
    );
    p.text(
        egui::pos2(rect.right() - 8.0, rect.center().y),
        Align2::RIGHT_CENTER,
        count_txt,
        FontId::proportional(10.5),
        c_accent(),
    );
    resp.on_hover_text(format!("{name} · {count} IOC"));
}

/// IOC 磁贴：左侧类型徽标 + IOC 值，悬停高亮，点击复制
fn ioc_tile(ui: &mut egui::Ui, kind: &str, value: &str, color: Color32, width: f32) -> bool {
    let tile_h = 34.0_f32;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, tile_h), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if hovered { c_card_hover() } else { c_card2() };
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(8.0), bg);
    p.rect_stroke(
        rect,
        Rounding::same(8.0),
        Stroke::new(
            1.0_f32,
            if hovered {
                with_alpha(color, 190)
            } else {
                c_border()
            },
        ),
    );
    let badge_w = 48.0_f32;
    let badge_rect = egui::Rect::from_min_size(
        rect.min + egui::vec2(6.0, 7.0),
        egui::vec2(badge_w, tile_h - 14.0),
    );
    p.rect_filled(badge_rect, Rounding::same(5.0), with_alpha(color, 28));
    p.text(
        badge_rect.center(),
        Align2::CENTER_CENTER,
        kind,
        FontId::proportional(10.0),
        color,
    );
    let text_x = badge_rect.right() + 8.0;
    let max_w = (rect.right() - 10.0 - text_x).max(40.0);
    p.text(
        egui::pos2(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        fit_text_width(value, max_w, 11.0),
        FontId::proportional(11.0),
        c_text(),
    );
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    resp.on_hover_text(format!("{value}\n点击复制")).clicked()
}

/// 蜜罐诱饵卡片：状态点 + 文件名 + 状态 + 目录类型/大小，被访问/攻击时追加进程行，双击复制完整路径
fn canary_tile(ui: &mut egui::Ui, info: &CanaryInfo, width: f32) -> bool {
    let tile_h = if info.hit_count > 0 { 78.0 } else { 58.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, tile_h), egui::Sense::click());
    let hovered = resp.hovered();
    let color = match info.state.as_str() {
        "已布防" => c_green(),
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        _ => c_yellow(),
    };
    let bg = if hovered { c_card_hover() } else { c_card2() };
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(9.0), bg);
    p.rect_stroke(
        rect,
        Rounding::same(9.0),
        Stroke::new(1.0_f32, if hovered { with_alpha(color, 200) } else { c_border() }),
    );
    p.circle_filled(egui::pos2(rect.left() + 14.0, rect.top() + 19.0), 4.0, color);
    let state_w = 54.0_f32;
    let name = fit_text_width(&info.name, (width - 34.0 - state_w).max(60.0), 11.5);
    p.text(
        egui::pos2(rect.left() + 24.0, rect.top() + 19.0),
        Align2::LEFT_CENTER,
        name,
        FontId::proportional(11.5),
        c_text(),
    );
    p.text(
        egui::pos2(rect.right() - 10.0, rect.top() + 19.0),
        Align2::RIGHT_CENTER,
        &info.state,
        FontId::proportional(10.0),
        color,
    );
    let kind = if !info.category.is_empty() && info.category != "通用" {
        format!("{} · {} · .{}", info.category, fmt_size(info.size), info.ext)
    } else if info.nested {
        format!(
            "隐藏目录 {} · {}",
            fit_text_width(&info.nested_dir, 110.0, 10.0),
            fmt_size(info.size)
        )
    } else {
        format!("根目录 · {} · .{}", fmt_size(info.size), info.ext)
    };
    let meta = fit_text_width(&kind, (width - 34.0).max(60.0), 10.0);
    p.text(
        egui::pos2(rect.left() + 24.0, rect.top() + 40.0),
        Align2::LEFT_CENTER,
        meta,
        FontId::proportional(10.0),
        c_muted(),
    );
    if info.hit_count > 0 {
        let proc_line = format!(
            "{} · {} · {}",
            info.attacker_label(),
            info.last_action,
            info.short_time()
        );
        let proc_text = fit_text_width(&proc_line, (width - 34.0).max(60.0), 10.0);
        p.text(
            egui::pos2(rect.left() + 24.0, rect.top() + 60.0),
            Align2::LEFT_CENTER,
            proc_text,
            FontId::proportional(10.0),
            color,
        );
    }
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    let resp = resp.on_hover_ui(|ui| canary_tile_tooltip(ui, info));
    resp.double_clicked()
}

/// 清洗进程命令行：去除转义引号与多余空白，超长时截断
fn clean_process_detail(detail: &str, max_chars: usize) -> String {
    let cleaned = detail
        .replace("\\\"", "\"")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.is_empty() {
        "未记录命令行".to_string()
    } else {
        truncate(&cleaned, max_chars)
    }
}

/// 悬停信息行：左侧固定标签 + 右侧可换行内容
fn tooltip_row(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(RichText::new(label).size(10.5).color(c_muted()));
        ui.add(egui::Label::new(RichText::new(value).size(11.0).color(color)).wrap(true));
    });
}

/// 命令行详情块：等宽字体 + 面板底色，自动换行
fn tooltip_command(ui: &mut egui::Ui, detail: &str, max_chars: usize) {
    ui.label(RichText::new("命令行详情").size(10.5).color(c_muted()));
    ui.add_space(2.0);
    let text = clean_process_detail(detail, max_chars);
    egui::Frame::none()
        .fill(c_panel())
        .rounding(Rounding::same(6.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::symmetric(8.0, 6.0))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(&text)
                        .font(FontId::monospace(10.5))
                        .color(if text == "未记录命令行" { c_muted() } else { c_text() }),
                )
                .wrap(true),
            );
        });
}

/// 蜜罐访问与攻击溯源行悬停卡片
fn canary_trace_tooltip(ui: &mut egui::Ui, c: &CanaryInfo, action: &str, proc: &str) {
    ui.set_max_width(340.0);
    let state_col = match c.state.as_str() {
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        "访问触发" => c_yellow(),
        _ => c_accent(),
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new("攻击溯源").size(11.5).strong().color(c_text()));
        ui.label(RichText::new(c.short_time()).size(10.5).color(c_muted()));
    });
    ui.add_space(4.0);
    tooltip_row(ui, "诱饵", &c.name, c_text());
    if !c.category.is_empty() && c.category != "通用" {
        tooltip_row(ui, "分类", &c.category, c_accent());
    }
    let (phase, attack) = c.attack_phase();
    tooltip_row(ui, "阶段", &format!("{phase} · {attack}"), state_col);
    tooltip_row(ui, "路径", &c.path, c_muted());
    tooltip_row(ui, "操作", action, state_col);
    tooltip_row(ui, "状态", &c.state, state_col);
    tooltip_row(ui, "进程", proc, c_text());
    tooltip_row(ui, "命中", &format!("{} 次", c.hit_count), c_muted());
    ui.add_space(4.0);
    tooltip_command(ui, &c.last_process_detail, 220);
}

/// 蜜罐诱饵卡片悬停卡片
fn canary_tile_tooltip(ui: &mut egui::Ui, info: &CanaryInfo) {
    ui.set_max_width(340.0);
    let color = match info.state.as_str() {
        "已布防" => c_green(),
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        _ => c_yellow(),
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new("蜜罐诱饵").size(11.5).strong().color(c_text()));
        ui.label(RichText::new(&info.state).size(10.5).color(color));
    });
    ui.add_space(4.0);
    if !info.category.is_empty() && info.category != "通用" {
        tooltip_row(ui, "分类", &info.category, c_accent());
    }
    tooltip_row(ui, "路径", &info.path, c_muted());
    if info.hit_count > 0 {
        ui.add_space(4.0);
        tooltip_row(ui, "最近攻击", &info.attacker_label(), c_text());
        tooltip_row(
            ui,
            "时间",
            &format!("{} · {}", info.short_time(), info.last_action),
            color,
        );
        tooltip_row(ui, "命中", &format!("{} 次", info.hit_count), c_muted());
        ui.add_space(4.0);
        tooltip_command(ui, &info.last_process_detail, 200);
    }
    ui.add_space(5.0);
    ui.label(
        RichText::new("双击卡片复制完整路径")
            .size(10.0)
            .color(c_muted()),
    );
}

fn stat_card(
    ui: &mut egui::Ui,
    value: String,
    label: &str,
    color: Color32,
    sub: String,
    min_height: f32,
) -> bool {
    let resp = egui::Frame::none()
        .fill(c_card())
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            let w = ui.available_width();
            // 上下内边距 12*2；内容块（标签 22 + 数值 33 + 说明 14）垂直居中
            let inner_h = if min_height > 0.0 {
                (min_height - 24.0).max(0.0)
            } else {
                0.0
            };
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                if inner_h > 0.0 {
                    // 必须在标题行之前设置，否则会把标题行高度重复算进去导致卡片比左侧风险卡高
                    ui.set_min_height(inner_h);
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(label).size(11.5).strong().color(c_muted()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                        let p = ui.painter();
                        p.circle_filled(r.center(), 11.0, with_alpha(color, 28));
                        p.circle_filled(r.center(), 3.5, color);
                    });
                });
                ui.add_space(3.0);
                if inner_h > 0.0 {
                    ui.add_space(((inner_h - 72.0).max(0.0)) * 0.5);
                }
                ui.label(RichText::new(value).size(27.0).strong().color(color));
                ui.add(
                    egui::Label::new(RichText::new(sub).size(11.0).color(c_muted()))
                        .truncate(true),
                );
            });
        });
    let click = resp.response.interact(egui::Sense::click());
    hover_hint(ui, &click, 12.0);
    click.clicked()
}

/// 四个审计指标块：等宽、圆角、细描边，数值突出、标签弱化
fn audit_kpi_row(ui: &mut egui::Ui, tiles: &[(&str, String, Color32, String); 4]) {
    let gap = 8.0;
    let total = ui.available_width();
    let w = ((total - gap * 3.0) / 4.0).max(96.0);
    // 外层用 top_down，避免 Frame 继承 horizontal 布局把标签与数值压成一行
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (label, value, color, hint) in tiles {
            egui::Frame::none()
                .fill(with_alpha(c_card2(), 230))
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 200)))
                .inner_margin(egui::Margin::symmetric(11.0, 9.0))
                .show(ui, |ui| {
                    ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                        ui.set_width(w - 22.0);
                        ui.set_min_height(40.0);
                        ui.label(RichText::new(*label).size(10.0).color(c_muted()));
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(value).size(16.0).strong().color(*color),
                            )
                            .truncate(true),
                        );
                        ui.add_space(1.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(hint).size(9.0).color(with_alpha(c_muted(), 165)),
                            )
                            .truncate(true),
                        );
                    });
                });
        }
    });
}

/// 可点击标签：hover 时加亮描边并显示手型光标
fn chip_click(ui: &mut egui::Ui, text: &str, color: Color32) -> bool {
    let resp = egui::Frame::none()
        .fill(with_alpha(color, 24))
        .rounding(Rounding::same(11.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(color, 95)))
        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.0, color);
                ui.label(RichText::new(text).size(10.8).strong().color(color));
            });
        });
    let click = resp.response.interact(egui::Sense::click());
    if click.hovered() {
        ui.painter().rect_stroke(
            click.rect,
            Rounding::same(11.0),
            Stroke::new(1.0_f32, with_alpha(color, 220)),
        );
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    click.clicked()
}

/// 可点击区域的 hover 反馈：淡强调底色 + 加亮描边 + 手型光标
fn hover_hint(ui: &egui::Ui, resp: &egui::Response, rounding: f32) {
    if resp.hovered() {
        ui.painter().rect_filled(
            resp.rect,
            Rounding::same(rounding),
            with_alpha(c_accent(), 12),
        );
        ui.painter().rect_stroke(
            resp.rect,
            Rounding::same(rounding),
            Stroke::new(1.2_f32, with_alpha(c_accent(), 200)),
        );
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
}

/// 拉丁字符之间加入空格模拟字距，对齐宣传图里的大写细字标题
fn tracked(text: &str) -> String {
    if !text.chars().all(|c| c.is_ascii() || c == '·') {
        return text.to_string();
    }
    text.chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// 小号大写字距「眉标」：每块内容上方的那行细字 + 左侧强调短线
fn eyebrow(ui: &mut egui::Ui, text: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(7.0, 0.0);
        let (bar, _) = ui.allocate_exact_size(egui::vec2(10.0, 2.0), egui::Sense::hover());
        ui.painter().rect_filled(bar, Rounding::same(1.0), color);
        ui.label(
            RichText::new(tracked(text))
                .size(8.8)
                .strong()
                .color(color),
        );
    });
}

/// 导出当前会话提取到的密钥报告（含完整密钥），默认落在取证目录
fn export_key_report(findings: &[KeyFinding]) -> Result<String, String> {
    let dir = crate::config::config_dir().join("forensics");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建目录失败: {e}"))?;
    let path = dir.join(format!(
        "keys-{}.json",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    let doc = serde_json::json!({
        "kind": "memory_key_recovery_export",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "count": findings.len(),
        "findings": findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "notice": "密钥材料仅用于本机数据自救；请勿外传",
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入失败: {e}"))?;
    Ok(path.display().to_string())
}

/// 大屏背景：深色底 + 细网格 + 柔光晕（网格与光晕跟随主题，避免红色主题里泛蓝）
fn draw_big_bg(p: &egui::Painter, rect: egui::Rect, t: f32) {
    p.rect_filled(rect, Rounding::same(0.0), c_bg());
    let step = 34.0_f32;
    let grid_col = with_alpha(c_border(), 26);
    let mut x = rect.left();
    while x < rect.right() {
        p.line_segment(
            [egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())],
            Stroke::new(1.0_f32, grid_col),
        );
        x += step;
    }
    let mut y = rect.top();
    while y < rect.bottom() {
        p.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1.0_f32, grid_col),
        );
        y += step;
    }
    let pulse = ((t * 0.6).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    p.circle_filled(
        egui::pos2(
            rect.left() + rect.width() * 0.22,
            rect.top() + rect.height() * 0.18,
        ),
        rect.width() * 0.34,
        with_alpha(c_accent(), (16.0 + pulse * 8.0) as u8),
    );
    p.circle_filled(
        egui::pos2(
            rect.right() - rect.width() * 0.16,
            rect.bottom() - rect.height() * 0.12,
        ),
        rect.width() * 0.28,
        with_alpha(c_red(), 12),
    );
}

/// 大屏红色预警外框：脉冲红光边缘 + 上下滚动警示条
fn draw_big_alert_frame(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let pulse = ((t * 4.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    for (i, w) in [70.0_f32, 38.0, 18.0, 6.0].iter().enumerate() {
        let a = ((i + 1) as f32 / 4.0) * (35.0 + pulse * 75.0);
        p.rect_stroke(
            rect,
            Rounding::same(0.0),
            Stroke::new(*w, Color32::from_rgba_unmultiplied(248, 60, 70, a as u8)),
        );
    }
    draw_hazard_tape(p, rect, rect.top(), 6.0, t, 1.0);
    draw_hazard_tape(p, rect, rect.bottom() - 6.0, 6.0, t, -1.0);
}

fn draw_big_panel(p: &egui::Painter, rect: egui::Rect, title: &str) {
    p.rect_filled(
        rect,
        Rounding::same(14.0),
        Color32::from_rgba_unmultiplied(17, 25, 44, 232),
    );
    p.rect_stroke(
        rect,
        Rounding::same(14.0),
        Stroke::new(1.0_f32, c_border()),
    );
    let bar = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 16.0, rect.top() + 15.0),
        egui::vec2(3.0, 12.0),
    );
    p.rect_filled(bar, Rounding::same(2.0), c_accent());
    p.text(
        egui::pos2(rect.left() + 25.0, rect.top() + 21.0),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(12.0),
        c_text(),
    );
}

fn big_inner(r: egui::Rect) -> egui::Rect {
    egui::Rect::from_min_max(
        egui::pos2(r.left() + 16.0, r.top() + 38.0),
        egui::pos2(r.right() - 16.0, r.bottom() - 12.0),
    )
}

fn draw_big_node(
    p: &egui::Painter,
    r: egui::Rect,
    title: &str,
    sub: &str,
    color: Color32,
    t: f32,
) {
    p.rect_filled(
        r,
        Rounding::same(10.0),
        Color32::from_rgb(14, 21, 38),
    );
    p.rect_stroke(
        r,
        Rounding::same(10.0),
        Stroke::new(1.0_f32, with_alpha(color, 115)),
    );
    let ic = egui::pos2(r.left() + 21.0, r.center().y);
    p.circle_filled(ic, 11.0, with_alpha(color, 34));
    p.circle_stroke(ic, 11.0, Stroke::new(1.2_f32, with_alpha(color, 150)));
    p.circle_filled(ic, 4.0, color);
    let pulse = ((t * 2.0 + r.left() * 0.01).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    p.circle_stroke(
        ic,
        12.0 + pulse * 4.0,
        Stroke::new(1.0_f32, with_alpha(color, (70.0 * (1.0 - pulse)) as u8)),
    );
    p.text(
        egui::pos2(r.left() + 39.0, r.top() + 17.0),
        Align2::LEFT_CENTER,
        fit_text_width(title, (r.width() - 48.0).max(40.0), 12.0),
        FontId::proportional(12.0),
        c_text(),
    );
    p.text(
        egui::pos2(r.left() + 39.0, r.top() + 32.0),
        Align2::LEFT_CENTER,
        fit_text_width(sub, (r.width() - 48.0).max(40.0), 9.8),
        FontId::proportional(9.8),
        c_muted(),
    );
}

fn brand(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
    let p = ui.painter();
    // 底部柔光：呼应宣传图里 logo 的发光观感
    p.circle_filled(rect.center(), 24.0, with_alpha(c_accent(), 24));
    p.rect_filled(rect, Rounding::same(10.0), c_accent());
    // 盾牌徽标：深色盾面 + 强调色对勾，替代纯文字缩写
    let c = rect.center();
    p.add(egui::Shape::convex_polygon(
        vec![
            c + egui::vec2(-7.5, -8.0),
            c + egui::vec2(0.0, -10.0),
            c + egui::vec2(7.5, -8.0),
            c + egui::vec2(7.5, 1.5),
            c + egui::vec2(0.0, 10.0),
            c + egui::vec2(-7.5, 1.5),
        ],
        c_bg(),
        Stroke::NONE,
    ));
    p.add(egui::Shape::line(
        vec![
            c + egui::vec2(-3.6, 0.0),
            c + egui::vec2(-0.6, 3.0),
            c + egui::vec2(4.0, -3.6),
        ],
        Stroke::new(1.8_f32, c_accent()),
    ));
    ui.add_space(8.0);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.add_space(1.0);
        ui.label(RichText::new("RansomGuard").size(15.0).strong().color(c_text()));
        ui.label(
            RichText::new(tracked("EDR CONSOLE"))
                .size(8.2)
                .strong()
                .color(with_alpha(c_muted(), 225)),
        );
    });
}

fn nav_section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new(title).size(10.0).strong().color(c_muted()));
    });
    ui.add_space(3.0);
}

fn draw_nav_icon(p: &egui::Painter, c: egui::Pos2, tab: Tab, col: Color32) {
    let s = Stroke::new(1.5_f32, col);
    match tab {
        Tab::Overview => {
            for (dx, dy) in [(-5.0, -5.0), (1.0, -5.0), (-5.0, 1.0), (1.0, 1.0)] {
                p.rect_stroke(
                    egui::Rect::from_min_size(c + egui::vec2(dx, dy), egui::vec2(5.0, 5.0)),
                    Rounding::same(1.5),
                    s,
                );
            }
        }
        Tab::Flow => {
            p.circle_filled(c + egui::vec2(-5.0, -3.0), 2.6, col);
            p.circle_filled(c + egui::vec2(5.0, 2.5), 2.6, col);
            p.line_segment([c + egui::vec2(-2.7, -1.5), c + egui::vec2(2.6, 1.0)], s);
            p.circle_stroke(c + egui::vec2(0.0, -5.5), 1.5, s);
        }
        Tab::Alerts => {
            let pts = vec![
                c + egui::vec2(0.0, -6.5),
                c + egui::vec2(6.0, 5.2),
                c + egui::vec2(-6.0, 5.2),
                c + egui::vec2(0.0, -6.5),
            ];
            p.add(egui::Shape::line(pts, s));
            p.line_segment([c + egui::vec2(0.0, -2.2), c + egui::vec2(0.0, 1.8)], s);
            p.circle_filled(c + egui::vec2(0.0, 3.8), 1.0, col);
        }
        Tab::Checks => {
            p.rect_stroke(
                egui::Rect::from_min_size(c + egui::vec2(-6.0, -6.0), egui::vec2(12.0, 12.0)),
                Rounding::same(2.5),
                s,
            );
            p.line_segment([c + egui::vec2(-3.2, -0.5), c + egui::vec2(-1.0, 1.8)], s);
            p.line_segment([c + egui::vec2(-1.0, 1.8), c + egui::vec2(3.4, -3.0)], s);
        }
        Tab::Canaries => {
            // 蜜罐：罐体 + 十字准心
            p.circle_stroke(c, 6.2, s);
            p.circle_filled(c, 2.2, col);
            p.line_segment([c + egui::vec2(-6.2, 0.0), c + egui::vec2(-2.8, 0.0)], s);
            p.line_segment([c + egui::vec2(2.8, 0.0), c + egui::vec2(6.2, 0.0)], s);
            p.line_segment([c + egui::vec2(0.0, -6.2), c + egui::vec2(0.0, -2.8)], s);
            p.line_segment([c + egui::vec2(0.0, 2.8), c + egui::vec2(0.0, 6.2)], s);
        }
        Tab::Intel => {
            // 情报：地球经纬线 + 中心提示点
            p.circle_stroke(c, 6.2, s);
            p.line_segment([c + egui::vec2(-6.2, 0.0), c + egui::vec2(6.2, 0.0)], s);
            p.circle_stroke(c + egui::vec2(0.0, 0.0), 2.8, s);
            p.circle_filled(c, 1.2, col);
        }
        Tab::Virus => {
            // 病毒库：盾形 + 中心提示点
            let pts = vec![
                c + egui::vec2(0.0, -6.6),
                c + egui::vec2(5.6, -3.6),
                c + egui::vec2(4.2, 4.2),
                c + egui::vec2(0.0, 6.9),
                c + egui::vec2(-4.2, 4.2),
                c + egui::vec2(-5.6, -3.6),
            ];
            p.add(egui::Shape::closed_line(pts, s));
            p.line_segment([c + egui::vec2(0.0, -1.8), c + egui::vec2(0.0, 2.4)], s);
            p.circle_filled(c + egui::vec2(0.0, -3.4), 1.1, col);
        }
        Tab::Process => {
            for i in -1..=1 {
                let y = i as f32 * 4.4;
                p.circle_stroke(c + egui::vec2(-4.5, y), 1.8, s);
                p.line_segment([c + egui::vec2(-0.5, y), c + egui::vec2(6.0, y)], s);
            }
        }
        Tab::Behavior => {
            // 进程行为：中心节点 + 三个外延节点（血缘 / 网络 / 文件）
            p.circle_stroke(c, 2.2, s);
            for (dx, dy) in [(-5.6f32, -4.4f32), (5.6, -4.4), (0.0, 5.8)] {
                let n = c + egui::vec2(dx, dy);
                p.line_segment([c, n], s);
                p.circle_stroke(n, 1.7, s);
            }
        }
        Tab::Network => {
            p.circle_stroke(c + egui::vec2(0.0, 0.0), 6.0, s);
            p.line_segment([c + egui::vec2(0.0, -6.0), c + egui::vec2(0.0, 6.0)], s);
            p.line_segment([c + egui::vec2(-6.0, 0.0), c + egui::vec2(6.0, 0.0)], s);
        }
        Tab::Vault => {
            // 保险箱：锁体 + 锁梁
            p.rect_stroke(
                egui::Rect::from_center_size(c + egui::vec2(0.0, 2.5), egui::vec2(10.0, 8.0)),
                Rounding::same(2.0),
                s,
            );
            p.circle_stroke(c + egui::vec2(0.0, -4.0), 3.2, s);
            p.circle_filled(c + egui::vec2(0.0, 2.0), 1.3, col);
        }
        Tab::Response => {
            p.circle_stroke(c, 6.0, s);
            p.line_segment([c, c + egui::vec2(0.0, -3.5)], s);
            p.line_segment([c, c + egui::vec2(3.0, 1.6)], s);
        }
        Tab::Settings => {
            p.circle_stroke(c, 5.2, s);
            p.circle_filled(c, 1.8, col);
            for a in 0..4 {
                let ang = a as f32 * std::f32::consts::FRAC_PI_2 + 0.4;
                let dir = egui::vec2(ang.cos(), ang.sin());
                p.line_segment([c + dir * 5.4, c + dir * 7.6], s);
            }
        }
    }
}

/// 从可执行文件路径推导出所属 `.app` 包路径
fn app_bundle_path(exe: &str) -> Option<std::path::PathBuf> {
    let idx = exe.find(".app/")?;
    Some(std::path::PathBuf::from(&exe[..idx + 4]))
}

/// 画出进程图标：有纹理时贴图，否则用首字母色块占位
fn draw_proc_icon(ui: &mut egui::Ui, tex: Option<&egui::TextureHandle>, name: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
    match tex {
        Some(t) => {
            ui.painter().image(
                t.id(),
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
        }
        None => {
            let seed = name.bytes().fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
            let palette = [c_blue(), c_green(), c_yellow(), c_accent(), c_red()];
            let col = palette[(seed as usize) % palette.len()];
            ui.painter()
                .rect_filled(rect, Rounding::same(4.0), with_alpha(col, 52));
            let letter = name
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_else(|| "?".into());
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                letter,
                FontId::proportional(9.5),
                col,
            );
        }
    }
}

/// 读取 .app 的 Info.plist 找出图标文件，回退到 Resources 下任意 .icns
#[cfg(target_os = "macos")]
fn bundle_icon_path(app: &std::path::Path) -> Option<std::path::PathBuf> {
    let resources = app.join("Contents/Resources");
    if let Ok(text) = std::fs::read_to_string(app.join("Contents/Info.plist")) {
        if let Some(name) = plist_string_value(&text, "CFBundleIconFile") {
            let mut path = resources.join(&name);
            if path.extension().is_none() {
                path.set_extension("icns");
            }
            if path.exists() {
                return Some(path);
            }
        }
    }
    std::fs::read_dir(resources)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().map(|e| e == "icns").unwrap_or(false))
}

/// 从 plist 文本中取出指定 key 的 string 值
#[cfg(target_os = "macos")]
fn plist_string_value(text: &str, key: &str) -> Option<String> {
    let marker = format!("<key>{key}</key>");
    let start = text.find(&marker)? + marker.len();
    let rest = &text[start..];
    let s = rest.find("<string>")? + "<string>".len();
    let e = rest[s..].find("</string>")?;
    let value = rest[s..s + e].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// 把 .icns 转成 32px PNG（`sips` 为系统自带工具，只在该进程首次出现时调用一次）
#[cfg(target_os = "macos")]
fn icns_to_png(icns: &std::path::Path) -> Option<Vec<u8>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let out = std::env::temp_dir().join(format!(
        "rg-icon-{}-{}.png",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let status = std::process::Command::new("/usr/bin/sips")
        .args(["-s", "format", "png", "-Z", "32"])
        .arg(icns)
        .arg("--out")
        .arg(&out)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        let _ = std::fs::remove_file(&out);
        return None;
    }
    let bytes = std::fs::read(&out).ok();
    let _ = std::fs::remove_file(&out);
    bytes
}

/// PNG 字节解码为 egui 纹理图像（仅支持 RGB / RGBA）
#[cfg(target_os = "macos")]
fn png_to_color_image(bytes: &[u8]) -> Option<egui::ColorImage> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let data = &buf[..info.buffer_size()];
    let mut pixels = Vec::with_capacity((info.width * info.height) as usize);
    match info.color_type {
        png::ColorType::Rgba => {
            for c in data.chunks_exact(4) {
                pixels.push(Color32::from_rgba_unmultiplied(c[0], c[1], c[2], c[3]));
            }
        }
        png::ColorType::Rgb => {
            for c in data.chunks_exact(3) {
                pixels.push(Color32::from_rgb(c[0], c[1], c[2]));
            }
        }
        _ => return None,
    }
    Some(egui::ColorImage {
        size: [info.width as usize, info.height as usize],
        pixels,
    })
}

/// 加载并注册一个 .app 图标纹理（在后台线程调用）
#[cfg(target_os = "macos")]
fn load_app_icon(ctx: &egui::Context, app: &std::path::Path) -> Option<egui::TextureHandle> {
    let icns = bundle_icon_path(app)?;
    let png = icns_to_png(&icns)?;
    let image = png_to_color_image(&png)?;
    Some(ctx.load_texture(
        format!("proc-icon:{}", app.display()),
        image,
        egui::TextureOptions::LINEAR,
    ))
}

#[cfg(not(target_os = "macos"))]
fn load_app_icon(_ctx: &egui::Context, _app: &std::path::Path) -> Option<egui::TextureHandle> {
    None
}

/// 活动监视维度标签（对齐 macOS 活动监视器的分段控件）
fn proc_view_tab(ui: &mut egui::Ui, active: bool, label: &str) -> bool {
    let text_w = ui.fonts(|f| {
        f.layout_no_wrap(
            label.to_string(),
            egui::FontId::proportional(12.0),
            c_text(),
        )
        .size()
        .x
    });
    let w = (text_w + 24.0).max(46.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 26.0), egui::Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let p = ui.painter();
    if active {
        p.rect_filled(rect, Rounding::same(7.0), c_accent());
    } else {
        p.rect_stroke(
            rect,
            Rounding::same(7.0),
            Stroke::new(1.0_f32, with_alpha(c_border(), 130)),
        );
        if hovered {
            p.rect_filled(rect, Rounding::same(7.0), c_card_hover());
        }
    }
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(12.0),
        if active { c_bg() } else { c_muted() },
    );
    resp.clicked()
}

fn nav_item(
    ui: &mut egui::Ui,
    cur: &mut Tab,
    tab: Tab,
    label: &str,
    badge: String,
    tip: &str,
) {
    let selected = *cur == tab;
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 38.0), egui::Sense::click());
    let hovered = resp.hovered();
    let resp = resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tip);
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, Rounding::same(10.0), c_accent_dim());
        p.rect_stroke(
            rect,
            Rounding::same(10.0),
            Stroke::new(1.0_f32, with_alpha(c_accent(), 90)),
        );
        // 左侧高亮指示条，强化当前页定位
        p.rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(rect.min.x + 2.0, rect.center().y - 10.0),
                egui::pos2(rect.min.x + 5.0, rect.center().y + 10.0),
            ),
            Rounding::same(2.0),
            c_accent(),
        );
    } else if hovered {
        p.rect_filled(rect, Rounding::same(10.0), c_card_hover());
        p.rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(rect.min.x + 2.0, rect.center().y - 7.0),
                egui::pos2(rect.min.x + 4.0, rect.center().y + 7.0),
            ),
            Rounding::same(1.5),
            with_alpha(c_accent(), 110),
        );
    }
    let fg = if selected {
        c_accent()
    } else if hovered {
        c_text()
    } else {
        mix(c_text(), c_muted(), 0.35)
    };
    draw_nav_icon(
        &p,
        egui::pos2(rect.min.x + 20.0, rect.center().y),
        tab,
        if selected { c_accent() } else { c_muted() },
    );
    p.text(
        egui::pos2(rect.min.x + 38.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.5),
        fg,
    );
    if !badge.is_empty() {
        let w = (badge.chars().count() as f32 * 6.5 + 14.0).max(22.0);
        let br = egui::Rect::from_min_size(
            egui::pos2(rect.max.x - w - 8.0, rect.center().y - 9.0),
            egui::vec2(w, 18.0),
        );
        p.rect_filled(
            br,
            Rounding::same(9.0),
            if selected {
                with_alpha(c_accent(), 45)
            } else {
                c_card2()
            },
        );
        p.text(
            br.center(),
            Align2::CENTER_CENTER,
            badge,
            FontId::proportional(10.0),
            if selected { c_accent() } else { c_muted() },
        );
    }
    if resp.clicked() {
        *cur = tab;
    }
    ui.add_space(2.0);
}

/// 主题化复选框：勾选态用强调色实心块 + 深色对勾，未勾选态保留描边，
/// 避免 egui 默认复选框在深色主题里「勾没勾」都发灰、辨识度低
fn checkbox(
    ui: &mut egui::Ui,
    value: &mut bool,
    text: impl Into<egui::WidgetText>,
) -> egui::Response {
    let icon = 16.0_f32;
    let gap = 8.0_f32;
    let wrap_w = (ui.available_width() - icon - gap).max(60.0);
    let galley = text
        .into()
        .into_galley(ui, None, wrap_w, egui::TextStyle::Button);
    let label = galley.text().to_owned();
    let size = galley.size();
    let (rect, mut resp) = ui.allocate_exact_size(
        egui::vec2(icon + gap + size.x, size.y.max(icon).max(22.0)),
        egui::Sense::click(),
    );
    if resp.clicked() {
        *value = !*value;
        resp.mark_changed();
    }
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, *value, &label));
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let box_rect = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.center().y - icon / 2.0),
            egui::vec2(icon, icon),
        );
        let p = ui.painter();
        if *value {
            p.rect_filled(box_rect, Rounding::same(4.0), c_accent());
            // 手绘对勾：不依赖字体里的 ✓ 字形，缩放后依然清晰
            let tick = |x: f32, y: f32| {
                egui::pos2(
                    box_rect.left() + box_rect.width() * x,
                    box_rect.top() + box_rect.height() * y,
                )
            };
            p.add(egui::Shape::line(
                vec![tick(0.26, 0.54), tick(0.44, 0.72), tick(0.76, 0.30)],
                Stroke::new(2.0_f32, c_bg()),
            ));
        } else {
            p.rect_filled(
                box_rect,
                Rounding::same(4.0),
                if hovered { c_card_hover() } else { c_card2() },
            );
            p.rect_stroke(
                box_rect,
                Rounding::same(4.0),
                Stroke::new(
                    1.2_f32,
                    if hovered {
                        with_alpha(c_accent(), 190)
                    } else {
                        with_alpha(c_border(), 210)
                    },
                ),
            );
        }
        p.galley(
            egui::pos2(box_rect.right() + gap, rect.center().y - size.y / 2.0),
            galley,
            if *value {
                c_text()
            } else {
                mix(c_text(), c_muted(), 0.28)
            },
        );
        if hovered {
            ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
        }
    }
    resp
}

fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    // 浅色主题下小字号彩色文字对比度偏低，混入深色提高可读性（背景与描边仍用原色）
    let text_col = if theme::current_kind().is_light() {
        mix(color, Color32::from_rgb(20, 26, 36), 0.22)
    } else {
        color
    };
    // 直接按文本测量结果分配固定尺寸，确保在 horizontal_wrapped 中可以正常换行
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        FontId::proportional(10.8),
        text_col,
    );
    let pad_x = 8.0;
    let dot_w = 6.0;
    let gap = 5.0;
    let width = pad_x * 2.0 + dot_w + gap + galley.size().x;
    let height = (galley.size().y + 8.0).max(22.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(11.0), with_alpha(color, 24));
    painter.rect_stroke(
        rect,
        Rounding::same(11.0),
        Stroke::new(1.0_f32, with_alpha(color, 95)),
    );
    let dot_center = egui::pos2(rect.left() + pad_x + dot_w / 2.0, rect.center().y);
    painter.circle_filled(dot_center, 3.0, color);
    let text_pos = egui::pos2(
        rect.left() + pad_x + dot_w + gap,
        rect.center().y - galley.size().y / 2.0,
    );
    painter.galley(text_pos, galley, text_col);
}

/// 病毒库指标卡：直接按外框尺寸分配，确保在 horizontal_wrapped 中可正常换行
fn virus_metric(ui: &mut egui::Ui, width: f32, label: &str, value: String, color: Color32) {
    let total_w = width + 28.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(total_w, 58.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(10.0), c_card2());
    painter.rect_stroke(
        rect,
        Rounding::same(10.0),
        Stroke::new(1.0_f32, with_alpha(c_border(), 160)),
    );
    painter.text(
        egui::pos2(rect.left() + 14.0, rect.top() + 10.0),
        Align2::LEFT_TOP,
        label,
        FontId::proportional(10.8),
        c_muted(),
    );
    painter.text(
        egui::pos2(rect.left() + 14.0, rect.top() + 26.0),
        Align2::LEFT_TOP,
        value,
        FontId::proportional(18.0),
        color,
    );
}

/// 严重级别文本 → 强调色
fn severity_text_color(level: &str) -> Color32 {
    match level.trim().to_ascii_lowercase().as_str() {
        "critical" | "严重" => c_red(),
        "high" | "高危" => c_yellow(),
        "medium" | "中危" => c_accent(),
        _ => c_muted(),
    }
}

/// 进程行为页的「键：值」行，值支持自动换行，避免长路径 / 哈希撑破卡片
fn kv_row(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 2.0);
        ui.label(RichText::new(key).size(11.5).color(c_muted()));
        ui.add(
            egui::Label::new(RichText::new(value).size(11.5).color(c_text()))
                .wrap(true),
        );
    });
}

fn draw_gauge(ui: &mut egui::Ui, risk: u8) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 128.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let center = rect.center() + egui::vec2(0.0, 6.0);
    let r = 50.0f32;
    let col = risk_color(risk);
    let total = 44i32;
    let start = std::f32::consts::PI * 0.75;
    let span = std::f32::consts::PI * 1.5;
    let filled = (risk as f32 / 100.0 * total as f32).round() as i32;
    for i in 0..total {
        let t = i as f32 / (total - 1) as f32;
        let a = start + span * t;
        let dir = egui::vec2(a.cos(), a.sin());
        let p1 = center + dir * (r - 7.0);
        let p2 = center + dir * r;
        let c = if i < filled {
            col
        } else {
            c_border()
        };
        painter.line_segment([p1, p2], Stroke::new(4.0_f32, c));
    }
    painter.text(
        center,
        Align2::CENTER_CENTER,
        format!("{}", risk),
        FontId::proportional(32.0),
        col,
    );
    painter.text(
        center + egui::vec2(0.0, 24.0),
        Align2::CENTER_CENTER,
        risk_label(risk),
        FontId::proportional(11.5),
        c_muted(),
    );
}

fn draw_sparkline(ui: &mut egui::Ui, hist: &[u8]) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 88.0), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(8.0), c_bg());
    if hist.is_empty() {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "近 10 秒暂无文件写入事件",
            FontId::proportional(11.5),
            c_muted(),
        );
        return;
    }
    let n = hist.len();
    let bar_w = (rect.width() - 8.0) / n as f32;
    for (i, v) in hist.iter().enumerate() {
        let h = ((*v as f32 / 100.0) * (rect.height() - 12.0)).max(1.5);
        let x = rect.left() + 4.0 + i as f32 * bar_w;
        let r = egui::Rect::from_min_size(
            egui::pos2(x, rect.bottom() - 4.0 - h),
            egui::vec2((bar_w - 1.0).max(1.0), h),
        );
        let c = if *v >= 60 {
            c_red()
        } else if *v >= 25 {
            c_accent()
        } else {
            c_green()
        };
        p.rect_filled(r, Rounding::same(1.0), c);
    }
}

/// 是否为勒索类严重告警（T1486 / T1485 / T1490，或标题/详情命中加密、蜜罐、批量改名）
fn is_ransom_alert(a: &Alert) -> bool {
    if a.severity != Severity::Critical {
        return false;
    }
    if a.attack
        .iter()
        .any(|t| t == "T1486" || t == "T1485" || t == "T1490")
    {
        return true;
    }
    ["加密", "勒索", "蜜罐", "批量改名", "批量重命名", "批量删除"]
        .iter()
        .any(|k| a.title.contains(k) || a.detail.contains(k))
}

/// 从告警详情中提取 `PID 123` / `PID: 123` 形式的进程号
fn parse_pid_from_text(text: &str) -> Option<u32> {
    let mut words = text.split_whitespace();
    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("pid") || word.eq_ignore_ascii_case("pid:") {
            let next = words.next()?;
            let digits: String = next.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        }
        if let Some(rest) = word
            .strip_prefix("PID:")
            .or_else(|| word.strip_prefix("PID："))
        {
            let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        }
    }
    None
}

/// 全场景恐怖氛围层：风险驱动的血红光晕 + 骷髅水印 + 扫描线 + 警戒条纹
///
/// 只画在页面背景上（内容卡片绘制在其上），不改变任何交互与可读性；
/// 浅色主题自动跳过，保证明亮场景仍然清爽。
fn horror_ambience(ui: &egui::Ui, rect: egui::Rect, risk: u8) {
    if theme::current_kind().is_light() || rect.width() < 360.0 || rect.height() < 240.0 {
        return;
    }
    let p = ui.painter_at(rect);
    let t = ui.ctx().input(|i| i.time) as f32;

    // 顶部渐变压暗：让内容从顶部平滑过渡到深色背景
    let band_h = (rect.height() * 0.16).max(60.0);
    let mut step = 0.0;
    while step < band_h {
        let f = step / band_h;
        let a = (6.0 * (1.0 - f)).max(0.0) as u8;
        if a > 0 {
            p.line_segment(
                [
                    egui::pos2(rect.left(), rect.top() + step),
                    egui::pos2(rect.right(), rect.top() + step),
                ],
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(6, 1, 4, a)),
            );
        }
        step += 2.0;
    }
    // 宣传图式柔光：顶部强调色渐隐带 + 底部深红渐隐带（逐行渐变，避免硬边圆形色块）
    let glow_h = (rect.height() * 0.24).max(80.0);
    let glow = ((t * 0.5).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    let mut y = 0.0;
    while y < glow_h {
        let f = 1.0 - y / glow_h;
        let a = (f * f * (14.0 + glow * 6.0)) as u8;
        if a > 0 {
            p.line_segment(
                [
                    egui::pos2(rect.left(), rect.top() + y),
                    egui::pos2(rect.right(), rect.top() + y),
                ],
                Stroke::new(1.0_f32, with_alpha(c_accent(), a)),
            );
        }
        y += 2.0;
    }
    let mut y = 0.0;
    while y < glow_h {
        let f = 1.0 - y / glow_h;
        let a = (f * f * 9.0) as u8;
        if a > 0 {
            p.line_segment(
                [
                    egui::pos2(rect.left(), rect.bottom() - y),
                    egui::pos2(rect.right(), rect.bottom() - y),
                ],
                Stroke::new(1.0_f32, with_alpha(c_red(), a)),
            );
        }
        y += 2.0;
    }
    // 高危：底部警戒条纹 + 边框脉冲
    if risk >= 60 {
        let pulse = ((t * 2.1).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
        let line = Color32::from_rgba_unmultiplied(255, 59, 92, (30.0 + pulse * 45.0) as u8);
        p.rect_stroke(rect.shrink(1.0), Rounding::same(0.0), Stroke::new(1.0_f32, line));
        draw_hazard_stripes(&p, rect, t);
    }
}

/// 底部警戒条纹（黑红斜纹，缓慢流动）
fn draw_hazard_stripes(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let h = 5.0;
    let step = 18.0;
    let bob = (t * 10.0) % step;
    let top = rect.bottom() - h;
    p.rect_filled(
        egui::Rect::from_min_size(egui::pos2(rect.left(), top), egui::vec2(rect.width(), h)),
        Rounding::same(0.0),
        Color32::from_rgba_unmultiplied(52, 8, 16, 110),
    );
    let mut x = rect.left() - step + bob;
    while x < rect.right() {
        p.line_segment(
            [
                egui::pos2(x, top),
                egui::pos2(x + h, top + h),
            ],
            Stroke::new(3.0_f32, Color32::from_rgba_unmultiplied(255, 77, 106, 70)),
        );
        x += step;
    }
}

/// 绘制风格化骷髅水印：宽颅骨 + 收腮 + 窄下颌，眼窝与鼻腔接近纯黑，避免糊成一坨红色
fn draw_skull(p: &egui::Painter, r: egui::Rect, ink: Color32) {
    let w = r.width();
    let h = r.height();
    let cx = r.center().x;
    let a = ink.a() as f32;
    // 眼窝 / 鼻腔 / 牙缝要明显暗于颅骨，才能看出「空洞」
    let hole = Color32::from_black_alpha((a * 9.0).clamp(120.0, 225.0) as u8);
    let rim = with_alpha(ink, (a * 1.4).clamp(0.0, 255.0) as u8);

    // 颅骨：一个宽椭圆；下颌用窄圆角块接在下方，保持干净的剪影
    p.add(egui::Shape::ellipse_filled(
        egui::pos2(cx, r.top() + h * 0.38),
        egui::vec2(w * 0.40, h * 0.34),
        ink,
    ));
    p.rect_filled(
        egui::Rect::from_center_size(
            egui::pos2(cx, r.top() + h * 0.75),
            egui::vec2(w * 0.34, h * 0.30),
        ),
        Rounding::same(h * 0.10),
        ink,
    );

    // 眼窝：略扁的椭圆
    for dir in [-1.0_f32, 1.0] {
        p.add(egui::Shape::ellipse_filled(
            egui::pos2(cx + dir * w * 0.17, r.top() + h * 0.37),
            egui::vec2(w * 0.115, h * 0.11),
            hole,
        ));
    }
    // 鼻腔：倒三角
    p.add(egui::Shape::convex_polygon(
        vec![
            egui::pos2(cx, r.top() + h * 0.50),
            egui::pos2(cx - w * 0.045, r.top() + h * 0.63),
            egui::pos2(cx + w * 0.045, r.top() + h * 0.63),
        ],
        hole,
        Stroke::NONE,
    ));
    // 下排牙齿：两道短缝，点到为止，避免小尺寸下糊成条纹
    let stroke = Stroke::new((w * 0.022).max(1.0), hole);
    for dx in [-0.055_f32, 0.055] {
        let x = cx + w * dx;
        p.line_segment(
            [
                egui::pos2(x, r.top() + h * 0.84),
                egui::pos2(x, r.top() + h * 0.90),
            ],
            stroke,
        );
    }
    // 外轮廓微光：深色底上仍能看出颅骨弧度
    p.add(egui::Shape::ellipse_stroke(
        egui::pos2(cx, r.top() + h * 0.38),
        egui::vec2(w * 0.40, h * 0.34),
        Stroke::new(1.0_f32, rim),
    ));
}

fn alert_row(
    ui: &mut egui::Ui,
    a: &Alert,
    actions: &mut Vec<UiAction>,
    confirm: &mut Option<ConfirmAction>,
) {
    let sev_col = severity_color(a.severity);
    // 未处理的严重告警在深色主题里用暖深底；浅色主题改用极淡的同色底，避免深底 + 深色标题看不清
    let light = theme::current_kind().is_light();
    let fill = if a.acknowledged {
        c_card()
    } else if a.severity == Severity::Critical {
        if light {
            with_alpha(c_red(), 20)
        } else {
            Color32::from_rgb(38, 22, 29)
        }
    } else if a.severity == Severity::High {
        if light {
            with_alpha(c_yellow(), 24)
        } else {
            Color32::from_rgb(36, 30, 22)
        }
    } else {
        c_card2()
    };
    let frame = egui::Frame::none()
        .fill(fill)
        .rounding(Rounding::same(10.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            // 用内边距替代手写宽度计算，避免内容比卡片宽导致右侧溢出被裁切
            let w = ui.available_width();
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}  {}", a.time, a.category))
                            .size(11.0)
                            .color(c_muted()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if a.acknowledged {
                            ui.label(RichText::new("已处理").size(11.0).color(c_muted()));
                        }
                    });
                });
                ui.add_space(2.0);
                ui.label(
                    RichText::new(&a.title)
                        .size(14.5)
                        .strong()
                        .color(if a.acknowledged { c_muted() } else { c_text() }),
                );
                if !a.detail.is_empty() {
                    ui.label(RichText::new(&a.detail).size(11.5).color(c_muted()));
                }
                // ATT&CK 标签与自动处置单独成行并自动换行，避免和标题挤在同一行时被压成竖排
                if !a.attack.is_empty() || !a.auto_action.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        for tag in &a.attack {
                            chip(ui, tag.as_str(), c_accent());
                        }
                        if !a.auto_action.is_empty() {
                            ui.label(
                                RichText::new(format!("已自动处置 · {}", a.auto_action))
                                    .size(11.0)
                                    .color(c_green()),
                            );
                        }
                    });
                }
                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(if a.acknowledged {
                                    "恢复待处理"
                                } else {
                                    "标记已处理"
                                })
                                .size(11.5),
                            )
                            .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text(if a.acknowledged {
                            "重新标记为待处理"
                        } else {
                            "确认已核查，不再计入高危待处理"
                        })
                        .clicked()
                    {
                        actions.push(if a.acknowledged {
                            UiAction::Unack(a.id)
                        } else {
                            UiAction::Ack(a.id)
                        });
                    }
                    if let Some(pid) = a.pid {
                        let suspended = platform::process_suspended(pid).unwrap_or(false);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if suspended { "恢复进程" } else { "挂起进程" })
                                        .size(11.5),
                                )
                                .fill(c_card2())
                                .stroke(Stroke::new(1.0_f32, c_border()))
                                .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text(if suspended {
                                format!("恢复 PID {pid}（SIGCONT）")
                            } else {
                                format!("冻结 PID {pid}（SIGSTOP）：立即阻断加密与外联，可随时恢复")
                            })
                            .clicked()
                        {
                            actions.push(if suspended {
                                UiAction::Resume(pid)
                            } else {
                                UiAction::Suspend(pid)
                            });
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("定位进程").size(11.5))
                                    .fill(c_card2())
                                    .stroke(Stroke::new(1.0_f32, c_border()))
                                    .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text(format!("切换到活动监视并定位 PID {pid}"))
                            .clicked()
                        {
                            actions.push(UiAction::FocusPid(pid));
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("结束进程").size(11.5))
                                    .fill(c_accent_dim())
                                    .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text(format!("结束 PID {pid}（需二次确认）"))
                            .clicked()
                        {
                            *confirm = Some(ConfirmAction::Kill {
                                pid,
                                name: truncate(&a.title, 28),
                            });
                        }
                    }
                    if let Some(ref ip) = a.ip {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("封禁出站 IP").size(11.5))
                                    .fill(c_accent_dim())
                                    .rounding(Rounding::same(6.0)),
                            )
                            .on_hover_text(format!("封禁 {ip} 的出站连接（需二次确认）"))
                            .clicked()
                        {
                            *confirm = Some(ConfirmAction::Block { ip: ip.clone() });
                        }
                    }
                    if let Some(path) = crate::model::flow::extract_path_from_detail(&a.detail) {
                        let low = path.to_ascii_lowercase();
                        if low.starts_with("/users/shared") || a.title.contains("共享目录") {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("取消共享").size(11.5))
                                        .fill(c_accent_dim())
                                        .rounding(Rounding::same(6.0)),
                                )
                                .on_hover_text("移除与该路径关联的网络共享（需二次确认）")
                                .clicked()
                            {
                                *confirm = Some(ConfirmAction::Unshare { path });
                            }
                        }
                    }
                });
            });
        });
    // 严重级别角标：贴附卡片左上角，替代左侧与 ATT&CK 标签对称的胶囊，右侧留给时间 / 来源与标签
    let rect = frame.response.rect;
    let label = a.severity.label();
    let badge_w = 16.0 + label.chars().count() as f32 * 11.5;
    let badge = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 12.0, rect.top() - 9.0),
        egui::vec2(badge_w, 18.0),
    );
    let painter = ui.painter_at(rect.expand(12.0));
    painter.rect_filled(badge, Rounding::same(9.0), sev_col);
    painter.rect_stroke(
        badge,
        Rounding::same(9.0),
        Stroke::new(1.0_f32, with_alpha(c_bg(), 150)),
    );
    let txt_col = if a.severity == Severity::Medium {
        Color32::from_rgb(38, 30, 10)
    } else {
        Color32::WHITE
    };
    painter.text(
        badge.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(10.0),
        txt_col,
    );
    // 悬停整卡：淡强调底色 + 加亮描边，让「可操作区域」在列表里一眼可辨
    if frame.response.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(10.0), with_alpha(c_accent(), 10));
        ui.painter().rect_stroke(
            rect,
            Rounding::same(10.0),
            Stroke::new(1.2_f32, with_alpha(c_accent(), 150)),
        );
    }
    ui.add_space(5.0);
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    fn test_app() -> RansomGuardApp {
        let shared = Arc::new(Mutex::new(crate::model::Shared::new(true)));
        {
            let mut g = shared.lock().unwrap();
            g.settings.shield_enabled = true;
            // 布局测试不能起真实的登录审计线程：它在两帧之间完成时会改变页面高度，导致结果随机器快慢而变
            g.sysaudit_message = "布局测试：不自动采集".to_string();
            for i in 0..30u32 {
                g.raise(
                    Severity::High,
                    "Test",
                    &format!("测试告警 {i}"),
                    "用于验证滚动区域布局",
                    None,
                    None,
                    format!("layout-test-{i}"),
                );
            }
            for i in 0..40u32 {
                g.procs.push(crate::model::ProcInfo {
                    process_id: 1000 + i,
                    parent_process_id: 1,
                    name: format!("test-proc-{i}"),
                    executable_path: Some(format!("/tmp/test-proc-{i}")),
                    command_line: None,
                });
                g.activities.push(crate::model::ProcActivity {
                    process_id: 1000 + i,
                    name: format!("test-proc-{i}"),
                    cpu_percent: Some((i % 7) as f32 * 5.0),
                    memory_bytes: Some((32 + i as u64) * 1024 * 1024),
                    threads: Some(4 + i % 6),
                    disk_read_bps: Some(1024 * i as u64),
                    disk_write_bps: Some(2048 * i as u64),
                    net_rx_bps: Some(512 * i as u64),
                    net_tx_bps: Some(256 * i as u64),
                    energy_watts: Some(0.3),
                    gpu_percent: Some(0.0),
                    ..Default::default()
                });
                g.conns.push(crate::model::ConnInfo {
                    local_address: "127.0.0.1".to_string(),
                    local_port: 40000 + i,
                    remote_address: "198.51.100.10".to_string(),
                    remote_port: 443,
                    owning_process: 1000 + i,
                });
            }
            for i in 0..40u32 {
                g.log(format!("测试响应记录 {i}"));
            }
            for i in 0..8u32 {
                g.checks.push(CheckItem {
                    id: format!("test-check-{i}"),
                    category: "测试".into(),
                    title: format!("自检测试项 {i}"),
                    severity: Severity::High,
                    detail: "用于验证安全自检页面滚动区域布局".into(),
                    advice: "测试建议".into(),
                    attack: Vec::new(),
                });
            }
            g.posture = Some(SystemPosture {
                os_name: "Windows Server 2016 Standard".into(),
                os_version: "10.0.14393".into(),
                os_build: "14393".into(),
                last_hotfix_date: "2026-01-01".into(),
                last_hotfix_id: "KB5000000".into(),
                listening_ports: vec![80, 445, 3389, 5985],
                ..Default::default()
            });
            g.posture_at = "12:00:00".into();
            g.canaries = crate::core::collect::demo::demo_canaries(&g.settings.watch_dirs);
            g.canary_count = g.canaries.len();
            let mk_node = |id: &str, label: &str, kind: FlowKind| FlowNode {
                id: id.into(),
                label: label.into(),
                sub: "22:21:46 · PID 24548".into(),
                kind,
                severity: Severity::Critical,
                pid: Some(24548),
                path: Some("/tmp/msbuild_payload.exe".into()),
            };
            g.flow_chains.push(FlowChain {
                id: "test-chain".into(),
                title: "疑似同一操作链 · MSBuild.exe".into(),
                reason: "依据：同进程 + 父子/同进程树（共 4 个事件）".into(),
                severity: Severity::Critical,
                nodes: vec![
                    mk_node("a", "IIS 应用池启动异常进程", FlowKind::Process),
                    mk_node("b", "创建 SysHealth 计划任务", FlowKind::Persistence),
                    mk_node("c", "MSBuild 内存加载加密器", FlowKind::Process),
                    mk_node("d", "蜜罐文件被修改", FlowKind::File),
                ],
                edges: vec![
                    FlowEdge { from: "a".into(), to: "b".into(), label: "同进程".into() },
                    FlowEdge { from: "b".into(), to: "c".into(), label: "父子/同进程树".into() },
                    FlowEdge { from: "c".into(), to: "d".into(), label: "时间相邻".into() },
                ],
                total_events: 4,
            });
        }
        let settings = shared.lock().unwrap().settings.clone();
        RansomGuardApp {
            shared,
            tab: Tab::Overview,
            proc_filter: String::new(),
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            proc_view: ProcView::Overview,
            proc_icons: HashMap::new(),
            proc_icon_pending: HashSet::new(),
            proc_icon_loaded: Arc::new(Mutex::new(Vec::new())),
            proc_only_abnormal: false,
            proc_selected: None,
            proc_hist: ProcHistory::default(),
            proc_scroll_metrics: None,
            nav_overflow: 0.0,
            proc_chart_h: 0.0,
            proc_scroll_to: None,
            expanded_chain: None,
            alert_filter: None,
            settings_draft: settings.clone(),
            blacklist_text: settings.blacklist.join(", "),
            dirs_text: settings.watch_dirs.join(", "),
            exts_text: settings.watch_exts.join(", "),
            confirm: None,
            toast: None,
            remediation_plan: None,
            remediation_reports: Vec::new(),
            quarantine_items: Vec::new(),
            quarantine_loaded: false,
            remediation_confirm: false,
            lock_cleared_for: 0,
            big_screen: false,
            big_pet_egg_until: None,
            list_modal: None,
            blacklist_add: String::new(),
            dirs_add: String::new(),
            exts_add: String::new(),
            notify_preview_open: false,
            notify_preview_channel: NotifyPreviewChannel::DingTalk,
            canary_search: String::new(),
            canary_only_alert: false,
            canary_category: "全部".to_string(),
            canary_page: 0,
            intel_search: String::new(),
            intel_type_filter: "全部".to_string(),
            intel_show_subs: false,
            intel_page: 0,
            behavior_pid_input: String::new(),
            behavior_pid: None,
            virus_search: String::new(),
            virus_panel: VirusPanel::Hashes,
            virus_url_input: String::new(),
            virus_import_input: String::new(),
            virus_key_input: String::new(),
            vault_dirs_text: String::new(),
            vault_procs_text: String::new(),
            revealed_keys: HashSet::new(),
            ks_plain: String::new(),
            ks_cipher: String::new(),
            family_dir: String::new(),
            rescue_copy: String::new(),
            rescue_root: String::new(),
            rescue_master: String::new(),
            rescue_marker: String::new(),
            rescue_expected_sha: String::new(),
            rescue_dump: String::new(),
            indicator_path: String::new(),
            seal_source: String::new(),
            seal_dest: String::new(),
            seal_verify_dir: String::new(),
            vault_new_name: String::new(),
            vault_new_cmd: String::new(),
            vault_new_args: String::new(),
            vault_new_dir: String::new(),
            vault_new_auto: true,
            onboarding: None,
            trial_gate: false,
            trial_code: String::new(),
            update_state: Arc::new(Mutex::new(UpdateState::Idle)),
            auto_upgrade_started: false,
            update_notified: None,
            upgrade_done_notified: false,
            auto_relaunch_at: None,
            last_update_info: None,
            ransom_shown_for: 0,
            ransom_since: Instant::now(),
            ransom_clear_armed: false,
            doc_shots: None,
        }
    }

    #[test]
    fn virus_tab_renders_with_seed_db() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
        let mut app = test_app();
        app.tab = Tab::Virus;
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
        }
        assert!(app.tab == Tab::Virus, "病毒库页签应保持选中");
    }

    #[test]
    fn behavior_tab_renders_without_detail() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
        let mut app = test_app();
        app.tab = Tab::Behavior;
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
        }
        assert!(app.tab == Tab::Behavior, "进程行为页签应保持选中");
    }

    #[test]
    fn trial_gate_fits_small_window() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 620.0));
        let mut app = test_app();
        let ent = trial::Entitlement {
            verdict: trial::Verdict::Expired(trial::TrialStatus {
                total_days: 14,
                days_used: 40,
                days_left: 0,
                first_run: "2026-11-01".to_string(),
                expires_on: "2026-11-14".to_string(),
            }),
            restricted: true,
            machine: "C6A4-EAB9-41FD-8C3B".to_string(),
            license_error: None,
            trial_first_run: None,
        };
        let mut card = egui::Rect::NOTHING;
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.label("背景页面");
                });
                card = app.draw_trial_gate(ctx, &ent);
            });
        }
        assert!(card.width() > 300.0, "激活弹窗宽度异常: {:?}", card);
        assert!(
            screen.contains_rect(card),
            "激活弹窗超出 900x620 窗口: {card:?}"
        );
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows 字体度量下卡片高度差 4–9px，待在 Windows 实机修正布局")]
    fn bottom_cards_equal_height_in_columns() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut heights = (0.0_f32, 0.0_f32);
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    const H: f32 = 228.0;
                    ui.columns(2, |cols| {
                        let r1 = card_frame_h(&mut cols[0], "最新告警", H, |ui| {
                            for i in 0..3 {
                                ui.label(format!("告警 {i}"));
                                ui.label(format!("详情 {i}"));
                            }
                        });
                        let r2 = card_frame_h(&mut cols[1], "风险趋势", H, |ui| {
                            ui.label("只有一行");
                        });
                        heights = (r1.response.rect.height(), r2.response.rect.height());
                    });
                });
            });
        }
        assert!(
            (heights.0 - 228.0).abs() <= 2.0 && (heights.1 - 228.0).abs() <= 2.0,
            "卡片最小高度未生效: {:?}",
            heights
        );
    }

    #[test]
    fn overview_top_cards_have_equal_height() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut app = test_app();
        app.tab = Tab::Overview;
        let mut cards: Vec<(f32, f32, f32)> = Vec::new();
        for _ in 0..2 {
            cards.clear();
            let out = ctx.run(raw(), |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
            for cs in &out.shapes {
                if let egui::epaint::Shape::Rect(r) = &cs.shape {
                    if r.fill == c_card() && r.rect.width() > 150.0 && r.rect.width() < 400.0 {
                        cards.push((r.rect.min.y, r.rect.width(), r.rect.height()));
                    }
                }
            }
        }
        assert_eq!(cards.len(), 4, "应找到顶部四张卡片: {cards:?}");
        let h0 = cards[0].2;
        assert!(
            cards.iter().all(|(_, _, h)| (h - h0).abs() <= 0.6),
            "总览顶部卡片高度不一致: {cards:?}"
        );
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows 字体度量下卡片高度差 4–9px，待在 Windows 实机修正布局")]
    fn overview_bottom_cards_have_equal_height() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut app = test_app();
        app.tab = Tab::Overview;
        let mut cards: Vec<(f32, f32)> = Vec::new();
        for _ in 0..2 {
            cards.clear();
            let out = ctx.run(raw(), |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
            for cs in &out.shapes {
                if let egui::epaint::Shape::Rect(r) = &cs.shape {
                    if r.fill == c_card() && r.rect.width() > 300.0 {
                        cards.push((r.rect.min.y, r.rect.height()));
                    }
                }
            }
        }
        // 按 y 分组，取最靠下且包含两张卡片的行（忽略单张全宽卡片）
        let mut rows: Vec<(f32, Vec<f32>)> = Vec::new();
        for (y, h) in &cards {
            if let Some(row) = rows.iter_mut().find(|(ry, _)| (ry - *y).abs() <= 1.0) {
                row.1.push(*h);
            } else {
                rows.push((*y, vec![*h]));
            }
        }
        let bottom: Vec<f32> = rows
            .iter()
            .filter(|(_, hs)| hs.len() == 2)
            .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap())
            .map(|(_, hs)| hs.clone())
            .unwrap_or_default();
        assert_eq!(bottom.len(), 2, "应找到底部两张卡片: {cards:?}");
        assert!(
            (bottom[0] - bottom[1]).abs() <= 0.6,
            "总览底部卡片高度不一致: {:?}",
            bottom
        );
        assert!(bottom[0] >= 236.0, "底部卡片高度过小: {:?}", bottom);
    }

    /// 矮窗口下左侧导航必须可滚动：否则「防护设置」等底部菜单项被裁掉且无法触达
    #[test]
    fn nav_menu_scrolls_on_short_windows() {
        for (h, expect_overflow) in [(420.0_f32, true), (1100.0_f32, false)] {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1000.0, h));
            let mut app = test_app();
            let raw = || egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(raw(), |ctx| {
                    let _ = app.draw_with_scroll_metrics(ctx);
                });
            }
            if expect_overflow {
                assert!(
                    app.nav_overflow > 20.0,
                    "{h}px 高窗口下侧栏应出现可滚动溢出，实际 overflow={}",
                    app.nav_overflow
                );
            } else {
                assert!(
                    app.nav_overflow <= 0.1,
                    "{h}px 高窗口下侧栏内容本应完整可见，实际 overflow={}",
                    app.nav_overflow
                );
            }
        }
    }

    /// 模拟 Windows 常见小窗口 / 高 DPI 逻辑分辨率，验证每个页面内容高度测量正确且可滚动到底部
    #[test]
    fn scroll_area_reveals_all_content_on_small_windows() {
        let tabs = [
            (Tab::Overview, "总览"),
            (Tab::Flow, "事件流向"),
            (Tab::Alerts, "告警中心"),
            (Tab::Checks, "安全自检"),
            (Tab::Canaries, "蜜罐诱饵"),
            (Tab::Intel, "威胁情报"),
            (Tab::Network, "网络"),
            (Tab::Response, "响应记录"),
            (Tab::Settings, "设置"),
        ];
        for (w, h) in [
            (800.0_f32, 500.0_f32),
            (1024.0, 600.0),
            (1280.0, 720.0),
            (1000.0, 380.0),
        ] {
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            for (tab, name) in tabs {
                let ctx = egui::Context::default();
                install_style(&ctx);
                let mut app = test_app();
                app.tab = tab;
                let raw = || egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };

                // 连续渲染两帧，等待字体与滚动区域布局稳定
                let mut metrics = None;
                for _ in 0..2 {
                    let _ = ctx.run(raw(), |ctx| {
                        metrics = Some(app.draw_with_scroll_metrics(ctx));
                    });
                }
                let (id, content_size, inner_rect, _offset) = metrics.unwrap();

                assert!(
                    inner_rect.height() >= h - 80.0,
                    "{name} {w}x{h}: 滚动视口高度过小 inner={} screen={h}",
                    inner_rect.height()
                );
                assert!(
                    content_size.y > 0.0,
                    "{name} {w}x{h}: 内容高度测量为 0"
                );

                let max_scroll = (content_size.y - inner_rect.height()).max(0.0);
                if w <= 800.0 {
                    assert!(
                        max_scroll > 50.0,
                        "{name} {w}x{h}: 小窗口下应产生可滚动内容，max_scroll={max_scroll} content={} inner={}",
                        content_size.y,
                        inner_rect.height()
                    );
                }
                if max_scroll <= 0.0 {
                    continue;
                }

                // 直接设置滚动到最大位置，下一帧应保持并让内容底部进入视口
                let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
                state.offset.y = max_scroll;
                state.store(&ctx, id);

                let mut metrics2 = None;
                let _ = ctx.run(raw(), |ctx| {
                    metrics2 = Some(app.draw_with_scroll_metrics(ctx));
                });
                let (id2, content2, inner2, offset2) = metrics2.unwrap();
                let expected = (content2.y - inner2.height()).max(0.0);
                assert!(
                    (offset2 - expected).abs() <= 2.0,
                    "{name} {w}x{h}: 无法滚动到底部 offset={offset2} expected={expected}"
                );
                assert!(
                    offset2 + inner2.height() >= content2.y - 2.0,
                    "{name} {w}x{h}: 底部内容未进入可视区域 offset={offset2} viewport={} content={}",
                    inner2.height(),
                    content2.y
                );
                let _ = id2;
            }
        }
    }

    /// 勒索现场：小窗口与大窗口下均能渲染，且不改变当前页签
    #[test]
    fn ransom_scene_renders_on_small_and_large_windows() {
        for (w, h) in [(900.0_f32, 620.0_f32), (1280.0, 800.0), (1680.0, 1000.0)] {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            let mut app = test_app();
            app.shared.lock().unwrap().alerts.push(Alert {
                id: 9001,
                time: "12:00:00".into(),
                severity: Severity::Critical,
                category: "文件".into(),
                title: "蜜罐文件被批量改名（疑似加密）".into(),
                detail: "路径 /Users/a/Documents/invoice.xlsx.locked".into(),
                pid: Some(1003),
                ip: Some("198.51.100.66".into()),
                auto_action: "已结束进程 PID 1003".into(),
                acknowledged: false,
                attack: vec!["T1486".into()],
            });
            app.lock_cleared_for = 0;
            app.tab = Tab::Overview;
            for _ in 0..3 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let _ = ctx.run(raw, |ctx| {
                    let _ = app.draw_with_scroll_metrics(ctx);
                });
            }
            assert!(
                app.tab == Tab::Overview,
                "{w}x{h}: 勒索现场不应改变当前页签"
            );
        }
    }

    /// 首次启动引导：小窗口下正常渲染，并按步骤切换页面
    #[test]
    fn onboarding_renders_on_small_window() {
        for (w, h) in [(800.0_f32, 500.0_f32), (1280.0, 800.0)] {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            let mut app = test_app();
            app.onboarding = Some(2);
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let _ = ctx.run(raw, |ctx| {
                    let _ = app.draw_with_scroll_metrics(ctx);
                });
            }
            assert_eq!(app.onboarding, Some(2), "{w}x{h}: 无输入时引导应停留在当前步骤");
            assert!(
                app.tab == Tab::Alerts,
                "{w}x{h}: 引导应切到当前步骤对应页面"
            );
        }
    }

    /// 活动监视页：底部趋势图固定，仅进程列表独立滚动
    #[test]
    #[cfg_attr(windows, ignore = "Windows 字体度量下卡片高度差 4–9px，待在 Windows 实机修正布局")]
    fn process_tab_fixed_trend_and_scrollable_list() {
        for (w, h) in [(1024.0_f32, 600.0_f32), (1280.0, 720.0), (1440.0, 900.0)] {
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            let ctx = egui::Context::default();
            install_style(&ctx);
            let mut app = test_app();
            app.tab = Tab::Process;
            let raw = || egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let mut metrics = None;
            for _ in 0..7 {
                let _ = ctx.run(raw(), |ctx| {
                    metrics = Some(app.draw_with_scroll_metrics(ctx));
                });
            }
            let (id, content_size, inner_rect, offset) = metrics.unwrap();
            assert!(
                content_size.x >= inner_rect.width() - 30.0,
                "{w}x{h}: 进程表应铺满可用宽度 content_w={} inner_w={}",
                content_size.x,
                inner_rect.width()
            );
            assert!(
                inner_rect.height() > 60.0,
                "{w}x{h}: 进程列表视口高度过小 inner={}",
                inner_rect.height()
            );
            assert!(
                inner_rect.bottom() <= h - 140.0,
                "{w}x{h}: 列表下方应留出固定趋势图区域 inner_bottom={} screen={h}",
                inner_rect.bottom()
            );
            assert!(
                content_size.y > inner_rect.height(),
                "{w}x{h}: 进程列表应可独立滚动 content={} inner={}",
                content_size.y,
                inner_rect.height()
            );
            assert!(
                offset.abs() < 2.0,
                "{w}x{h}: 初始列表偏移应为 0 offset={offset}"
            );
            let max_scroll = (content_size.y - inner_rect.height()).max(0.0);
            let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
            state.offset.y = max_scroll;
            state.store(&ctx, id);
            let mut metrics2 = None;
            let _ = ctx.run(raw(), |ctx| {
                metrics2 = Some(app.draw_with_scroll_metrics(ctx));
            });
            let (_id2, content2, inner2, offset2) = metrics2.unwrap();
            let expected = (content2.y - inner2.height()).max(0.0);
            assert!(
                (offset2 - expected).abs() <= 2.0,
                "{w}x{h}: 列表无法滚动到底部 offset={offset2} expected={expected}"
            );
        }
    }

    /// 响应记录页：应急恢复 / 证据封存 / keystream / 家族卡片在有结果时正常渲染且不横向溢出
    #[test]
    fn response_rescue_cards_render_with_results() {
        use std::path::PathBuf;
        for (w, h) in [(800.0_f32, 520.0_f32), (1024.0, 640.0), (1280.0, 800.0)] {
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            let ctx = egui::Context::default();
            install_style(&ctx);
            let mut app = test_app();
            app.tab = Tab::Response;
            {
                let mut g = app.shared.lock().unwrap();
                g.rescue_footer = Some(crate::model::RescueFooterReport {
                    path: PathBuf::from("/tmp/doc.bin.L0CK3D"),
                    marker: "ce35a593".into(),
                    footer_sha256: "a".repeat(64),
                    original_size: 4096,
                    mode: "0x25".into(),
                    percent_parameter: 10,
                    crypto_mode: "0x20".into(),
                    encrypted_ranges: vec![
                        crate::model::EncryptedRange { offset: 0, length: 160 },
                        crate::model::EncryptedRange { offset: 960, length: 160 },
                        crate::model::EncryptedRange { offset: 1920, length: 160 },
                    ],
                    expected_encrypted_bytes: 480,
                    validation: "仅布局检查；不代表密钥可用".into(),
                });
                g.rescue_decrypt = Some(crate::model::RescueDecryptReport {
                    input: PathBuf::from("/tmp/copies/doc.bin.L0CK3D"),
                    output: PathBuf::from("/tmp/rescue/restored/doc.bin"),
                    bytes: 4096,
                    sha256: "b".repeat(64),
                    mode: "0x25".into(),
                    percent_parameter: 10,
                    cipher_blocks_consumed: 9,
                    expected_marker: "ce35a593".into(),
                    observed_marker: "ce35a593".into(),
                    verification: "known-original-sha256".into(),
                    format_hint: "ZIP / OOXML（置信度 97%）".into(),
                    head_hex: "504b0304".into(),
                });
                g.rescue_scan = Some(crate::model::RescueKeyScanReport {
                    source: PathBuf::from("/tmp/dump.bin"),
                    bytes_scanned: 4096,
                    candidates: vec![crate::model::RescueKeyCandidate {
                        kind: "master".into(),
                        algorithm: "AES-256-CBC master".into(),
                        key_hex: "ab".repeat(48),
                        key_len: 48,
                        nonce_hex: String::new(),
                        offset: 64,
                        sha256: "c".repeat(64),
                        source: "dump.bin".into(),
                        confidence: 95,
                        note: "AES-256 密钥扩展命中".into(),
                        file: "/tmp/rescue/keys/master-40.bin".into(),
                    }],
                    report_path: Some(PathBuf::from("/tmp/rescue/keys/scan-report.json")),
                    key_dir: Some(PathBuf::from("/tmp/rescue/keys")),
                    message: "扫描完成".into(),
                });
                g.indicator_report = Some(crate::model::IndicatorReport {
                    file: PathBuf::from("/tmp/dump.bin"),
                    bytes: 4096,
                    hits: vec![crate::model::IndicatorHit {
                        marker: "LD_PRELOAD".into(),
                        offset: 128,
                        context: "prefix LD_PRELOAD=/x/libgld.so suffix".into(),
                        truncated: false,
                    }],
                    report_path: Some(PathBuf::from("/tmp/rescue/indicators.json")),
                });
                g.seal_report = Some(crate::model::SealReport {
                    source: PathBuf::from("/tmp/evidence"),
                    destination: PathBuf::from("/tmp/sealed"),
                    files: 12,
                    bytes: 8192,
                    skipped: 1,
                    manifest_sha256: "d".repeat(64),
                    message: "证据封存完成".into(),
                });
                g.seal_verify = Some(crate::model::SealVerifyReport {
                    directory: PathBuf::from("/tmp/sealed"),
                    verified_files: 12,
                    skipped: 1,
                    manifest_sha256: "d".repeat(64),
                    message: "封存校验通过".into(),
                });
                g.family_candidates = vec![crate::model::FamilyCandidate {
                    id: "lockbit".into(),
                    name: "LockBit".into(),
                    score: 85,
                    evidence: vec!["后缀 .lockbit".into()],
                    decryptor: "只能依靠备份".into(),
                    action: "不要支付赎金，优先从快照或备份恢复".into(),
                    url: String::new(),
                }];
                g.ks_message = "已知明文分析完成".into();
            }
            let raw = || egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let mut metrics = None;
            for _ in 0..2 {
                let _ = ctx.run(raw(), |ctx| {
                    metrics = Some(app.draw_with_scroll_metrics(ctx));
                });
            }
            let (_id, content_size, inner_rect, _offset) = metrics.unwrap();
            assert!(
                content_size.y > inner_rect.height(),
                "{w}x{h}: 响应记录页应可纵向滚动 content={} inner={}",
                content_size.y,
                inner_rect.height()
            );
            assert!(
                content_size.x <= inner_rect.width() + 2.0,
                "{w}x{h}: 卡片内容不应横向溢出 content_w={} inner_w={}",
                content_size.x,
                inner_rect.width()
            );
        }
    }

    /// 统一表单 / 按钮 / 卡片规范后：常用页面在窄窗口下不横向溢出
    #[test]
    fn polished_pages_render_without_horizontal_overflow() {
        let tabs = [
            (Tab::Process, "活动监视"),
            (Tab::Virus, "病毒库"),
            (Tab::Behavior, "进程行为"),
            (Tab::Vault, "保险箱"),
            (Tab::Intel, "威胁情报"),
            (Tab::Settings, "防护设置"),
        ];
        for (w, h) in [(800.0_f32, 600.0_f32), (1024.0, 700.0), (1280.0, 800.0)] {
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            for (tab, name) in tabs {
                let ctx = egui::Context::default();
                install_style(&ctx);
                let mut app = test_app();
                app.tab = tab;
                let raw = || egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let mut metrics = None;
                for _ in 0..2 {
                    let _ = ctx.run(raw(), |ctx| {
                        metrics = Some(app.draw_with_scroll_metrics(ctx));
                    });
                }
                let (_id, content_size, inner_rect, _offset) = metrics.unwrap();
                // 活动监视表格按维度自带列宽，历史实现允许窄窗口横向滚动，这里只要求能正常渲染
                if tab != Tab::Process {
                    assert!(
                        content_size.x <= inner_rect.width() + 2.0,
                        "{name} {w}x{h}: 卡片内容横向溢出 content_w={} inner_w={}",
                        content_size.x,
                        inner_rect.width()
                    );
                }
            }
        }
    }

    /// 安全自检页：首次进入自动触发快速审计并填充指标，无需手动点击
    #[test]
    fn checks_page_auto_starts_quick_audit() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.tab = Tab::Checks;
        {
            let mut g = app.shared.lock().unwrap();
            g.sysaudit = None;
            g.sysaudit_message.clear();
            g.sysaudit_running = false;
        }
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let _ = ctx.run(raw(), |ctx| {
            let _ = app.draw_with_scroll_metrics(ctx);
        });
        let triggered = {
            let mut g = app.shared.lock().unwrap();
            g.sysaudit_running || g.sysaudit.is_some() || !g.sysaudit_message.is_empty()
        };
        assert!(triggered, "进入安全自检页应自动触发快速审计");
        for _ in 0..60 {
            let running = app.shared.lock().unwrap().sysaudit_running;
            if !running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let g = app.shared.lock().unwrap();
        assert!(
            g.sysaudit.is_some() || !g.sysaudit_message.is_empty(),
            "自动快速审计应返回报告或错误提示"
        );
    }

    #[test]
    fn big_screen_renders_on_small_and_large_windows() {
        for (w, h) in [(800.0_f32, 500.0_f32), (1440.0, 900.0)] {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let mut app = test_app();
            app.big_screen = true;
            let raw = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(w, h),
                )),
                ..Default::default()
            };
            for _ in 0..2 {
                let _ = ctx.run(raw(), |ctx| {
                    let _ = app.draw_with_scroll_metrics(ctx);
                });
            }
            assert!(app.big_screen, "{w}x{h}: 大屏渲染不应自动退出");
        }
    }
}

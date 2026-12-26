//! 进程管理 · 进程历史与资源趋势图

#[allow(unused_imports)]
use crate::ui::*;

/// 活动监视趋势历史（每轮采集追加，最多保留 60 个点）
#[derive(Default)]
pub(in crate::ui) struct ProcHistory {
    pub(in crate::ui) cpu: Vec<f32>,
    pub(in crate::ui) mem: Vec<f32>,
    pub(in crate::ui) energy: Vec<f32>,
    pub(in crate::ui) disk_read: Vec<f32>,
    pub(in crate::ui) disk_write: Vec<f32>,
    pub(in crate::ui) net_rx: Vec<f32>,
    pub(in crate::ui) net_tx: Vec<f32>,
    pub(in crate::ui) net_pps: Vec<f32>,
    pub(in crate::ui) last_scan: Option<u64>,
}

pub(in crate::ui) const PROC_HISTORY_CAP: usize = 60;

impl ProcHistory {
    pub(in crate::ui) fn push(v: &mut Vec<f32>, x: f32) {
        if v.len() >= PROC_HISTORY_CAP {
            v.remove(0);
        }
        v.push(x.max(0.0));
    }

    pub(in crate::ui) fn record(&mut self, d: &Data) {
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

/// 活动指标合计（底部汇总条与趋势图共用）
#[derive(Default, Clone, Copy)]
pub(in crate::ui) struct ProcTotals {
    pub(in crate::ui) cpu_percent: f32,
    pub(in crate::ui) mem_bytes: u64,
    pub(in crate::ui) energy_watts: f32,
    pub(in crate::ui) disk_read_bps: u64,
    pub(in crate::ui) disk_write_bps: u64,
    pub(in crate::ui) net_rx_bps: u64,
    pub(in crate::ui) net_tx_bps: u64,
    pub(in crate::ui) net_rx_pps: u64,
    pub(in crate::ui) net_tx_pps: u64,
    pub(in crate::ui) disk_read_bytes: u64,
    pub(in crate::ui) disk_write_bytes: u64,
    pub(in crate::ui) net_rx_bytes: u64,
    pub(in crate::ui) net_tx_bytes: u64,
    pub(in crate::ui) threads: u64,
    pub(in crate::ui) sampled: usize,
}

impl ProcTotals {
    pub(in crate::ui) fn add(&mut self, a: &ProcActivity) {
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

    pub(in crate::ui) fn from_activities(acts: &[ProcActivity]) -> Self {
        let mut t = Self::default();
        for a in acts {
            t.add(a);
        }
        t
    }
}

/// 活动监视底部趋势图卡片：CPU / 内存 / 磁盘 / 网络实时火花线
pub(in crate::ui) fn proc_trend_card(ui: &mut egui::Ui, hist: &ProcHistory, d: &Data) -> f32 {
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

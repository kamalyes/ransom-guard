//! 安全工具 · 进程管理 / Processes

#[allow(unused_imports)]
use crate::ui::*;

mod columns;
mod icon;
mod trend;
#[allow(unused_imports)]
pub(in crate::ui) use self::{columns::*, icon::*, trend::*};

/// 活动监视表排序字段
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum ProcSort {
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
pub(in crate::ui) enum ProcView {
    Overview,
    Cpu,
    Memory,
    Energy,
    Disk,
    Network,
}

impl ProcView {
    pub(in crate::ui) fn label(self) -> &'static str {
        match self {
            ProcView::Overview => "总览",
            ProcView::Cpu => "CPU",
            ProcView::Memory => "内存",
            ProcView::Energy => "能耗",
            ProcView::Disk => "磁盘",
            ProcView::Network => "网络",
        }
    }

    pub(in crate::ui) fn default_sort(self) -> ProcSort {
        match self {
            ProcView::Overview | ProcView::Cpu => ProcSort::Cpu,
            ProcView::Memory => ProcSort::Memory,
            ProcView::Energy => ProcSort::Energy,
            ProcView::Disk => ProcSort::Disk,
            ProcView::Network => ProcSort::Net,
        }
    }
}


























/// 进程表格行高：所有单元格同高，文字与图标在同一中线
pub(in crate::ui) const PROC_ROW_H: f32 = 32.0;

impl RansomGuardApp {

    pub(in crate::ui) fn tab_process(&mut self, ui: &mut egui::Ui, d: &Data) {
        // 矮窗口省略顶部 4 张概览卡，把高度留给进程列表（趋势图已固定在窗口下沿）
        // 列表优先：窗口矮或展开了进程详情时省略顶部概览卡，保证列表至少能看到一屏行
        let compact = ui.available_height() < 640.0 || self.proc_selected.is_some();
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
        page_header(ui, "进程管理", |ui| {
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
            if action_button_enabled(ui, "导出报告", false, !d.activities.is_empty(), "把当前进程与资源占用导出为文件")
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
        let stats = if compact { &stats[..0] } else { &stats[..] };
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
                        if action_button_enabled(ui, if suspended { "恢复进程" } else { "挂起进程" }, false, true, if suspended {
                                "发送 SIGCONT 让进程继续运行"
                            } else {
                                "发送 SIGSTOP 冻结进程：立即阻断加密与外联，保留内存现场，可随时恢复"
                            })
                        {
                            if suspended {
                                resume_requested = true;
                            } else {
                                suspend_requested = true;
                            }
                        }
                        if action_button_enabled(ui, "结束进程", false, true, "结束进程需二次确认；自动处置仍仅作用于严重告警")
                        {
                            kill_requested = true;
                        }
                        if action_button_enabled(ui, "收起详情", false, true, "")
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
        // 进程名单元格 = 16px 图标 + 6px 间距 + 可点击标签（左右各约 4px 内边距）
        let name_extra = 16.0 + 6.0 + 8.0 + 4.0;
        let mut name_w = measure("进程", 12.0).max(measure("进程 ▼", 12.0)) + 8.0;
        let mut risk_w = measure("风险判定", 12.0) + 4.0;
        for (p, _) in &rows {
            pid_w = pid_w.max(measure(&format!("▶ {}", p.process_id), 12.0) + 4.0);
            name_w = name_w.max(measure(&truncate(&p.name, 22), 12.0) + name_extra);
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
                                ui.set_max_width(width);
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
                            egui::vec2(col_widths[0], PROC_ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[0]);
                                ui.set_max_width(col_widths[0]);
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
                            egui::vec2(col_widths[1], PROC_ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[1]);
                                ui.set_max_width(col_widths[1]);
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
                                egui::vec2(width, PROC_ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_min_width(width);
                                    ui.set_max_width(width);
                                ui.set_max_width(width);
                                    ui.label(RichText::new(&text).size(size).color(color))
                                        .on_hover_text(col.tip)
                                },
                            );
                            row_hovered |= cell.response.hovered();
                            row_rect = row_rect.union(cell.response.rect);
                        }
                        let risk_cell = ui.allocate_ui_with_layout(
                            egui::vec2(col_widths[risk_idx], PROC_ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(col_widths[risk_idx]);
                                ui.set_max_width(col_widths[risk_idx]);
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
}

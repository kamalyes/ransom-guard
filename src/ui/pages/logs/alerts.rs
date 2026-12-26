//! 安全日志 · 安全事件 / Security events

#[allow(unused_imports)]
use crate::ui::*;

/// 安全事件行：收起时一行（级别竖条 · 标题 + 摘要 · 来源时间 · 级别），点击展开详情与处置操作
pub(in crate::ui) fn alert_row(
    ui: &mut egui::Ui,
    a: &Alert,
    actions: &mut Vec<UiAction>,
    confirm: &mut Option<ConfirmAction>,
    expanded: &mut Option<u64>,
) {
    let sev_col = severity_color(a.severity);
    let open = *expanded == Some(a.id);
    let row = list_row(ui, 62.0, |ui| {
        let (strip, _) = ui.allocate_exact_size(egui::vec2(4.0, 36.0), egui::Sense::hover());
        let strip_col = if a.acknowledged { c_border() } else { sev_col };
        ui.painter().rect_filled(strip, Rounding::same(2.0), strip_col);
        let right_w = 260.0;
        let text_w = (ui.available_width() - right_w).max(160.0);
        ui.allocate_ui_with_layout(
            egui::vec2(text_w, 62.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_min_height(62.0);
                ui.spacing_mut().item_spacing.y = 4.0;
                let title_font = bold(14.0);
                // top_down 布局不会把内容垂直居中：按实际行高算出上边距，让标题与详情整体居中、与左侧色条对齐
                let detail_font = FontId::proportional(12.0);
                let title_h = ui.fonts(|f| f.row_height(&title_font));
                let content_h = if a.detail.is_empty() {
                    title_h
                } else {
                    title_h + 4.0 + ui.fonts(|f| f.row_height(&detail_font))
                };
                ui.add_space(((62.0 - content_h) / 2.0).max(0.0));
                let title = fit(ui.painter(), &a.title, &title_font, text_w - 8.0);
                ui.label(
                    RichText::new(title)
                        .font(title_font)
                        .color(if a.acknowledged { c_muted() } else { c_text() }),
                );
                if !a.detail.is_empty() {
                    let font = FontId::proportional(12.0);
                    let detail = fit(ui.painter(), &a.detail.replace('\n', " "), &font, text_w - 8.0);
                    ui.label(RichText::new(detail).font(font).color(c_muted()));
                }
            },
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            chevron(ui, open);
            if a.acknowledged {
                tag(ui, "已处理", c_muted());
            } else {
                tag(ui, a.severity.label(), sev_col);
            }
            ui.label(RichText::new(format!("{} · {}", a.category, a.time)).size(12.0).color(c_muted()));
        });
    });
    if row.clicked() {
        *expanded = if open { None } else { Some(a.id) };
    }
    if !open {
        return;
    }
    egui::Frame::none()
        .fill(c_card2())
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(18.0, 14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 8.0;
            if !a.detail.is_empty() {
                ui.label(RichText::new(&a.detail).size(13.0).color(c_text()));
            }
            if !a.attack.is_empty() || !a.auto_action.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    for t in &a.attack {
                        tag_pill(ui, t);
                    }
                    if !a.auto_action.is_empty() {
                        chip(ui, &format!("已自动处置 · {}", a.auto_action), c_green());
                    }
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                if a.acknowledged {
                    if action_button(ui, "恢复待处理", false, "重新标记为待处理") {
                        actions.push(UiAction::Unack(a.id));
                    }
                } else if action_button(ui, "标记已处理", true, "确认已核查，不再计入待处理") {
                    actions.push(UiAction::Ack(a.id));
                }
                if a.category == "隐私" && a.severity != Severity::High {
                    if let Some(id) = crate::engine::detect::sensor_use::trust_key_from_detail(&a.detail) {
                        if action_button(ui, "信任此程序", false, "以后它使用摄像头 / 麦克风 / 录屏只记日志，可在隔离区 · 信任区移除") {
                            actions.push(UiAction::TrustApp(id));
                        }
                    }
                }
                if let Some(pid) = a.pid {
                    let suspended = platform::process_suspended(pid).unwrap_or(false);
                    if action_button(
                        ui,
                        if suspended { "恢复进程" } else { "冻结进程" },
                        false,
                        &if suspended { format!("恢复 PID {pid}") } else { format!("冻结 PID {pid}：立即阻断加密与外联，可随时恢复") },
                    ) {
                        actions.push(if suspended { UiAction::Resume(pid) } else { UiAction::Suspend(pid) });
                    }
                    if action_button(ui, "定位进程", false, &format!("在进程管理中定位 PID {pid}")) {
                        actions.push(UiAction::FocusPid(pid));
                    }
                    if action_button(ui, "结束进程", false, &format!("结束 PID {pid}（需二次确认）")) {
                        *confirm = Some(ConfirmAction::Kill { pid, name: truncate(&a.title, 28) });
                    }
                }
                if let Some(ref ip) = a.ip {
                    if action_button(ui, "封禁出站 IP", false, &format!("封禁 {ip} 的出站连接（需二次确认）")) {
                        *confirm = Some(ConfirmAction::Block { ip: ip.clone() });
                    }
                }
                if let Some(path) = crate::domain::flow::extract_path_from_detail(&a.detail) {
                    let low = path.to_ascii_lowercase();
                    if low.starts_with("/users/shared/")
                        && action_button(ui, "取消共享", false, "移除与该路径关联的网络共享（需二次确认）")
                    {
                        *confirm = Some(ConfirmAction::Unshare { path });
                    }
                }
            });
        });
    ui.add_space(4.0);
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_alerts(&mut self, ui: &mut egui::Ui, d: &Data, actions: &mut Vec<UiAction>) {
        let pending = d.alerts.iter().filter(|a| !a.acknowledged).count();
        page_header(ui, "安全事件", |ui| {
            ui.label(
                RichText::new(if d.unacked > 0 {
                    format!("共 {} 条 · {pending} 条待处理（其中高危 / 严重 {} 条）", d.alerts.len(), d.unacked)
                } else {
                    format!("共 {} 条 · {pending} 条待处理", d.alerts.len())
                })
                    .size(12.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);
        // 筛选与导出同一行：左侧分段标签，右侧次操作
        let mut export = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let filters: [(Option<Severity>, &str); 5] = [
                (None, "全部"),
                (Some(Severity::Critical), "严重"),
                (Some(Severity::High), "高危"),
                (Some(Severity::Medium), "中危"),
                (Some(Severity::Info), "提示"),
            ];
            for (f, label) in filters {
                let n = d.alerts.iter().filter(|a| f.map_or(true, |f| a.severity == f)).count();
                let text = if n > 0 { format!("{label} {n}") } else { label.to_string() };
                if seg_tab(ui, self.alert_filter == f, &text) {
                    self.alert_filter = f;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button_enabled(ui, "全部清空", false, !d.alerts.is_empty(), "删除全部安全事件记录（需要留档请先导出）") {
                    self.confirm = Some(ConfirmAction::ClearAlerts { count: d.alerts.len() });
                }
                export = action_button_enabled(ui, "导出报告", false, !d.alerts.is_empty(), "把全部安全事件导出为文件，便于留档或交给技术人员分析");
                if pending > 0 && action_button(ui, "全部标记已处理", false, "确认已核查全部待处理事件") {
                    for a in d.alerts.iter().filter(|a| !a.acknowledged) {
                        actions.push(UiAction::Ack(a.id));
                    }
                }
            });
        });
        if export {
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
        ui.add_space(12.0);
        card(ui, "", |ui| {
            let mut shown = 0;
            for a in &d.alerts {
                if self.alert_filter.is_some_and(|f| a.severity != f) {
                    continue;
                }
                alert_row(ui, a, actions, &mut self.confirm, &mut self.alert_expanded);
                shown += 1;
                if shown >= 200 {
                    break;
                }
            }
            if shown == 0 {
                if d.alerts.is_empty() {
                    empty_rich(ui, Icon::ShieldCheck, "没有安全事件", "实时防护持续运行中，发现威胁会第一时间出现在这里");
                } else {
                    empty_rich(ui, Icon::Search, "没有符合条件的事件", "换个级别筛选看看");
                }
            }
        });
    }
}

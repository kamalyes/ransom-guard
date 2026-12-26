//! 实时大屏 / Big screen

#[allow(unused_imports)]
use crate::ui::*;

pub(in crate::ui) struct BigNode {
    pub(in crate::ui) title: String,
    pub(in crate::ui) sub: String,
    pub(in crate::ui) color: Color32,
    pub(in crate::ui) tab: Tab,
    pub(in crate::ui) rect: egui::Rect,
}

pub(in crate::ui) fn risk_color(r: u8) -> Color32 {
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

pub(in crate::ui) fn risk_label(r: u8) -> &'static str {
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

/// 大屏背景：深色底 + 细网格 + 柔光晕（网格与光晕跟随主题，避免红色主题里泛蓝）
pub(in crate::ui) fn draw_big_bg(p: &egui::Painter, rect: egui::Rect, t: f32) {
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
    let _ = t;
}

/// 大屏告警外框：一圈细红线轻微呼吸
pub(in crate::ui) fn draw_big_alert_frame(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let pulse = ((t * 2.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    p.rect_stroke(rect.shrink(1.0), Rounding::same(0.0), Stroke::new(2.0_f32, with_alpha(c_red(), (90.0 + pulse * 80.0) as u8)));
}

pub(in crate::ui) fn draw_big_panel(p: &egui::Painter, rect: egui::Rect, title: &str) {
    p.rect_filled(
        rect,
        Rounding::same(14.0),
        c_card(),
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

pub(in crate::ui) fn big_inner(r: egui::Rect) -> egui::Rect {
    egui::Rect::from_min_max(
        egui::pos2(r.left() + 16.0, r.top() + 38.0),
        egui::pos2(r.right() - 16.0, r.bottom() - 12.0),
    )
}

pub(in crate::ui) fn draw_big_node(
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
        c_card2(),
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

pub(in crate::ui) fn draw_gauge(ui: &mut egui::Ui, risk: u8) {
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

impl RansomGuardApp {
    /// 实时大屏：全窗口展示事件吞吐、防护管线拓扑、风险热力与实时事件
    pub(in crate::ui) fn draw_big_screen(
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
                    c_bg(),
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
                        with_alpha(c_red(), (46.0 + pulse * 30.0) as u8),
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
                        c_text(),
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
                        // 大屏面板高度固定：行距收紧，四行指标完整放下
                        ui.spacing_mut().item_spacing.y = 4.0;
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

                let rules_count = crate::engine::detect::registry::status().rules_count;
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
                    ui.spacing_mut().item_spacing.y = 4.0;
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
                            // 每行用稳定且唯一的 ID：horizontal 子区域的 response ID 会撞车
                            let r = ui
                                .interact(row.response.rect, ui.id().with(("big_pipe_row", k)), egui::Sense::click())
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
                        with_alpha(c_green(), 150)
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
                    // 行高 = 文字行 + 行距；按实际行高算可放行数，并裁剪到面板内，末行不再被截半
                    ui.set_clip_rect(i5);
                    ui.spacing_mut().item_spacing.y = 8.0;
                    let row_h = ui.text_style_height(&egui::TextStyle::Body).max(18.0) + 8.0;
                    let max_rows = ((i5.height() / row_h).floor() as usize).max(1);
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

                // 告警：只用细红框提示，不在流水线上叠加吉祥物
                if danger {
                    draw_big_alert_frame(&p, rect, t);
                } else if egg_active {
                    // 宠物彩蛋：点击顶栏小守卫后触发短暂暴走动画
                    p.rect_filled(
                        rect,
                        Rounding::same(0.0),
                        with_alpha(c_bg(), 210),
                    );
                    let size = (rect.height() * 0.58).clamp(220.0, 420.0);
                    let pet_rect = egui::Rect::from_center_size(
                        egui::pos2(rect.center().x, rect.center().y - 10.0),
                        egui::vec2(size, size * 1.16),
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
}

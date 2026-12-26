//! 卡片、页标题、分节 / Cards & page headers

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, Rect, RichText, Rounding, Stroke};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

pub(crate) fn card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    let _ = card_frame(ui, title, add);
}

pub(crate) fn card_frame(
    ui: &mut egui::Ui,
    title: &str,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::InnerResponse<()> {
    card_frame_h(ui, title, 0.0, add)
}

pub(crate) fn card_frame_h(
    ui: &mut egui::Ui,
    title: &str,
    min_height: f32,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::InnerResponse<()> {
    surface()
        .inner_margin(egui::Margin::same(CARD_PAD))
        .show(ui, |ui| {
            // ui.columns 会给子 UI 设置 top_down_justified 布局，导致文本被两端对齐拉散
            // 这里显式切回普通左对齐布局，保证卡片内文案自然换行、不被拉伸或截断
            let w = ui.available_width();
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(w);
                ui.set_max_width(w);
                if min_height > 0.0 {
                    // 外框上下内边距；set_min_height 作用于整个内容区（含标题）
                    ui.set_min_height((min_height - CARD_PAD * 2.0).max(0.0));
                }
                if !title.is_empty() {
                    let (row, _) = ui.allocate_exact_size(egui::vec2(w, 20.0), egui::Sense::hover());
                    let bar = Rect::from_center_size(
                        egui::pos2(row.left() + 1.5, row.center().y),
                        egui::vec2(3.0, 14.0),
                    );
                    ui.painter().rect_filled(bar, Rounding::same(2.0), c_accent());
                    ui.painter().text(
                        egui::pos2(row.left() + 12.0, row.center().y),
                        Align2::LEFT_CENTER,
                        title,
                        FontId::new(14.0, egui::FontFamily::Name(BOLD_FAMILY.into())),
                        c_text(),
                    );
                    ui.add_space(8.0);
                }
                add(ui);
            });
        })
}

/// 页面标题行：大标题 + 同一中线上的副信息 / 筛选控件（窄窗口自动换行）
pub(crate) fn page_header(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    let w = ui.available_width();
    ui.allocate_ui_with_layout(egui::vec2(w, 40.0), Layout::left_to_right(Align::Center), |ui| {
        ui.spacing_mut().item_spacing = egui::vec2(10.0, 8.0);
        ui.label(RichText::new(title).font(bold(22.0)).color(c_text()));
        add(ui);
    });
}

/// 响应页子分区：带编号徽章、标题与说明的圆角分组容器
pub(crate) fn sub_section(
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
pub(crate) fn result_panel(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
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

/// 卡片容器：白底（深色主题为抬升一级的灰）、细描边、柔和投影
pub(crate) fn surface() -> egui::Frame {
    let light = theme::current_kind().is_light();
    egui::Frame::none()
        .fill(c_card())
        .rounding(Rounding::same(RADIUS))
        .stroke(Stroke::new(1.0_f32, if light { c_border() } else { with_alpha(c_border(), 150) }))
        .shadow(egui::epaint::Shadow {
            offset: egui::vec2(0.0, 2.0),
            blur: if light { 12.0 } else { 0.0 },
            spread: 0.0,
            color: Color32::from_black_alpha(if light { 10 } else { 0 }),
        })
        .inner_margin(egui::Margin::same(20.0))
}

/// 页面标题 + 一句说明
pub(crate) fn page_title(ui: &mut egui::Ui, title: &str, sub: &str) {
    page_header(ui, title, |_| {});
    if !sub.is_empty() {
        ui.label(RichText::new(sub).size(12.5).color(c_muted()));
    }
    ui.add_space(14.0);
}

/// 带插画的空状态：品牌色浅底圆 + 线性图标 + 标题 + 说明，居中。用于整块列表为空的场景
pub(in crate::ui) fn empty_rich(ui: &mut egui::Ui, ic: Icon, title: &str, desc: &str) {
    ui.add_space(22.0);
    ui.vertical_centered(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(72.0, 72.0), egui::Sense::hover());
        let c = r.center();
        let p = ui.painter();
        p.circle_filled(c, 36.0, with_alpha(c_accent(), if theme::current_kind().is_light() { 18 } else { 30 }));
        p.circle_filled(c, 26.0, c_accent_dim());
        icon(p, ic, c, 26.0, c_accent());
        ui.add_space(10.0);
        ui.label(RichText::new(title).size(14.5).strong().color(c_text()));
        if !desc.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(desc).size(12.5).color(c_muted()));
        }
    });
    ui.add_space(22.0);
}

/// 空状态：列表 / 卡片没有内容时的居中提示
pub(crate) fn empty_state(ui: &mut egui::Ui, text: &str) {
    ui.add_space(18.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(text).size(13.0).color(c_muted()));
    });
    ui.add_space(18.0);
}

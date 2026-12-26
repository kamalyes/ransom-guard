//! 胶囊、标签、严重度颜色 / Pills & tags

use eframe::egui::{self, Color32, FontId, Rounding, Sense, Stroke};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

/// 带圆点的状态胶囊（家族、级别、后缀等）
pub(crate) fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    pill(ui, text, color, true);
}

/// 无圆点的状态胶囊
pub(crate) fn tag(ui: &mut egui::Ui, text: &str, color: Color32) {
    pill(ui, text, color, false);
}

/// 彩色背景上的标签：半透明白底 + 白字
pub(crate) fn tag_on_color(ui: &mut egui::Ui, text: &str) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(11.5), Color32::WHITE);
    let h = 24.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(20.0 + galley.size().x, h), Sense::hover());
    let p = ui.painter();
    p.rect(rect, Rounding::same(h / 2.0), Color32::from_rgba_unmultiplied(0, 0, 0, 30), Stroke::new(1.0_f32, Color32::from_white_alpha(90)));
    p.galley(egui::pos2(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0), galley, Color32::WHITE);
}

/// 状态胶囊：浅色底 + 同色描边，文字按字形实际墨迹垂直居中（不受字体上升部影响）
pub(crate) fn pill(ui: &mut egui::Ui, text: &str, color: Color32, dot: bool) {
    let text_col = if theme::current_kind().is_light() { mix(color, Color32::from_rgb(28, 33, 41), 0.22) } else { color };
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(11.5), text_col);
    let pad_x = 10.0;
    let dot_w = if dot { 11.0 } else { 0.0 };
    let h = 24.0;
    let size = egui::vec2(pad_x * 2.0 + dot_w + galley.size().x, h);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect(rect, Rounding::same(h / 2.0), with_alpha(color, 22), Stroke::new(1.0_f32, with_alpha(color, 80)));
    if dot {
        p.circle_filled(egui::pos2(rect.left() + pad_x + 3.0, rect.center().y), 3.0, color);
    }
    p.galley(
        egui::pos2(rect.left() + pad_x + dot_w, rect.center().y - galley.size().y / 2.0),
        galley,
        text_col,
    );
}

/// 次要标签（中性灰、无圆点），用于家族之外的附加标签
pub(crate) fn tag_pill(ui: &mut egui::Ui, text: &str) {
    pill(ui, text, c_muted(), false);
}

pub(crate) fn severity_color(s: Severity) -> Color32 {
    match s {
        // 高危用红、严重用更深的绯红：与品牌暖橙拉开，橙色只表示「可操作 / 强调」
        Severity::Critical => mix(c_red(), Color32::from_rgb(150, 0, 80), 0.45),
        Severity::High => c_red(),
        Severity::Medium => c_yellow(),
        Severity::Info => c_blue(),
    }
}

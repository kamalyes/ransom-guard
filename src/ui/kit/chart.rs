//! 指标行、条形行、趋势图、统计卡 / Metrics & charts

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, Rect, RichText, Rounding, Sense, Stroke};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

/// 指标行：等宽铺满整行的数字卡（数值在上、名称在下）
/// 指标数值的颜色：默认用正文色，彩色大数字（尤其是 0）会抢视线；只有告警（红）才把数值染色
fn value_color(c: Color32) -> Color32 {
    if c == c_red() {
        c
    } else {
        c_text()
    }
}

pub(crate) fn metric_row(ui: &mut egui::Ui, items: &[(&str, String, Color32)]) {
    if items.is_empty() {
        return;
    }
    let gap = 12.0;
    let full = ui.available_width();
    let cols = if full >= 560.0 { items.len() } else { 2.min(items.len()) };
    let w = (full - gap * (cols as f32 - 1.0)) / cols as f32;
    for chunk in items.chunks(cols) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for (label, value, color) in chunk {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 88.0), Sense::hover());
                let p = ui.painter();
                p.rect(rect, Rounding::same(RADIUS), c_card(), Stroke::new(1.0_f32, c_border()));
                p.text(
                    egui::pos2(rect.left() + 18.0, rect.top() + 16.0),
                    Align2::LEFT_TOP,
                    value,
                    bold(24.0),
                    value_color(*color),
                );
                p.text(
                    egui::pos2(rect.left() + 18.0, rect.bottom() - 16.0),
                    Align2::LEFT_BOTTOM,
                    *label,
                    FontId::proportional(12.5),
                    c_muted(),
                );
            }
        });
        ui.add_space(gap);
    }
}

/// 条形行：名称 | 进度条 | 数值，一行内对齐
pub(crate) fn bar_row(ui: &mut egui::Ui, label: &str, value: String, frac: f32, color: Color32) {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), Sense::hover());
    resp.on_hover_text(label);
    let p = ui.painter();
    let label_w = (w * 0.28).clamp(120.0, 260.0);
    let value_w = 64.0;
    let font = FontId::proportional(13.0);
    p.text(rect.left_center(), Align2::LEFT_CENTER, fit(p, label, &font, label_w - 12.0), font.clone(), c_text());
    p.text(rect.right_center(), Align2::RIGHT_CENTER, value, font, c_muted());
    let track = Rect::from_min_max(
        egui::pos2(rect.left() + label_w, rect.center().y - 3.0),
        egui::pos2(rect.right() - value_w, rect.center().y + 3.0),
    );
    p.rect_filled(track, Rounding::same(3.0), c_card2());
    let fill_w = (track.width() * frac.clamp(0.0, 1.0)).max(3.0);
    p.rect_filled(Rect::from_min_size(track.min, egui::vec2(fill_w, track.height())), Rounding::same(3.0), color);
}

/// 趋势火花线：支持单序列或多序列叠加，自动归一化到当前窗口最大值
pub(crate) fn sparkline(ui: &mut egui::Ui, series: &[(&[f32], Color32)], height: f32) {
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
pub(crate) fn chart_block(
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

pub(crate) fn stat_card(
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
                ui.label(RichText::new(value).size(27.0).strong().color(value_color(color)));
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
pub(crate) fn audit_kpi_row(ui: &mut egui::Ui, tiles: &[(&str, String, Color32, String); 4]) {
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
                                RichText::new(value).size(16.0).strong().color(value_color(*color)),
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

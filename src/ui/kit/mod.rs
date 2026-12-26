//! 公共组件 / UI kit
//!
//! 所有页面只组合这里的组件，不在页面里手搓布局：
//! - 尺寸统一：输入框、按钮、分段标签、搜索框同一高度 `CONTROL_H`，同排放置天然对齐
//! - 页面结构统一：`page_header`（页标题）→ `card`（卡片）→ `form_row` / `list_row`（行）
//! - 颜色只来自主题（theme.rs），组件内部不写死颜色

use eframe::egui::{self, Color32, FontId, Rounding, Sense};

use super::theme::*;
#[allow(unused_imports)]
use super::*;

mod button;
mod form;
mod card;
mod list;
mod badge;
mod chart;
mod format;
pub(crate) use self::{button::*, form::*, card::*, list::*, badge::*, chart::*, format::*};

/// 控件统一高度：输入框 / 按钮 / 分段标签 / 搜索框
pub(crate) const CONTROL_H: f32 = 34.0;

/// 表单行末按钮的统一宽度
pub(crate) const ROW_ACTION_W: f32 = 112.0;

/// 卡片内边距
pub(crate) const CARD_PAD: f32 = 18.0;

/// 标题用的粗体字（加载失败时退回常规字重）
pub(crate) fn bold(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name(BOLD_FAMILY.into()))
}

/// 半透明颜色：在 gamma 空间直接预乘并四舍五入。
/// `from_rgba_unmultiplied` 先转线性再预乘，低透明度时小分量（如橙色的蓝）被舍成 0，浅底色会偏黄
pub(crate) fn with_alpha(c: Color32, a: u8) -> Color32 {
    let m = |x: u8| ((x as u32 * a as u32 + 127) / 255) as u8;
    Color32::from_rgba_premultiplied(m(c.r()), m(c.g()), m(c.b()), a)
}

pub(crate) fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t) as u8 };
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// 圆角矩形渐变填充：从左上 `from` 过渡到右下 `to`（凸多边形扇形三角化，圆角平滑）
pub(crate) fn gradient_rect(p: &egui::Painter, rect: egui::Rect, radius: f32, from: Color32, to: Color32) {
    let r = radius.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let corners = [
        (egui::pos2(rect.right() - r, rect.top() + r), -90.0_f32),
        (egui::pos2(rect.right() - r, rect.bottom() - r), 0.0),
        (egui::pos2(rect.left() + r, rect.bottom() - r), 90.0),
        (egui::pos2(rect.left() + r, rect.top() + r), 180.0),
    ];
    let color_at = |pt: egui::Pos2| {
        // 沿对角线方向插值，左上最浅、右下最深
        let u = ((pt.x - rect.left()) / rect.width()) * 0.65 + ((pt.y - rect.top()) / rect.height()) * 0.35;
        mix(from, to, u)
    };
    let mut mesh = egui::Mesh::default();
    let c = rect.center();
    mesh.colored_vertex(c, color_at(c));
    let steps = 8;
    let mut n = 0u32;
    for (center, start) in corners {
        for i in 0..=steps {
            let a = (start + 90.0 * i as f32 / steps as f32).to_radians();
            let pt = center + egui::vec2(a.cos(), a.sin()) * r;
            mesh.colored_vertex(pt, color_at(pt));
            n += 1;
        }
    }
    for i in 1..n {
        mesh.add_triangle(0, i, i + 1);
    }
    mesh.add_triangle(0, n, 1);
    p.add(egui::Shape::mesh(mesh));
}

pub(crate) fn short_text(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// 按渲染宽度裁剪文本（中文按整字宽、ASCII 按约 0.58 字宽估算），超宽以省略号收尾
pub(crate) fn fit_text_width(s: &str, max_w: f32, font_size: f32) -> String {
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

/// 卡片圆角
pub(crate) const RADIUS: f32 = 14.0;

/// 卡片小标题
pub(crate) fn heading(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).font(bold(15.0)).color(c_text()));
}

/// 次要说明文字
pub(crate) fn hint(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(egui::RichText::new(text.into()).size(12.5).color(c_muted()));
}

/// 按实际像素宽度截断（末尾加省略号）
pub(crate) fn fit(p: &egui::Painter, text: &str, font: &FontId, max_w: f32) -> String {
    let w = |t: &str| p.layout_no_wrap(t.to_string(), font.clone(), Color32::WHITE).size().x;
    if w(text) <= max_w {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut n = chars.len();
    while n > 1 {
        n -= 1;
        let t: String = chars[..n].iter().collect::<String>() + "…";
        if w(&t) <= max_w {
            return t;
        }
    }
    "…".into()
}

/// 细分隔线
pub(crate) fn divider(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(r, Rounding::ZERO, mix(c_border(), c_muted(), 0.12));
}

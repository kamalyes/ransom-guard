//! 按钮、开关、分段标签、复选框 / Buttons & toggles

use eframe::egui::{self, Align2, Color32, FontId, Rounding, Sense, Stroke, Vec2};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

/// 报告链接：不在界面上直接摆出文件路径，点击用系统文件管理器打开报告所在文件夹，悬停显示完整路径
pub(crate) fn report_link(ui: &mut egui::Ui, path: &std::path::Path) {
    let resp = ui
        .add(egui::Label::new(egui::RichText::new("打开报告所在文件夹").size(11.0).color(c_accent())).sense(Sense::click()))
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(path.display().to_string());
    if resp.clicked() {
        let dir = path.parent().unwrap_or(path);
        let _ = crate::platform::open_url(&dir.display().to_string());
    }
}

/// 统一操作按钮：主操作使用强调色填充，次操作使用描边卡片色
pub(crate) fn action_button(ui: &mut egui::Ui, text: &str, primary: bool, hover: &str) -> bool {
    action_button_enabled(ui, text, primary, true, hover)
}

/// 页内操作按钮（可禁用）：统一走 `button`，宽度随文字、高度 `CONTROL_H`
pub(crate) fn action_button_enabled(
    ui: &mut egui::Ui,
    text: &str,
    primary: bool,
    enabled: bool,
    hover: &str,
) -> bool {
    action_button_w(ui, text, primary, enabled, hover, button_width(ui, text))
}

/// 指定宽度的操作按钮：同一列按钮宽度一致，左侧输入框右缘对齐
pub(crate) fn action_button_w(
    ui: &mut egui::Ui,
    text: &str,
    primary: bool,
    enabled: bool,
    hover: &str,
    width: f32,
) -> bool {
    let font = 13.0;
    let size = egui::vec2(width, CONTROL_H);
    let style = if primary { Btn::Solid(c_accent()) } else { Btn::Ghost };
    let resp = ui.add_enabled_ui(enabled, |ui| button(ui, text, style, size, font)).inner;
    let resp = if hover.is_empty() {
        resp
    } else if enabled {
        resp.on_hover_text(hover)
    } else {
        resp.on_disabled_hover_text(hover)
    };
    enabled && resp.clicked()
}

/// 分段标签：选中实心强调色、未选中描边；高度 `CONTROL_H`，可与搜索框、按钮同排
pub(crate) fn proc_view_tab(ui: &mut egui::Ui, active: bool, label: &str) -> bool {
    seg_tab(ui, active, label)
}

/// 主题化复选框：勾选态用强调色实心块 + 深色对勾，未勾选态保留描边，
/// 避免 egui 默认复选框在深色主题里「勾没勾」都发灰、辨识度低
pub(crate) fn checkbox(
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
                if hovered { c_card_hover() } else { c_card() },
            );
            p.rect_stroke(
                box_rect,
                Rounding::same(4.0),
                Stroke::new(
                    1.5_f32,
                    if hovered {
                        c_accent()
                    } else {
                        // 浅色主题下边框色接近底色，混入次要文字色保证未勾选态清晰可见
                        mix(c_border(), c_muted(), 0.55)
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

/// 按钮风格
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Btn {
    /// 实心主按钮（颜色由调用方指定）
    Solid(Color32),
    /// 描边次按钮
    Ghost,
    /// 纯文字按钮
    Text,
    /// 彩色背景上的主按钮：白底，文字取背景主色
    OnColor(Color32),
    /// 彩色背景上的次按钮：半透明白底 + 白色描边与文字
    GhostOnColor,
}

/// 自绘按钮：统一高度 / 圆角 / 悬停与按下反馈
pub(crate) fn button(ui: &mut egui::Ui, label: &str, style: Btn, size: Vec2, font: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered() && enabled);
    let pressed = resp.is_pointer_button_down_on();
    let p = ui.painter();
    let rounding = Rounding::same((size.y / 2.0).min(12.0));
    let (fill, stroke, fg) = match style {
        Btn::Solid(c) => {
            let base = if enabled { c } else { mix(c, c_card2(), 0.55) };
            let f = if pressed { mix(base, Color32::BLACK, 0.12) } else { mix(base, Color32::WHITE, 0.08 * hover) };
            (f, Stroke::NONE, Color32::WHITE)
        }
        Btn::Ghost => (
            mix(c_card(), c_card_hover(), hover),
            Stroke::new(1.0_f32, mix(c_border(), c_muted(), 0.35 * hover)),
            if enabled { c_text() } else { c_muted() },
        ),
        Btn::Text => (
            with_alpha(c_card_hover(), (hover * 255.0) as u8),
            Stroke::NONE,
            if enabled { c_accent() } else { c_muted() },
        ),
        Btn::OnColor(c) => (
            if pressed { mix(Color32::WHITE, c, 0.12) } else { mix(Color32::WHITE, c, 0.06 * hover) },
            Stroke::NONE,
            mix(c, Color32::BLACK, 0.12),
        ),
        Btn::GhostOnColor => (
            Color32::from_rgba_unmultiplied(0, 0, 0, (26.0 + 22.0 * hover) as u8),
            Stroke::new(1.0_f32, Color32::from_white_alpha(170)),
            Color32::WHITE,
        ),
    };
    p.rect(rect, rounding, fill, stroke);
    let font = if matches!(style, Btn::Solid(_) | Btn::OnColor(_)) { bold(font) } else { FontId::proportional(font) };
    p.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// 开关：圆角胶囊 + 滑动圆点（带动画）
pub(crate) fn switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let size = egui::vec2(44.0, 24.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let enabled = ui.is_enabled();
    let track = mix(mix(c_border(), c_muted(), 0.25), c_accent(), t);
    let track = if enabled { track } else { mix(track, c_card2(), 0.55) };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(12.0), track);
    let x = egui::lerp(rect.left() + 12.0..=rect.right() - 12.0, t);
    p.circle_filled(egui::pos2(x, rect.center().y + 0.8), 9.5, Color32::from_black_alpha(28));
    p.circle_filled(egui::pos2(x, rect.center().y), 9.5, Color32::WHITE);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 一行「标题 + 说明 + 开关」；返回开关是否被切换
pub(crate) fn switch_row(ui: &mut egui::Ui, title: &str, desc: &str, on: &mut bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.set_min_height(52.0);
        let w = (ui.available_width() - 64.0).max(120.0);
        ui.allocate_ui_with_layout(egui::vec2(w, 52.0), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(title).size(14.5).color(c_text()));
            ui.add_space(1.0);
            ui.label(egui::RichText::new(desc).size(12.0).color(c_muted()));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            changed = switch(ui, on).changed();
        });
    });
    changed
}

/// 分段标签（单个）：返回是否被点击
pub(crate) fn seg_tab(ui: &mut egui::Ui, active: bool, label: &str) -> bool {
    let font = FontId::proportional(13.0);
    let text_w = ui.fonts(|f| f.layout_no_wrap(label.to_string(), font.clone(), c_text()).size().x);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2((text_w + 28.0).max(56.0), CONTROL_H), Sense::click());
    let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
    let p = ui.painter();
    let rounding = Rounding::same(8.0);
    if active {
        p.rect_filled(rect, rounding, c_accent());
    } else {
        p.rect(rect, rounding, mix(c_card(), c_card_hover(), hover), Stroke::new(1.0_f32, c_border()));
    }
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        if active { bold(13.0) } else { font },
        if active { Color32::WHITE } else { c_text() },
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// 操作按钮宽度：文字宽 + 左右留白，最小 72
pub(crate) fn button_width(ui: &egui::Ui, text: &str) -> f32 {
    let text_w = ui.fonts(|f| f.layout_no_wrap(text.to_string(), bold(13.0), c_text()).size().x);
    (text_w + 32.0).max(72.0)
}

/// 可折叠分区：一行标题 + 说明 + 右侧箭头，点击整行展开 / 收起；状态按 `id` 记在界面内存里
/// 用于把专业工具收进「更多」，默认只展示普通用户需要的内容
pub(crate) fn fold_section(ui: &mut egui::Ui, id: &str, title: &str, desc: &str, body: impl FnOnce(&mut egui::Ui)) {
    let key = egui::Id::new(("fold_section", id));
    let mut open = ui.data_mut(|d| *d.get_persisted_mut_or(key, false));
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 44.0), Sense::click());
    let hovered = resp.hovered();
    ui.painter().rect(
        rect,
        Rounding::same(10.0),
        if hovered { c_card_hover() } else { c_panel() },
        Stroke::new(1.0_f32, c_border()),
    );
    let p = ui.painter();
    p.text(egui::pos2(rect.left() + 16.0, rect.center().y), Align2::LEFT_CENTER, title, bold(13.0), c_text());
    let tw = ui.fonts(|f| f.layout_no_wrap(title.to_string(), bold(13.0), c_text()).size().x);
    p.text(egui::pos2(rect.left() + 28.0 + tw, rect.center().y), Align2::LEFT_CENTER, desc, FontId::proportional(11.5), c_muted());
    let c = egui::pos2(rect.right() - 22.0, rect.center().y);
    let (dx, dy) = (4.5, 2.5);
    let pts = if open {
        vec![egui::pos2(c.x - dx, c.y + dy), egui::pos2(c.x, c.y - dy), egui::pos2(c.x + dx, c.y + dy)]
    } else {
        vec![egui::pos2(c.x - dx, c.y - dy), egui::pos2(c.x, c.y + dy), egui::pos2(c.x + dx, c.y - dy)]
    };
    p.add(egui::Shape::line(pts, Stroke::new(1.6_f32, c_muted())));
    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_persisted(key, open));
    }
    if open {
        ui.add_space(10.0);
        body(ui);
    }
}

/// 展开 / 收起箭头（矢量绘制，不依赖字体字形）
pub(crate) fn chevron(ui: &mut egui::Ui, open: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), Sense::hover());
    let c = rect.center();
    let (dx, dy) = (4.5, 2.5);
    let pts = if open {
        vec![egui::pos2(c.x - dx, c.y + dy), egui::pos2(c.x, c.y - dy), egui::pos2(c.x + dx, c.y + dy)]
    } else {
        vec![egui::pos2(c.x - dx, c.y - dy), egui::pos2(c.x, c.y + dy), egui::pos2(c.x + dx, c.y - dy)]
    };
    ui.painter().add(egui::Shape::line(pts, Stroke::new(1.6_f32, c_muted())));
}

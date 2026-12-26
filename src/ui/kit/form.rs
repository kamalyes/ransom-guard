//! 输入框、表单行、设置行 / Inputs & form rows

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, Rect, RichText, Rounding, Sense, Stroke};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

/// 单行输入框：高度固定 `CONTROL_H`，与同排按钮、分段标签对齐
pub(crate) fn text_input(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    width: f32,
) -> egui::Response {
    // 调用方可能传入 INFINITY 表示「撑满」，统一收敛到可用宽度，避免布局被撑成无限宽
    let width = width.min(ui.available_width()).max(60.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, CONTROL_H), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(8.0), c_card2());
    let font = FontId::proportional(13.0);
    let row_h = ui.fonts(|f| f.row_height(&font));
    let pad_y = ((CONTROL_H - row_h) / 2.0).max(0.0);
    let edit = egui::TextEdit::singleline(value)
        .frame(false)
        .desired_width(width - 24.0)
        .font(font)
        .margin(egui::Margin::symmetric(12.0, pad_y))
        .hint_text(RichText::new(hint).size(13.0).color(c_muted()));
    let resp = ui.put(rect, edit);
    let focused = resp.has_focus();
    let hovered = resp.hovered();
    let stroke = if focused {
        Stroke::new(1.0_f32, c_accent())
    } else {
        Stroke::new(1.0_f32, mix(c_border(), c_muted(), if hovered { 0.35 } else { 0.0 }))
    };
    ui.painter().rect_stroke(rect, Rounding::same(8.0), stroke);
    resp
}

/// 密码输入框：与 [`text_input`] 同尺寸，输入内容以圆点显示
pub(crate) fn password_input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    let width = width.min(ui.available_width()).max(60.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, CONTROL_H), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(8.0), c_card2());
    let font = FontId::proportional(13.0);
    let row_h = ui.fonts(|f| f.row_height(&font));
    let pad_y = ((CONTROL_H - row_h) / 2.0).max(0.0);
    let edit = egui::TextEdit::singleline(value)
        .password(true)
        .frame(false)
        .desired_width(width - 24.0)
        .font(font)
        .margin(egui::Margin::symmetric(12.0, pad_y))
        .hint_text(RichText::new(hint).size(13.0).color(c_muted()));
    let resp = ui.put(rect, edit);
    let stroke = if resp.has_focus() {
        Stroke::new(1.0_f32, c_accent())
    } else {
        Stroke::new(1.0_f32, mix(c_border(), c_muted(), if resp.hovered() { 0.35 } else { 0.0 }))
    };
    ui.painter().rect_stroke(rect, Rounding::same(8.0), stroke);
    resp
}

/// 页内表单行标签列宽度（保证多行输入框左边缘对齐）
pub(crate) const FORM_LABEL_W: f32 = 96.0;

/// 页内固定宽度标签列：多行表单左边缘统一对齐
pub(crate) fn form_label(ui: &mut egui::Ui, label: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(FORM_LABEL_W, CONTROL_H),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(FORM_LABEL_W);
            ui.label(RichText::new(label).size(11.5).color(c_muted()));
        },
    );
}

/// 页内表单字段：固定标签列 + 撑满剩余宽度的输入框
/// 表单行高度：与 text_input 实际高度一致，整行内容按它垂直居中
pub(crate) const FORM_ROW_H: f32 = CONTROL_H;

/// 表单行容器：固定行高 + 垂直居中，标签、输入框、按钮在同一条中线上
pub(crate) fn form_row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    let w = ui.available_width();
    ui.allocate_ui_with_layout(egui::vec2(w, FORM_ROW_H), Layout::left_to_right(Align::Center), add)
}

pub(crate) fn form_field_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    hint: &str,
) -> egui::Response {
    form_row(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        form_label(ui, label);
        let w = (ui.available_width() - 2.0).max(160.0);
        text_input(ui, value, hint, w)
    })
    .inner
}

/// 页内表单字段 + 右侧操作按钮：按钮点击返回 true
pub(crate) fn form_action_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    hint: &str,
    action: &str,
    primary: bool,
    hover: &str,
) -> bool {
    let mut clicked = false;
    form_row(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        form_label(ui, label);
        let btn_w = button_width(ui, action).max(ROW_ACTION_W);
        let w = (ui.available_width() - btn_w - 10.0).max(160.0);
        text_input(ui, value, hint, w);
        clicked = action_button_w(ui, action, primary, true, hover, btn_w);
    });
    clicked
}

/// 输入框下方的说明文案，留出呼吸间距
pub(crate) fn field_hint(ui: &mut egui::Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).size(11.5).color(c_muted()));
}

/// 可点击区域的 hover 反馈：淡强调底色 + 加亮描边 + 手型光标
pub(crate) fn hover_hint(ui: &egui::Ui, resp: &egui::Response, rounding: f32) {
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

/// 进程行为页的「键：值」行，值支持自动换行，避免长路径 / 哈希撑破卡片
pub(crate) fn kv_row(ui: &mut egui::Ui, key: &str, value: &str) {
    // 值过长（路径、命令行）时按可用宽度截断并悬停看全文，绝不撑破所在卡片
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 2.0);
        ui.label(RichText::new(key).size(11.5).color(c_muted()));
        ui.add(egui::Label::new(RichText::new(value).size(11.5).color(c_text())).truncate(true))
            .on_hover_text(value);
    });
}

/// 搜索框：与分段标签同高，带放大镜提示
pub(crate) fn search_box(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    text_input(ui, value, hint, width)
}

/// 设置开关行：文案「标题（说明）」自动拆成标题 + 灰色说明，右侧开关；返回开关响应
pub(crate) fn setting_switch(ui: &mut egui::Ui, on: &mut bool, text: &str) -> egui::Response {
    let rect = setting_label(ui, text, 44.0);
    let sw = Rect::from_center_size(egui::pos2(rect.right() - 22.0, rect.center().y), egui::vec2(44.0, 24.0));
    ui.put(sw, |ui: &mut egui::Ui| switch(ui, on))
}

/// 设置行左侧文字：固定行高，标题 + 可选说明按行垂直居中，右侧预留 `right_w` 放控件；返回整行矩形
fn setting_label(ui: &mut egui::Ui, text: &str, right_w: f32) -> Rect {
    let (title, desc) = match text.split_once('（') {
        Some((t, d)) => (t.trim(), d.trim_end_matches('）').trim()),
        None => (text, ""),
    };
    let w = ui.available_width();
    let h = if desc.is_empty() { 44.0 } else { 58.0 };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), Sense::hover());
    let enabled = ui.is_enabled();
    let p = ui.painter();
    let max_w = (w - right_w - 16.0).max(80.0);
    let title_font = FontId::proportional(14.0);
    let desc_font = FontId::proportional(12.0);
    if desc.is_empty() {
        p.text(rect.left_center(), Align2::LEFT_CENTER, fit(p, title, &title_font, max_w), title_font, if enabled { c_text() } else { c_muted() });
    } else {
        p.text(egui::pos2(rect.left(), rect.center().y - 2.0), Align2::LEFT_BOTTOM, fit(p, title, &title_font, max_w), title_font, if enabled { c_text() } else { c_muted() });
        p.text(egui::pos2(rect.left(), rect.center().y + 3.0), Align2::LEFT_TOP, fit(p, desc, &desc_font, max_w), desc_font, c_muted());
    }
    rect
}

/// 数值设置行：左侧名称（括号内为灰色说明），右侧固定宽度数值框，同一中线
pub(crate) fn number_row(ui: &mut egui::Ui, label: &str, value: egui::DragValue<'_>) -> egui::Response {
    let rect = setting_label(ui, label, 120.0);
    let field = Rect::from_center_size(egui::pos2(rect.right() - 60.0, rect.center().y), egui::vec2(120.0, CONTROL_H));
    ui.put(field, value)
}

/// 双击可复制的文本标签：悬停手型 + 提示，双击写入剪贴板并返回 true
pub(crate) fn copyable_label(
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

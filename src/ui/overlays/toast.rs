//! 提示条 / Toasts

#[allow(unused_imports)]
use crate::ui::*;

pub(in crate::ui) struct Toast {
    pub(in crate::ui) text: String,
    pub(in crate::ui) error: bool,
    pub(in crate::ui) created: Instant,
    /// 关联导出文件：存在时常驻右下角，提供「前往查看」与关闭按钮
    pub(in crate::ui) path: Option<String>,
}

/// 通知右上角的关闭按钮（手绘叉号，避免字体缺字显示成方框）
pub(in crate::ui) fn toast_close_btn(ui: &mut egui::Ui) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, Rounding::same(5.0), c_card_hover());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let color = if hovered { c_text() } else { c_muted() };
    let cross = rect.shrink(6.5);
    let stroke = Stroke::new(1.4_f32, color);
    let p = ui.painter();
    p.line_segment([cross.left_top(), cross.right_bottom()], stroke);
    p.line_segment([cross.right_top(), cross.left_bottom()], stroke);
    resp.on_hover_text("关闭通知").clicked()
}

/// 通知里的主操作按钮（如「前往查看」）
pub(in crate::ui) fn toast_action_btn(ui: &mut egui::Ui, label: &str) -> bool {
    ui.add(
        egui::Button::new(
            RichText::new(label)
                .size(11.5)
                .strong()
                .color(c_accent()),
        )
        .fill(with_alpha(c_accent(), 26))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 130)))
        .rounding(Rounding::same(6.0))
        .min_size(egui::vec2(0.0, 24.0)),
    )
    .on_hover_text("在文件管理器中显示该报告")
    .clicked()
}

impl RansomGuardApp {
    pub(in crate::ui) fn show_toast(&mut self, text: impl Into<String>, error: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            error,
            created: Instant::now(),
            path: None,
        });
    }

    /// 导出类通知：常驻右下角直到手动关闭，并提供「前往查看」定位文件
    pub(in crate::ui) fn show_toast_file(&mut self, text: impl Into<String>, path: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            error: false,
            created: Instant::now(),
            path: Some(path.into()),
        });
    }
}

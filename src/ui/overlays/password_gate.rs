//! 安全密码验证 / Password gate

#[allow(unused_imports)]
use crate::ui::*;

/// 验证通过后免输入的时长
const UNLOCK_FOR: std::time::Duration = std::time::Duration::from_secs(10 * 60);

impl RansomGuardApp {
    /// 当前是否需要输入密码才能执行受保护操作
    pub(in crate::ui) fn is_locked(&self) -> bool {
        let set = !self.shared.lock().unwrap().settings.admin_password.is_empty();
        set && self.unlocked_until.is_none_or(|t| std::time::Instant::now() >= t)
    }

    /// 受保护操作的统一入口：未设密码或已解锁时立即执行，否则弹出密码框，验证通过后再执行
    pub(in crate::ui) fn guard(&mut self, f: impl FnOnce(&mut RansomGuardApp) + 'static) {
        if self.is_locked() {
            self.password_input.clear();
            self.password_error.clear();
            self.locked_action = Some(Box::new(f));
        } else {
            f(self);
        }
    }

    /// 密码弹窗（全屏遮罩）；Esc 或「取消」放弃本次操作
    pub(in crate::ui) fn draw_password_gate(&mut self, ctx: &egui::Context) {
        if self.locked_action.is_none() {
            return;
        }
        let mut submit = false;
        let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("password_gate"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(rect, Rounding::same(0.0), Color32::from_black_alpha(140));
                let card_w = 420.0_f32.min(rect.width() - 32.0);
                let card_rect = egui::Rect::from_center_size(rect.center(), egui::vec2(card_w, 236.0));
                ui.allocate_ui_at_rect(card_rect, |ui| {
                    egui::Frame::window(&ctx.style())
                        .fill(c_card())
                        .stroke(Stroke::new(1.0_f32, c_border()))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(egui::Margin::same(22.0))
                        .show(ui, |ui| {
                            ui.set_width(card_w - 44.0);
                            ui.horizontal(|ui| {
                                let (ir, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::hover());
                                icon(ui.painter(), Icon::Lock, ir.center(), 18.0, c_accent());
                                ui.label(RichText::new("需要安全密码").size(17.0).strong().color(c_text()));
                            });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("这项操作会改变防护状态，请先输入安全密码\n验证后 10 分钟内不再询问")
                                    .size(12.0)
                                    .color(c_muted()),
                            );
                            ui.add_space(14.0);
                            let resp = password_input(ui, &mut self.password_input, "安全密码", f32::INFINITY);
                            resp.request_focus();
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                submit = true;
                            }
                            ui.add_space(6.0);
                            let err = if self.password_error.is_empty() { " " } else { &self.password_error };
                            ui.label(RichText::new(err).size(11.5).color(c_red()));
                            ui.add_space(8.0);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                if action_button_enabled(ui, "确定", true, !self.password_input.is_empty(), "") {
                                    submit = true;
                                }
                                if action_button(ui, "取消", false, "") {
                                    cancel = true;
                                }
                            });
                        });
                });
            });
        if submit && !self.password_input.is_empty() {
            let stored = self.shared.lock().unwrap().settings.admin_password.clone();
            if crate::services::password::verify(&stored, &self.password_input) {
                self.unlocked_until = Some(std::time::Instant::now() + UNLOCK_FOR);
                self.password_input.clear();
                self.password_error.clear();
                if let Some(f) = self.locked_action.take() {
                    f(self);
                }
            } else {
                self.password_input.clear();
                self.password_error = "密码不正确".into();
                self.shared.lock().unwrap().log("安全密码验证失败".to_string());
            }
        } else if cancel {
            self.locked_action = None;
            self.password_input.clear();
            self.password_error.clear();
        }
    }
}

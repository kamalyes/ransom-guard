//! 试用到期遮罩 / Trial gate

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 体验期结束后的激活弹窗：展示机器码、粘贴授权码激活，或稍后处理进入只读模式
    pub(in crate::ui) fn draw_trial_gate(&mut self, ctx: &egui::Context, ent: &trial::Entitlement) -> egui::Rect {
        let mut activate = false;
        let mut dismiss = false;
        let mut copy = false;
        let mut card_rect = egui::Rect::NOTHING;
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("trial_gate"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::same(0.0),
                    Color32::from_black_alpha(150),
                );
                let card_w = 520.0_f32.min(rect.width() - 32.0);
                let card_h = 400.0_f32.min(rect.height() - 32.0);
                card_rect =
                    egui::Rect::from_center_size(rect.center(), egui::vec2(card_w, card_h));
                ui.allocate_ui_at_rect(card_rect, |ui| {
                    egui::Frame::window(&ctx.style())
                        .fill(c_card())
                        .stroke(Stroke::new(1.0_f32, c_red()))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.set_width(card_w - 36.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(ent.headline())
                                        .size(18.0)
                                        .strong()
                                        .color(c_red()),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new("Ransom Guard · 授权激活")
                                            .size(11.0)
                                            .color(c_muted()),
                                    );
                                });
                            });
                            ui.add_space(6.0);
                            ui.label(RichText::new(ent.detail()).size(11.5).color(c_text()));
                            if let Some(err) = &ent.license_error {
                                ui.label(
                                    RichText::new(format!("授权码校验失败：{err}"))
                                        .size(11.0)
                                        .color(c_yellow()),
                                );
                            }
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("本机机器码").size(11.0).color(c_muted()));
                                ui.label(
                                    RichText::new(&ent.machine)
                                        .monospace()
                                        .size(12.5)
                                        .color(c_text()),
                                );
                                if ui.button("复制").clicked() {
                                    copy = true;
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("粘贴授权码 RG1.xxx.xxx（离线签名，绑定机器码与有效期）")
                                    .size(11.0)
                                    .color(c_muted()),
                            );
                            ui.add_space(2.0);
                            ui.add(
                                egui::TextEdit::multiline(&mut self.trial_code)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(3)
                                    .margin(egui::Margin::symmetric(12.0, 10.0))
                                    .font(FontId::monospace(12.0))
                                    .hint_text(
                                        RichText::new("RG1.xxx.xxx")
                                            .size(12.0)
                                            .color(c_muted()),
                                    ),
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if action_button_enabled(ui, "激活", true, true, "")
                                {
                                    activate = true;
                                }
                                if action_button_enabled(ui, "稍后处理（继续只读模式）", false, true, "")
                                {
                                    dismiss = true;
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "只读模式：检测 / 告警 / 取证照常，自动挂起、自动结束与自动封禁暂停",
                                )
                                .size(10.5)
                                .color(c_muted()),
                            );
                            ui.label(
                                RichText::new(
                                    "购买与商用授权：https://github.com/kamalyes/ransom-guard/issues",
                                )
                                .size(10.5)
                                .color(c_muted()),
                            );
                        });
                });
            });
        if copy {
            ctx.output_mut(|o| o.copied_text = ent.machine.clone());
            self.show_toast(format!("已复制机器码：{}", ent.machine), false);
        }
        if dismiss {
            self.trial_gate = false;
        }
        if activate {
            let code = self.trial_code.trim().to_string();
            if code.is_empty() {
                self.show_toast("请先粘贴授权码", true);
            } else {
                match license::verify_code(&code) {
                    Ok(info) => {
                        let saved = {
                            let mut g = self.shared.lock().unwrap();
                            g.settings.license_code = code.clone();
                            g.settings.clone()
                        };
                        match save_settings(&saved) {
                            Ok(()) => {
                                self.settings_draft.license_code = code;
                                let now = trial::refresh(&saved);
                                self.trial_gate = now.restricted;
                                self.trial_code.clear();
                                self.show_toast(
                                    format!(
                                        "激活成功：{} · {}",
                                        info.edition_label(),
                                        info.expires_label()
                                    ),
                                    false,
                                );
                            }
                            Err(e) => self
                                .show_toast(format!("授权校验通过，但保存配置失败：{e}"), true),
                        }
                    }
                    Err(e) => self.show_toast(format!("授权校验失败：{e}"), true),
                }
            }
        }
        card_rect
    }
}

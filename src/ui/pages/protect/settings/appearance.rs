//! 高级设置 · 外观主题

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 外观主题色
    pub(in crate::ui) fn settings_theme(&mut self, ui: &mut egui::Ui) {
        let mut theme_toast: Option<String> = None;
        card(ui, "外观主题色", |ui| {
            ui.label(
                RichText::new("点击主题卡片即时切换配色；点击「保存并应用」写入配置持久化，顶栏也提供快捷切换")
                    .size(11.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            let current = theme::ThemeKind::from_id(&self.settings_draft.theme);
            let cols = if ui.available_width() >= 520.0 { 3 } else { 2 };
            let gap = 10.0_f32;
            let tile_w = ((ui.available_width() - gap * (cols - 1) as f32) / cols as f32).max(140.0);
            for chunk in theme::ThemeKind::ALL.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for kind in chunk {
                        let pal = kind.palette();
                        let selected = current == *kind;
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(tile_w, 38.0),
                            egui::Sense::click(),
                        );
                        let painter = ui.painter();
                        painter.rect_filled(rect, Rounding::same(9.0), pal.card);
                        painter.rect_stroke(
                            rect,
                            Rounding::same(9.0),
                            Stroke::new(
                                if selected { 1.8_f32 } else { 1.0_f32 },
                                if selected { pal.accent } else { pal.border },
                            ),
                        );
                        let cy = rect.center().y;
                        let mut x = rect.left() + 12.0;
                        for col in [pal.accent, pal.green, pal.red] {
                            painter.circle_filled(egui::pos2(x + 5.5, cy), 4.0, col);
                            x += 11.0 + 5.0;
                        }
                        painter.text(
                            egui::pos2(x, cy),
                            Align2::LEFT_CENTER,
                            kind.label(),
                            FontId::proportional(11.5),
                            pal.text,
                        );
                        if selected {
                            painter.text(
                                egui::pos2(rect.right() - 12.0, cy),
                                Align2::RIGHT_CENTER,
                                "当前",
                                FontId::proportional(10.0),
                                pal.accent,
                            );
                        }
                        if resp.hovered() {
                            ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                        }
                        if resp.clicked() && !selected {
                            theme::set_kind(*kind);
                            apply_theme(ui.ctx());
                            self.settings_draft.theme = kind.id().to_string();
                            theme_toast =
                                Some(format!("已切换主题：{}（保存配置后持久化）", kind.label()));
                        }
                    }
                });
                ui.add_space(8.0);
            }
        });
        if let Some(msg) = theme_toast {
            self.show_toast(msg, false);
        }
    }
}

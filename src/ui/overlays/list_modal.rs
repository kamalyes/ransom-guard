//! 列表编辑弹窗 / List editor modal

#[allow(unused_imports)]
use crate::ui::*;

/// 设置页可批量编辑的列表字段
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum ListField {
    Blacklist,
    WatchDirs,
    WatchExts,
}

impl ListField {
    pub(in crate::ui) fn title(self) -> &'static str {
        match self {
            ListField::Blacklist => "C2 黑名单 IP",
            ListField::WatchDirs => "文件监控目录",
            ListField::WatchExts => "勒索后缀与突发检测",
        }
    }

    pub(in crate::ui) fn hint(self) -> &'static str {
        match self {
            ListField::Blacklist => "每行一个 IP；保存时非法地址会自动移除",
            ListField::WatchDirs => "每行一个目录；修改后需重启程序生效",
            ListField::WatchExts => "每行一个后缀；修改后需重启程序生效",
        }
    }
}

/// 批量编辑弹窗状态
pub(in crate::ui) struct ListModal {
    pub(in crate::ui) field: ListField,
    pub(in crate::ui) buffer: String,
}

/// 解析逗号/换行分隔的列表，去空去重并保持顺序
pub(in crate::ui) fn split_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split(|c| matches!(c, ',' | '，' | '\n' | '\r' | ';' | '；')) {
        let s = part.trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

impl RansomGuardApp {
    /// 列表批量编辑弹窗：支持按行/逗号批量粘贴，保存时自动去重
    pub(in crate::ui) fn draw_list_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.list_modal.take() else {
            return;
        };
        // 半透明遮罩，避免误点底层设置项
        egui::Area::new(egui::Id::new("list_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .show(ctx, |ui| {
                let rect = ctx.screen_rect();
                ui.allocate_rect(rect, egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::same(0.0),
                    Color32::from_rgba_unmultiplied(3, 6, 14, 180),
                );
            });
        let title = format!("批量编辑 · {}", modal.field.title());
        let hint = modal.field.hint();
        let mut save = false;
        let mut cancel = false;
        egui::Window::new("list_bulk_editor")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(540.0)
            .frame(
                egui::Frame::none()
                    .fill(c_card())
                    .rounding(Rounding::same(14.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::same(18.0)),
            )
            .show(ctx, |ui| {
                ui.set_width(504.0);
                ui.horizontal(|ui| {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(3.0, 13.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, Rounding::same(2.0), c_accent());
                    ui.add_space(2.0);
                    ui.label(RichText::new(&title).size(14.0).strong().color(c_text()));
                });
                ui.add_space(6.0);
                ui.label(RichText::new(hint).size(11.5).color(c_muted()));
                ui.add_space(10.0);
                ui.add(
                    egui::TextEdit::multiline(&mut modal.buffer)
                        .desired_rows(10)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::same(10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new("每行一项，也支持逗号分隔粘贴")
                                .size(12.5)
                                .color(c_muted()),
                        ),
                );
                ui.add_space(10.0);
                let count = split_list(&modal.buffer).len();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("将保存 {} 项（自动去重并忽略空行）", count))
                            .size(11.5)
                            .color(c_muted()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button_enabled(ui, "保存", true, true, "")
                        {
                            save = true;
                        }
                        ui.add_space(6.0);
                        if action_button_enabled(ui, "取消", false, true, "")
                        {
                            cancel = true;
                        }
                    });
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if save {
            let items = split_list(&modal.buffer);
            let joined = items.join(", ");
            match modal.field {
                ListField::Blacklist => self.blacklist_text = joined,
                ListField::WatchDirs => self.dirs_text = joined,
                ListField::WatchExts => self.exts_text = joined,
            }
            self.list_modal = None;
            self.show_toast(
                format!("已更新 {} 共 {} 项，记得点击保存并应用", modal.field.title(), items.len()),
                false,
            );
        } else if cancel {
            self.list_modal = None;
        } else {
            self.list_modal = Some(modal);
        }
    }
}

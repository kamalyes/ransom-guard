//! 高级设置 · 名单与监控范围

#[allow(unused_imports)]
use crate::ui::*;

/// 设置页列表卡片：标签式展示 + 单条添加 + 弹窗批量编辑，标签自动换行
#[allow(clippy::too_many_arguments)]
pub(in crate::ui) fn settings_list_card(
    ui: &mut egui::Ui,
    title: &str,
    hint: &str,
    placeholder: &str,
    color: Color32,
    text: &mut String,
    add_buf: &mut String,
    open_modal: &mut Option<ListModal>,
    field: ListField,
) -> Option<String> {
    let mut copied: Option<String> = None;
    card(ui, title, |ui| {
        let mut items = split_list(text);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("共 {} 项", items.len()))
                    .size(11.5)
                    .strong()
                    .color(color),
            );
            ui.label(
                RichText::new("双击条目复制，点 × 移除")
                    .size(11.0)
                    .color(c_muted()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button_enabled(ui, "批量编辑", false, true, "弹窗中按行批量编辑，自动去重")
                {
                    *open_modal = Some(ListModal {
                        field,
                        buffer: items.join("\n"),
                    });
                }
            });
        });
        ui.add_space(8.0);
        let mut removed: Option<usize> = None;
        if items.is_empty() {
            ui.label(
                RichText::new("暂无条目，可在下方输入框添加")
                    .size(12.0)
                    .color(c_muted()),
            );
        } else {
            // 手动流式布局：按可用宽度自动换行，标签多时不会横向溢出
            let font = FontId::proportional(11.5);
            let avail_w = ui.available_width().max(140.0);
            let gap = 6.0_f32;
            let chip_h = 28.0_f32;
            let mut placed: Vec<(usize, f32, f32, f32, String)> = Vec::new();
            let mut cx = 0.0_f32;
            let mut cy = 0.0_f32;
            for (i, item) in items.iter().enumerate() {
                let shown = truncate(item, 44);
                let tw = ui
                    .painter()
                    .layout_no_wrap(shown.clone(), font.clone(), c_text())
                    .size()
                    .x;
                let w = (8.0 + 5.0 + 6.0 + tw + 6.0 + 14.0 + 8.0).min(avail_w);
                if cx > 0.0 && cx + w > avail_w {
                    cx = 0.0;
                    cy += chip_h + gap;
                }
                placed.push((i, cx, cy, w, shown));
                cx += w + gap;
            }
            let total_h = if placed.is_empty() { 0.0 } else { cy + chip_h };
            let (area, _) =
                ui.allocate_exact_size(egui::vec2(avail_w, total_h), egui::Sense::hover());
            let base = area.min;
            for (i, x, y, w, shown) in placed {
                let item = &items[i];
                let r = egui::Rect::from_min_size(base + egui::vec2(x, y), egui::vec2(w, chip_h));
                let x_rect = egui::Rect::from_min_size(
                    egui::pos2(r.right() - 22.0, r.top()),
                    egui::vec2(22.0, chip_h),
                );
                let text_rect = egui::Rect::from_min_max(
                    egui::pos2(r.left() + 19.0, r.top()),
                    egui::pos2(r.right() - 22.0, r.bottom()),
                );
                let id = ui.make_persistent_id(("list_chip", field.title(), i));
                let resp = ui.interact(r, id, egui::Sense::click());
                let x_resp = ui.interact(x_rect, id.with("x"), egui::Sense::click());
                let hovered = resp.hovered();
                let p = ui.painter();
                p.rect_filled(r, Rounding::same(8.0), if hovered { c_card_hover() } else { c_card2() });
                p.rect_stroke(
                    r,
                    Rounding::same(8.0),
                    Stroke::new(
                        1.0_f32,
                        with_alpha(color, if hovered || x_resp.hovered() { 190 } else { 85 }),
                    ),
                );
                p.circle_filled(
                    egui::pos2(r.left() + 12.0, r.center().y),
                    2.5,
                    with_alpha(color, 210),
                );
                p.with_clip_rect(text_rect).text(
                    egui::pos2(r.left() + 20.0, r.center().y),
                    Align2::LEFT_CENTER,
                    &shown,
                    font.clone(),
                    c_text(),
                );
                p.text(
                    x_rect.center(),
                    Align2::CENTER_CENTER,
                    "×",
                    FontId::proportional(13.0),
                    if x_resp.hovered() { c_red() } else { c_muted() },
                );
                if resp.hovered() || x_resp.hovered() {
                    ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
                }
                if x_resp.clicked() {
                    removed = Some(i);
                } else if resp.double_clicked() {
                    ui.output_mut(|o| o.copied_text = item.clone());
                    copied = Some(item.clone());
                }
            }
        }
        if let Some(i) = removed {
            if i < items.len() {
                items.remove(i);
                *text = items.join(", ");
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let resp = text_input(ui, add_buf, placeholder, 300.0);
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let clicked = ui
                .add(
                    egui::Button::new(RichText::new("添加").size(12.0).strong().color(c_text()))
                        .fill(c_accent_dim())
                        .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 150)))
                        .rounding(Rounding::same(7.0)),
                )
                .on_hover_text("支持一次粘贴多个，用逗号分隔")
                .clicked();
            if (clicked || enter) && !add_buf.trim().is_empty() {
                let mut merged = items.clone();
                for v in split_list(add_buf) {
                    if !merged.iter().any(|x| x == &v) {
                        merged.push(v);
                    }
                }
                *text = merged.join(", ");
                add_buf.clear();
            }
        });
        field_hint(ui, hint);
    });
    copied
}

impl RansomGuardApp {
    /// 黑名单、监控目录与后缀
    pub(in crate::ui) fn settings_lists(&mut self, ui: &mut egui::Ui) {
        let mut open_modal: Option<ListModal> = None;
        if let Some(t) = settings_list_card(
            ui,
            "C2 黑名单 IP",
            "多个 IP 可用逗号或换行分隔；非法地址保存时会自动移除",
            "输入 IP 后回车或点击添加",
            c_blue(),
            &mut self.blacklist_text,
            &mut self.blacklist_add,
            &mut open_modal,
            ListField::Blacklist,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        ui.add_space(10.0);
        let dirs_hint = if cfg!(windows) {
            r"C:\ 或 D:\ 等目录"
        } else {
            "/Users/you/Documents 等目录"
        };        if let Some(t) = settings_list_card(
            ui,
            "文件监控目录",
            "修改后需重启程序生效；支持粘贴逗号分隔的多个目录",
            dirs_hint,
            c_accent(),
            &mut self.dirs_text,
            &mut self.dirs_add,
            &mut open_modal,
            ListField::WatchDirs,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        ui.horizontal_wrapped(|ui| {
            if action_button_enabled(ui, "全盘监控（所有本地磁盘）", false, true, "填入所有本地固定磁盘；Windows 系统目录、回收站与浏览器缓存会自动忽略，保存并重启后生效")
            {
                let dirs = crate::domain::constants::paths::default_watch_dirs();
                self.dirs_text = dirs.join(", ");
                self.show_toast(
                    format!("已填入 {} 个本地磁盘，保存设置并重启后生效", dirs.len()),
                    false,
                );
            }
            ui.label(
                RichText::new("全盘模式会自动跳过系统目录与缓存，仍可能增加磁盘开销")
                    .size(10.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);
        if let Some(t) = settings_list_card(
            ui,
            "勒索后缀与突发检测",
            "修改后需重启程序生效；支持粘贴逗号分隔的多个后缀",
            ".locked 或 .encrypted 等后缀",
            c_red(),
            &mut self.exts_text,
            &mut self.exts_add,
            &mut open_modal,
            ListField::WatchExts,
        ) {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
        if let Some(m) = open_modal {
            self.list_modal = Some(m);
        }
    }
}

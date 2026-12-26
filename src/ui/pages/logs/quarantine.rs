//! 安全日志 · 隔离区 / Quarantine

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 隔离区：查杀与实时防护移走的文件，可恢复或彻底删除
    pub(in crate::ui) fn tab_quarantine(&mut self, ui: &mut egui::Ui, _d: &Data) {
        self.refresh_quarantine();
        let trust = crate::engine::scan::trust::load();
        let id = egui::Id::new("quarantine_view_trust");
        let mut show_trust = ui.data_mut(|m| *m.get_persisted_mut_or(id, false));
        page_header(ui, "隔离区", |ui| {
            ui.label(
                RichText::new("被隔离的文件无法运行；确认是误报的可以恢复，或加入信任区不再报告")
                    .size(12.0)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if seg_tab(ui, !show_trust, &format!("隔离的文件 {}", self.quarantine_items.len())) {
                show_trust = false;
            }
            let n = trust.files.len() + trust.dirs.len() + trust.apps.len();
            if seg_tab(ui, show_trust, &format!("信任区 {n}")) {
                show_trust = true;
            }
        });
        ui.data_mut(|m| m.insert_persisted(id, show_trust));
        ui.add_space(12.0);
        if show_trust {
            self.trust_card(ui, &trust);
        } else {
            self.quarantine_card(ui);
        }
    }

    /// 信任区：误报放行的文件与排除扫描的文件夹
    pub(in crate::ui) fn trust_card(&mut self, ui: &mut egui::Ui, trust: &crate::engine::scan::trust::TrustStore) {
        let mut add_dir: Option<String> = None;
        let mut remove_dir: Option<String> = None;
        let mut remove: Option<String> = None;
        let mut remove_app: Option<String> = None;
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "信任的文件夹");
            ui.add_space(2.0);
            hint(ui, "查杀与实时防护会跳过这些文件夹，适合放编译输出、开发工具等容易误报的目录；勒索行为监测不受影响");
            ui.add_space(8.0);
            let input_id = egui::Id::new("trust_dir_input");
            let mut input: String = ui.data_mut(|m| m.get_temp(input_id).unwrap_or_default());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let btn_w = button_width(ui, "添加");
                let w = (ui.available_width() - btn_w - 8.0).max(200.0);
                let hint_text = if cfg!(windows) { "例如 D:\\Projects\\build" } else { "例如 /Users/你的用户名/Projects/build" };
                let resp = text_input(ui, &mut input, hint_text, w);
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (action_button_enabled(ui, "添加", false, !input.trim().is_empty(), "把这个文件夹加入信任区") || enter)
                    && !input.trim().is_empty()
                {
                    add_dir = Some(std::mem::take(&mut input));
                }
            });
            ui.data_mut(|m| m.insert_temp(input_id, input));
            ui.add_space(6.0);
            for (i, d) in trust.dirs.iter().enumerate() {
                if i > 0 {
                    divider(ui);
                }
                ui.horizontal(|ui| {
                    ui.set_min_height(40.0);
                    let (ir, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), Sense::hover());
                    icon(ui.painter(), Icon::Folder, ir.center(), 18.0, c_muted());
                    ui.label(RichText::new(crate::util::text::truncate_left(d, 90)).size(13.0).color(c_text()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if button(ui, "移除", Btn::Text, egui::vec2(52.0, 30.0), 13.0).clicked() {
                            remove_dir = Some(d.clone());
                        }
                    });
                });
            }
        });
        ui.add_space(12.0);
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "信任的文件");
            ui.add_space(2.0);
            hint(ui, "按文件指纹信任：文件内容被改动后会重新检查；在查杀结果或隔离区里点「信任」加入");
            ui.add_space(8.0);
            if trust.files.is_empty() {
                empty_rich(ui, Icon::ShieldCheck, "还没有信任的文件", "确认是误报的文件，可在查杀结果或隔离区里点「信任」");
            }
            for (i, f) in trust.files.iter().enumerate() {
                if i > 0 {
                    divider(ui);
                }
                ui.horizontal(|ui| {
                    ui.set_min_height(48.0);
                    let (ir, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), Sense::hover());
                    icon(ui.painter(), Icon::ShieldCheck, ir.center(), 18.0, c_muted());
                    ui.vertical(|ui| {
                        ui.add_space(6.0);
                        ui.set_width((ui.available_width() - 80.0).max(160.0));
                        let title = if f.label.is_empty() { "（未记录名称）".to_string() } else { crate::util::text::truncate_left(&f.label, 80) };
                        ui.label(RichText::new(title).size(13.0).color(c_text()));
                        let sub = if f.added.is_empty() {
                            format!("指纹 {}…", &f.sha256[..f.sha256.len().min(16)])
                        } else {
                            format!("{} · 指纹 {}…", f.added, &f.sha256[..f.sha256.len().min(16)])
                        };
                        ui.label(RichText::new(sub).size(11.5).color(c_muted()));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if button(ui, "移除", Btn::Text, egui::vec2(52.0, 30.0), 13.0).clicked() {
                            remove = Some(f.sha256.clone());
                        }
                    });
                });
            }
        });
        ui.add_space(12.0);
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "信任的程序");
            ui.add_space(2.0);
            hint(ui, "这些程序使用摄像头、麦克风或录屏时只记日志不提醒；没有签名或从临时目录运行的程序不受此放行");
            ui.add_space(8.0);
            if trust.apps.is_empty() {
                empty_rich(ui, Icon::Lock, "还没有信任的程序", "隐私提醒里点「信任此程序」加入，例如你常用的远程协助软件");
            }
            for (i, a) in trust.apps.iter().enumerate() {
                if i > 0 {
                    divider(ui);
                }
                ui.horizontal(|ui| {
                    ui.set_min_height(48.0);
                    let (ir, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), Sense::hover());
                    icon(ui.painter(), Icon::Lock, ir.center(), 18.0, c_muted());
                    ui.vertical(|ui| {
                        ui.add_space(6.0);
                        ui.set_width((ui.available_width() - 80.0).max(160.0));
                        let title = if a.label.is_empty() { a.id.clone() } else { a.label.clone() };
                        ui.label(RichText::new(crate::util::text::truncate_left(&title, 80)).size(13.0).color(c_text()));
                        let sub = if a.added.is_empty() { a.id.clone() } else { format!("{} · {}", a.added, a.id) };
                        ui.label(RichText::new(crate::util::text::truncate_left(&sub, 100)).size(11.5).color(c_muted()));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if button(ui, "移除", Btn::Text, egui::vec2(52.0, 30.0), 13.0).clicked() {
                            remove_app = Some(a.id.clone());
                        }
                    });
                });
            }
        });
        // 信任区变动会让扫描放过文件：设置了安全密码时需要先验证
        if let Some(d) = add_dir {
            self.guard(move |app| match crate::engine::scan::trust::trust_dir(&d) {
                Ok(()) => app.show_toast("已加入信任区，扫描时会跳过这个文件夹", false),
                Err(e) => app.show_toast(e, true),
            });
        }
        if let Some(d) = remove_dir {
            self.guard(move |app| match crate::engine::scan::trust::untrust_dir(&d) {
                Ok(()) => app.show_toast("已移出信任区，下次扫描会重新检查", false),
                Err(e) => app.show_toast(e, true),
            });
        }
        if let Some(id) = remove_app {
            self.guard(move |app| match crate::engine::scan::trust::untrust_app(&id) {
                Ok(()) => app.show_toast("已移出信任区，它再使用摄像头 / 麦克风 / 录屏会提醒你", false),
                Err(e) => app.show_toast(e, true),
            });
        }
        if let Some(sha) = remove {
            self.guard(move |app| match crate::engine::scan::trust::untrust_file(&sha) {
                Ok(()) => app.show_toast("已移出信任区，下次扫描会重新检查", false),
                Err(e) => app.show_toast(e, true),
            });
        }
    }

    pub(in crate::ui) fn quarantine_card(&mut self, ui: &mut egui::Ui) {
        let items = self.quarantine_items.clone();
        let mut restore: Option<String> = None;
        let mut delete: Option<String> = None;
        let mut restore_trust: Option<(String, String, String)> = None;
        let mut clear_all = false;
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                heading(ui, "隔离的文件");
                if !items.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if button(ui, "全部清空", Btn::Ghost, egui::vec2(92.0, 30.0), 13.0).on_hover_text("彻底删除全部隔离文件").clicked() {
                            clear_all = true;
                        }
                    });
                }
            });
            ui.add_space(2.0);
            hint(ui, "误隔离可以恢复到原位置；「恢复并信任」会同时把它加入信任区");
            ui.add_space(8.0);
            if items.is_empty() {
                empty_rich(ui, Icon::Archive, "隔离区是空的", "查杀或实时防护发现的威胁会移到这里，误隔离可一键恢复");
            }
            for (i, it) in items.iter().take(30).enumerate() {
                if i > 0 {
                    divider(ui);
                }
                ui.horizontal(|ui| {
                    ui.set_min_height(48.0);
                    let (ir, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), Sense::hover());
                    icon(ui.painter(), Icon::Archive, ir.center(), 18.0, c_muted());
                    ui.vertical(|ui| {
                        ui.add_space(6.0);
                        ui.set_width((ui.available_width() - 260.0).max(160.0));
                        ui.label(RichText::new(crate::util::text::truncate_left(&it.original, 80)).size(13.0).color(c_text()));
                        ui.label(
                            RichText::new(format!("{} · {}", it.when, crate::util::text::truncate(&it.reason, 48)))
                                .size(11.5)
                                .color(c_muted()),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if button(ui, "彻底删除", Btn::Text, egui::vec2(78.0, 30.0), 13.0).clicked() {
                            delete = Some(it.id.clone());
                        }
                        if button(ui, "恢复", Btn::Text, egui::vec2(52.0, 30.0), 13.0).on_hover_text("恢复到原位置").clicked() {
                            restore = Some(it.id.clone());
                        }
                        if button(ui, "恢复并信任", Btn::Text, egui::vec2(96.0, 30.0), 13.0)
                            .on_hover_text("确认是误报：恢复到原位置，今后不再报告这个文件")
                            .clicked()
                        {
                            restore_trust = Some((it.id.clone(), it.sha256.clone(), it.original.clone()));
                        }
                    });
                });
            }
            if items.len() > 30 {
                hint(ui, format!("还有 {} 个较早的文件，可在安全工具 → 处置记录中查看", items.len() - 30));
            }
        });
        if clear_all {
            self.confirm = Some(ConfirmAction::ClearQuarantine { count: items.len() });
        }
        if let Some(id) = restore {
            self.guard(move |app| {
                let r = remediate::restore_quarantine(&id);
                app.quarantine_items = remediate::list_quarantine();
                match r {
                    Ok(m) => app.show_toast(m, false),
                    Err(e) => app.show_toast(e, true),
                }
            });
        }
        if let Some((id, sha, original)) = restore_trust {
            self.guard(move |app| {
                // 先信任再恢复：恢复后实时防护可能立即重新扫描该文件
                let r = crate::engine::scan::trust::trust_file(&sha, &original).and_then(|_| remediate::restore_quarantine(&id));
                app.quarantine_items = remediate::list_quarantine();
                match r {
                    Ok(m) => app.show_toast(format!("{m}，已加入信任区"), false),
                    Err(e) => app.show_toast(e, true),
                }
            });
        }
        if let Some(id) = delete {
            self.guard(move |app| {
                let r = remediate::delete_quarantine(&id);
                app.quarantine_items = remediate::list_quarantine();
                match r {
                    Ok(m) => app.show_toast(m, false),
                    Err(e) => app.show_toast(e, true),
                }
            });
        }
    }
}

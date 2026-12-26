//! 防护中心 · 高级设置 / Advanced settings

#[allow(unused_imports)]
use crate::ui::*;

mod about;
mod appearance;
mod engine;
mod license;
mod lists;
mod notify;
mod password;
mod response;
mod storage;
#[allow(unused_imports)]
pub(in crate::ui) use self::{about::*, appearance::*, engine::*, license::*, lists::*, notify::*, response::*, storage::*};







impl RansomGuardApp {

    pub(in crate::ui) fn tab_settings(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "高级设置", |_| {});
        ui.add_space(10.0);
        self.settings_response(ui);
        ui.add_space(10.0);
        self.settings_theme(ui);
        ui.add_space(10.0);
        self.settings_notify(ui);
        ui.add_space(10.0);
        self.settings_protection(ui);
        ui.add_space(10.0);
        self.settings_password(ui);
        ui.add_space(10.0);
        self.settings_intel(ui);
        ui.add_space(10.0);
        self.settings_native(ui);
        ui.add_space(10.0);
        self.settings_lists(ui);
        ui.add_space(10.0);
        self.settings_burst(ui);
        ui.add_space(10.0);
        self.settings_store(ui);
        ui.add_space(10.0);
        self.settings_about(ui);
        self.draw_list_modal(ui.ctx());

        self.settings_draft.blacklist = split_list(&self.blacklist_text);
        self.settings_draft.watch_dirs = split_list(&self.dirs_text);
        self.settings_draft.watch_exts = split_list(&self.exts_text);
    }

    /// 设置保存条：固定在内容区顶部，长页面修改后无需滚到底部
    pub(in crate::ui) fn settings_save_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("settings_save_actions")
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                let full = ui.available_width();
                let pad = shell::page_pad(full);
                let w = (full - pad * 2.0).max(200.0);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, 40.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_width(w);
                            hint(ui, "修改后点击右侧「保存并应用」生效");
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                self.settings_save_bar(ui);
                            });
                        },
                    );
                });
                ui.add_space(8.0);
                let bar = ui.max_rect();
                ui.painter().line_segment(
                    [bar.left_bottom(), bar.right_bottom()],
                    Stroke::new(1.0_f32, c_border()),
                );
            });
    }

    /// 保存并应用
    pub(in crate::ui) fn settings_save_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if action_button_enabled(ui, "保存并应用", true, true, "写入本地配置文件；监控目录、后缀、突发阈值与 SQLite 开关需重启后生效")
            {
                self.guard(|app| app.save_requested = true);
            }
            if std::mem::take(&mut self.save_requested) {
                let mut clean = self.settings_draft.clone();
                let warnings = sanitize_settings(&mut clean);
                match save_settings(&clean) {
                    Ok(()) => {
                        self.settings_draft = clean.clone();
                        self.blacklist_text = clean.blacklist.join(", ");
                        self.dirs_text = clean.watch_dirs.join(", ");
                        self.exts_text = clean.watch_exts.join(", ");
                        theme::set_kind(theme::ThemeKind::from_id(&clean.theme));
                        apply_theme(ui.ctx());
                        self.shared.lock().unwrap().settings = clean.clone();
                        // ESF 原生 helper 随开关即时启停（helper 缺失或无 entitlement 时把原因带回提示）
                        let mut native_error: Option<String> = None;
                        if cfg!(target_os = "macos") {
                            if clean.esf_native_enabled {
                                if let Err(e) = crate::engine::sensors::esf_native::start(&self.shared) {
                                    native_error = Some(e);
                                }
                            } else if let Ok(m) = crate::engine::sensors::esf_native::stop() {
                                self.shared.lock().unwrap().log(m);
                            }
                        }
                        // 登录自启界面随设置即时生效（后台守护不受影响）
                        if let Err(e) = platform::autostart::apply(clean.launch_ui_at_login) {
                            self.show_toast(e, true);
                        }
                        // 授权 / 体验期状态按新配置重新判定：激活后立即恢复自动处置，清除授权则回到只读模式
                        if !clean.demo {
                            let _ = trial::refresh(&clean);
                        }
                        let msg = format!(
                            "配置已保存 → {}{}{}",
                            config_path().display(),
                            if warnings.is_empty() {
                                String::new()
                            } else {
                                format!("（{}）", warnings.join("；"))
                            },
                            native_error
                                .as_ref()
                                .map(|e| format!("；ESF 内核拦截未启动：{e}"))
                                .unwrap_or_default()
                        );
                        let failed = native_error.is_some();
                        self.shared.lock().unwrap().log(msg.clone());
                        self.show_toast(msg, failed);
                    }
                    Err(e) => {
                        let msg = format!("保存配置失败：{e}");
                        self.shared.lock().unwrap().log(msg.clone());
                        self.show_toast(msg, true);
                    }
                }
            }
        });
    }
}

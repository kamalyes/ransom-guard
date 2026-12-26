//! 高级设置 · 安全密码

#[allow(unused_imports)]
use crate::ui::*;
use crate::services::password;

impl RansomGuardApp {
    /// 安全密码：设置后，关闭防护、修改设置、隔离区恢复 / 删除、信任区增删都需要先验证
    pub(in crate::ui) fn settings_password(&mut self, ui: &mut egui::Ui) {
        let saved = self.shared.lock().unwrap().settings.admin_password.clone();
        let has = !saved.is_empty();
        let mut toast: Option<(String, bool)> = None;
        let mut new_hash: Option<String> = None;
        card(ui, "安全密码", |ui| {
            hint(
                ui,
                if has {
                    "已设置。关闭防护、修改设置、从隔离区恢复或删除文件、调整信任区时需要输入密码，验证后 10 分钟内免输入"
                } else {
                    "设置后，关闭防护、修改设置、从隔离区恢复或删除文件、调整信任区都要先输入密码，防止他人或恶意脚本悄悄关掉防护"
                },
            );
            ui.add_space(8.0);
            let w = 220.0;
            let [cur, new, confirm] = &mut self.pw_form;
            if has {
                    form_row(ui, |ui| {
                    form_label(ui, "当前密码");
                    password_input(ui, cur, "输入当前密码", w);
                });
                ui.add_space(6.0);
            }
            form_row(ui, |ui| {
                form_label(ui, if has { "新的密码" } else { "设置密码" });
                password_input(ui, new, "至少 6 位", w);
            });
            ui.add_space(6.0);
            form_row(ui, |ui| {
                form_label(ui, "确认密码");
                password_input(ui, confirm, "再输入一次", w);
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let label = if has { "修改密码" } else { "设置密码" };
                if action_button_enabled(ui, label, true, !new.is_empty(), "") {
                    if has && !password::verify(cur, &saved) {
                        toast = Some(("当前密码不正确".into(), true));
                    } else if new != confirm {
                        toast = Some(("两次输入的密码不一致".into(), true));
                    } else {
                        match password::validate(new) {
                            Ok(()) => {
                                new_hash = Some(password::hash(new));
                                toast = Some((if has { "密码已修改" } else { "安全密码已设置" }.into(), false));
                            }
                            Err(e) => toast = Some((e, true)),
                        }
                    }
                }
                if has && action_button_enabled(ui, "清除密码", false, !cur.is_empty(), "清除后受保护操作不再需要验证") {
                    if password::verify(cur, &saved) {
                        new_hash = Some(String::new());
                        toast = Some(("已清除安全密码".into(), false));
                    } else {
                        toast = Some(("当前密码不正确".into(), true));
                    }
                }
            });
        });
        if let Some(h) = new_hash {
            self.pw_form = Default::default();
            // 刚输入过正确密码，本次会话内直接视为已解锁
            self.unlocked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(10 * 60));
            self.apply_quick_now(move |s| s.admin_password = h.clone());
            self.shared
                .lock()
                .unwrap()
                .log(if has { "修改或清除了安全密码" } else { "设置了安全密码" }.to_string());
        }
        if let Some((m, e)) = toast {
            self.show_toast(m, e);
        }
    }
}

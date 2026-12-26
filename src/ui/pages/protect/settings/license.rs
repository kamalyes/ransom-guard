//! 高级设置 · 自我防护与授权

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 自我防护与授权激活
    pub(in crate::ui) fn settings_protection(&mut self, ui: &mut egui::Ui) {
        let machine_code = license::current_machine_code();
        let license_result = if self.settings_draft.license_code.trim().is_empty() {
            None
        } else {
            Some(license::verify_code(&self.settings_draft.license_code))
        };
        let license_ok = matches!(license_result, Some(Ok(_)));
        let demo_mode = self.shared.lock().unwrap().settings.demo;
        let installed_path = selfprotect::is_installed_location();
        let mut prot_toast: Option<(String, bool)> = None;
        let mut open_trial_gate = false;
        card(ui, "自我防护与授权激活", |ui| {
            let mut want = self.settings_draft.self_protect;
            if setting_switch(
                ui,
                &mut want,
                "启用自我防护（禁止其它应用删除 / 卸载 / 篡改程序与自启配置）",
            )
            .changed()
            {
                if want {
                    self.settings_draft.self_protect = true;
                    prot_toast = Some(("已启用自我防护，保存配置后生效".into(), false));
                } else if license_ok {
                    self.settings_draft.self_protect = false;
                    match selfprotect::remove_protection() {
                        Ok(_) => {
                            prot_toast =
                                Some(("已关闭自我防护并解除文件保护，保存配置后生效".into(), false))
                        }
                        Err(e) => {
                            prot_toast = Some((format!("已关闭开关，但解除文件保护失败: {e}"), true))
                        }
                    }
                } else if !installed_path && !demo_mode {
                    self.settings_draft.self_protect = false;
                    prot_toast = Some(("当前为开发路径，已直接关闭自我防护".into(), false));
                } else {
                    prot_toast = Some(("关闭自我防护需要先激活本机有效授权码".into(), true));
                }
            }
            ui.horizontal(|ui| {
                ui.label(RichText::new("当前状态").size(11.5).color(c_muted()));
                let st = selfprotect::status_text(self.settings_draft.self_protect, demo_mode);
                let color = if self.settings_draft.self_protect {
                    c_green()
                } else {
                    c_muted()
                };
                ui.label(RichText::new(st).size(11.5).color(color));
            });
            ui.label(
                RichText::new(
                    "macOS 对程序包与 LaunchDaemon 使用不可变标记，Windows 对安装目录添加拒绝删除 ACL；另有 watchdog / 计划任务自动恢复，关闭自我防护与卸载脚本均需授权码",
                )
                .size(11.0)
                .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("本机机器码").size(11.5).color(c_muted()));
                ui.label(RichText::new(&machine_code).monospace().size(12.5).color(c_text()));
                if action_button(ui, "复制机器码", false, "") {
                    ui.output_mut(|o| o.copied_text = machine_code.clone());
                    prot_toast = Some((format!("已复制机器码：{machine_code}"), false));
                }
            });
            ui.add_space(4.0);
            // 体验期状态：到期后自动处置暂停，激活授权码即恢复
            if let Some(ent) = trial::current() {
                let (txt, col) = if ent.restricted {
                    (
                        format!("体验期：{}（自动处置已暂停）", ent.headline()),
                        c_red(),
                    )
                } else {
                    (format!("体验期：{}", ent.headline()), c_accent())
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(txt).size(11.5).color(col));
                    if action_button(ui, "激活 / 续期", false, "") {
                        open_trial_gate = true;
                    }
                });
                ui.add_space(4.0);
            }
            ui.label(RichText::new("授权状态").size(11.5).color(c_muted()));
            match &license_result {
                None => {
                    ui.label(
                        RichText::new(
                            "未激活（基础防护功能可直接使用；激活后可管理授权与关闭自我防护）",
                        )
                        .size(11.5)
                        .color(c_muted()),
                    );
                }
                Some(Ok(info)) => {
                    ui.label(
                        RichText::new(format!(
                            "{} · {} · {}",
                            info.kind_label(),
                            info.edition_label(),
                            info.expires_label()
                        ))
                        .size(12.0)
                        .color(c_green()),
                    );
                    let mut extra = Vec::new();
                    if !info.holder.is_empty() {
                        extra.push(format!("持有人 {}", info.holder));
                    }
                    if !info.serial.is_empty() {
                        extra.push(format!("编号 {}", info.serial));
                    }
                    extra.push(format!("插件 {}", info.modules_label()));
                    extra.push(format!("绑定机器 {}", info.machine));
                    ui.label(RichText::new(extra.join(" · ")).size(11.0).color(c_muted()));
                }
                Some(Err(e)) => {
                    ui.label(
                        RichText::new(format!("授权无效：{e}"))
                            .size(11.5)
                            .color(c_red()),
                    );
                }
            }
            ui.add_space(6.0);
            ui.label(RichText::new("插件授权").size(11.5).color(c_muted()));
            ui.horizontal_wrapped(|ui| {
                for p in crate::services::plugin::PLUGINS {
                    if p.free {
                        chip(ui, &format!("{} · 免费", p.name), c_green());
                    } else if crate::services::plugin::enabled(&self.settings_draft, p.key) {
                        chip(ui, &format!("{} · 已授权", p.name), c_green());
                    } else {
                        chip(ui, &format!("{} · 需激活码", p.name), c_red());
                    }
                }
            });
            field_hint(
                ui,
                "保险箱 vault / 业务托管 business / 集群 cluster / 无人值守 unattended 按模块授权，企业版默认包含全部",
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("授权码（RG1.xxx.xxx，离线 Ed25519 签名，绑定机器码与有效期）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.settings_draft.license_code)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .margin(egui::Margin::symmetric(12.0, 10.0))
                    .font(FontId::monospace(12.5))
                    .hint_text(
                        RichText::new("粘贴授权码 RG1.xxx.xxx").size(12.5).color(c_muted()),
                    ),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if action_button(ui, "校验并激活", false, "") {
                    let code = self.settings_draft.license_code.trim().to_string();
                    if code.is_empty() {
                        prot_toast = Some(("请先粘贴授权码".into(), true));
                    } else {
                        match license::verify_code(&code) {
                            Ok(info) => {
                                self.settings_draft.license_code = code;
                                prot_toast = Some((
                                    format!(
                                        "授权校验通过：{} · {}，保存配置后生效",
                                        info.kind_label(),
                                        info.expires_label()
                                    ),
                                    false,
                                ));
                            }
                            Err(e) => {
                                prot_toast = Some((format!("授权校验失败：{e}"), true));
                            }
                        }
                    }
                }
                if action_button(ui, "清除授权", false, "") {
                    self.settings_draft.license_code.clear();
                    prot_toast = Some(("已清除授权码，保存配置后生效".into(), false));
                }
                ui.label(
                    RichText::new("卸载 / 关闭自我防护均校验本机有效授权码")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "签发授权码：ransom-guard --gen-license --machine <机器码> --kind license|uninstall --days 365（私钥由 --license-keygen 生成并妥善保管）",
                )
                .size(11.0)
                .color(c_muted()),
            );
        });
        if let Some((msg, err)) = prot_toast {
            self.show_toast(msg, err);
        }
        if open_trial_gate {
            self.trial_gate = true;
        }
    }
}

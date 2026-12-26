//! 防护中心 · 文件保险箱 / File vault

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 保险箱：受保护业务目录白名单 + 托管业务进程（金蝶云 / Redis 等）
    pub(in crate::ui) fn tab_vault(&mut self, ui: &mut egui::Ui, d: &Data) {
        let vault_ok = crate::services::plugin::enabled(&self.settings_draft, "vault");
        let lines = |text: &str| -> Vec<String> {
            text.split(['\n', ',', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        page_header(ui, "文件保险箱", |ui| {
            ui.label(
                RichText::new("只允许指定程序修改重要文件夹")
                    .size(12.0)
                    .color(c_muted()),
            );
        });
        ui.label(
            RichText::new(
                "把财务数据、数据库等重要文件夹锁起来：只有你允许的程序能修改，其它程序一动就会被拦下，被改动的文件自动还原",
            )
            .size(11.5)
            .color(c_muted()),
        );
        if self.settings_draft.esf_native_enabled {
            let (label, col) = if d.esf_native_status.contains("就绪") {
                ("ESF 内核拦截已生效", c_green())
            } else if d.esf_native_status.contains("失败")
                || d.esf_native_status.contains("退出")
            {
                ("ESF 内核拦截未生效", c_red())
            } else {
                ("ESF 内核拦截启动中", c_muted())
            };
            chip(ui, label, col);
        }
        ui.add_space(10.0);

        if !vault_ok {
            let mut activate = false;
            card(ui, "尚未激活", |ui| {
                ui.label(
                    RichText::new(
                        "文件保险箱是付费功能：现在可以先配置好，激活后才会真正拦截",
                    )
                    .size(12.0)
                    .color(c_text()),
                );
                ui.add_space(4.0);
                field_hint(
                    ui,
                    "在「高级设置 → 授权」中粘贴激活码即可；企业版已包含此功能",
                );
                if action_button_enabled(ui, "前往激活", true, true, "")
                {
                    activate = true;
                }
            });
            if activate {
                self.trial_gate = true;
            }
            ui.add_space(10.0);
        }

        let mut save = false;
        card(ui, "保险箱策略", |ui| {
            ui.add_enabled_ui(vault_ok, |ui| {
                switch_row(
                    ui,
                    "启用文件保险箱",
                    if vault_ok { "开启后立即保护下面的文件夹" } else { "未激活时只保存配置，不会拦截" },
                    &mut self.settings_draft.vault_enabled,
                );
                ui.add_space(6.0);
                ui.label(RichText::new("要保护的文件夹（每行一个）").size(11.5).color(c_muted()));
                ui.add(
                    egui::TextEdit::multiline(&mut self.vault_dirs_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::symmetric(12.0, 10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new(if cfg!(windows) { "例如 D:\\财务数据" } else { "例如 /Users/你的用户名/财务数据" })
                                .size(13.0)
                                .color(c_muted()),
                        ),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("允许修改的程序（每行一个）").size(11.5).color(c_muted()));
                ui.add(
                    egui::TextEdit::multiline(&mut self.vault_procs_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::symmetric(12.0, 10.0))
                        .font(FontId::proportional(13.0))
                        .hint_text(
                            RichText::new("例如 财务软件、数据库程序的完整路径")
                                .size(13.0)
                                .color(c_muted()),
                        ),
                );
                field_hint(
                    ui,
                    "不填写时，任何程序修改这些文件夹都会被拦下；建议填写程序的完整路径，只写程序名可能被同名程序冒充",
                );
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                save = action_button(
                    ui,
                    "保存保险箱配置",
                    true,
                    "写入配置文件；保险箱开关与白名单立即生效，监控目录需重启后生效",
                );
                if action_button(
                    ui,
                    "立即创建可信副本",
                    false,
                    "为受保护目录内现有文件建立回滚副本，未授权写入后可一键还原",
                ) {
                    let n = crate::engine::recovery::vault::baseline_now(&self.shared);
                    self.show_toast(
                        if n > 0 {
                            format!("已为 {n} 个业务文件建立可信副本")
                        } else {
                            "没有可建立副本的文件（需启用保险箱并完成授权）".to_string()
                        },
                        n == 0,
                    );
                }
            });
        });
        if save {
            let mut clean = self.settings_draft.clone();
            clean.vault_dirs = lines(&self.vault_dirs_text);
            clean.vault_allowed_processes = lines(&self.vault_procs_text);
            let warnings = sanitize_settings(&mut clean);
            match save_settings(&clean) {
                Ok(()) => {
                    self.settings_draft = clean.clone();
                    self.vault_dirs_text = clean.vault_dirs.join("\n");
                    self.vault_procs_text = clean.vault_allowed_processes.join("\n");
                    self.shared.lock().unwrap().settings = clean;
                    self.show_toast(
                        format!(
                            "保险箱配置已保存{}",
                            if warnings.is_empty() {
                                String::new()
                            } else {
                                format!("（{}）", warnings.join("；"))
                            }
                        ),
                        false,
                    );
                }
                Err(e) => self.show_toast(format!("保存保险箱配置失败：{e}"), true),
            }
        }

        ui.add_space(10.0);
        let mut action: Option<(bool, String)> = None;
        let mut remove: Option<usize> = None;
        let mut add_preset: Option<usize> = None;
        let mut add_custom = false;
        let services = self.settings_draft.vault_services.clone();
        card(ui, "托管业务", |ui| {
            ui.label(
                RichText::new("由本程序拉起并监控业务进程；异常退出后自动重启")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (i, p) in crate::engine::recovery::vault::PRESETS.iter().enumerate() {
                    if action_button_enabled(ui, &(format!("添加 {}", p.name)), false, true, p.note)
                    {
                        add_preset = Some(i);
                    }
                }
            });
            ui.add_space(8.0);
            if services.is_empty() {
                ui.label(
                    RichText::new("还没有托管业务，可用上方模板一键添加")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            for (i, svc) in services.iter().enumerate() {
                let state = d.vault_states.iter().find(|s| s.name == svc.name);
                let running = state.map(|s| s.running).unwrap_or(false);
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(9.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(12.0, 9.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&svc.name).size(13.0).strong().color(c_text()));
                            chip(
                                ui,
                                if running { "运行中" } else { "未运行" },
                                if running { c_green() } else { c_muted() },
                            );
                            if let Some(st) = state {
                                ui.label(
                                    RichText::new(format!(
                                        "{}{}",
                                        st.status,
                                        if st.restarts > 0 {
                                            format!(" · 自动拉起 {} 次", st.restarts)
                                        } else {
                                            String::new()
                                        }
                                    ))
                                    .size(10.5)
                                    .color(c_muted()),
                                );
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if action_button_enabled(ui, if running { "停止" } else { "启动" }, false, true, "")
                                {
                                    action = Some((!running, svc.name.clone()));
                                }
                                if action_button_enabled(ui, "移除", false, true, "")
                                {
                                    remove = Some(i);
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} · 工作目录 {} · 自动启动 {}",
                                truncate(&svc.display(), 90),
                                if svc.work_dir.is_empty() { "-" } else { &svc.work_dir },
                                if svc.auto_start { "是" } else { "否" }
                            ))
                            .size(10.0)
                            .color(c_muted()),
                        );
                    });
                ui.add_space(6.0);
            }
            ui.add_space(4.0);
            sub_section(
                ui,
                "+",
                "添加自定义业务",
                "填写后点击添加，保存保险箱配置后生效；业务名不可与已有托管项重复",
                |ui| {
                    form_field_row(
                        ui,
                        "业务名称",
                        &mut self.vault_new_name,
                        "例如 财务软件",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "可执行文件",
                        &mut self.vault_new_cmd,
                        "完整路径或命令名，例如 /usr/bin/redis-server",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "启动参数",
                        &mut self.vault_new_args,
                        "参数按空格分隔，可留空",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "工作目录",
                        &mut self.vault_new_dir,
                        "可留空，默认使用当前工作目录",
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        form_label(ui, "启动方式");
                        checkbox(ui, &mut self.vault_new_auto, "添加后自动启动");
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        form_label(ui, "操作");
                        add_custom = action_button(
                            ui,
                            "添加业务",
                            true,
                            "添加到托管列表，保存保险箱配置后生效",
                        );
                        ui.label(
                            RichText::new("业务名重复时不会重复添加")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                },
            );
        });

        if let Some(i) = add_preset {
            let p = crate::engine::recovery::vault::PRESETS[i];
            if !self
                .settings_draft
                .vault_services
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(p.name))
            {
                self.settings_draft.vault_services.push(VaultService {
                    name: p.name.to_string(),
                    command: p.command.to_string(),
                    args: p.args.iter().map(|a| a.to_string()).collect(),
                    work_dir: String::new(),
                    auto_start: true,
                });
                for proc in p.processes {
                    if !self
                        .settings_draft
                        .vault_allowed_processes
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(proc))
                    {
                        self.settings_draft
                            .vault_allowed_processes
                            .push((*proc).to_string());
                    }
                }
                self.vault_procs_text =
                    self.settings_draft.vault_allowed_processes.join("\n");
                self.show_toast(format!("已添加 {} 模板，请按实际安装路径修改后保存", p.name), false);
            } else {
                self.show_toast(format!("{} 已在托管列表中", p.name), true);
            }
        }
        if add_custom {
            let name = self.vault_new_name.trim().to_string();
            let cmd = self.vault_new_cmd.trim().to_string();
            if name.is_empty() || cmd.is_empty() {
                self.show_toast("请填写业务名称与可执行文件路径", true);
            } else if self
                .settings_draft
                .vault_services
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(&name))
            {
                self.show_toast(format!("{name} 已在托管列表中"), true);
            } else {
                self.settings_draft.vault_services.push(VaultService {
                    name,
                    command: cmd,
                    args: self
                        .vault_new_args
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect(),
                    work_dir: self.vault_new_dir.trim().to_string(),
                    auto_start: self.vault_new_auto,
                });
                self.vault_new_name.clear();
                self.vault_new_cmd.clear();
                self.vault_new_args.clear();
                self.vault_new_dir.clear();
                self.show_toast("已添加自定义业务，保存保险箱配置后生效", false);
            }
        }
        if let Some(i) = remove {
            if i < self.settings_draft.vault_services.len() {
                let name = self.settings_draft.vault_services.remove(i).name;
                self.show_toast(format!("已移除 {name}，保存后生效"), false);
            }
        }
        if let Some((start, name)) = action {
            let result = if start {
                crate::engine::recovery::vault::start(&self.shared, &name)
            } else {
                crate::engine::recovery::vault::stop(&self.shared, &name)
            };
            match result {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(e, true),
            }
        }

        ui.add_space(10.0);
        card(ui, "最近保险箱拦截", |ui| {
            let hits: Vec<&Alert> = d
                .alerts
                .iter()
                .filter(|a| a.category == "保险箱")
                .take(6)
                .collect();
            if hits.is_empty() {
                ui.label(
                    RichText::new("暂无未授权写入记录")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            for a in hits {
                ui.horizontal_wrapped(|ui| {
                    chip(ui, a.severity.label(), severity_color(a.severity));
                    ui.label(RichText::new(&a.time).size(10.5).color(c_muted()));
                    ui.label(RichText::new(&a.title).size(11.5).color(c_text()));
                });
                ui.label(RichText::new(truncate(&a.detail, 160)).size(10.5).color(c_muted()));
                ui.add_space(4.0);
            }
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "运行状态：{} · 最近操作：{}",
                if d.vault_states.iter().any(|s| s.running) {
                    "托管业务运行中"
                } else {
                    "暂无托管业务运行"
                },
                if d.vault_message.is_empty() {
                    "-"
                } else {
                    &d.vault_message
                }
            ))
            .size(10.5)
            .color(c_muted()),
        );
    }
}

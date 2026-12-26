//! 安全日志 · 处置记录与恢复工具 / Response & recovery

#[allow(unused_imports)]
use crate::ui::*;

mod evidence;
mod keys;
mod rescue;
#[allow(unused_imports)]
pub(in crate::ui) use self::{evidence::*, keys::*, rescue::*};

impl RansomGuardApp {
    pub(in crate::ui) fn tab_response(&mut self, ui: &mut egui::Ui, d: &Data) {
        page_header(ui, "处置记录", |ui| {
            ui.label(
                RichText::new(format!("共 {} 条", d.auto_log.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("自动处置与手动操作结果，最新在前")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);
        card(ui, "处置记录", |ui| {
            if d.auto_log.is_empty() {
                empty_rich(ui, Icon::Reply, "暂无处置记录", "发生自动拦截或手动操作后会显示在这里");
            } else {
                for line in d.auto_log.iter().rev().take(8) {
                    log_entry_row(ui, line);
                }
                if d.auto_log.len() > 8 {
                    hint(ui, format!("仅显示最近 8 条，共 {} 条", d.auto_log.len()));
                }
            }
        });
        ui.add_space(10.0);
        // 备份与快照检查：可用快照优先于任何解密尝试
        self.backup_card(ui, d);
        // 家族识别与解密器匹配：后缀 + 勒索信 → 解密器 / 执法渠道建议
        self.family_card(ui, d);
        // 应急处置：中毒后结束进程、隔离文件、停用自启动并回滚可信副本
        if self.remediation_plan.is_none() {
            self.remediation_plan = Some(remediate::plan(&self.shared));
        }
        if !self.quarantine_loaded {
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
        }
        let (p_count, f_count, s_count, v_count, native_allowed, plan_note, actionable) = {
            let p = self.remediation_plan.as_ref().unwrap();
            (
                p.processes.len(),
                p.files.len(),
                p.persistence.len(),
                p.vault_files,
                p.allowed,
                p.note.clone(),
                p.actionable(),
            )
        };
        let mut refresh_plan = false;
        let mut run_dry = false;
        let mut run_real = false;
        let mut refresh_quarantine = false;
        let mut restore_id: Option<String> = None;
        let mut delete_id: Option<String> = None;
        card(ui, "应急处置（中毒后清除）", |ui| {
            ui.horizontal_wrapped(|ui| {
                let items = [
                    ("危险进程", p_count, c_red()),
                    ("可隔离文件", f_count, c_red()),
                    ("可疑自启动", s_count, c_yellow()),
                    ("待回滚副本", v_count, c_accent()),
                ];
                for (label, count, col) in items {
                    ui.label(
                        RichText::new(format!("{label} {count}"))
                            .size(12.0)
                            .strong()
                            .color(if count > 0 { col } else { c_muted() }),
                    );
                    ui.add_space(6.0);
                }
                if native_allowed && actionable {
                    chip(ui, "可处置", c_green());
                } else {
                    chip(ui, "待确认/无动作", c_muted());
                }
            });
            ui.label(
                RichText::new(plan_note)
                    .size(11.5)
                    .color(if native_allowed { c_muted() } else { c_red() }),
            );
            if let Some(p) = self.remediation_plan.as_ref() {
                if !p.processes.is_empty() {
                    let text = p
                        .processes
                        .iter()
                        .take(4)
                        .map(|x| format!("{} (PID {})", x.name, x.pid))
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("进程: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
                if !p.persistence.is_empty() {
                    let text = p
                        .persistence
                        .iter()
                        .take(5)
                        .map(|x| x.name.clone())
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("自启动: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
                if !p.files.is_empty() {
                    let text = p
                        .files
                        .iter()
                        .take(3)
                        .map(|x| {
                            x.rsplit(['/', '\\'])
                                .next()
                                .unwrap_or(x.as_str())
                                .to_string()
                        })
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("隔离目标: {text}"))
                            .size(11.0)
                            .color(c_text()),
                    );
                }
            }
            ui.add_space(4.0);
            let mut can_run = false;
            ui.horizontal_wrapped(|ui| {
                if action_button_enabled(ui, "刷新计划", false, true, "")
                {
                    refresh_plan = true;
                }
                if action_button_enabled(ui, "预演", false, true, "只列出将执行的步骤，不产生真实动作")
                {
                    run_dry = true;
                }
                checkbox(ui,
                    &mut self.remediation_confirm,
                    RichText::new("我确认结束进程并隔离文件").size(11.5),
                );
                can_run = self.remediation_confirm && native_allowed && actionable;
                if ui
                    .add_enabled(
                        can_run,
                        egui::Button::new(
                            RichText::new("一键清除")
                                .size(11.5)
                                .color(if can_run { c_red() } else { c_muted() }),
                        )
                        .rounding(Rounding::same(6.0)),
                    )
                    .on_hover_text("结束危险进程、隔离可执行文件、停用自启动并回滚保险箱副本")
                    .clicked()
                    && can_run
                {
                    run_real = true;
                }
            });
            if !self.remediation_reports.is_empty() {
                ui.add_space(6.0);
                for step in self.remediation_reports.iter().take(20) {
                    ui.label(
                        RichText::new(format!(
                            "{} {}：{}",
                            if step.ok { "✓" } else { "✕" },
                            step.title,
                            step.detail
                        ))
                        .size(11.0)
                        .color(if step.ok { c_green() } else { c_red() }),
                    );
                }
            }
            ui.add_space(6.0);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("隔离区 {} 个文件", self.quarantine_items.len()))
                        .size(12.0)
                        .strong()
                        .color(c_text()),
                );
                if action_button_enabled(ui, "刷新", false, true, "")
                {
                    refresh_quarantine = true;
                }
            });
            if self.quarantine_items.is_empty() {
                ui.label(
                    RichText::new("隔离区为空；执行清除后恶意可执行文件会备份到这里，可随时恢复")
                        .size(11.0)
                        .color(c_muted()),
                );
            } else {
                for item in self.quarantine_items.iter().take(12) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        // 路径与原因可能很长：左列限制宽度并截断 / 换行，避免把卡片横向撑破
                        const BTN_W: f32 = 128.0;
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - BTN_W).max(160.0));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(truncate(&item.original, 90))
                                        .size(11.0)
                                        .color(c_text()),
                                )
                                .truncate(true),
                            )
                            .on_hover_text(&item.original);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{}{}",
                                        item.when,
                                        if item.reason.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" · {}", item.reason)
                                        }
                                    ))
                                    .size(10.5)
                                    .color(c_muted()),
                                )
                                .wrap(true),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if action_button_enabled(ui, "删除", false, true, "")
                            {
                                delete_id = Some(item.id.clone());
                            }
                            if action_button_enabled(ui, "恢复", false, true, "")
                            {
                                restore_id = Some(item.id.clone());
                            }
                        });
                    });
                }
            }
            field_hint(
                ui,
                "处置会结束进程并尝试删除恶意可执行文件；无管理员权限时持久化项可能失败，可复制日志手动处理。隔离文件保留 SHA-256 与原始路径",
            );
        });
        if refresh_plan {
            self.remediation_plan = Some(remediate::plan(&self.shared));
            self.remediation_reports.clear();
            self.remediation_confirm = false;
        }
        if run_dry {
            self.remediation_reports = remediate::execute(&self.shared, true);
        }
        if run_real {
            self.remediation_reports = remediate::execute(&self.shared, false);
            self.remediation_plan = Some(remediate::plan(&self.shared));
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
            self.remediation_confirm = false;
            let ok = self.remediation_reports.iter().all(|s| s.ok);
            self.show_toast(
                if ok {
                    "应急处置完成，已结束进程并隔离文件"
                } else {
                    "应急处置部分失败，请查看步骤详情"
                },
                !ok,
            );
        }
        if refresh_quarantine {
            self.quarantine_items = remediate::list_quarantine();
            self.quarantine_loaded = true;
        }
        if let Some(id) = restore_id {
            match remediate::restore_quarantine(&id) {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(format!("恢复失败: {e}"), true),
            }
            self.quarantine_items = remediate::list_quarantine();
        }
        if let Some(id) = delete_id {
            match remediate::delete_quarantine(&id) {
                Ok(msg) => self.show_toast(msg, false),
                Err(e) => self.show_toast(format!("删除失败: {e}"), true),
            }
            self.quarantine_items = remediate::list_quarantine();
        }
        ui.add_space(8.0);
        let now = chrono::Local::now().timestamp();
        let active: Vec<&Decision> = d.decisions.iter().filter(|x| x.active).collect();
        if !active.is_empty() {
            ui.label(
                RichText::new(format!(
                    "生效中的封禁决策（{} 条，TTL 到期自动解除）",
                    active.len()
                ))
                .size(12.5)
                .strong()
                .color(c_accent()),
            );
            ui.add_space(4.0);
            for dec in active {
                egui::Frame::none()
                    .fill(c_card())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&dec.target)
                                    .size(12.5)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "剩余 {} 秒 · {} · 原因: {}",
                                    dec.remaining_secs(now),
                                    bouncer::format_ttl(dec.remaining_secs(now) as u64),
                                    truncate(&dec.reason, 40)
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                            if action_button_enabled(ui, "解除封禁", false, true, "立即解除该 IP 封禁（需二次确认）")
                            {
                                self.confirm = Some(ConfirmAction::Unblock {
                                    id: dec.id,
                                    target: dec.target.clone(),
                                });
                            }
                        });
                    });
                ui.add_space(4.0);
            }
            ui.add_space(6.0);
        }
        ui.add_space(10.0);
        // 专业恢复工具默认收起：内存取证、密钥与明文恢复、C3RB3R 专项、证据封存、DLL 劫持排查
        fold_section(ui, "response_expert", "专业恢复工具", "内存取证与密钥恢复、证据封存、DLL 劫持排查（供技术人员使用）", |ui| {
            self.key_card(ui, d);
            self.rescue_card(ui, d);
            self.known_plaintext_card(ui, d);
            self.seal_card(ui, d);
            self.dll_card(ui, d);
        });
    }
}

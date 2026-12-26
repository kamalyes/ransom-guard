//! 主框架：顶栏、页面容器与浮层调度 / Main frame

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    pub(in crate::ui) fn draw_with_scroll_metrics(
        &mut self,
        ctx: &egui::Context,
    ) -> (egui::Id, egui::Vec2, egui::Rect, f32) {
        ctx.request_repaint_after(Duration::from_millis(UI_REPAINT_MS));

        // 合并后台线程加载完成的进程图标
        let icon_queue = self.proc_icon_loaded.clone();
        if let Ok(mut q) = icon_queue.lock() {
            for (path, handle) in q.drain(..) {
                self.proc_icons.insert(path.clone(), handle);
                self.proc_icon_pending.remove(&path);
            }
        }

        let d = self.snapshot();
        let settings_now = self.shared.lock().unwrap().settings.clone();
        self.desktop_notify_tick(ctx, &d, &settings_now);
        self.desktop_pet(ctx);
        if self.doc_pet_gallery {
            return pet::draw_pet_gallery(ctx);
        }
        if self.big_screen {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.exit_big_screen(ctx);
            } else {
                return self.draw_big_screen(ctx, &d);
            }
        }
        let mut actions: Vec<UiAction> = Vec::new();
        let consumer = shell::is_consumer_tab(self.tab);
        // 统一外壳：顶栏（模块导航）+ 二级页签；旧的专业模式侧栏已整体移除
        self.consumer_top_bar(ctx, &d);
        self.consumer_sub_nav(ctx);
        // 页内主操作固定在顶部：长页面滚动时也能随时处理 / 保存，不必拖到底部
        match self.tab {
            Tab::Home => self.scan_result_action_panel(ctx),
            Tab::Settings => self.settings_save_panel(ctx),
            _ => {}
        }

        // 活动监视页：底部趋势图用独立面板固定在窗口下沿，列表只占剩余高度，
        // 由 egui 分配高度，避免手算预留导致趋势卡被窗口下沿裁切
        // 趋势图只在窗口足够高、未展开进程详情时显示，避免把进程列表挤成一两行
        if self.tab == Tab::Process && ctx.screen_rect().height() >= 980.0 && self.proc_selected.is_none() {
            egui::TopBottomPanel::bottom("proc_trend_panel")
                .frame(
                    egui::Frame::none().fill(c_bg()).inner_margin(egui::Margin {
                        left: shell::page_pad(ctx.screen_rect().width()),
                        right: shell::page_pad(ctx.screen_rect().width()),
                        top: 6.0,
                        bottom: 14.0,
                    }),
                )
                .show(ctx, |ui| {
                    self.proc_chart_h = proc_trend_card(ui, &self.proc_hist, &d);
                });
        }

        // 主内容：普通页面整页统一滚动；活动监视页顶部与底部趋势图固定，仅进程列表独立滚动
        let mut scroll_metrics = None;
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                if consumer {
                    scroll_metrics = Some(self.consumer_body(ui, &d));
                    return;
                }
                if self.tab == Tab::Process {
                    let pad = shell::page_pad(ui.available_width());
                    egui::Frame::none()
                        .inner_margin(egui::Margin { left: pad, right: pad, top: 18.0, bottom: 14.0 })
                        .show(ui, |ui| {
                            self.tab_process(ui, &d);
                        });
                    scroll_metrics = self.proc_scroll_metrics.take();
                    return;
                }
                let mut scroll = egui::ScrollArea::vertical()
                    .id_source("main_scroll")
                    .auto_shrink([false, false]);
                if self.doc_shots.is_some() {
                    // 文档截图默认从页面顶部展示；RANSOM_GUARD_DOC_SCROLL=<像素> 截下半部分
                    let off = std::env::var("RANSOM_GUARD_DOC_SCROLL").ok().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                    scroll = scroll.vertical_scroll_offset(off);
                }
                let out = scroll
                    .show(ui, |ui| {
                        let pad = shell::page_pad(ui.available_width());
                        ui.add_space(18.0);
                        ui.horizontal(|ui| {
                            ui.add_space(pad);
                            ui.vertical(|ui| {
                                ui.set_width((ui.available_width() - pad).max(200.0));
                                match self.tab {
                                    Tab::Home => self.tab_home(ui, &d),
                                    Tab::Quarantine => self.tab_quarantine(ui, &d),
                                    Tab::Protect => self.tab_protect(ui, &d),
                                    Tab::Flow => self.tab_flow(ui, ctx, &d),
                                    Tab::Alerts => self.tab_alerts(ui, &d, &mut actions),
                                    Tab::Checks => self.tab_checks(ui, &d),
                                    Tab::Canaries => self.tab_canaries(ui, &d),
                                    Tab::Intel => self.tab_intel(ui, &d),
                                    Tab::Process => self.tab_process(ui, &d),
                                    Tab::Virus => self.tab_virus(ui, &d),
                                    Tab::Behavior => self.tab_behavior(ui, &d),
                                    Tab::Network => self.tab_network(ui, &d),
                                    Tab::Vault => self.tab_vault(ui, &d),
                                    Tab::Response => self.tab_response(ui, &d),
                                    Tab::ScanLog => self.tab_scanlog(ui, &d),
                                    Tab::Settings => self.tab_settings(ui),
                                    Tab::Shred => self.tab_shred(ui, &d),
                                    Tab::Startup => self.tab_startup(ui, &d),
                                    Tab::Privacy => self.tab_privacy(ui, &d),
                                }
                            });
                        });
                        ui.add_space(14.0);
                    });
                scroll_metrics = Some((
                    out.id,
                    out.content_size,
                    out.inner_rect,
                    out.state.offset.y,
                ));
            });

        // 敌情全屏锁定：存在未处理的严重（Critical）告警且防护开启时，强制红色应急预警
        let crit_unacked: Vec<&Alert> = d
            .alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == Severity::Critical)
            .collect();
        let max_crit_id = crit_unacked.iter().map(|a| a.id).max().unwrap_or(0);
        // 勒索现场：严重勒索告警触发的真实应急界面（真实证据 + 真实处置）
        let ransom_alert = crit_unacked
            .iter()
            .find(|a| is_ransom_alert(a))
            .map(|a| (*a).clone());
        let ransom_active = settings_now.shield_enabled
            && self.onboarding.is_none()
            && ransom_alert
                .as_ref()
                .map(|a| a.id > self.lock_cleared_for)
                .unwrap_or(false);
        if ransom_active {
            if let Some(a) = &ransom_alert {
                self.draw_ransom_scene(ctx, &d, a, max_crit_id, &mut actions);
            }
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        let lockdown = settings_now.shield_enabled
            && !ransom_active
            && !crit_unacked.is_empty()
            && max_crit_id > self.lock_cleared_for
            && self.onboarding.is_none();
        if lockdown {
            let mut ack_all = false;
            let mut go_alerts = false;
            let screen = ctx.screen_rect();
            let t = ctx.input(|i| i.time) as f32;
            egui::Area::new(egui::Id::new("lockdown"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    let p = ui.painter_at(rect);
                    draw_lockdown_bg(&p, rect, t);

                    let top = rect.top() + 34.0;
                    let bottom = rect.bottom() - 34.0;
                    let title_h = (rect.width() / 15.0).clamp(34.0, 62.0);
                    let blink = ((t * 6.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    let title_col =
                        mix(c_text(), c_red(), 0.45 + blink * 0.35);
                    let jitter = if ((t * 7.3) as i64) % 11 == 0 { 5.0 } else { 0.0 };
                    let title_pos = egui::pos2(rect.center().x, top + title_h * 0.5);
                    let title_font = FontId::proportional(title_h);
                    p.text(
                        title_pos + egui::vec2(-3.0 - jitter, 0.0),
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font.clone(),
                        with_alpha(c_red(), 170),
                    );
                    p.text(
                        title_pos + egui::vec2(3.0 + jitter, 0.0),
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font.clone(),
                        with_alpha(c_blue(), 120),
                    );
                    p.text(
                        title_pos,
                        Align2::CENTER_CENTER,
                        "敌情警报 · 全屏锁定",
                        title_font,
                        title_col,
                    );
                    p.text(
                        egui::pos2(rect.center().x, top + title_h + 12.0),
                        Align2::CENTER_CENTER,
                        "CRITICAL THREAT LOCKDOWN · RANSOMGUARD 已接管终端 · 正在自动取证与处置",
                        FontId::proportional(12.5),
                        with_alpha(c_red(), 220),
                    );

                    // 巨人小守卫（左侧）
                    let pet_w = (rect.width() * 0.34).clamp(200.0, 440.0);
                    let pet_h = pet_w * 1.16;
                    let zone_top = top + title_h + 34.0;
                    let zone_bot = bottom - 8.0;
                    let pet_rect = egui::Rect::from_center_size(
                        egui::pos2(
                            rect.left() + rect.width() * 0.24,
                            (zone_top + zone_bot) * 0.5,
                        ),
                        egui::vec2(pet_w, pet_h),
                    );
                    draw_racy_pet(&p, pet_rect, t);

                    // 右侧告警详情 + 操作按钮
                    let panel_left = rect.left() + rect.width() * 0.44;
                    let panel_rect = egui::Rect::from_min_max(
                        egui::pos2(panel_left, zone_top + 4.0),
                        egui::pos2(rect.right() - 44.0, zone_bot - 4.0),
                    );
                    ui.allocate_ui_at_rect(panel_rect, |ui| {
                        egui::Frame::none()
                            .fill(c_card())
                            .rounding(Rounding::same(14.0))
                            .stroke(Stroke::new(1.5_f32, with_alpha(c_red(), 200)))
                            .inner_margin(egui::Margin::same(18.0))
                            .show(ui, |ui| {
                                ui.set_width((panel_rect.width() - 36.0).max(200.0));
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(
                                        egui::vec2(9.0, 9.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(r.center(), 4.5, c_red());
                                    ui.label(
                                        RichText::new(format!(
                                            "严重威胁 · {} 条待处理",
                                            crit_unacked.len()
                                        ))
                                        .size(13.0)
                                        .strong()
                                        .color(c_red()),
                                    );
                                });
                                ui.add_space(6.0);
                                let lead = crit_unacked[0];
                                ui.label(RichText::new(&lead.title).size(22.0).strong().color(c_text()));
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(short_text(&lead.detail, 120))
                                        .size(13.0)
                                        .color(c_muted()),
                                );
                                ui.add_space(8.0);
                                let mut meta = format!("{} · {}", lead.time, lead.category);
                                if let Some(pid) = lead.pid {
                                    meta.push_str(&format!(" · PID {pid}"));
                                }
                                if let Some(ip) = &lead.ip {
                                    meta.push_str(&format!(" · IP {ip}"));
                                }
                                ui.label(RichText::new(meta).size(11.5).color(c_muted()));
                                if !lead.attack.is_empty() {
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        for tag in &lead.attack {
                                            chip(ui, tag, c_red());
                                        }
                                    });
                                }
                                if crit_unacked.len() > 1 {
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "另有 {} 条严重告警待确认",
                                            crit_unacked.len() - 1
                                        ))
                                        .size(11.5)
                                        .color(c_muted()),
                                    );
                                }
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(
                                        "自动处置已触发：内存取证 → 冻结可疑进程 → 封禁外联；确认后解除全屏锁定",
                                    )
                                    .size(11.5)
                                    .color(c_yellow()),
                                );
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if action_button_enabled(ui, "已确认 · 解除锁定", false, true, "")
                                    {
                                        ack_all = true;
                                    }
                                    ui.add_space(6.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("进入告警中心").size(13.0).color(c_text()),
                                            )
                                            .fill(mix(c_card(), c_red(), 0.10))
                                            .stroke(Stroke::new(1.0_f32, with_alpha(c_red(), 180)))
                                            .rounding(Rounding::same(8.0))
                                            .min_size(egui::vec2(130.0, 34.0)),
                                        )
                                        .clicked()
                                    {
                                        go_alerts = true;
                                    }
                                });
                            });
                    });
                });
            if ack_all || go_alerts {
                self.lock_cleared_for = max_crit_id;
            }
            if go_alerts {
                self.tab = Tab::Alerts;
            }
            if ack_all {
                for a in &crit_unacked {
                    actions.push(UiAction::Ack(a.id));
                }
            }
            ctx.request_repaint_after(Duration::from_millis(16));
        }

        // 首次启动引导：模态分步卡片，自动切到对应页面；完成或跳过后写入配置不再弹出
        if let Some(step) = self.onboarding {
            let total = ONBOARDING_STEPS.len();
            let cur = &ONBOARDING_STEPS[step.min(total - 1)];
            let mut go_prev = false;
            let mut go_next = false;
            let mut abort = false;
            // 跟随步骤切换页面，让用户看到真实界面而不是纯说明
            if self.tab != cur.tab {
                self.tab = cur.tab;
            }
            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("onboarding"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        Rounding::same(0.0),
                        Color32::from_black_alpha(120),
                    );
                    let card_w = 460.0_f32.min(rect.width() - 32.0);
                    let card_rect =
                        egui::Rect::from_center_size(rect.center(), egui::vec2(card_w, 276.0));
                    ui.allocate_ui_at_rect(card_rect, |ui| {
                        egui::Frame::window(&ctx.style())
                            .fill(c_card())
                            .stroke(Stroke::new(1.0_f32, c_accent()))
                            .rounding(Rounding::same(14.0))
                            .inner_margin(egui::Margin::same(18.0))
                            .show(ui, |ui| {
                                ui.set_width(card_w - 36.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "新手引导 · 第 {}/{} 步",
                                            step + 1,
                                            total
                                        ))
                                        .size(11.5)
                                        .color(c_muted()),
                                    );
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            for i in (0..total).rev() {
                                                let col = if i == step {
                                                    c_accent()
                                                } else {
                                                    c_border()
                                                };
                                                let (r, _) = ui.allocate_exact_size(
                                                    egui::vec2(7.0, 7.0),
                                                    egui::Sense::hover(),
                                                );
                                                ui.painter().circle_filled(r.center(), 3.5, col);
                                            }
                                        },
                                    );
                                });
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(cur.title).size(17.0).strong().color(c_text()),
                                );
                                ui.add_space(4.0);
                                ui.label(RichText::new(cur.lead).size(12.0).color(c_muted()));
                                ui.add_space(8.0);
                                for p in cur.points.iter() {
                                    ui.label(
                                        RichText::new(format!("• {p}")).size(11.5).color(c_text()),
                                    );
                                }
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if action_button_enabled(ui, "跳过引导", false, true, "不再自动弹出，可在设置页重新打开")
                                    {
                                        abort = true;
                                    }
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            let last = step + 1 >= total;
                                            if action_button_enabled(ui, if last {
                                                            "开始使用"
                                                        } else {
                                                            "下一步"
                                                        }, true, true, "")
                                            {
                                                go_next = true;
                                            }
                                            if step > 0
                                                && action_button_enabled(ui, "上一步", false, true, "")
                                            {
                                                go_prev = true;
                                            }
                                        },
                                    );
                                });
                            });
                    });
                });
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                abort = true;
            }
            let finished = go_next && step + 1 >= total;
            if abort || finished {
                self.onboarding = None;
                let saved = {
                    let mut g = self.shared.lock().unwrap();
                    g.settings.onboarded = true;
                    g.settings.clone()
                };
                self.settings_draft.onboarded = true;
                // 写盘失败不影响本次使用，下次启动会再次提示
                let _ = save_settings(&saved);
                self.show_toast(
                    if finished {
                        "引导已完成，可在设置页重新查看"
                    } else {
                        "引导已关闭，可在设置页重新打开"
                    },
                    false,
                );
            } else if go_next || ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.onboarding = Some((step + 1).min(total - 1));
            } else if go_prev {
                self.onboarding = Some(step.saturating_sub(1));
            }
        }

        // 体验期结束：弹出激活窗口（Esc 不关闭，可点「稍后处理」继续只读模式）
        if self.trial_gate {
            match trial::current() {
                Some(ent) => {
                    let _ = self.draw_trial_gate(ctx, &ent);
                }
                None => self.trial_gate = false,
            }
        }

        // 安全密码：受保护操作待验证
        self.draw_password_gate(ctx);

        // 手动处置二次确认（全屏遮罩，阻止误触后台）
        if let Some(pending) = self.confirm.clone() {
            let mut choice: Option<bool> = None;
            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("confirm_modal"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, 0.0))
                .movable(false)
                .show(ctx, |ui| {
                    let (rect, backdrop) =
                        ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        Rounding::same(0.0),
                        Color32::from_black_alpha(128),
                    );
                    if backdrop.clicked() {
                        choice = Some(false);
                    }
                    let modal_w = 380.0;
                    let modal_rect = egui::Rect::from_min_size(
                        egui::pos2(
                            rect.center().x - modal_w / 2.0,
                            rect.center().y - 105.0,
                        ),
                        egui::vec2(modal_w, 210.0),
                    );
                    ui.allocate_ui_at_rect(modal_rect, |ui| {
                        egui::Frame::window(&ctx.style())
                            .fill(c_card())
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .rounding(Rounding::same(12.0))
                            .show(ui, |ui| {
                                ui.set_width(modal_w - 24.0);
                                ui.add_space(4.0);
                                match &pending {
                                    ConfirmAction::Kill { pid, name } => {
                                        ui.label(
                                            RichText::new("结束目标进程")
                                                .size(15.0)
                                                .strong()
                                                .color(c_red()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!("PID {} · {}", pid, name))
                                                .size(12.5)
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "进程会被立即终止，未保存的数据可能丢失",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Block { ip } => {
                                        ui.label(
                                            RichText::new("封禁出站 IP")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(ip).size(13.0).strong().color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将阻断该 IP 的全部出站连接，需管理员 / root 权限",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Unblock { id, target } => {
                                        ui.label(
                                            RichText::new("解除 IP 封禁")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!("#{id} · {target}"))
                                                .size(13.0)
                                                .strong()
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将立即删除对应防火墙/路由封禁规则，该 IP 可恢复外联",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::InstallPatches => {
                                        ui.label(
                                            RichText::new("安装系统更新 / 打补丁")
                                                .size(15.0)
                                                .strong()
                                                .color(c_accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "将调用系统更新接口扫描并安装全部可用更新",
                                            )
                                            .size(12.5)
                                            .strong()
                                            .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "需要管理员 / root 权限；部分更新安装后需要重启生效，操作会写入审计日志",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Shred { files, bytes } => {
                                        ui.label(
                                            RichText::new("粉碎文件")
                                                .size(15.0)
                                                .strong()
                                                .color(c_red()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!("{files} 个文件 · {}", fmt_size(*bytes)))
                                                .size(13.0)
                                                .strong()
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new("文件会被覆盖后删除，无法从回收站或恢复软件找回，此操作不可撤销")
                                                .size(11.5)
                                                .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::ClearAlerts { count } => {
                                        ui.label(RichText::new("清空全部安全事件").size(15.0).strong().color(c_red()));
                                        ui.add_space(4.0);
                                        ui.label(RichText::new(format!("共 {count} 条")).size(13.0).strong().color(c_text()));
                                        ui.label(
                                            RichText::new("清空后无法找回；需要留档请先「导出报告」。审计日志不受影响")
                                                .size(11.5)
                                                .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::ClearQuarantine { count } => {
                                        ui.label(RichText::new("清空隔离区").size(15.0).strong().color(c_red()));
                                        ui.add_space(4.0);
                                        ui.label(RichText::new(format!("{count} 个隔离文件")).size(13.0).strong().color(c_text()));
                                        ui.label(
                                            RichText::new("文件会被彻底删除，之后无法再恢复；怀疑是误报的请先单独恢复")
                                                .size(11.5)
                                                .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::DisableStartup { item } => {
                                        ui.label(RichText::new("禁用启动项").size(15.0).strong().color(c_yellow()));
                                        ui.add_space(4.0);
                                        ui.label(RichText::new(truncate(&item.name, 60)).size(13.0).strong().color(c_text()));
                                        ui.label(RichText::new(truncate(&item.command, 96)).size(11.5).color(c_muted()));
                                        ui.label(
                                            RichText::new("下次开机不再自动运行，程序本身不会被删除；可在「已禁用」里随时恢复")
                                                .size(11.5)
                                                .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::RevokePrivacy { grant } => {
                                        ui.label(RichText::new(format!("撤销「{}」权限", grant.label())).size(15.0).strong().color(c_yellow()));
                                        ui.add_space(4.0);
                                        ui.label(RichText::new(truncate(&grant.display_name(), 60)).size(13.0).strong().color(c_text()));
                                        ui.label(RichText::new(truncate(&grant.client, 96)).size(11.5).color(c_muted()));
                                        ui.label(
                                            RichText::new("撤销后程序再用到这项权限时，系统会重新询问；程序本身不会被删除")
                                                .size(11.5)
                                                .color(c_muted()),
                                        );
                                    }
                                    ConfirmAction::Unshare { path } => {
                                        ui.label(
                                            RichText::new("取消关联文件共享")
                                                .size(15.0)
                                                .strong()
                                                .color(c_yellow()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(truncate(path, 72))
                                                .size(12.5)
                                                .strong()
                                                .color(c_text()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                "将移除匹配的网络共享点；无匹配时停止 SMB 文件共享服务，需管理员 / root 权限",
                                            )
                                            .size(11.5)
                                            .color(c_muted()),
                                        );
                                    }
                                }
                                if d.demo {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("当前为演示模式，确认后不会执行真实处置")
                                            .size(11.5)
                                            .color(c_yellow()),
                                    );
                                }
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    if action_button_enabled(ui, "取消", false, true, "")
                                    {
                                        choice = Some(false);
                                    }
                                    let confirm_label = match &pending {
                                        ConfirmAction::Kill { .. } => "确认结束",
                                        ConfirmAction::Block { .. } => "确认封禁",
                                        ConfirmAction::Unblock { .. } => "确认解除",
                                        ConfirmAction::Unshare { .. } => "确认取消共享",
                                        ConfirmAction::InstallPatches => "确认打补丁",
                                        ConfirmAction::Shred { .. } => "确认粉碎",
                                        ConfirmAction::DisableStartup { .. } => "确认禁用",
                                        ConfirmAction::RevokePrivacy { .. } => "确认撤销",
                                        ConfirmAction::ClearAlerts { .. } | ConfirmAction::ClearQuarantine { .. } => "确认清空",
                                    };
                                    if action_button_enabled(ui, confirm_label, true, true, "")
                                    {
                                        choice = Some(true);
                                    }
                                });
                            });
                    });
                });
            if let Some(ok) = choice {
                if let Some(p) = self.confirm.take() {
                    if ok {
                        match p {
                            ConfirmAction::Kill { pid, .. } => actions.push(UiAction::Kill(pid)),
                            ConfirmAction::Block { ip } => actions.push(UiAction::Block(ip)),
                            ConfirmAction::Unblock { id, .. } => actions.push(UiAction::Unblock(id)),
                            ConfirmAction::Unshare { path } => {
                                actions.push(UiAction::Unshare(path))
                            }
                            ConfirmAction::InstallPatches => {
                                actions.push(UiAction::PatchInstall)
                            }
                            ConfirmAction::Shred { .. } => actions.push(UiAction::Shred),
                            ConfirmAction::DisableStartup { item } => actions.push(UiAction::DisableStartup(item)),
                            ConfirmAction::RevokePrivacy { grant } => actions.push(UiAction::RevokePrivacy(grant)),
                            ConfirmAction::ClearAlerts { .. } => actions.push(UiAction::ClearAlerts),
                            ConfirmAction::ClearQuarantine { .. } => actions.push(UiAction::ClearQuarantine),
                        }
                    }
                }
            }
        }

        // 应用手动操作
        self.apply_actions(actions);

        // 通知：普通操作结果 4 秒后自动消失；带导出文件的通知常驻，点「前往查看」定位文件、点 × 关闭
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.path.is_none() && t.created.elapsed() > Duration::from_secs(4))
        {
            self.toast = None;
        }
        let mut toast_close = false;
        let mut toast_reveal: Option<String> = None;
        if let Some(t) = &self.toast {
            let col = if t.error { c_red() } else { c_green() };
            egui::Area::new(egui::Id::new("toast"))
                .anchor(Align2::RIGHT_BOTTOM, [-18.0, -18.0])
                .order(egui::Order::Foreground)
                .interactable(t.path.is_some())
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(c_card2())
                        .stroke(Stroke::new(1.0_f32, with_alpha(col, 170)))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_max_width(330.0);
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(
                                    egui::vec2(8.0, 8.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(r.center(), 4.0, col);
                                ui.label(
                                    RichText::new(&t.text)
                                        .size(12.5)
                                        .strong()
                                        .color(c_text()),
                                );
                                if t.path.is_some() {
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            if toast_close_btn(ui) {
                                                toast_close = true;
                                            }
                                        },
                                    );
                                } else {
                                    ui.add_space(10.0);
                                }
                            });
                            if let Some(p) = &t.path {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(truncate_left(p, 52))
                                        .size(11.0)
                                        .color(c_muted()),
                                )
                                .on_hover_text(p.as_str());
                                ui.add_space(9.0);
                                if toast_action_btn(ui, "前往查看") {
                                    toast_reveal = Some(p.clone());
                                }
                            }
                        });
                });
            ctx.request_repaint_after(Duration::from_millis(UI_REPAINT_MS));
        }
        if toast_close {
            self.toast = None;
        }
        if let Some(p) = toast_reveal {
            match platform::reveal_path(&p) {
                Ok(m) => self.show_toast(m, false),
                Err(e) => self.show_toast(format!("打开位置失败：{e}"), true),
            }
        }

        // 把设置草稿同步到共享状态
        if self.settings_draft != settings_now {
            let mut g = self.shared.lock().unwrap();
            g.settings = self.settings_draft.clone();
            if !g.settings.shield_enabled {
                g.log("防护预警已暂停".to_string());
            }
        }

        scroll_metrics.expect("central scroll area was not rendered")
    }
}

impl RansomGuardApp {
    /// 桌面通知：窗口不在前台时，把新出现的严重 / 高危事件推到系统通知；
    /// 8 秒内的多条事件合并成一条，演示模式与截图模式不通知
    fn desktop_notify_tick(&mut self, ctx: &egui::Context, d: &Data, s: &Settings) {
        let max_id = d.alerts.iter().map(|a| a.id).max().unwrap_or(0);
        let Some(seen) = self.notified_upto else {
            // 首帧只记录基线，不把启动前的历史事件当成新事件
            self.notified_upto = Some(max_id);
            return;
        };
        if max_id <= seen {
            return;
        }
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(false);
        if focused || !s.desktop_notify || s.demo || self.doc_shots.is_some() {
            self.notified_upto = Some(max_id);
            return;
        }
        let fresh: Vec<&Alert> = d
            .alerts
            .iter()
            .filter(|a| a.id > seen && !a.acknowledged && matches!(a.severity, Severity::Critical | Severity::High))
            .collect();
        if fresh.is_empty() {
            self.notified_upto = Some(max_id);
            return;
        }
        if self.notify_last.is_some_and(|t| t.elapsed() < Duration::from_secs(8)) {
            // 合并窗口内先攒着，窗口结束后一并通知
            return;
        }
        self.notified_upto = Some(max_id);
        self.notify_last = Some(Instant::now());
        let (title, body) = desktop_notice(&fresh);
        crate::platform::notify::desktop(&title, &body);
    }
}

/// 组装通知文案：以最严重、最新的一条为主，附带自动处置结果与合并条数
fn desktop_notice(fresh: &[&Alert]) -> (String, String) {
    let critical = fresh.iter().any(|a| a.severity == Severity::Critical);
    let lead = fresh
        .iter()
        .filter(|a| !critical || a.severity == Severity::Critical)
        .max_by_key(|a| a.id)
        .copied()
        .unwrap_or(fresh[0]);
    let title = if critical { "Ransom Guard · 拦截到严重威胁" } else { "Ransom Guard · 发现高危事件" };
    let mut body = lead.title.clone();
    if !lead.auto_action.is_empty() {
        body.push_str(&format!("（已自动处置：{}）", lead.auto_action));
    }
    if fresh.len() > 1 {
        body.push_str(&format!(" 等 {} 条事件", fresh.len()));
    }
    (title.to_string(), body)
}

#[cfg(test)]
mod desktop_notice_tests {
    use super::*;

    fn alert(id: u64, sev: Severity, title: &str, action: &str) -> Alert {
        Alert {
            id,
            time: String::new(),
            severity: sev,
            category: "文件".into(),
            title: title.into(),
            detail: String::new(),
            pid: None,
            ip: None,
            auto_action: action.into(),
            acknowledged: false,
            attack: Vec::new(),
        }
    }

    #[test]
    fn critical_leads_and_count_is_merged() {
        let a = alert(1, Severity::High, "可疑服务安装", "");
        let b = alert(2, Severity::Critical, "蜜罐文件被批量改名", "已挂起进程");
        let c = alert(3, Severity::High, "连接黑名单 IP", "");
        let (t, body) = desktop_notice(&[&a, &b, &c]);
        assert!(t.contains("严重威胁"));
        assert!(body.starts_with("蜜罐文件被批量改名"));
        assert!(body.contains("已挂起进程"));
        assert!(body.ends_with("等 3 条事件"));
    }

    #[test]
    fn single_high_alert() {
        let a = alert(7, Severity::High, "连接黑名单 IP", "");
        let (t, body) = desktop_notice(&[&a]);
        assert!(t.contains("高危事件"));
        assert_eq!(body, "连接黑名单 IP");
    }
}

//! 安全工具 · 安全体检 / Security checks

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    pub(in crate::ui) fn tab_checks(&mut self, ui: &mut egui::Ui, d: &Data) {
        page_header(ui, "安全体检", |ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new("检查系统更新、登录记录和防护状态，每 5 分钟自动刷新")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        // 登录与开机审计：谁在什么时间登录、机器何时启动、失败登录次数
        self.sysaudit_card(ui, d);
        ui.add_space(8.0);

        let (auto_patch_enabled, auto_patch_interval) = {
            let s = self.shared.lock().unwrap();
            (
                s.settings.auto_patch_enabled,
                s.settings.auto_patch_interval_hours,
            )
        };
        let ps = &d.patch_status;
        let pstate = if ps.state.is_empty() { "空闲" } else { ps.state.as_str() };
        let pcol = match pstate {
            "成功" => c_green(),
            "失败" => c_red(),
            "扫描中" | "安装中" => c_accent(),
            _ => c_muted(),
        };
        let mut scan_clicked = false;
        let mut install_clicked = false;
        card(ui, "系统更新", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(
                    RichText::new(format!("状态：{pstate}"))
                        .size(12.5)
                        .strong()
                        .color(pcol),
                );
                if ps.available > 0 {
                    ui.label(
                        RichText::new(format!("可用更新：{} 个", ps.available))
                            .size(12.0)
                            .strong()
                            .color(c_yellow()),
                    );
                }
                if !ps.updated_at.is_empty() {
                    ui.label(
                        RichText::new(format!("最近操作：{}", ps.updated_at))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
                if ps.reboot_required {
                    ui.label(
                        RichText::new("安装完成，需要重启系统生效")
                            .size(11.5)
                            .strong()
                            .color(c_yellow()),
                    );
                }
            });
            ui.label(RichText::new(ps.summary()).size(11.5).color(c_muted()));
            if !ps.updates.is_empty() {
                let shown = ps
                    .updates
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" · ");
                ui.label(
                    RichText::new(format!(
                        "可用更新：{shown}{}",
                        if ps.updates.len() > 6 { " …" } else { "" }
                    ))
                    .size(11.0)
                    .color(c_muted()),
                );
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if action_button_enabled(ui, "扫描可用更新", false, !ps.running, "检查系统有没有可用更新")
                {
                    scan_clicked = true;
                }
                if action_button_enabled(ui, "立即打补丁", false, !ps.running, "下载并安装全部可用系统更新（需二次确认）")
                {
                    install_clicked = true;
                }
                ui.label(
                    RichText::new(format!(
                        "自动打补丁：{}（间隔 {} 小时，可在防护设置中调整）",
                        if auto_patch_enabled { "已开启" } else { "未开启" },
                        auto_patch_interval
                    ))
                    .size(11.0)
                    .color(if auto_patch_enabled { c_green() } else { c_muted() }),
                );
            });
            field_hint(
                ui,
                "安装更新需要管理员权限，部分更新要重启后生效；安装失败会产生一条告警",
            );
        });
        if scan_clicked {
            match crate::services::patch::start_scan(&self.shared) {
                Ok(()) => self.show_toast("已开始扫描可用系统更新", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        if install_clicked {
            self.confirm = Some(ConfirmAction::InstallPatches);
        }
        ui.add_space(10.0);

        if !d.posture_error.is_empty() {
            egui::Frame::none()
                .fill(with_alpha(c_yellow(), 26))
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(c_yellow(), 150)))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(format!("安全基线采集异常：{}", d.posture_error))
                                .size(12.5)
                                .color(c_yellow()),
                        );
                    });
                    ui.add_space(8.0);
                });
            ui.add_space(10.0);
        }

        if let Some(p) = &d.posture {
            card(ui, "主机基线", |ui| {
                let hotfix = if p.last_hotfix_id.is_empty() && p.last_hotfix_date.is_empty() {
                    "未获取到最近补丁记录".to_string()
                } else {
                    format!(
                        "{} {}（近 90 天 {} 个）",
                        if p.last_hotfix_id.is_empty() { "-" } else { &p.last_hotfix_id },
                        if p.last_hotfix_date.is_empty() { "-" } else { &p.last_hotfix_date },
                        p.hotfix_recent_90d
                    )
                };
                ui.label(
                    RichText::new(format!(
                        "{} {}（Build {}）",
                        p.os_name, p.os_version, p.os_build
                    ))
                    .size(13.0)
                    .strong()
                    .color(c_text()),
                );
                ui.label(RichText::new(format!("最近补丁：{hotfix}")).size(12.0).color(c_muted()));
                if p.os_build.is_empty() && p.os_name.is_empty() {
                    ui.label(
                        RichText::new("当前环境尚未采集到完整基线信息")
                            .size(12.0)
                            .color(c_muted()),
                    );
                }
                if !p.listening_ports.is_empty() {
                    let ports = p
                        .listening_ports
                        .iter()
                        .take(24)
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.label(
                        RichText::new(format!(
                            "监听端口：{}{}",
                            ports,
                            if p.listening_ports.len() > 24 { " …" } else { "" }
                        ))
                        .size(11.5)
                        .color(c_muted()),
                    );
                }
                if !d.posture_at.is_empty() {
                    ui.label(
                        RichText::new(format!("最近自检时间：{}", d.posture_at))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(10.0);
        }

        let critical = d
            .checks
            .iter()
            .filter(|c| c.severity == Severity::Critical)
            .count();
        let high = d
            .checks
            .iter()
            .filter(|c| c.severity == Severity::High)
            .count();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "自检项 {} 项（严重 {} · 高危 {}）",
                    d.checks.len(),
                    critical,
                    high
                ))
                .size(13.0)
                .strong()
                .color(if critical > 0 {
                    c_red()
                } else if high > 0 {
                    c_yellow()
                } else {
                    c_green()
                }),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("严重/高危项会同步进入告警中心并影响综合风险分")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        if d.checks.is_empty() {
            card(ui, "自检结果", |ui| {
                ui.label(
                    RichText::new("未发现明显安全基线风险，继续保持补丁更新与暴露面收敛")
                        .size(13.0)
                        .color(c_green()),
                );
            });
            return;
        }

        let mut items = d.checks.clone();
        items.sort_by_key(|c| std::cmp::Reverse(c.severity.weight()));
        for c in &items {
            let col = severity_color(c.severity);
            let resp = egui::Frame::none()
                .fill(c_card())
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(col, 130)))
                .show(ui, |ui| {
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(c.severity.label())
                                .size(11.0)
                                .strong()
                                .color(col),
                        );
                        ui.label(
                            RichText::new(format!("[{}]", c.category))
                                .size(11.0)
                                .color(c_muted()),
                        );
                        ui.label(
                            RichText::new(&c.title)
                                .size(13.5)
                                .strong()
                                .color(c_text()),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 12.0).max(200.0));
                            ui.label(
                                RichText::new(&c.detail)
                                    .size(12.0)
                                    .color(c_muted()),
                            );
                            ui.label(
                                RichText::new(format!("建议：{}", c.advice))
                                    .size(12.0)
                                    .color(c_blue()),
                            );
                        });
                    });
                    ui.add_space(10.0);
                });
            let click = resp.response.interact(egui::Sense::click());
            hover_hint(ui, &click, 10.0);
            if click.clicked() {
                self.tab = Tab::Alerts;
            }
            ui.add_space(8.0);
        }
    }

    /// 登录与开机审计：开机时刻、在线会话、最近登录/开关机记录与失败登录
    pub(in crate::ui) fn sysaudit_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let report = d.sysaudit.clone();
        let message = d.sysaudit_message.clone();
        let running = d.sysaudit_running;
        // 首次进入页面自动执行快速审计，深度失败登录统计仍由按钮手动触发
        let auto_started = report.is_none() && !running && message.is_empty();
        let loading = running || auto_started;
        let mut run_fast = auto_started;
        let mut run_deep = false;
        card(ui, "登录与开机记录", |ui| {
            if loading {
                ui.label(RichText::new("正在读取登录与开机记录…").size(11.0).color(c_muted()));
                ui.add_space(4.0);
            }
            ui.add_space(4.0);

            // 四个指标块：开机时刻 / 已运行 / 在线会话 / 失败登录
            let tiles: [(&str, String, Color32, String); 4] = match report.as_ref() {
                Some(r) => [
                    (
                        "开机时刻",
                        r.boot.clone().unwrap_or_else(|| "未取到".to_string()),
                        if r.boot.is_some() { c_accent() } else { c_muted() },
                        r.platform.clone(),
                    ),
                    ("已运行", r.uptime.clone(), c_text(), "距本次开机".to_string()),
                    (
                        "在线会话",
                        format!("{} 人", r.current_users.len()),
                        if r.current_users.is_empty() { c_muted() } else { c_green() },
                        if r.current_users.is_empty() {
                            "当前无登录".to_string()
                        } else {
                            r.current_users.join("、")
                        },
                    ),
                    (
                        "失败登录",
                        match r.failures {
                            Some(n) => format!("{n} 次"),
                            None => "未统计".to_string(),
                        },
                        match r.failures {
                            Some(0) => c_green(),
                            Some(_) => c_red(),
                            None => c_muted(),
                        },
                        if r.failures.is_none() {
                            "点击「统计失败登录」获取".to_string()
                        } else {
                            r.failure_window.clone()
                        },
                    ),
                ],
                None => [
                    (
                        "开机时刻",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "已运行",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "在线会话",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        if loading { "正在读取系统信息" } else { "等待采集" }.to_string(),
                    ),
                    (
                        "失败登录",
                        if loading { "采集中…" } else { "—" }.to_string(),
                        c_muted(),
                        "点击「统计失败登录」获取".to_string(),
                    ),
                ],
            };
            audit_kpi_row(ui, &tiles);

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if action_button_enabled(
                    ui,
                    "刷新",
                    false,
                    !loading,
                    "重新读取开机时间和登录记录，通常 1 秒内完成",
                ) {
                    run_fast = true;
                }
                if action_button_enabled(
                    ui,
                    "统计失败登录",
                    false,
                    !loading,
                    "读取系统日志，统计最近 24 小时的失败登录",
                ) {
                    run_deep = true;
                }
                ui.label(
                    RichText::new("统计失败登录要读取系统日志，可能需要几十秒")
                        .size(10.5)
                        .color(with_alpha(c_muted(), 190)),
                );
            });

            // 成功时的摘要与上方指标块重复，只在失败或无结果时显示
            let is_summary = report.as_ref().is_some_and(|r| r.message == message);
            if !message.is_empty() && !is_summary {
                ui.add_space(4.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }

            let Some(r) = report.as_ref() else {
                return;
            };
            if r.sessions.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new("没有读到登录记录，可能记录已被清理或需要管理员权限")
                        .size(10.5)
                        .color(c_muted()),
                );
                return;
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("最近登录与开关机")
                        .size(10.5)
                        .strong()
                        .color(with_alpha(c_muted(), 215)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("共 {} 条 · 最新在前", r.sessions.len()))
                            .size(9.0)
                            .color(with_alpha(c_muted(), 160)),
                    );
                });
            });
            ui.add_space(3.0);
            // 按卡片可用宽度分配列宽，时间列右对齐铺满整行，避免右侧大片空白
            let avail_w = ui.available_width().max(360.0);
            // 预留滚动条宽度，避免列表出现滚动条时与表头列宽错位
            let table_w = (avail_w - 12.0).max(340.0);
            let pad_x = 12.0_f32;
            let gap = 12.0_f32;
            let dot_w = 10.0_f32;
            let status_w = 48.0_f32;
            let user_w = (table_w * 0.18).clamp(88.0, 180.0);
            let tty_w = (table_w * 0.13).clamp(70.0, 140.0);
            let time_w = (table_w - pad_x * 2.0 - gap * 5.0 - dot_w - status_w - user_w - tty_w)
                .max(140.0);
            // 表头与数据行使用同一套列宽：轻量列名 + 细分隔线，不使用厚重色块
            let h_resp = ui.allocate_ui_with_layout(
                egui::vec2(table_w, 24.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_width(table_w);
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.add_space(pad_x);
                    let mut head = |w: f32, text: &str| {
                        ui.add_sized(
                            [w, 16.0],
                            egui::Label::new(
                                RichText::new(text)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 200)),
                            ),
                        );
                    };
                    head(dot_w, "");
                    head(status_w, "状态");
                    head(user_w, "用户");
                    head(tty_w, "终端");
                    ui.allocate_ui_with_layout(
                        egui::vec2(time_w, 16.0),
                        Layout::right_to_left(Align::Center),
                        |ui| {
                            ui.set_width(time_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new("时间与时长")
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                )
                                .truncate(true),
                            );
                        },
                    );
                },
            );
            let h_rect = h_resp.response.rect;
            let line = egui::Rect::from_min_max(
                egui::pos2(h_rect.left() + pad_x, h_rect.bottom() - 1.0),
                egui::pos2(h_rect.right() - pad_x, h_rect.bottom()),
            );
            ui.painter()
                .rect_filled(line, 0.0, with_alpha(c_muted(), 45));
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_source("sysaudit_sessions")
                .max_height(228.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_width(table_w);
                    for (idx, s) in r.sessions.iter().enumerate() {
                        let (color, dot) = match s.status.as_str() {
                            "在线" => (c_green(), "在线"),
                            "重启" => (c_yellow(), "重启"),
                            "关机" => (c_yellow(), "关机"),
                            _ => (with_alpha(c_muted(), 190), "退出"),
                        };
                        let row_bg = ui.painter().add(egui::Shape::Noop);
                        let row = ui.allocate_ui_with_layout(
                            egui::vec2(table_w, 30.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_width(table_w);
                                ui.spacing_mut().item_spacing.x = gap;
                                ui.add_space(pad_x);
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(dot_w, 16.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(rect.center(), 3.0, color);
                                ui.add_sized(
                                    [status_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(dot).size(10.5).strong().color(color),
                                    ),
                                );
                                ui.add_sized(
                                    [user_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(&s.user).size(11.0).color(c_text()),
                                    )
                                    .truncate(true),
                                );
                                ui.add_sized(
                                    [tty_w, 18.0],
                                    egui::Label::new(
                                        RichText::new(s.display_tty())
                                            .size(10.5)
                                            .color(with_alpha(c_muted(), 200)),
                                    )
                                    .truncate(true),
                                );
                                ui.allocate_ui_with_layout(
                                    egui::vec2(time_w, 18.0),
                                    Layout::right_to_left(Align::Center),
                                    |ui| {
                                        ui.set_width(time_w);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(s.display_time())
                                                    .size(10.5)
                                                    .color(with_alpha(c_muted(), 200)),
                                            )
                                            .truncate(true),
                                        );
                                    },
                                );
                            },
                        );
                        let fill = if idx % 2 == 0 {
                            with_alpha(c_card2(), 85)
                        } else {
                            Color32::TRANSPARENT
                        };
                        ui.painter().set(
                            row_bg,
                            egui::Shape::rect_filled(
                                row.response.rect,
                                Rounding::same(6.0),
                                fill,
                            ),
                        );
                        ui.add_space(2.0);
                    }
                });
            if !r.probe_note.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(&r.probe_note)
                        .size(9.5)
                        .color(with_alpha(c_yellow(), 195)),
                );
            }
            if let Some(p) = r.report.as_ref() {
                ui.add_space(1.0);
                report_link(ui, p);
            }
        });
        if !run_fast && !run_deep {
            return;
        }
        {
            let mut t = self.tasks.lock().unwrap();
            if t.sysaudit_running {
                return;
            }
            t.sysaudit_running = true;
        }
        let deep = run_deep;
        let shared = self.shared.clone();
        let tasks = self.tasks.clone();
        std::thread::spawn(move || {
            // 无论成功、失败还是 panic，都必须解除「采集中」，否则按钮会一直禁用
            struct RunningGuard(Arc<Mutex<crate::ui::tasks::UiTasks>>);
            impl Drop for RunningGuard {
                fn drop(&mut self) {
                    if let Ok(mut t) = self.0.lock() {
                        t.sysaudit_running = false;
                        if t.sysaudit_message.is_empty() {
                            t.sysaudit_message = "安全审计未返回结果，请重试".to_string();
                        }
                    }
                }
            }
            let _guard = RunningGuard(tasks.clone());
            match crate::engine::sensors::sysaudit::run_from_ui(deep) {
                Ok(r) => {
                    if let Ok(mut s) = shared.lock() {
                        s.log(r.message.clone());
                    }
                    if let Ok(mut t) = tasks.lock() {
                        t.sysaudit_message = r.message.clone();
                        t.sysaudit = Some(r);
                    }
                }
                Err(e) => {
                    if let Ok(mut t) = tasks.lock() {
                        t.sysaudit_message = format!("安全审计失败: {e}");
                    }
                }
            }
        });
        if !auto_started {
            self.show_toast(
                if deep {
                    "已开始统计失败登录，可能需要几十秒"
                } else {
                    "已开始快速审计"
                },
                false,
            );
        }
    }
}

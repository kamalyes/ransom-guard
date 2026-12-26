//! 高级设置 · 运行信息与在线升级

#[allow(unused_imports)]
use crate::ui::*;

pub(in crate::ui) fn platform_label() -> &'static str {
    match platform::platform_name() {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    }
}

/// 升级进度：版本跳转 + 阶段条 + 动画进度条 + 速度与剩余时间
pub(in crate::ui) fn draw_update_progress(ui: &mut egui::Ui, p: &update::Progress) {
    ui.label(
        RichText::new(format!("v{} → v{}", p.from_version, p.to_version))
            .size(12.0)
            .strong()
            .color(if p.done { c_green() } else { c_accent() }),
    );
    ui.horizontal(|ui| {
        for (i, label) in ["下载", "校验", "安装", "完成"].iter().enumerate() {
            let step = p.phase.step();
            let color = if p.done || i < step {
                c_green()
            } else if i == step {
                c_accent()
            } else {
                c_muted()
            };
            let dot = if p.done || i <= step { "●" } else { "○" };
            ui.label(
                RichText::new(format!("{dot} {label}"))
                    .size(10.5)
                    .color(color),
            );
            if i < 3 {
                ui.label(RichText::new("—").size(10.0).color(c_muted()));
            }
        }
    });
    let text = if p.phase == update::Phase::Downloading {
        let speed = if p.speed_bps > 0 {
            format!("{}/s", fmt_size(p.speed_bps))
        } else {
            "等待数据".to_string()
        };
        let total = if p.total > 0 {
            fmt_size(p.total)
        } else {
            "未知大小".to_string()
        };
        let eta = p.eta_secs();
        if eta > 0 {
            format!(
                "{} / {} · {} · 剩余 {}s",
                fmt_size(p.downloaded),
                total,
                speed,
                eta
            )
        } else {
            format!("{} / {} · {}", fmt_size(p.downloaded), total, speed)
        }
    } else {
        p.phase.label().to_string()
    };
    let bar = egui::ProgressBar::new(p.fraction())
        .animate(!p.done)
        .text(RichText::new(text).size(11.0));
    ui.add(bar.desired_width(f32::INFINITY));
    ui.label(
        RichText::new(&p.message)
            .size(10.5)
            .color(if p.done { c_green() } else { c_muted() }),
    );
}

impl RansomGuardApp {
    /// 运行信息、版本与在线升级
    pub(in crate::ui) fn settings_about(&mut self, ui: &mut egui::Ui) {
        let mut copied_item: Option<String> = None;
        card(ui, "运行信息", |ui| {
            let rows = [
                ("当前版本", format!("v{}", env!("CARGO_PKG_VERSION"))),
                ("运行平台", platform_label().to_string()),
                ("运行状态", "运行中".to_string()),
                ("开发者", "kamalyes · mryu168@163.com".to_string()),
                ("配置文件", config_path().display().to_string()),
                ("审计日志", audit_path().display().to_string()),
            ];
            for (k, v) in rows {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(k).size(12.0).strong().color(c_muted()));
                    if k == "运行状态" {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 4.0, c_green());
                    }
                    if (k == "配置文件" || k == "审计日志")
                        && copyable_label(ui, &v, &v, 12.0, c_text(), false)
                    {
                        copied_item = Some(v.clone());
                    } else if k != "配置文件" && k != "审计日志" {
                        ui.label(RichText::new(&v).size(12.0).color(c_text()));
                    }
                });
                ui.add_space(2.0);
            }
            ui.add_space(6.0);
            if action_button(ui, "重新查看新手引导", false, "重新播放 5 步上手引导，不修改现有配置") {
                self.onboarding = Some(0);
            }
        });
        ui.add_space(10.0);
        let mut check_update = false;
        let mut open_page: Option<String> = None;
        let mut start_upgrade: Option<update::UpdateInfo> = None;
        let mut restart_now = false;
        let mut clean_download_cache = false;
        let update_state = self
            .update_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or(UpdateState::Idle);
        card(ui, "版本与在线升级", |ui| {
            ui.label(
                RichText::new("检查源：GitHub Releases 公共 API（匿名，无需账号）")
                    .size(11.0)
                    .color(c_muted()),
            );
            match &update_state {
                UpdateState::Idle => {
                    ui.label(RichText::new("尚未检查更新").size(11.5).color(c_muted()));
                }
                UpdateState::Checking => {
                    ui.label(RichText::new("正在检查更新…").size(11.5).color(c_accent()));
                }
                UpdateState::Latest(v) => {
                    ui.label(
                        RichText::new(format!("已是最新版本 v{v}"))
                            .size(11.5)
                            .color(c_green()),
                    );
                }
                UpdateState::Available(info) => {
                    ui.label(
                        RichText::new(format!(
                            "发现新版本 v{}（当前 v{}）",
                            info.latest, info.current
                        ))
                        .size(12.0)
                        .strong()
                        .color(c_green()),
                    );
                    if let Some(a) = &info.asset {
                        ui.label(
                            RichText::new(format!(
                                "本平台安装包：{} · {}",
                                a.name,
                                fmt_size(a.size)
                            ))
                            .size(11.0)
                            .color(c_text()),
                        );
                    }
                    if update::installable(info) {
                        ui.label(
                            RichText::new("已通过签名清单与 SHA256 校验，可应用内一键升级")
                                .size(10.5)
                                .color(c_green()),
                        );
                    } else if info.signed {
                        ui.label(
                            RichText::new("清单未提供本平台安装包校验值，请打开下载页手动安装")
                                .size(10.5)
                                .color(c_muted()),
                        );
                    } else {
                        ui.label(
                            RichText::new("该更新来自公共 Release，缺少验签与校验值，仅支持下载页手动安装")
                                .size(10.5)
                                .color(c_muted()),
                        );
                    }
                    ui.label(
                        RichText::new(format!("发布时间：{}", info.published_at))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
                UpdateState::Blocked(reason) => {
                    ui.label(
                        RichText::new(format!("暂不可升级：{reason}"))
                            .size(11.0)
                            .color(c_muted()),
                    );
                }
                UpdateState::Failed(e) => {
                    ui.label(
                        RichText::new(format!("检查失败：{e}"))
                            .size(11.0)
                            .color(c_yellow()),
                    );
                }
                UpdateState::Installing(p) => {
                    draw_update_progress(ui, p);
                    if p.done && self.settings_draft.update_auto_relaunch {
                        let left = self
                            .auto_relaunch_at
                            .map(|at| at.saturating_duration_since(Instant::now()).as_secs())
                            .unwrap_or(0);
                        ui.label(
                            RichText::new(format!("无人值守：{left} 秒后自动重启并启用新版本"))
                                .size(10.5)
                                .color(c_accent()),
                        );
                    }
                }
                UpdateState::UpgradeFailed(e) => {
                    ui.label(
                        RichText::new(format!("升级失败：{e}"))
                            .size(11.0)
                            .color(c_red()),
                    );
                    ui.label(
                        RichText::new("损坏的缓存分片已自动清理，可再次点击「立即检查更新」重试")
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                hint(ui, "开关在「防护设置」页；这里配置细节");
                ui.label(
                    RichText::new("关闭后仍可手动检查")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("升级通道").size(11.0).color(c_muted()));
                for (id, label) in [("stable", "稳定版"), ("beta", "测试版")] {
                    let sel = self.settings_draft.update_channel == id;
                    if ui.selectable_label(sel, label).clicked() {
                        self.settings_draft.update_channel = id.to_string();
                    }
                }
                ui.label(
                    RichText::new("定向 / 灰度版本由签名升级清单下发")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            form_field_row(
                ui,
                "签名清单",
                &mut self.settings_draft.update_manifest_url,
                "https://.../update.rgup（留空用 GitHub Releases）",
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                setting_switch(ui, &mut self.settings_draft.update_auto_install, "自动安装已验签更新");
                ui.label(
                    RichText::new("下载断点续传，SHA256 通过后才安装")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                setting_switch(ui,
                    &mut self.settings_draft.update_auto_relaunch,
                    "安装完成后自动重启",
                );
                setting_switch(ui,
                    &mut self.settings_draft.update_notify,
                    "发现更新时推送钉钉 / 企业微信",
                );
                ui.label(
                    RichText::new("依赖通知总开关，两项同开即全程无人值守")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                setting_switch(ui,
                    &mut self.settings_draft.launch_ui_at_login,
                    "登录后自动打开界面",
                );
                ui.label(
                    RichText::new("后台守护始终开机自启，此处控制桌面界面是否随登录启动")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
            form_field_row(
                ui,
                "升级前 hook",
                &mut self.settings_draft.update_pre_hook,
                "/path/to/pre-upgrade.sh（留空跳过）",
            );
            ui.add_space(6.0);
            form_field_row(
                ui,
                "升级后 hook",
                &mut self.settings_draft.update_post_hook,
                "/path/to/post-upgrade.sh（留空跳过）",
            );
            ui.label(
                RichText::new(
                    "hook 只读取本地配置，注入 RG_STAGE / RG_FROM / RG_TO / RG_ASSET / RG_PLATFORM，签名清单无法下发",
                )
                .size(10.5)
                .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.label(
                RichText::new("本地病毒库升级")
                    .size(12.0)
                    .strong()
                    .color(c_text()),
            );
            ui.add_space(4.0);
            number_row(ui, "病毒库自动更新间隔（小时；开关在「防护设置」）", egui::DragValue::new(&mut self.settings_draft.virus_update_hours)
                        .clamp_range(1..=168));
            form_field_row(
                ui,
                "在线地址",
                &mut self.settings_draft.virus_update_url,
                "https://.../virusdb.json（逗号分隔，支持 RGUP1 签名包）",
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new("签名包先验签再合并，防止在线病毒库被中间人投毒；也可在病毒库页手动导入")
                    .size(10.5)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "操作");
                if action_button(
                    ui,
                    "立即检查更新",
                    true,
                    "查询 GitHub Releases 或签名升级清单",
                ) {
                    check_update = true;
                }
                if let UpdateState::Available(info) = &update_state {
                    if update::installable(info)
                        && action_button(
                            ui,
                            "立即升级",
                            true,
                            "断点续传下载并校验 SHA256，通过后调用系统安装",
                        )
                    {
                        start_upgrade = Some(info.clone());
                    }
                    if action_button(ui, "打开下载页", false, "在浏览器打开 Release 下载页") {
                        open_page = Some(info.page_url.clone());
                    }
                }
                if matches!(&update_state, UpdateState::Installing(p) if p.done)
                    && action_button(ui, "立即重启", true, "重启并启用新版本")
                {
                    restart_now = true;
                }
                if action_button(ui, "清理下载缓存", false, "删除未完成的分片与旧版本缓存") {
                    clean_download_cache = true;
                }
                ui.label(
                    RichText::new(if update::install_supported() {
                        "应用内升级会请求管理员授权覆盖安装"
                    } else {
                        "当前平台仅支持下载页手动升级"
                    })
                    .size(10.5)
                    .color(c_muted()),
                );
            });
        });
        if check_update {
            self.spawn_update_check();
        }
        if let Some(info) = start_upgrade {
            self.spawn_upgrade(info);
        }
        if restart_now {
            update::relaunch();
        }
        if clean_download_cache {
            let freed = update::clean_cache();
            self.show_toast(format!("已清理下载缓存 {}", fmt_size(freed)), false);
        }
        if let Some(url) = open_page {
            match update::open_releases_page(&url) {
                Ok(()) => self.show_toast("已在浏览器打开下载页", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        if let Some(t) = copied_item {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
    }

    /// 后台检查 GitHub Releases / 签名升级清单，结果写入共享状态供界面展示
    pub(in crate::ui) fn spawn_update_check(&self) {
        if let Ok(mut g) = self.update_state.lock() {
            if matches!(*g, UpdateState::Checking) {
                return;
            }
            *g = UpdateState::Checking;
        }
        // 收集规则上下文：机器码、授权编号、通道与签名清单地址
        let ctx = {
            let settings = self.shared.lock().unwrap().settings.clone();
            let (licensed, serial) = match trial::current().as_ref().map(|e| &e.verdict) {
                Some(trial::Verdict::Licensed(info)) => (true, Some(info.serial.clone())),
                _ => (false, None),
            };
            update::CheckContext {
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                machine: license::current_machine_code(),
                license_serial: serial,
                licensed,
                channel: settings.update_channel.clone(),
                manifest_url: settings.update_manifest_url.clone(),
            }
        };
        let state = self.update_state.clone();
        std::thread::spawn(move || {
            let result = update::check_with_context(&ctx);
            if let Ok(mut g) = state.lock() {
                *g = match result {
                    Ok(update::CheckResult::Available(info)) => UpdateState::Available(info),
                    Ok(update::CheckResult::UpToDate { latest }) => UpdateState::Latest(latest),
                    Ok(update::CheckResult::Blocked { reason }) => UpdateState::Blocked(reason),
                    Err(e) => UpdateState::Failed(e),
                };
            }
        });
    }
}

//! 高级设置 · 处置方式与封禁策略

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 处置方式、自动补丁、活动监视
    pub(in crate::ui) fn settings_response(&mut self, ui: &mut egui::Ui) {
        card(ui, "处置方式", |ui| {
            hint(ui, "实时防护、勒索拦截、恶意连接拦截、自动取证等开关统一在「防护设置」页，这里只调整处置细节");
            ui.add_space(8.0);
            form_row(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                form_label(ui, "拦截后");
                let kill = self.settings_draft.auto_kill && !self.settings_draft.auto_suspend;
                if seg_tab(ui, !kill, "冻结进程（可恢复）") {
                    self.settings_draft.auto_suspend = true;
                    self.settings_draft.auto_kill = false;
                }
                if seg_tab(ui, kill, "直接结束进程") {
                    self.settings_draft.auto_suspend = false;
                    self.settings_draft.auto_kill = true;
                }
            });
            ui.add_space(4.0);
            setting_switch(
                ui,
                &mut self.settings_draft.demo,
                "演示模式（仅展示模拟数据，不执行真实处置、不写审计）",
            );
        });
        ui.add_space(10.0);
        card(ui, "定时查杀", |ui| {
            // 开关只在「防护设置」页一处，这里只调频率、时间与范围
            ui.label(
                RichText::new("后台服务按计划自动查杀，发现的威胁按「发现病毒自动隔离」处理；关机错过的计划下次开机补上。开关在「防护设置」页")
                    .size(12.0)
                    .color(c_muted()),
            );
            let on = self.settings_draft.scheduled_scan;
            {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(RichText::new("频率").size(12.5).color(c_muted()));
                    ui.add_space(8.0);
                    for (id, label) in [("daily", "每天"), ("weekly", "每周一")] {
                        let active = self.settings_draft.scheduled_scan_frequency == id;
                        if seg_tab(ui, active, label) && !active {
                            self.settings_draft.scheduled_scan_frequency = id.to_string();
                        }
                    }
                    ui.add_space(16.0);
                    ui.label(RichText::new("时间").size(12.5).color(c_muted()));
                    ui.add(
                        egui::DragValue::new(&mut self.settings_draft.scheduled_scan_hour)
                            .clamp_range(0..=23)
                            .suffix(" 点")
                            .speed(0.2),
                    );
                });
                ui.add_space(6.0);
                switch_row(
                    ui,
                    "使用全盘扫描",
                    "默认快速查杀（下载、桌面、启动项等常见位置）；全盘更彻底，耗时更长",
                    &mut self.settings_draft.scheduled_scan_full,
                );
            }
            let freq = crate::engine::scan::schedule::Frequency::from_setting(&self.settings_draft.scheduled_scan_frequency);
            let mut line = if on {
                format!("下次执行 {}", crate::engine::scan::schedule::describe_next(freq, self.settings_draft.scheduled_scan_hour))
            } else {
                "未开启（在「防护设置」页打开）".to_string()
            };
            if let Some(r) = crate::engine::scan::schedule::last_run() {
                line.push_str(&format!(" · 上次 {}：{}", r.at, r.summary));
            }
            ui.add_space(4.0);
            ui.label(RichText::new(line).size(11.0).color(c_muted()));
        });
        ui.add_space(10.0);
        card(ui, "自动补丁", |ui| {
            setting_switch(ui,
                &mut self.settings_draft.auto_patch_enabled,
                "启用自动打补丁（检测到补丁滞后或周期到期时自动安装系统更新，需管理员 / root 权限）",
            );
            let auto_on = self.settings_draft.auto_patch_enabled;
            ui.add_enabled_ui(auto_on, |ui| {
                number_row(ui, "自动检查并安装间隔（小时）", egui::DragValue::new(&mut self.settings_draft.auto_patch_interval_hours)
                            .clamp_range(1..=168)
                            .speed(1.0));
            });
            field_hint(
                ui,
                "在后台安装系统更新，需要管理员权限；部分更新要重启后生效，每次安装都会写入审计日志",
            );
        });
        ui.add_space(10.0);
        card(ui, "活动监视与异常占用检测", |ui| {
            setting_switch(ui,
                &mut self.settings_draft.activity_monitor_enabled,
                "启用活动监视与异常占用告警（按进程采集 CPU / 内存 / 线程 / 磁盘 / 网络 / 能耗 / GPU）",
            );
            let activity_on = self.settings_draft.activity_monitor_enabled;
            ui.add_enabled_ui(activity_on, |ui| {
                number_row(ui, "持续高 CPU 阈值（单核百分比，多核可超过 100）", egui::DragValue::new(&mut self.settings_draft.activity_cpu_threshold)
                            .clamp_range(10..=6400)
                            .speed(10.0));
                number_row(ui, "单进程内存阈值（MB）", egui::DragValue::new(&mut self.settings_draft.activity_memory_mb)
                            .clamp_range(64..=1_048_576)
                            .speed(128.0));
                number_row(ui, "持续磁盘写入阈值（MB/s，疑似批量加密）", egui::DragValue::new(&mut self.settings_draft.activity_disk_write_mbps)
                            .clamp_range(1..=10_000)
                            .speed(1.0));
                number_row(ui, "持续网络外发阈值（MB/s，疑似数据外泄）", egui::DragValue::new(&mut self.settings_draft.activity_net_tx_mbps)
                            .clamp_range(1..=10_000)
                            .speed(1.0));
                number_row(ui, "持续高 GPU 阈值（百分比，best effort）", egui::DragValue::new(&mut self.settings_draft.activity_gpu_threshold)
                            .clamp_range(10..=100)
                            .speed(5.0));
            });
            field_hint(
                ui,
                "需连续 2 个采集周期命中才告警，最高为高危（不自动处置）；macOS GPU、Windows 网络收发与能耗受平台/权限限制不可用时显示 —",
            );
        });
    }

    /// 突发检测与封禁策略
    pub(in crate::ui) fn settings_burst(&mut self, ui: &mut egui::Ui) {
        card(ui, "突发检测与封禁策略", |ui| {
            ui.add(
                egui::Slider::new(&mut self.settings_draft.burst_threshold, 5..=300)
                    .text("10 秒内文件事件突发阈值"),
            );
            field_hint(ui, "阈值越小越敏感，修改后需重启程序生效");
            ui.add_space(4.0);
            number_row(ui, "出站 IP 封禁 TTL（秒，60–86400，到期自动解除）", egui::DragValue::new(&mut self.settings_draft.block_ttl_secs)
                        .clamp_range(60..=86400)
                        .speed(60.0));
        });
    }
}

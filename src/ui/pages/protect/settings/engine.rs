//! 高级设置 · 威胁情报与驱动拦截

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 云端威胁情报、内存扫描与文件驱动拦截
    pub(in crate::ui) fn settings_intel(&mut self, ui: &mut egui::Ui) {
        let (intel_status, intel_sources, esf_status) = {
            let s = self.shared.lock().unwrap();
            (
                s.intel_status.clone(),
                s.intel.sources.clone(),
                s.esf_stats.summary(),
            )
        };
        let shared_handle = self.shared.clone();
        let mut intel_toast: Option<(String, bool)> = None;
        card(ui, "云端威胁情报、内存扫描与文件驱动拦截", |ui| {
            setting_switch(ui,
                &mut self.settings_draft.intel_enabled,
                "启用云端威胁情报（多源 IOC 匹配 + VirusTotal / AbuseIPDB 在线信誉查询）",
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("内置情报源（勾选后按间隔自动同步；命中情报会生成严重告警并触发钉钉 / 企业微信通知）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            ui.columns(2, |cols| {
                setting_switch(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_malwarebazaar,
                    "MalwareBazaar（样本哈希）",
                );
                setting_switch(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_threatfox,
                    "ThreatFox（C2 / 载荷 IOC）",
                );
                setting_switch(
                    &mut cols[0],
                    &mut self.settings_draft.intel_source_urlhaus,
                    "URLhaus（恶意 URL）",
                );
                setting_switch(
                    &mut cols[1],
                    &mut self.settings_draft.intel_source_tweetfeed,
                    "TweetFeed（X/Twitter 实时 IOC）",
                );
                setting_switch(
                    &mut cols[1],
                    &mut self.settings_draft.intel_source_threatfeeds,
                    "ThreatFeeds.io（免费源聚合）",
                );
            });
            field_hint(
                ui,
                "MalwareBazaar / ThreatFox / URLhaus 需 abuse.ch Auth-Key（在 https://auth.abuse.ch/ 免费申请，三源共用）",
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new("abuse.ch Auth-Key（粘贴后保存配置，未填写时自动跳过三个 abuse.ch 源）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.abusech_auth_key,
                "粘贴 abuse.ch Auth-Key",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("情报自动刷新间隔（小时，1–72）")
                        .size(11.5)
                        .color(c_muted()),
                );
                ui.add(
                    egui::DragValue::new(&mut self.settings_draft.intel_refresh_hours)
                        .clamp_range(1..=72)
                        .speed(1.0),
                );
                ui.label(
                    RichText::new("保存配置后后台自动按新间隔同步")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("自定义 IOC 订阅源（可选；HTTP(S) URL、file:// 或本地绝对路径；JSON / CSV / 纯文本）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.intel_feed_url,
                "https://example.com/iocs.json 或 /path/to/iocs.txt",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("VirusTotal API Key（可选，用于 IP / 文件哈希信誉查询）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.virustotal_api_key,
                "VirusTotal API Key",
                f32::INFINITY,
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("AbuseIPDB API Key（可选，用于 IP 信誉查询）")
                    .size(11.5)
                    .color(c_muted()),
            );
            ui.add_space(2.0);
            text_input(
                ui,
                &mut self.settings_draft.abuseipdb_api_key,
                "AbuseIPDB API Key",
                f32::INFINITY,
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("情报状态：{intel_status}"))
                    .size(11.0)
                    .color(c_muted()),
            );
            if !intel_sources.is_empty() {
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for src in intel_sources.iter().take(8) {
                        let col = match src.status.as_str() {
                            "成功" => c_green(),
                            "跳过" => c_yellow(),
                            _ => c_red(),
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{} · {}", src.name, src.status))
                                    .size(11.0)
                                    .strong()
                                    .color(col),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} IOC · {}",
                                        src.count, src.detail
                                    ))
                                    .size(11.0)
                                    .color(c_muted()),
                                )
                                .truncate(true),
                            );
                        });
                    }
                });
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if action_button_enabled(ui, "同步威胁情报", false, true, "按当前输入框配置同步全部已启用情报源并写入数据目录 intel.json")
                {
                    let shared = shared_handle.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = intel::sync_and_report(&shared) {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!("威胁情报同步失败: {e}"));
                            }
                        }
                    });
                    intel_toast = Some(("已开始同步威胁情报，结果见响应记录".into(), false));
                }
                if action_button_enabled(ui, "扫描取证转储", false, true, "扫描数据目录 forensics/ 下的 .dmp / .txt / .raw / .bin 转储")
                {
                    let shared = shared_handle.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = memscan::scan_forensics_dir(&shared, None) {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!("转储扫描失败: {e}"));
                            }
                        }
                    });
                    intel_toast = Some(("已开始扫描取证转储".into(), false));
                }
                if action_button_enabled(ui, "扫描危险进程内存", false, true, "立即扫描当前被标记为危险的进程内存（Windows / macOS 尽力而为）")
                {
                    match memscan::scan_danger_now(&shared_handle) {
                        Ok(m) => intel_toast = Some((m, false)),
                        Err(e) => intel_toast = Some((e, true)),
                    }
                }
            });
            ui.add_space(8.0);
            hint(ui, "开关在「防护设置」页；这里配置细节");
            setting_switch(ui,
                &mut self.settings_draft.file_guard_enabled,
                "启用 ESF AUTH 文件驱动拦截（诱饵与勒索后缀写入/改名/删除返回 deny）",
            );
            setting_switch(ui,
                &mut self.settings_draft.exec_guard_enabled,
                "启用 ESF AUTH_EXEC 执行拦截（按代码签名策略返回 allow / deny）",
            );
            ui.label(
                RichText::new(format!("ESF 事件流：{esf_status}"))
                    .size(11.0)
                    .color(c_muted()),
            );
            field_hint(
                ui,
                "原生 ESF 需 Apple 特批 entitlement；通过 --esf-feed 接入外部已授权客户端后，AUTH 决策经 --esf-response 返回并由内核强制执行",
            );
        });
        if let Some((msg, err)) = intel_toast {
            self.show_toast(msg, err);
        }
    }

    /// 原生驱动 / ESF helper
    pub(in crate::ui) fn settings_native(&mut self, ui: &mut egui::Ui) {
        let helper = crate::engine::sensors::esf_native::helper_path();
        let native_running = self.shared.lock().unwrap().esf_native_status.clone();
        let mut native_toast: Option<(String, bool)> = None;
        card(
            ui,
            if cfg!(target_os = "macos") {
                "ESF 内核拦截（macOS）"
            } else {
                "内核级文件拦截（Windows）"
            },
            |ui| {
            if !cfg!(target_os = "macos") {
                ui.label(
                    RichText::new(
                        "Windows 内核拦截由 minifilter 驱动实现（drivers/windows/RansomGuardMinifilter）：命中保险箱白名单、诱饵与勒索后缀时直接返回拒绝。驱动需自行用 WDK 构建并完成 Microsoft 驱动签名后才能加载；未安装时轮询监控仍会在加密行为出现后立即挂起 / 结束进程并从可信副本回滚",
                    )
                    .size(11.5)
                    .color(c_text()),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("驱动状态").size(11.5).color(c_muted()));
                    let (text, col) = if native_running.is_empty() {
                        ("未检测（启动后自动检测）", c_muted())
                    } else if native_running.contains("生效") {
                        (native_running.as_str(), c_green())
                    } else if native_running.contains("未安装") {
                        // 未安装驱动属于可选能力，不标红避免误提示
                        (native_running.as_str(), c_muted())
                    } else if native_running.contains("未运行") {
                        (native_running.as_str(), c_yellow())
                    } else {
                        (native_running.as_str(), c_red())
                    };
                    ui.label(RichText::new(text).size(11.5).color(col));
                });
                if action_button_enabled(ui, "刷新驱动状态", false, true, "")
                {
                    let status = platform::minifilter_status();
                    let ok = status.contains("生效");
                    let err = !ok && !status.contains("未安装");
                    self.shared.lock().unwrap().esf_native_status = status.clone();
                    native_toast = Some((status, err));
                }
                field_hint(
                    ui,
                    "安装 / 更新策略：管理员执行 scripts\\install-minifilter.ps1；卸载：scripts\\uninstall-minifilter.ps1；也可由已签名 minifilter 或外部 EDR 输出 JSONL，经 --esf-feed 接入",
                );
                return;
            }
            setting_switch(ui,
                &mut self.settings_draft.esf_native_enabled,
                "启用原生 EndpointSecurity 客户端（内核直接拒绝未授权写入 / 创建 / 改名 / 删除）",
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("helper").size(11.5).color(c_muted()));
                match &helper {
                    Some(p) => {
                        let text = p.display().to_string();
                        if copyable_label(ui, &text, &text, 11.5, c_text(), false) {
                            native_toast = Some((format!("已复制 helper 路径：{text}"), false));
                        }
                    }
                    None => {
                        ui.label(
                            RichText::new(if self.settings_draft.esf_native_enabled {
                                "未找到 RansomGuardESF：运行 scripts/build-esf-macos.sh 或使用安装包"
                            } else {
                                "未内置 RansomGuardESF（可选；启用后需要 Apple 特批 entitlement）"
                            })
                            .size(11.5)
                            .color(if self.settings_draft.esf_native_enabled {
                                c_red()
                            } else {
                                c_muted()
                            }),
                        );
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("运行状态").size(11.5).color(c_muted()));
                let (text, col) = if !native_running.is_empty() {
                    let err = native_running.contains("失败")
                        || native_running.contains("退出")
                        || native_running.contains("未找到");
                    (native_running.as_str(), if err { c_red() } else { c_green() })
                } else if self.settings_draft.esf_native_enabled {
                    ("等待启动（保存配置后拉起 helper）", c_muted())
                } else {
                    ("未启用", c_muted())
                };
                ui.label(RichText::new(text).size(11.5).color(col));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if action_button_enabled(ui, "检测 helper 与 entitlement", false, true, "检查 helper 是否存在、是否带 com.apple.developer.endpoint-security.client")
                {
                    match &helper {
                        Some(p) => {
                            let ent = crate::engine::sensors::esf_native::entitlement_state(p);
                            let ok = ent.contains("已具备");
                            native_toast = Some((format!("{}：{ent}", p.display()), !ok));
                        }
                        None => {
                            native_toast = Some((
                                "未找到 RansomGuardESF，请先构建或使用安装包".into(),
                                true,
                            ));
                        }
                    }
                }
                if action_button_enabled(ui, "停止 helper", false, true, "")
                {
                    match crate::engine::sensors::esf_native::stop() {
                        Ok(m) => native_toast = Some((m, false)),
                        Err(e) => native_toast = Some((e, true)),
                    }
                }
            });
            field_hint(
                ui,
                "helper 需 Apple 特批 entitlement 且以 root 运行（安装器注册守护进程或 sudo）；未接入时由轮询监控兜底，AUTH 事件流仍可通过 --esf-feed 接入",
            );
        });
        if let Some((msg, err)) = native_toast {
            self.show_toast(msg, err);
        }
    }
}

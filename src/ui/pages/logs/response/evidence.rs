//! 处置记录 · 取证封存、家族识别、备份与 DLL 劫持 / Evidence & audits

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 证据封存与校验：复制并读回逐文件校验，写入 SEAL.json + SEAL.sha256
    pub(in crate::ui) fn seal_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let report = d.seal_report.clone();
        let verify = d.seal_verify.clone();
        let mut run_seal = false;
        let mut run_verify = false;
        let mut copied: Option<String> = None;

        let manifest = verify
            .as_ref()
            .map(|v| v.manifest_sha256.clone())
            .or_else(|| report.as_ref().map(|r| r.manifest_sha256.clone()))
            .unwrap_or_default();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "已封存文件",
                report
                    .as_ref()
                    .map(|r| format!("{} 个", r.files))
                    .unwrap_or_else(|| "—".to_string()),
                if report.is_some() { c_green() } else { c_muted() },
                report
                    .as_ref()
                    .map(|r| format!("{} 字节 · 跳过 {} 个非普通文件", r.bytes, r.skipped))
                    .unwrap_or_else(|| "目标必须是新目录".to_string()),
            ),
            (
                "最近校验",
                verify
                    .as_ref()
                    .map(|v| format!("{} 个一致", v.verified_files))
                    .unwrap_or_else(|| "—".to_string()),
                if verify.is_some() { c_green() } else { c_muted() },
                verify
                    .as_ref()
                    .map(|v| format!("元数据项 {} 个", v.skipped))
                    .unwrap_or_else(|| "逐文件重算 SHA-256".to_string()),
            ),
            (
                "清单摘要",
                if manifest.is_empty() {
                    "—".to_string()
                } else {
                    manifest[..16.min(manifest.len())].to_string()
                },
                if manifest.is_empty() { c_muted() } else { c_accent() },
                "SEAL.json SHA-256".to_string(),
            ),
            (
                "封存目录",
                report
                    .as_ref()
                    .map(|_| "已生成".to_string())
                    .unwrap_or_else(|| "未封存".to_string()),
                if report.is_some() { c_green() } else { c_muted() },
                report
                    .as_ref()
                    .and_then(|r| {
                        r.destination
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| "SEAL.json + SEAL.sha256".to_string()),
            ),
        ];

        card(ui, "证据封存与校验", |ui| {
            audit_kpi_row(ui, &tiles);
            ui.add_space(10.0);

            sub_section(
                ui,
                "1",
                "封存证据目录",
                "把静止证据复制到全新目标目录，逐文件读回校验后写入 SEAL.json 与 SEAL.sha256，符号链接与特殊文件只记元数据",
                |ui| {
                    form_field_row(
                        ui,
                        "源目录",
                        &mut self.seal_source,
                        "/path/to/quiescent-evidence",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "新目标目录",
                        &mut self.seal_dest,
                        "必须不存在，不能位于源目录内",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run_seal = action_button(
                            ui,
                            "开始封存",
                            true,
                            "复制到新目录，逐文件读回校验并生成封存清单",
                        );
                        ui.label(
                            RichText::new("源目录需保持静止，复制期间发现变化会立即失败")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                    if let Some(r) = &report {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, "封存完成", c_green());
                                ui.label(
                                    RichText::new(format!(
                                        "{} 个文件 / {} 字节 · 跳过 {} 个非普通文件",
                                        r.files, r.bytes, r.skipped
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            ui.add_space(4.0);
                            let dest_text = r.destination.display().to_string();
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("封存目录").size(10.5).color(c_muted()));
                                if copyable_label(ui, &dest_text, &dest_text, 11.0, c_text(), true) {
                                    copied = Some(dest_text.clone());
                                }
                                if ui
                                    .small_button("打开位置")
                                    .on_hover_text("在系统文件管理器中显示封存目录")
                                    .clicked()
                                {
                                    let _ = crate::platform::reveal_path(&dest_text);
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("清单摘要").size(10.5).color(c_muted()));
                                if copyable_label(
                                    ui,
                                    &r.manifest_sha256,
                                    &r.manifest_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(r.manifest_sha256.clone());
                                }
                            });
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "2",
                "校验封存结果",
                "核对 SEAL.json 摘要并逐文件重新计算 SHA-256，发现篡改、缺失或大小不一致立即失败",
                |ui| {
                    run_verify = form_action_row(
                        ui,
                        "已封存目录",
                        &mut self.seal_verify_dir,
                        "包含 SEAL.json 与 SEAL.sha256 的目录",
                        "校验封存",
                        false,
                        "核对清单摘要并逐文件重新计算 SHA-256",
                    );
                    if let Some(v) = &verify {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, "校验通过", c_green());
                                ui.label(
                                    RichText::new(format!(
                                        "{} 个文件逐字节一致 · 元数据项 {} 个",
                                        v.verified_files, v.skipped
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("清单摘要").size(10.5).color(c_muted()));
                                if copyable_label(
                                    ui,
                                    &v.manifest_sha256,
                                    &v.manifest_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(v.manifest_sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(&v.message)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        });
                    }
                },
            );
        });

        if let Some(text) = copied {
            let brief = truncate(&text, 46);
            self.show_toast(format!("已复制：{brief}"), false);
        }

        let shared = self.shared.clone();
        if run_seal {
            let source = self.seal_source.trim().to_string();
            let dest = self.seal_dest.trim().to_string();
            if source.is_empty() || dest.is_empty() {
                self.show_toast("请填写源目录与新目标目录", true);
            } else {
                // 预填校验目录，封存完成后可直接点击「校验封存」
                self.seal_verify_dir = dest.clone();
                let shared = shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    match crate::engine::recovery::rescue::seal_evidence(
                        std::path::Path::new(&source),
                        std::path::Path::new(&dest),
                    ) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                tasks.lock().unwrap().set_seal_report(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut t) = tasks.lock() {
                                t.rescue_message = format!("证据封存失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始证据封存", false);
            }
        }
        if run_verify {
            let dir = self.seal_verify_dir.trim().to_string();
            if dir.is_empty() {
                self.show_toast("请填写已封存目录路径", true);
            } else {
                let shared = shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    match crate::engine::recovery::rescue::verify_seal(std::path::Path::new(&dir)) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                tasks.lock().unwrap().set_seal_verify(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut t) = tasks.lock() {
                                t.rescue_message = format!("封存校验失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始证据封存校验", false);
            }
        }
    }

    /// 勒索家族识别与解密器匹配：后缀 + 勒索信 → 解密器 / 执法渠道建议
    pub(in crate::ui) fn family_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let candidates = d.family_candidates.clone();
        let message = d.family_message.clone();
        let mut identify = false;
        let mut package = false;
        let top = candidates.first();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "候选家族",
                format!("{} 个", candidates.len()),
                if candidates.is_empty() { c_muted() } else { c_accent() },
                top.map(|c| c.name.clone())
                    .unwrap_or_else(|| "按后缀 + 勒索信判定".to_string()),
            ),
            (
                "最高得分",
                top.map(|c| format!("{} 分", c.score))
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_yellow() } else { c_muted() },
                "后缀 / 文件名 / 正文片段".to_string(),
            ),
            (
                "解密器建议",
                top.map(|c| truncate(&c.decryptor, 12).to_string())
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_accent() } else { c_muted() },
                top.map(|c| c.decryptor.clone())
                    .unwrap_or_else(|| "有公开工具才承诺可解".to_string()),
            ),
            (
                "可复核证据",
                top.map(|c| format!("{} 条", c.evidence.len()))
                    .unwrap_or_else(|| "—".to_string()),
                if top.is_some() { c_text() } else { c_muted() },
                "命中后缀 / 勒索信片段".to_string(),
            ),
        ];

        card(ui, "家族识别与解密器匹配", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);
            sub_section(
                ui,
                "1",
                "目录研判与样本打包",
                "按加密后缀 + 勒索信文件名 + 正文片段判定；有公开解密器才承诺可解，否则建议备份 / 执法渠道",
                |ui| {
                    form_field_row(
                        ui,
                        "中招目录",
                        &mut self.family_dir,
                        "留空使用首个监控目录",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        identify = action_button(
                            ui,
                            "识别家族",
                            true,
                            "扫描目录内加密后缀与勒索信，匹配内置家族特征库",
                        );
                        package = action_button(
                            ui,
                            "打包待提交样本",
                            false,
                            "复制勒索信与加密文件头部（每文件 512 KiB），生成 manifest 与提交说明",
                        );
                    });
                    if !candidates.is_empty() {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            for c in candidates.iter().take(4) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    chip(ui, &format!("{} 分", c.score), c_yellow());
                                    ui.label(
                                        RichText::new(&c.name).size(11.0).strong().color(c_text()),
                                    );
                                    ui.label(RichText::new(&c.decryptor).size(10.5).color(c_accent()));
                                });
                                if !c.action.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&c.action)
                                                .size(10.0)
                                                .color(with_alpha(c_muted(), 200)),
                                        )
                                        .wrap(true),
                                    );
                                }
                                if !c.evidence.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(c.evidence.join("；"))
                                                .size(10.0)
                                                .color(with_alpha(c_muted(), 180)),
                                        )
                                        .wrap(true),
                                    );
                                }
                                ui.add_space(4.0);
                            }
                        });
                    }
                },
            );
        });
        if !identify && !package {
            return;
        }
        let dir = {
            let raw = self.family_dir.trim().to_string();
            if !raw.is_empty() {
                raw
            } else {
                self.shared
                    .lock()
                    .ok()
                    .and_then(|s| s.settings.watch_dirs.first().cloned())
                    .unwrap_or_else(|| ".".to_string())
            }
        };
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::engine::detect::family::identify_from_path(&dir, package) {
                Ok(r) => {
                    crate::engine::detect::family::publish(&shared, &r);
                    if let Ok(mut s) = shared.lock() {
                        s.log(r.message.clone());
                        if let Some(top) = r.candidates.first() {
                            s.raise(
                                Severity::Medium,
                                "家族研判",
                                "识别出被加密文件所属勒索家族",
                                &format!(
                                    "{} | {} | 证据 {} | 报告 {}",
                                    top.name,
                                    top.decryptor,
                                    top.evidence.join("、"),
                                    r.report
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default()
                                ),
                                None,
                                None,
                                format!("family:{}", top.id),
                            );
                        }
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.family_message = format!("家族识别失败: {e}");
                    }
                }
            }
        });
        self.show_toast(
            if package {
                "已开始识别并打包待提交样本"
            } else {
                "已开始识别勒索家族"
            },
            false,
        );
    }

    /// 备份与快照检查：快照可用时优先还原，不进入解密流程
    pub(in crate::ui) fn backup_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let items = d.backup_items.clone();
        let clouds = d.backup_clouds.clone();
        let message = d.backup_message.clone();
        let mut run = false;
        card(ui, "备份与快照检查", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("本地快照 {}", items.len()))
                        .size(12.0)
                        .strong()
                        .color(if items.is_empty() { c_muted() } else { c_green() }),
                );
                ui.label(
                    RichText::new(format!("云同步目录 {}", clouds.len()))
                        .size(11.5)
                        .color(if clouds.is_empty() { c_muted() } else { c_yellow() }),
                );
                ui.label(
                    RichText::new(
                        "快照与版本历史优先于解密：Time Machine 本地快照 / 卷影副本（以前的版本）/ 云盘历史版本",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                if action_button(ui, "检查备份与快照", false, "只读枚举 Time Machine 本地快照 / VSS 卷影副本，并检测云同步目录") {
                    run = true;
                }
            });
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for s in items.iter().take(3) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &s.kind, c_green());
                        if !s.time.is_empty() {
                            ui.label(RichText::new(&s.time).size(10.5).color(c_text()));
                        }
                        ui.label(
                            RichText::new(&s.detail)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                    });
                }
                for c in clouds.iter().take(3) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &c.service, c_yellow());
                        ui.label(
                            RichText::new(&c.hint)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                    });
                }
            });
        });
        if !run {
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::engine::recovery::backup::check_from_state(&shared) {
                Ok(r) => {
                    crate::engine::recovery::backup::publish(&shared, &r);
                    if let Ok(mut s) = shared.lock() {
                        s.log(r.message.clone());
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.backup_message = format!("备份与快照检查失败: {e}");
                    }
                }
            }
        });
        self.show_toast("已开始检查备份与快照", false);
    }

    /// DLL 劫持 / proxy DLL 检测：同名系统 DLL 与转发导出为主的侧载 DLL
    pub(in crate::ui) fn dll_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let findings = d.dllhijack_findings.clone();
        let message = d.dllhijack_message.clone();
        let scanned = d.dllhijack_scanned;
        let high = findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
            .count();
        let mut run = false;
        card(ui, "DLL 劫持 / proxy 检测", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("解析 DLL {scanned}"))
                        .size(12.0)
                        .strong()
                        .color(if scanned == 0 { c_muted() } else { c_accent() }),
                );
                ui.label(
                    RichText::new(format!("高危 {high} / 命中 {}", findings.len()))
                        .size(11.5)
                        .color(if findings.is_empty() {
                            c_muted()
                        } else {
                            c_red()
                        }),
                );
                ui.label(
                    RichText::new(
                        "同名系统 DLL 或导出以转发为主（proxy DLL）会在加载链上接管调用；实时监控发现 DLL 落盘也会立即判定",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button("扫描 DLL 劫持")
                    .on_hover_text(
                        "只读解析默认程序目录与监控目录中 DLL 的 PE 导出表，Windows 上补查 Authenticode 签名",
                    )
                    .clicked()
                {
                    run = true;
                }
            });
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for f in findings.iter().take(5) {
                    let color = match f.severity {
                        Severity::Critical | Severity::High => c_red(),
                        Severity::Medium => c_yellow(),
                        Severity::Info => c_muted(),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(
                            ui,
                            &format!("{} {}", f.severity.label(), f.label),
                            color,
                        );
                        ui.label(RichText::new(&f.name).size(10.5).color(c_text()));
                        ui.label(
                            RichText::new(format!("导出 {} / 转发 {}", f.exports, f.forwarders))
                                .size(10.0)
                                .color(with_alpha(c_muted(), 200)),
                        );
                        ui.label(
                            RichText::new(&f.dir)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 170)),
                        );
                    });
                    if let Some(e) = f.evidence.first() {
                        ui.label(
                            RichText::new(e)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    }
                }
            });
        });
        if !run {
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || match crate::engine::detect::dllhijack::scan_from_state(&shared) {
            Ok(r) => {
                crate::engine::detect::dllhijack::publish(&shared, &r);
                if let Ok(mut s) = shared.lock() {
                    s.log(r.message.clone());
                }
            }
            Err(e) => {
                if let Ok(mut s) = shared.lock() {
                    s.dllhijack_message = format!("DLL 劫持扫描失败: {e}");
                }
            }
        });
        self.show_toast("已开始扫描 DLL 劫持", false);
    }
}

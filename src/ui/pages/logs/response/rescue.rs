//! 处置记录 · 解密救援 / Decryption rescue

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// C3RB3R / .L0CK3D 应急恢复：588 字节尾部布局、严格副本解密、内存密钥候选与固定指示器
    pub(in crate::ui) fn rescue_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let footer = d.rescue_footer.clone();
        let decrypt = d.rescue_decrypt.clone();
        let scan = d.rescue_scan.clone();
        let indicators = d.indicator_report.clone();
        let message = d.rescue_message.clone();
        let mut inspect = false;
        let mut run_decrypt = false;
        let mut run_scan = false;
        let mut run_indicators = false;
        let mut fill_master: Option<String> = None;
        let mut copied: Option<String> = None;

        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "副本布局",
                footer
                    .as_ref()
                    .map(|f| f.marker.clone())
                    .unwrap_or_else(|| "未检查".to_string()),
                if footer.is_some() { c_green() } else { c_muted() },
                footer
                    .as_ref()
                    .map(|f| format!("{} {} · 原文件 {} 字节", f.mode_label(), f.mode, f.original_size))
                    .unwrap_or_else(|| "只读检查末尾 588 字节".to_string()),
            ),
            (
                "密钥候选",
                scan.as_ref()
                    .map(|s| format!("{} / {}", s.masters(), s.states()))
                    .unwrap_or_else(|| "—".to_string()),
                match scan.as_ref() {
                    Some(s) if !s.candidates.is_empty() => c_yellow(),
                    Some(_) => c_muted(),
                    None => c_muted(),
                },
                "master / ChaCha8 状态".to_string(),
            ),
            (
                "指示器",
                indicators
                    .as_ref()
                    .map(|r| format!("{} 条", r.hits.len()))
                    .unwrap_or_else(|| "—".to_string()),
                match indicators.as_ref() {
                    Some(r) if !r.hits.is_empty() => c_yellow(),
                    Some(_) => c_green(),
                    None => c_muted(),
                },
                "固定攻击线索".to_string(),
            ),
            (
                "副本解密",
                decrypt
                    .as_ref()
                    .map(|r| {
                        if r.verified() {
                            "已验证".to_string()
                        } else {
                            "仅密钥校验".to_string()
                        }
                    })
                    .unwrap_or_else(|| "未执行".to_string()),
                match decrypt.as_ref() {
                    Some(r) if r.verified() => c_green(),
                    Some(_) => c_yellow(),
                    None => c_muted(),
                },
                decrypt
                    .as_ref()
                    .map(|r| format!("{} 字节 · 计数器 {} 块", r.bytes, r.cipher_blocks_consumed))
                    .unwrap_or_else(|| "独占输出 · 失败自动清理".to_string()),
            ),
        ];

        card(ui, "C3RB3R / .L0CK3D 应急恢复", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);

            sub_section(
                ui,
                "1",
                "副本检查与解密",
                "先止住加密并保全内存，再在独立副本上检查尾部布局与流式解密，拒绝 0x21 诱饵、追加/截断、符号链接、硬链接与已有输出",
                |ui| {
                    inspect = form_action_row(
                        ui,
                        "密文副本",
                        &mut self.rescue_copy,
                        "/path/to/file.L0CK3D",
                        "检查布局",
                        false,
                        "只读检查末尾 588 字节，输出版本标记、模式与加密区间，不会创建输出文件",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "副本根目录",
                        &mut self.rescue_root,
                        "仅包含恢复副本的目录，输入必须位于此目录内",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "主材料文件",
                        &mut self.rescue_master,
                        "48 字节私有文件：IV16 + AES-key32",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "会话标记",
                        &mut self.rescue_marker,
                        "8 位十六进制；留空时自动从副本尾部读取",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "期望 SHA-256",
                        &mut self.rescue_expected_sha,
                        "可选：已知原件的 64 位十六进制，用于完整内容比对",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run_decrypt = action_button(
                            ui,
                            "解密副本",
                            true,
                            "流式解密到新文件；提供期望 SHA-256 时做完整内容比对，失败只清理本次新建输出",
                        );
                        ui.label(
                            RichText::new("输出自动写入 rescue/restored")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });

                    if let Some(f) = &footer {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, &format!("标记 {}", f.marker), c_green());
                                chip(ui, &format!("{} {}", f.mode_label(), f.mode), c_accent());
                                ui.label(
                                    RichText::new(format!(
                                        "原文件 {} 字节 · 加密 {} 段 / {} 字节",
                                        f.original_size,
                                        f.encrypted_ranges.len(),
                                        f.expected_encrypted_bytes
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                            });
                            let mut ranges = f
                                .encrypted_ranges
                                .iter()
                                .take(4)
                                .map(|r| format!("{}..{}", r.offset, r.offset + r.length))
                                .collect::<Vec<_>>()
                                .join("  ");
                            if f.encrypted_ranges.len() > 4 {
                                ranges.push_str(&format!("  等 {} 段", f.encrypted_ranges.len()));
                            }
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(format!("加密区间：{ranges}"))
                                    .size(10.5)
                                    .color(with_alpha(c_muted(), 195)),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("尾部 SHA-256")
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                                if copyable_label(
                                    ui,
                                    &f.footer_sha256,
                                    &f.footer_sha256,
                                    10.5,
                                    c_text(),
                                    true,
                                ) {
                                    copied = Some(f.footer_sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(&f.validation)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 175)),
                            );
                        });
                    }

                    if let Some(r) = &decrypt {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(
                                    ui,
                                    if r.verified() { "完整内容已验证" } else { "仅密钥记录校验" },
                                    if r.verified() { c_green() } else { c_yellow() },
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} 字节 · 计数器 {} 块",
                                        r.bytes, r.cipher_blocks_consumed
                                    ))
                                    .size(11.0)
                                    .color(c_text()),
                                );
                                if !r.format_hint.is_empty() {
                                    ui.label(RichText::new(&r.format_hint).size(10.5).color(c_accent()));
                                }
                            });
                            ui.add_space(4.0);
                            let out_path = r.output.display().to_string();
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("输出文件").size(10.5).color(c_muted()));
                                if copyable_label(ui, &out_path, &out_path, 11.0, c_text(), true) {
                                    copied = Some(out_path.clone());
                                }
                                if ui
                                    .small_button("打开位置")
                                    .on_hover_text("在系统文件管理器中显示恢复出的文件")
                                    .clicked()
                                {
                                    let _ = crate::platform::reveal_path(&out_path);
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new("SHA-256").size(10.5).color(c_muted()));
                                if copyable_label(ui, &r.sha256, &r.sha256, 10.5, c_text(), true) {
                                    copied = Some(r.sha256.clone());
                                }
                            });
                            ui.label(
                                RichText::new(format!("验证口径：{}", r.verification))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "2",
                "内存密钥候选",
                "从已保存的进程转储 / RAM 副本提取 master 与 ChaCha8 状态候选，原始密钥只写入 0600 / 0400 私有文件",
                |ui| {
                    run_scan = form_action_row(
                        ui,
                        "转储 / RAM",
                        &mut self.rescue_dump,
                        "已保存的进程转储、hiberfil、swap 或 RAM 镜像",
                        "扫描候选",
                        false,
                        "提取 AES-256 master 候选与 ChaCha8 状态候选；原始密钥只写入私有文件",
                    );
                    if let Some(s) = &scan {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(ui, &format!("master {}", s.masters()), c_yellow());
                                chip(ui, &format!("ChaCha8 状态 {}", s.states()), c_yellow());
                                ui.label(
                                    RichText::new(format!("已扫描 {} 字节", s.bytes_scanned))
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                                if let Some(dir) = &s.key_dir {
                                    if ui
                                        .small_button("打开候选目录")
                                        .on_hover_text("候选文件与 scan-report.json 保存在私有目录")
                                        .clicked()
                                    {
                                        let _ = crate::platform::reveal_path(&dir.display().to_string());
                                    }
                                }
                            });
                            if s.candidates.is_empty() {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new("未发现可用候选，仍需结合会话标记与完整文件验证")
                                        .size(10.5)
                                        .color(c_muted()),
                                );
                            }
                            for c in s.candidates.iter().take(3) {
                                ui.add_space(5.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new(c.summary())
                                            .size(10.5)
                                            .color(c_text()),
                                    );
                                    if !c.file.is_empty() {
                                        let filled = self.rescue_master == c.file;
                                        if action_button_enabled(ui, if filled {
                                                        "已填入"
                                                    } else {
                                                        "填入主材料"
                                                    }, false, !filled, "自动填写上方主材料文件，可直接用于解密副本")
                                        {
                                            fill_master = Some(c.file.clone());
                                        }
                                    }
                                });
                                if !c.note.is_empty() {
                                    ui.label(
                                        RichText::new(&c.note)
                                            .size(10.0)
                                            .color(with_alpha(c_muted(), 185)),
                                    );
                                }
                            }
                            if s.candidates.len() > 3 {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(format!(
                                        "另有 {} 个候选，详见私有扫描报告",
                                        s.candidates.len() - 3
                                    ))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                                );
                            }
                        });
                    }
                },
            );

            ui.add_space(8.0);
            sub_section(
                ui,
                "3",
                "固定指示器扫描",
                "在已保存副本 / 内存转储中查找 PLUGIN_VALUE_END、LD_PRELOAD、libgld、l0ck.enc 等固定线索，报告写入私有目录",
                |ui| {
                    run_indicators = form_action_row(
                        ui,
                        "待扫描文件",
                        &mut self.indicator_path,
                        "已保存的转储 / 日志 / 样本副本",
                        "扫描线索",
                        false,
                        "不解码、不执行、不访问网络；命中的上下文字节可能包含凭据，报告默认私有保存",
                    );
                    if let Some(r) = &indicators {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            let mut counts: HashMap<&str, usize> = HashMap::new();
                            for h in &r.hits {
                                *counts.entry(h.marker.as_str()).or_insert(0) += 1;
                            }
                            let mut items: Vec<(&str, usize)> = counts.into_iter().collect();
                            items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                chip(
                                    ui,
                                    &format!("命中 {} 条", r.hits.len()),
                                    if r.hits.is_empty() { c_green() } else { c_yellow() },
                                );
                                for (marker, count) in items.iter().take(5) {
                                    ui.label(
                                        RichText::new(format!("{marker} ×{count}"))
                                            .size(10.5)
                                            .color(with_alpha(c_muted(), 200)),
                                    );
                                }
                            });
                            for h in r.hits.iter().filter(|h| !h.truncated).take(3) {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{} @ 0x{:X} · {}",
                                        h.marker,
                                        h.offset,
                                        truncate(&h.context, 96)
                                    ))
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 190)),
                                );
                            }
                            if let Some(report_path) = &r.report_path {
                                let path_text = report_path.display().to_string();
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(RichText::new("私有报告").size(10.5).color(c_muted()));
                                    if copyable_label(ui, &path_text, &path_text, 10.5, c_text(), true) {
                                        copied = Some(path_text.clone());
                                    }
                                    if ui
                                        .small_button("打开报告目录")
                                        .on_hover_text("在系统文件管理器中定位报告文件")
                                        .clicked()
                                    {
                                        let _ = crate::platform::reveal_path(&path_text);
                                    }
                                });
                            }
                        });
                    }
                },
            );
        });

        if let Some(path) = fill_master {
            self.rescue_master = path;
            self.show_toast("已填入主材料文件，可直接解密副本", false);
        }
        if let Some(text) = copied {
            let brief = truncate(&text, 46);
            self.show_toast(format!("已复制：{brief}"), false);
        }

        let shared = self.shared.clone();
        let tasks = self.tasks.clone();
        if inspect {
            let path = self.rescue_copy.trim().to_string();
            if path.is_empty() {
                self.show_toast("请先填写密文副本路径", true);
            } else {
                match crate::engine::recovery::rescue::inspect_copy(std::path::Path::new(&path)) {
                    Ok(r) => {
                        if self.rescue_marker.trim().is_empty()
                            || self.rescue_marker.trim().len() != 8
                        {
                            self.rescue_marker = r.marker.clone();
                        }
                        if let Ok(mut s) = shared.lock() {
                            s.log(format!("C3RB3R 布局检查完成: {}", r.summary()));
                            tasks.lock().unwrap().set_rescue_footer(&r);
                        }
                        self.show_toast("尾部布局检查完成", false);
                    }
                    Err(e) => {
                        if let Ok(mut t) = tasks.lock() {
                            t.rescue_message = format!("布局检查失败: {e}");
                        }
                        self.show_toast(format!("布局检查失败: {e}"), true);
                    }
                }
            }
        }
        if run_decrypt {
            let copy = self.rescue_copy.trim().to_string();
            let root = self.rescue_root.trim().to_string();
            let master = self.rescue_master.trim().to_string();
            let expected_sha = self.rescue_expected_sha.trim().to_string();
            if copy.is_empty() || root.is_empty() || master.is_empty() {
                self.show_toast("请填写密文副本、副本根目录与主材料文件", true);
            } else {
                // 未手动填写或格式不合法时，自动做一次只读布局检查以绑定本副本标记
                let mut marker_ok = true;
                if self.rescue_marker.trim().len() != 8 {
                    match crate::engine::recovery::rescue::inspect_copy(std::path::Path::new(&copy)) {
                        Ok(r) => self.rescue_marker = r.marker,
                        Err(e) => {
                            self.show_toast(format!("无法读取会话标记: {e}"), true);
                            self.rescue_marker.clear();
                            marker_ok = false;
                        }
                    }
                }
                let marker_text = self.rescue_marker.trim().to_string();
                if !marker_ok {
                    // 布局检查失败时不继续解密，toast 已提示原因
                } else if let Err(e) = crate::engine::recovery::rescue::footer::parse_marker(&marker_text) {
                    self.show_toast(&e, true);
                } else {
                    let out_dir = crate::config::config_dir().join("rescue").join("restored");
                    let _ = std::fs::create_dir_all(&out_dir);
                    let name = std::path::Path::new(&copy)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("restored.bin");
                    let output = out_dir.join(format!(
                        "restored-{}-{}",
                        chrono::Local::now().format("%Y%m%d-%H%M%S"),
                        name
                    ));
                    let shared = shared.clone();
                    let tasks = self.tasks.clone();
                    std::thread::spawn(move || {
                        let marker = match crate::engine::recovery::rescue::footer::parse_marker(&marker_text) {
                            Ok(m) => m,
                            Err(e) => {
                                if let Ok(mut t) = tasks.lock() {
                                    t.rescue_message = format!("会话标记错误: {e}");
                                }
                                return;
                            }
                        };
                        let expected = if expected_sha.is_empty() {
                            None
                        } else {
                            Some(expected_sha.as_str())
                        };
                        let req = crate::engine::recovery::rescue::DecryptRequest {
                            copy_root: std::path::Path::new(&root),
                            input_copy: std::path::Path::new(&copy),
                            master_file: std::path::Path::new(&master),
                            output: &output,
                            expected_marker: marker,
                            expected_sha256: expected,
                        };
                        match crate::engine::recovery::rescue::decrypt_copy(&req) {
                            Ok(r) => {
                                if let Ok(mut s) = shared.lock() {
                                    s.log(format!("C3RB3R 副本解密: {}", r.summary()));
                                    tasks.lock().unwrap().set_rescue_decrypt(&r);
                                }
                            }
                            Err(e) => {
                                if let Ok(mut t) = tasks.lock() {
                                    t.rescue_message = format!("副本解密失败: {e}");
                                }
                            }
                        }
                    });
                    self.show_toast("已开始严格副本解密，结果见响应记录", false);
                }
            }
        }
        if run_scan {
            let dump = self.rescue_dump.trim().to_string();
            if dump.is_empty() {
                self.show_toast("请填写内存转储或 RAM 副本路径", true);
            } else {
                let shared = shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    match crate::engine::recovery::rescue::scan_saved_file(std::path::Path::new(&dump), None) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(r.message.clone());
                                tasks.lock().unwrap().set_rescue_scan(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut t) = tasks.lock() {
                                t.rescue_message = format!("密钥候选扫描失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始扫描 C3RB3R 密钥候选", false);
            }
        }
        if run_indicators {
            let path = self.indicator_path.trim().to_string();
            if path.is_empty() {
                self.show_toast("请填写待扫描文件路径", true);
            } else {
                let shared = shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    match crate::engine::recovery::rescue::indicators::scan_saved_file(
                        std::path::Path::new(&path),
                        crate::engine::recovery::rescue::indicators::DEFAULT_MAX_PER_MARKER,
                        None,
                    ) {
                        Ok(r) => {
                            if let Ok(mut s) = shared.lock() {
                                s.log(format!(
                                    "固定指示器扫描 {}：命中 {} 条",
                                    r.file.display(),
                                    r.hits.len()
                                ));
                                tasks.lock().unwrap().set_indicator_report(&r);
                            }
                        }
                        Err(e) => {
                            if let Ok(mut t) = tasks.lock() {
                                t.rescue_message = format!("固定指示器扫描失败: {e}");
                            }
                        }
                    }
                });
                self.show_toast("已开始固定指示器扫描", false);
            }
        }
    }

    /// 已知明文 / keystream 复用：用「历史明文 + 当前密文」推导 keystream 并定位复用文件
    pub(in crate::ui) fn known_plaintext_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let hits = d.ks_hits.clone();
        let ecb = d.ks_ecb_hits.clone();
        let iv = d.ks_iv_hits.clone();
        let message = d.ks_message.clone();
        let mut run = false;
        let recovered_total: u64 = hits.iter().map(|h| h.recovered).sum();
        let tiles: [(&str, String, Color32, String); 4] = [
            (
                "复用命中",
                format!("{} 个", hits.len()),
                if hits.is_empty() { c_muted() } else { c_accent() },
                "同 keystream 可解文件".to_string(),
            ),
            (
                "已恢复",
                format!("{recovered_total} 字节"),
                if recovered_total > 0 { c_green() } else { c_muted() },
                "解出到 keystream/recovered".to_string(),
            ),
            (
                "ECB 线索",
                format!("{} 个", ecb.len()),
                if ecb.is_empty() { c_muted() } else { c_yellow() },
                "16 字节块重复异常".to_string(),
            ),
            (
                "IV 复用",
                format!("{} 组", iv.len()),
                if iv.is_empty() { c_muted() } else { c_yellow() },
                "首块相同的密文组".to_string(),
            ),
        ];

        card(ui, "已知明文 / keystream 复用", |ui| {
            audit_kpi_row(ui, &tiles);
            if !message.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            ui.add_space(10.0);
            sub_section(
                ui,
                "1",
                "已知明文推导",
                "用同一文件的历史版本（明文）与当前密文推导 keystream = 明文 XOR 密文，再检查同目录其它密文是否复用：CTR / OFB / RC4 / 重复密钥 XOR 可整批解出",
                |ui| {
                    form_field_row(
                        ui,
                        "历史明文",
                        &mut self.ks_plain,
                        "/path/to/old-version.xlsx",
                    );
                    ui.add_space(6.0);
                    form_field_row(
                        ui,
                        "当前密文",
                        &mut self.ks_cipher,
                        "/path/to/current.xlsx.locked",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.add_space(FORM_LABEL_W);
                        run = action_button(
                            ui,
                            "分析并解出复用文件",
                            true,
                            "自动尝试常见 IV 偏移，命中后解密到 keystream/recovered",
                        );
                        ui.label(
                            RichText::new("自动尝试 0 / 16 / 12 / 8 / 24 / 32 字节头部偏移")
                                .size(10.5)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    });
                    if !hits.is_empty() || !ecb.is_empty() || !iv.is_empty() {
                        ui.add_space(8.0);
                        result_panel(ui, |ui| {
                            for h in hits.iter().take(4) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    chip(ui, &format!("{}%", h.confidence), c_accent());
                                    ui.label(RichText::new(&h.file).size(11.0).color(c_text()));
                                    ui.label(RichText::new(&h.format).size(10.5).color(c_yellow()));
                                    ui.label(
                                        RichText::new(format!(
                                            "已恢复 {}/{} 字节",
                                            h.recovered, h.size
                                        ))
                                        .size(10.5)
                                        .color(c_muted()),
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{} · {}", h.basis, h.preview))
                                            .size(10.0)
                                            .color(with_alpha(c_muted(), 185)),
                                    )
                                    .wrap(true),
                                );
                                ui.add_space(4.0);
                            }
                            for h in ecb.iter().take(2) {
                                ui.label(
                                    RichText::new(format!("ECB 线索 · {}", h.summary()))
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                );
                            }
                            for h in iv.iter().take(2) {
                                ui.label(
                                    RichText::new(format!("IV 复用 · {}", h.summary()))
                                        .size(10.0)
                                        .color(with_alpha(c_muted(), 200)),
                                );
                            }
                        });
                    }
                },
            );
        });
        if !run {
            return;
        }
        let plain = self.ks_plain.trim().to_string();
        let cipher = self.ks_cipher.trim().to_string();
        if plain.is_empty() || cipher.is_empty() {
            self.show_toast("请先填写历史明文与当前密文的路径", true);
            return;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            match crate::engine::recovery::keystream::analyze_from_paths(&plain, &cipher, None) {
                Ok(a) => {
                    crate::engine::recovery::keystream::publish(&shared, &a);
                    if let Ok(mut s) = shared.lock() {
                        s.log(a.message.clone());
                        if !a.hits.is_empty() {
                            s.raise(
                                Severity::High,
                                "数据恢复",
                                "已知明文命中 keystream 复用",
                                &format!(
                                    "{} | 偏移 {} | keystream {} 字节{} | 报告 {}",
                                    a.hits
                                        .iter()
                                        .map(|h| h.summary())
                                        .collect::<Vec<_>>()
                                        .join("；"),
                                    a.offset,
                                    a.keystream_len,
                                    a.period
                                        .map(|p| format!("（重复密钥周期 {p}）"))
                                        .unwrap_or_default(),
                                    a.report
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default()
                                ),
                                None,
                                None,
                                format!("keystream-reuse:{}", a.offset),
                            );
                        }
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = shared.lock() {
                        s.ks_message = format!("已知明文分析失败: {e}");
                    }
                }
            }
        });
        self.show_toast("已开始已知明文与 keystream 复用分析", false);
    }
}

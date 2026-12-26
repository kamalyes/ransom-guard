//! 处置记录 · 密钥提取 / Key extraction

#[allow(unused_imports)]
use crate::ui::*;

/// 导出当前会话提取到的密钥报告（含完整密钥），默认落在取证目录
pub(in crate::ui) fn export_key_report(findings: &[KeyFinding]) -> Result<String, String> {
    let dir = crate::config::config_dir().join("forensics");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建目录失败: {e}"))?;
    let path = dir.join(format!(
        "keys-{}.json",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    let doc = serde_json::json!({
        "kind": "memory_key_recovery_export",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "count": findings.len(),
        "findings": findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "notice": "密钥材料仅用于本机数据自救；请勿外传",
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入失败: {e}"))?;
    Ok(path.display().to_string())
}

impl RansomGuardApp {
    /// 内存取证与密钥提取：AES 扩展计划 / 流密码常量 / RSA 私钥结构
    ///
    /// 参考开源实现：aeskeyfind、CryKeX（AES 密钥扩展反推）、rsakeyfind（ASN.1 私钥）、
    /// bulk_extractor（算法常量定位）。密钥默认打码，只有显式点击才显示明文。
    pub(in crate::ui) fn key_card(&mut self, ui: &mut egui::Ui, d: &Data) {
        let findings = d.key_findings.clone();
        let message = d.key_message.clone();
        let recoveries = d.recoveries.clone();
        let recovery_message = d.recovery_message.clone();
        let mut rescan = false;
        let mut open_dir = false;
        let mut export = false;
        let mut retry = false;
        let mut batch = false;
        let mut offline = false;
        let mut open_recovered = false;
        let mut decrypt_full: Option<RecoveryResult> = None;
        let mut copy: Option<String> = None;
        let mut jump_pid: Option<u32> = None;
        card(ui, "内存取证与密钥提取", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("疑似密钥 {}", findings.len()))
                        .size(12.0)
                        .strong()
                        .color(if findings.is_empty() { c_muted() } else { c_red() }),
                );
                let pids: HashSet<u32> = findings.iter().filter_map(|f| f.pid).collect();
                if !pids.is_empty() {
                    ui.label(
                        RichText::new(format!("关联进程 {}", pids.len()))
                            .size(11.5)
                            .color(c_muted()),
                    );
                }
                ui.label(
                    RichText::new("严重/可疑告警自动转储后即时提取，重启后可重新扫描历史转储")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "判定依据：AES 密钥扩展逐字节校验（aeskeyfind 思路）、ChaCha/Salsa sigma 常量、ASN.1 RSA 私钥结构、SM4 FK 常量；密钥默认打码，仅用于本机自救",
                )
                .size(10.5)
                .color(with_alpha(c_muted(), 205)),
            );
            if !message.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(&message).size(11.0).color(c_accent()));
            }
            if findings.is_empty() {
                ui.label(
                    RichText::new("暂无结果：等待下一次自动取证，或点击下方「重新扫描取证转储」")
                        .size(11.5)
                        .color(c_muted()),
                );
            }
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for f in findings.iter().take(6) {
                    let id = format!("{}:{}", f.algorithm, f.key_hex);
                    let revealed = self.revealed_keys.contains(&id);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &f.algorithm, c_red());
                        ui.label(
                            RichText::new(format!("0x{:X}", f.offset))
                                .size(10.5)
                                .color(c_muted()),
                        );
                        let text = if f.key_hex.is_empty() {
                            "无密钥材料".to_string()
                        } else if revealed {
                            f.key_hex.clone()
                        } else {
                            f.masked_key()
                        };
                        ui.label(
                            RichText::new(text)
                                .size(10.5)
                                .color(if revealed { c_text() } else { c_yellow() }),
                        );
                        if !f.key_hex.is_empty() {
                            if ui
                                .small_button(if revealed { "隐藏" } else { "显示" })
                                .on_hover_text("默认打码，避免密钥出现在截图或录屏中")
                                .clicked()
                            {
                                if revealed {
                                    self.revealed_keys.remove(&id);
                                } else {
                                    self.revealed_keys.insert(id.clone());
                                }
                            }
                            if ui.small_button("复制").clicked() {
                                copy = Some(f.key_hex.clone());
                            }
                        }
                        if let Some(pid) = f.pid {
                            if ui
                                .small_button(format!("PID {pid}"))
                                .on_hover_text("跳转到活动监视并定位该进程")
                                .clicked()
                            {
                                jump_pid = Some(pid);
                            }
                        }
                        if !f.source.is_empty() {
                            ui.label(
                                RichText::new(&f.source)
                                    .size(10.0)
                                    .color(with_alpha(c_muted(), 185)),
                            );
                        }
                    });
                    ui.label(
                        RichText::new(&f.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
                if findings.len() > 6 {
                    ui.label(
                        RichText::new(format!("仅显示最近 6 / {} 条，导出报告可看全部", findings.len()))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            // 真实解密验证：只有通过明文结构校验才会出现在这里
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("试解成功 {}", recoveries.len()))
                        .size(12.0)
                        .strong()
                        .color(if recoveries.is_empty() { c_muted() } else { c_accent() }),
                );
                ui.label(
                    RichText::new("用提取到的密钥真实解密候选密文，命中 ZIP/PDF/SQLite 等明文头才计入")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            ui.label(
                RichText::new(
                    "算法与模式为验证结果而非猜测：AES 各模式 / ChaCha20 / RC4 / 重复密钥 XOR，支持「头 16 字节存 IV」布局，多轮加密按层展开（快速 3 层，深度试解至 7 层，预算不足会标注未穷尽）",
                )
                .size(10.5)
                .color(with_alpha(c_muted(), 205)),
            );
            if !recovery_message.is_empty() {
                ui.label(RichText::new(&recovery_message).size(11.0).color(c_accent()));
            }
            if recoveries.is_empty() {
                ui.label(
                    RichText::new("暂无恢复结果：需先提取到密钥，且存在高熵可疑密文")
                        .size(11.0)
                        .color(c_muted()),
                );
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for r in recoveries.iter().take(4) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &format!("{}%", r.confidence), c_accent());
                        ui.label(RichText::new(&r.file).size(10.5).color(c_text()));
                        ui.label(RichText::new(r.chain()).size(10.5).color(c_yellow()));
                        ui.label(
                            RichText::new(&r.format)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 210)),
                        );
                        if ui
                            .small_button("整文件解密")
                            .on_hover_text("按验证出的层链解密整个文件到 forensics/recovered")
                            .clicked()
                        {
                            decrypt_full = Some(r.clone());
                        }
                        if !r.out_path.is_empty()
                            && ui
                                .small_button("明文预览")
                                .on_hover_text("打开已验证的明文头部预览")
                                .clicked()
                        {
                            let _ = crate::platform::reveal_path(&r.out_path);
                        }
                    });
                    ui.label(
                        RichText::new(&r.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
                if recoveries.len() > 4 {
                    ui.label(
                        RichText::new(format!(
                            "仅显示最近 4 / {} 条，完整结果见 recovery.json",
                            recoveries.len()
                        ))
                        .size(10.5)
                        .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if action_button(ui, "用已提取密钥试解", true, "对监控目录与蜜罐目录下的高熵密文逐一验证解密") {
                    retry = true;
                }
                if action_button(ui, "批量解密（多线程）", false, "复用最近一次验证成功的解密链，并行解密全部候选密文，跳过再次搜索") {
                    batch = true;
                }
                if action_button(ui, "关机后恢复", false, "只读扫描 hiberfil.sys / pagefile.sys / MEMORY.DMP / /var/vm 等磁盘内存载体，找回密钥后自动验证解密") {
                    offline = true;
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if action_button(ui, "打开恢复目录", false, "") {
                    open_recovered = true;
                }
                if action_button(ui, "重新扫描取证转储", false, "扫描数据目录下全部 .dmp/.raw，重启后也能追溯历史案件") {
                    rescan = true;
                }
                if action_button(ui, "打开取证目录", false, "") {
                    open_dir = true;
                }
                if action_button(ui, "导出密钥报告", false, "导出含完整密钥的报告文件，请仅在可信设备上保存") {
                    export = true;
                }
            });
        });
        if let Some(key) = copy {
            ui.output_mut(|o| o.copied_text = key);
            self.show_toast("密钥已复制到剪贴板", false);
        }
        if let Some(pid) = jump_pid {
            self.proc_selected = Some(pid);
            self.tab = Tab::Process;
        }
        if rescan {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let _ = crate::engine::recovery::forensics::rescan_keys(&shared);
            });
            self.show_toast("已开始重新扫描取证转储", false);
        }
        if open_dir {
            let dir = crate::config::config_dir().join("forensics");
            let _ = std::fs::create_dir_all(&dir);
            let _ = crate::platform::reveal_path(&dir.display().to_string());
        }
        if open_recovered {
            let dir = crate::config::config_dir().join("forensics").join("recovered");
            let _ = std::fs::create_dir_all(&dir);
            let _ = crate::platform::reveal_path(&dir.display().to_string());
        }
        if retry {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                let _ = crate::engine::recovery::cryptorecover::rescan(&shared);
            });
            self.show_toast("已开始用现有密钥试解可疑密文", false);
        }
        if batch {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::engine::recovery::cryptorecover::decrypt_batch_from_state(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.recovery_message = format!("批量解密未执行: {e}");
                    }
                }
            });
            self.show_toast("已开始批量解密候选密文（多线程）", false);
        }
        if offline {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::services::offline::scan(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.key_message = format!("关机后恢复未执行: {e}");
                    }
                }
            });
            self.show_toast("已开始扫描磁盘内存载体", false);
        }
        if let Some(r) = decrypt_full {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                match crate::engine::recovery::cryptorecover::decrypt_default(&r) {
                    Ok(path) => {
                        if let Ok(mut s) = shared.lock() {
                            s.recovery_message = format!("已整文件解密 {} → {}", r.file, path);
                            s.log(format!("整文件解密完成: {} → {}", r.file, path));
                        }
                        let _ = crate::platform::reveal_path(&path);
                    }
                    Err(e) => {
                        if let Ok(mut s) = shared.lock() {
                            s.recovery_message = format!("整文件解密失败: {e}");
                        }
                    }
                }
            });
            self.show_toast("已开始整文件解密", false);
        }
        if export {
            match export_key_report(&findings) {
                Ok(path) => self.show_toast_file("已导出密钥报告", path.as_str()),
                Err(e) => self.show_toast(format!("导出失败: {e}"), true),
            }
        }
    }
}

//! 防护中心 · 病毒库 / Virus database

#[allow(unused_imports)]
use crate::ui::*;

/// 病毒库内容子面板
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum VirusPanel {
    Hashes,
    Rules,
    Hits,
}

impl VirusPanel {
    pub(in crate::ui) fn label(self) -> &'static str {
        match self {
            VirusPanel::Hashes => "哈希特征",
            VirusPanel::Rules => "检测规则",
            VirusPanel::Hits => "扫描命中",
        }
    }
}

/// 严重级别文本 → 强调色
pub(in crate::ui) fn severity_text_color(level: &str) -> Color32 {
    match level.trim().to_ascii_lowercase().as_str() {
        "critical" | "严重" => c_red(),
        "high" | "高危" => c_yellow(),
        "medium" | "中危" => c_accent(),
        _ => c_muted(),
    }
}

impl RansomGuardApp {
    /// 病毒库页：哈希特征 + 文本规则 + 勒索后缀，支持在线更新 / 本地导入 / 情报同步 / 进程扫描
    pub(in crate::ui) fn tab_virus(&mut self, ui: &mut egui::Ui, d: &Data) {
        page_header(ui, "病毒库", |ui| {
            ui.label(
                RichText::new(format!(
                    "{} 条特征 · 版本 {}",
                    d.virus.total(),
                    if d.virus.version.is_empty() {
                        "—"
                    } else {
                        d.virus.version.as_str()
                    }
                ))
                .size(12.0)
                .color(c_muted()),
            );
        });
        ui.label(
            RichText::new(
                "查杀与实时防护用来识别病毒的特征；建议保持最新，新出现的病毒才能被认出来",
            )
            .size(12.5)
            .color(c_muted()),
        );
        ui.add_space(10.0);

        metric_row(
            ui,
            &[
                ("文件特征", d.virus.hash_total().to_string(), c_blue()),
                ("行为规则", d.virus.rules.len().to_string(), c_accent()),
                ("勒索后缀", d.virus.ransom_exts.len().to_string(), c_yellow()),
                (
                    "命中记录",
                    d.virus_hits.len().to_string(),
                    if d.virus_hits.is_empty() { c_muted() } else { c_red() },
                ),
            ],
        );
        ui.add_space(10.0);

        let mut do_update = false;
        let mut do_import = false;
        let mut do_sync = false;
        let mut do_full = false;
        card(ui, "更新", |ui| {
            // 普通用户只需要一个按钮：从威胁情报同步最新特征（配置了在线地址时一并拉取）
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.vertical(|ui| {
                    let updated = if d.virus.updated_at.is_empty() { "尚未更新".to_string() } else { format!("上次更新 {}", d.virus.updated_at) };
                    ui.label(RichText::new(updated).size(14.0).color(c_text()));
                    let msg = if d.virus_message.is_empty() {
                        format!("来源：{}", if d.virus.source.is_empty() { "内置特征库" } else { d.virus.source.as_str() })
                    } else {
                        d.virus_message.clone()
                    };
                    ui.add(egui::Label::new(RichText::new(msg).size(12.0).color(c_muted())).truncate(true));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if action_button(ui, "立即更新", true, "从威胁情报同步最新病毒特征；填写了在线地址时一并拉取") {
                        do_sync = true;
                        if !self.virus_url_input.trim().is_empty() {
                            do_update = true;
                        }
                    }
                });
            });
            ui.add_space(10.0);
            fold_section(ui, "virus_sources", "更多更新方式", "自定义在线地址、导入本地特征文件、拉取 MalwareBazaar 全量库", |ui| {
                ui.add_space(6.0);
                do_update |= form_action_row(
                    ui,
                    "在线地址",
                    &mut self.virus_url_input,
                    "https://…（CSV / JSON / YAML，多个用逗号分隔）",
                    "拉取",
                    false,
                    "从在线地址拉取病毒库并合并",
                );
                ui.add_space(8.0);
                do_import = form_action_row(
                    ui,
                    "本地文件",
                    &mut self.virus_import_input,
                    "特征文件路径（.csv / .json / .yaml）",
                    "导入",
                    false,
                    "从本地文件导入病毒库",
                );
                ui.add_space(8.0);
                do_full = form_action_row(
                    ui,
                    "全量库",
                    &mut self.virus_key_input,
                    "MalwareBazaar 免费 Auth-Key",
                    "拉取全量",
                    false,
                    "使用 MalwareBazaar 免费 Auth-Key 拉取全量样本哈希（数十万条）",
                );
                if !d.virus.bulk.is_empty() {
                    ui.add_space(6.0);
                    hint(ui, format!("全量库已加载 {} 条", d.virus.bulk.len()));
                }
            });
        });
        ui.add_space(10.0);
        self.yara_card(ui);

        if do_update {
            let urls: Vec<String> = self
                .virus_url_input
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if urls.is_empty() {
                self.tasks.lock().unwrap().virus_message = "请先填写至少一个在线地址".into();
            } else {
                self.tasks.lock().unwrap().virus_message = "正在下载并合并病毒库…".into();
                let shared = self.shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    let result = crate::engine::scan::virusdb::fetch_urls(&urls);
                    let mut g = shared.lock().unwrap();
                    match result {
                        Ok((incoming, ok)) => {
                            let added = g.virus.merge(incoming);
                            g.virus.version = format!("online-{}", crate::util::time::now_str());
                            g.virus.updated_at = crate::util::time::now_str();
                            g.virus.source = format!("在线 {}", ok.join(", "));
                            let db = g.virus.clone();
                            let _ = crate::engine::scan::virusdb::save(&db);
                            tasks.lock().unwrap().virus_message =
                                format!("在线更新完成：新增 {added} 条，来源 {} 个", ok.len());
                        }
                        Err(e) => tasks.lock().unwrap().virus_message = format!("在线更新失败：{e}"),
                    }
                });
            }
        }
        if do_import {
            let path = self.virus_import_input.clone();
            self.tasks.lock().unwrap().virus_message = "正在导入本地病毒库…".into();
            let shared = self.shared.clone();
            let tasks = self.tasks.clone();
            std::thread::spawn(move || {
                let result = crate::engine::scan::virusdb::import_path(&path);
                let mut g = shared.lock().unwrap();
                match result {
                    Ok(incoming) => {
                        let added = g.virus.merge(incoming);
                        g.virus.version = format!("import-{}", crate::util::time::now_str());
                        g.virus.updated_at = crate::util::time::now_str();
                        g.virus.source = format!("本地导入 {path}");
                        let db = g.virus.clone();
                        let _ = crate::engine::scan::virusdb::save(&db);
                        tasks.lock().unwrap().virus_message = format!("导入完成：新增 {added} 条");
                    }
                    Err(e) => tasks.lock().unwrap().virus_message = format!("导入失败：{e}"),
                }
            });
        }
        if do_sync {
            self.tasks.lock().unwrap().virus_message = "正在从威胁情报同步哈希…".into();
            let shared = self.shared.clone();
            let tasks = self.tasks.clone();
            std::thread::spawn(move || {
                let added = crate::engine::scan::virusdb::sync_from_intel(&shared);
                let mut t = tasks.lock().unwrap();
                t.virus_message = if added == 0 {
                    "情报同步完成：没有新增哈希".to_string()
                } else {
                    format!("情报同步完成：新增 {added} 条哈希")
                };
            });
        }
        if do_full {
            let key = self.virus_key_input.clone();
            self.tasks.lock().unwrap().virus_message =
                "正在拉取全量库（可能数十万条，需要几分钟）…".into();
            let shared = self.shared.clone();
            let tasks = self.tasks.clone();
            std::thread::spawn(move || {
                match crate::engine::scan::virusdb::fetch_full(&key) {
                    Ok(n) => {
                        let bulk = crate::engine::scan::virusdb::load_bulk();
                        let mut g = shared.lock().unwrap();
                        g.virus.bulk = bulk;
                        g.virus.version = format!("full-{}", crate::util::time::now_str());
                        g.virus.updated_at = crate::util::time::now_str();
                        g.virus.source = "MalwareBazaar 全量库".into();
                        tasks.lock().unwrap().virus_message = format!(
                            "全量库更新完成：{n} 条哈希（常驻内存约 {} MB）",
                            n * 8 / 1024 / 1024
                        );
                    }
                    Err(e) => {
                        tasks.lock().unwrap().virus_message = format!("全量库更新失败：{e}");
                    }
                }
            });
        }

        ui.add_space(8.0);
        card(ui, "家族分布", |ui| {
            // 不同原始标注可能翻译成同一个名字，按显示名合并计数
            let mut merged: Vec<(String, usize)> = Vec::new();
            for (name, count) in d.virus.family_stats(64) {
                let label = family_label(&name);
                match merged.iter_mut().find(|m| m.0 == label) {
                    Some(m) => m.1 += count,
                    None => merged.push((label, count)),
                }
            }
            merged.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            merged.truncate(8);
            let stats = merged;
            if stats.is_empty() {
                ui.label(
                    RichText::new("库里还没有带家族标注的哈希特征")
                        .size(11.5)
                        .color(c_muted()),
                );
            } else {
                let max = stats.iter().map(|s| s.1).max().unwrap_or(1) as f32;
                for (name, count) in stats {
                    bar_row(
                        ui,
                        &name,
                        format!("{count}"),
                        count as f32 / max,
                        c_blue(),
                    );
                }
            }
        });

        ui.add_space(8.0);
        card(ui, "库内容", |ui| {
            // 分段标签与搜索框同一高度、同一行
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                for panel in [VirusPanel::Hashes, VirusPanel::Rules, VirusPanel::Hits] {
                    let count = match panel {
                        VirusPanel::Hashes => d.virus.hashes.len(),
                        VirusPanel::Rules => d.virus.rules.len(),
                        VirusPanel::Hits => d.virus_hits.len(),
                    };
                    if seg_tab(ui, self.virus_panel == panel, &format!("{} {count}", panel.label())) {
                        self.virus_panel = panel;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let w = ui.available_width().clamp(160.0, 280.0);
                    search_box(ui, &mut self.virus_search, "搜索家族 / 哈希 / 规则 / 进程", w);
                });
            });
            ui.add_space(10.0);
            let q = self.virus_search.trim().to_ascii_lowercase();
            let empty_hint = match self.virus_panel {
                VirusPanel::Hashes => "没有匹配的哈希特征，试试导入或在线更新",
                VirusPanel::Rules => "没有匹配的检测规则",
                VirusPanel::Hits => "还没有扫描命中，点击「扫描进程」开始比对",
            };
            const ROW_H: f32 = 40.0;
            let mono = FontId::monospace(12.0);
            let body = FontId::proportional(13.0);
            let mut shown = 0usize;
            // 嵌套在整页滚动里：必须给定最小高度，否则会被外层视口压扁
            egui::ScrollArea::vertical()
                .id_source("virus_list")
                .min_scrolled_height(ROW_H * 8.0)
                .max_height(ROW_H * 8.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    match self.virus_panel {
                        VirusPanel::Hashes => {
                            for (sha, entry) in &d.virus.hashes {
                                if !q.is_empty()
                                    && !sha.contains(&q)
                                    && !entry.family.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                list_row(ui, ROW_H, |ui| {
                                    cell(ui, 200.0, sha, mono.clone(), c_muted()).on_hover_text(sha);
                                    let family = if entry.family.is_empty() { "未标注家族" } else { entry.family.as_str() };
                                    chip(ui, family, severity_text_color(&entry.severity));
                                    for tag in entry.tags.iter().filter(|t| !t.eq_ignore_ascii_case(family)).take(3) {
                                        tag_pill(ui, tag);
                                    }
                                });
                            }
                        }
                        VirusPanel::Rules => {
                            for rule in &d.virus.rules {
                                if !q.is_empty()
                                    && !rule.name.to_ascii_lowercase().contains(&q)
                                    && !rule.id.to_ascii_lowercase().contains(&q)
                                    && !rule.pattern.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                list_row(ui, ROW_H, |ui| {
                                    chip(ui, &rule.id, severity_text_color(&rule.severity));
                                    cell(ui, 220.0, &rule.name, body.clone(), c_text());
                                    let rest = (ui.available_width() - 120.0).max(80.0);
                                    cell(ui, rest, &format!("{} · {}", rule.target, rule.pattern), mono.clone(), c_muted())
                                        .on_hover_text(&rule.pattern);
                                    for tag in rule.attack.iter().take(1) {
                                        tag_pill(ui, tag);
                                    }
                                });
                            }
                        }
                        VirusPanel::Hits => {
                            for hit in &d.virus_hits {
                                if !q.is_empty()
                                    && !hit.name.to_ascii_lowercase().contains(&q)
                                    && !hit.process.to_ascii_lowercase().contains(&q)
                                    && !hit.target.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                if shown >= 300 {
                                    break;
                                }
                                shown += 1;
                                list_row(ui, ROW_H, |ui| {
                                    chip(
                                        ui,
                                        if hit.kind == "hash" { "哈希" } else { "规则" },
                                        severity_text_color(&hit.severity),
                                    );
                                    cell(ui, 180.0, &hit.process, body.clone(), c_text());
                                    let rest = (ui.available_width() - 120.0).max(80.0);
                                    cell(ui, rest, &hit.detail, body.clone(), c_muted()).on_hover_text(&hit.detail);
                                    for tag in hit.attack.iter().take(1) {
                                        tag_pill(ui, tag);
                                    }
                                });
                            }
                        }
                    }
                    if shown == 0 {
                        empty_state(ui, empty_hint);
                    }
                });
        });

        if !d.virus.ransom_exts.is_empty() {
            ui.add_space(8.0);
            card(ui, "勒索后缀", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    for ext in &d.virus.ransom_exts {
                        chip(ui, ext, c_yellow());
                    }
                });
            });
        }
    }
}

/// 病毒家族标签转为可读名称：`unknown` → 未归类，`#tag` 译成中文类别，如
/// `ClickFix #infostealer #malware` → `ClickFix · 窃密木马`
impl RansomGuardApp {
    /// YARA 规则：内置 + 用户目录（对标 ClamAV / 商用引擎的自定义规则）
    fn yara_card(&mut self, ui: &mut egui::Ui) {
        let yara = crate::engine::scan::yara::status();
        let dir = crate::engine::scan::yara::rules_dir();
        let mut reload = false;
        let mut open = false;
        card(ui, "YARA 规则", |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    let summary = if yara.files == 0 {
                        format!("{} 条规则生效（内置）", yara.rules)
                    } else {
                        format!("{} 条规则生效 · 自定义规则文件 {} 个", yara.rules, yara.files)
                    };
                    ui.label(RichText::new(summary).size(14.0).color(c_text()));
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("把社区或自写的 .yar 放进 {} 后点「重新加载」，查杀与实时防护立即使用", dir.display()))
                                .size(12.0)
                                .color(c_muted()),
                        )
                        .truncate(true),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    reload = action_button(ui, "重新加载", true, "重新读取规则目录并编译");
                    open = action_button(ui, "打开目录", false, "在文件管理器中打开规则目录");
                });
            });
            if !yara.errors.is_empty() {
                ui.add_space(8.0);
                for e in yara.errors.iter().take(4) {
                    ui.add(egui::Label::new(RichText::new(format!("未加载 · {e}")).size(12.0).color(c_red())).truncate(true));
                }
                if yara.errors.len() > 4 {
                    hint(ui, format!("另有 {} 个文件编译失败", yara.errors.len() - 4));
                }
            }
        });
        if open {
            let _ = std::fs::create_dir_all(&dir);
            let _ = crate::platform::reveal_path(&dir.display().to_string());
        }
        if reload {
            let l = crate::engine::scan::yara::reload();
            if l.errors.is_empty() {
                self.show_toast(format!("YARA 规则已重新加载：{} 条生效", l.rules), false);
            } else {
                self.show_toast(format!("已加载 {} 条，{} 个文件编译失败", l.rules, l.errors.len()), true);
            }
        }
    }
}

fn family_label(raw: &str) -> String {
    let tr = |t: &str| -> Option<&'static str> {
        Some(match t.to_ascii_lowercase().as_str() {
            "unknown" | "" => "未归类",
            "malware" => "恶意软件",
            "phishing" => "钓鱼",
            "infostealer" | "stealer" => "窃密木马",
            "ransomware" | "ransom" => "勒索软件",
            "rat" => "远控木马",
            "miner" | "coinminer" => "挖矿",
            "loader" | "dropper" => "下载器",
            "botnet" => "僵尸网络",
            "backdoor" => "后门",
            "trojan" => "木马",
            "c2" | "cobaltstrike" => "远控服务器",
            _ => return None,
        })
    };
    let mut base: Option<String> = None;
    let mut tags: Vec<&'static str> = Vec::new();
    for w in raw.split_whitespace() {
        if let Some(t) = w.strip_prefix('#') {
            if let Some(z) = tr(t) {
                if z != "恶意软件" && !tags.contains(&z) {
                    tags.push(z);
                }
            }
        } else if base.is_none() {
            base = Some(tr(w).map(str::to_string).unwrap_or_else(|| w.to_string()));
        }
    }
    let base = base.unwrap_or_else(|| "未归类".to_string());
    let tags: Vec<&str> = tags.into_iter().filter(|t| *t != base).collect();
    if tags.is_empty() {
        base
    } else {
        format!("{base} · {}", tags.join(" · "))
    }
}

#[cfg(test)]
mod family_label_tests {
    use super::family_label;

    #[test]
    fn raw_family_tags_become_readable() {
        assert_eq!(family_label("unknown"), "未归类");
        assert_eq!(family_label("malware #phishing"), "恶意软件 · 钓鱼");
        assert_eq!(family_label("ClickFix #infostealer #malware"), "ClickFix · 窃密木马");
        assert_eq!(family_label("ClickFix"), "ClickFix");
        assert_eq!(family_label("LockBit #ransomware #ransomware"), "LockBit · 勒索软件");
    }
}

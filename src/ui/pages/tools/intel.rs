//! 安全工具 · 威胁情报 / Threat intel

#[allow(unused_imports)]
use crate::ui::*;

/// IOC 浏览分页大小（避免 8 万+ IOC 一次性渲染卡顿）
pub(in crate::ui) const INTEL_PAGE_SIZE: usize = 60;

/// 聚合源成功子源 chip：子源名称 + 各自 IOC 数
pub(in crate::ui) fn sub_chip(ui: &mut egui::Ui, name: &str, count: usize, width: f32) {
    let chip_h = 24.0_f32;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, chip_h), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(6.0), c_card());
    p.rect_stroke(
        rect,
        Rounding::same(6.0),
        Stroke::new(1.0_f32, with_alpha(c_green(), 55)),
    );
    let count_txt = count.to_string();
    let count_w = count_txt.len() as f32 * 6.0 + 2.0;
    let name_max_w = (width - 22.0 - count_w).max(20.0);
    p.text(
        egui::pos2(rect.left() + 8.0, rect.center().y),
        Align2::LEFT_CENTER,
        fit_text_width(name, name_max_w, 10.5),
        FontId::proportional(10.5),
        c_text(),
    );
    p.text(
        egui::pos2(rect.right() - 8.0, rect.center().y),
        Align2::RIGHT_CENTER,
        count_txt,
        FontId::proportional(10.5),
        c_accent(),
    );
    resp.on_hover_text(format!("{name} · {count} 条"));
}

/// IOC 磁贴：左侧类型徽标 + IOC 值，悬停高亮，点击复制
pub(in crate::ui) fn ioc_tile(ui: &mut egui::Ui, kind: &str, value: &str, color: Color32, width: f32) -> bool {
    let tile_h = 34.0_f32;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, tile_h), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if hovered { c_card_hover() } else { c_card2() };
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(8.0), bg);
    p.rect_stroke(
        rect,
        Rounding::same(8.0),
        Stroke::new(
            1.0_f32,
            if hovered {
                with_alpha(color, 190)
            } else {
                c_border()
            },
        ),
    );
    let badge_w = 48.0_f32;
    let badge_rect = egui::Rect::from_min_size(
        rect.min + egui::vec2(6.0, 7.0),
        egui::vec2(badge_w, tile_h - 14.0),
    );
    p.rect_filled(badge_rect, Rounding::same(5.0), with_alpha(color, 28));
    p.text(
        badge_rect.center(),
        Align2::CENTER_CENTER,
        kind,
        FontId::proportional(10.0),
        color,
    );
    let text_x = badge_rect.right() + 8.0;
    let max_w = (rect.right() - 10.0 - text_x).max(40.0);
    p.text(
        egui::pos2(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        fit_text_width(value, max_w, 11.0),
        FontId::proportional(11.0),
        c_text(),
    );
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    resp.on_hover_text(format!("{value}\n点击复制")).clicked()
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_intel(&mut self, ui: &mut egui::Ui, d: &Data) {
        page_header(ui, "威胁情报", |ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new("汇总公开的恶意 IP、域名、网址和文件特征，用来检查本机是否已经中招")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        let total_iocs = d.intel_ips + d.intel_domains + d.intel_urls + d.intel_hashes;
        let failed_sources = d
            .intel_sources
            .iter()
            .filter(|s| s.status == "失败")
            .count();
        let sub_failed: usize = d
            .intel_sources
            .iter()
            .flat_map(|s| s.children.iter())
            .filter(|c| c.status != "成功")
            .count();
        let mut sync_clicked = false;
        let mut scan_clicked = false;
        card(ui, "情报概览与本地排查", |ui| {
            let ok_sources = d.intel_sources.iter().filter(|s| s.status == "成功").count();
            metric_row(
                ui,
                &[
                    ("情报总数", fmt_count(total_iocs as u64), c_text()),
                    ("恶意 IP", fmt_count(d.intel_ips as u64), c_text()),
                    ("恶意域名", fmt_count(d.intel_domains as u64), c_text()),
                    ("恶意网址", fmt_count(d.intel_urls as u64), c_text()),
                    ("文件特征", fmt_count(d.intel_hashes as u64), c_text()),
                    (
                        "情报来源",
                        if failed_sources > 0 {
                            format!("{ok_sources} 正常 · {failed_sources} 失败")
                        } else {
                            ok_sources.to_string()
                        },
                        if failed_sources > 0 { c_red() } else { c_text() },
                    ),
                ],
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(if d.intel_updated_at.is_empty() {
                    "还没有同步过情报，点击「同步威胁情报」获取最新数据".to_string()
                } else if d.intel_source_label.is_empty() {
                    format!("上次同步 {}", d.intel_updated_at)
                } else {
                    format!("上次同步 {} · 来源：{}", d.intel_updated_at, d.intel_source_label)
                })
                .size(11.0)
                .color(c_muted()),
            );
            if sub_failed > 0 {
                ui.label(
                    RichText::new(format!(
                        "有 {sub_failed} 个情报来源同步失败，详见下方「情报来源」"
                    ))
                    .size(11.0)
                    .color(c_yellow()),
                );
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                if action_button(
                    ui,
                    "同步威胁情报",
                    total_iocs == 0,
                    "重新拉取全部已启用情报源并刷新来源明细",
                ) {
                    sync_clicked = true;
                }
                let scan_label = if d.intel_scan_running {
                    "本地排查中..."
                } else {
                    "排查本机是否中招"
                };
                if action_button_enabled(
                    ui,
                    scan_label,
                    total_iocs > 0,
                    !d.intel_scan_running,
                    "用情报比对网络连接、运行中的程序和历史告警",
                ) {
                    scan_clicked = true;
                }
                ui.label(
                    RichText::new("排查只读取本机信息，不会改动系统")
                        .size(10.5)
                        .color(c_muted()),
                );
            });
        });
        if sync_clicked {
            let shared = self.shared.clone();
            std::thread::spawn(move || {
                if let Err(e) = intel::sync_and_report(&shared) {
                    if let Ok(mut s) = shared.lock() {
                        s.log(format!("威胁情报同步失败: {e}"));
                    }
                }
            });
            self.show_toast(
                "已开始同步威胁情报，完成后自动刷新",
                false,
            );
        }
        if scan_clicked {
            match crate::engine::scan::intel_scan::start_local_scan(&self.shared) {
                Ok(()) => self.show_toast("已开始本地中招排查，完成后在下方查看报告", false),
                Err(e) => self.show_toast(e, true),
            }
        }
        ui.add_space(10.0);

        // 本地中招排查结果
        card(ui, "本地中招排查结果", |ui| {
            if d.intel_scan_running {
                ui.label(
                    RichText::new("正在检查网络连接、运行中的程序和历史告警...")
                        .size(12.0)
                        .color(c_accent()),
                );
                return;
            }
            let Some(rep) = &d.intel_scan else {
                ui.label(
                    RichText::new(
                        "还没有排查过；点击上方「排查本机是否中招」，看看本机是否连过恶意地址或运行过恶意程序",
                    )
                    .size(12.0)
                    .color(c_muted()),
                );
                return;
            };
            let clean = rep.is_clean();
            let col = if clean { c_green() } else { c_red() };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(if clean {
                        "未发现本地中招迹象"
                    } else {
                        "发现本地中招 / 可疑迹象"
                    })
                    .size(14.0)
                    .strong()
                    .color(col),
                );
                ui.label(
                    RichText::new(format!(
                        "发现 {} 项 · 连接 {} / 进程 {} / 哈希 {} / 告警 {} / 蜜罐 {}",
                        rep.findings.len(),
                        rep.checked_conns,
                        rep.checked_procs,
                        rep.hashed_files,
                        rep.checked_alerts,
                        rep.checked_canaries
                    ))
                    .size(11.5)
                    .color(c_text()),
                );
            });
            ui.label(
                RichText::new(format!(
                    "排查时间：{} · 比对情报 {} 条",
                    rep.scanned_at, rep.ioc_total
                ))
                .size(11.0)
                .color(c_muted()),
            );
            for n in &rep.notes {
                ui.label(RichText::new(format!("• {n}")).size(10.5).color(c_yellow()));
            }
            if rep.findings.is_empty() {
                ui.label(
                    RichText::new("本机当前连接、进程命令、文件哈希、告警与蜜罐记录均未命中威胁情报")
                        .size(11.5)
                        .color(c_green()),
                );
                return;
            }
            ui.add_space(4.0);
            for f in rep.findings.iter().take(60) {
                let fcol = match f.severity.as_str() {
                    "严重" => c_red(),
                    "高危" => c_yellow(),
                    _ => c_accent(),
                };
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, with_alpha(fcol, 110)))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                RichText::new(&f.severity)
                                    .size(10.5)
                                    .strong()
                                    .color(fcol),
                            );
                            ui.label(
                                RichText::new(&f.kind)
                                    .size(10.5)
                                    .strong()
                                    .color(c_accent()),
                            );
                            ui.label(
                                RichText::new(&f.process)
                                    .size(11.0)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(truncate(&f.target, 72))
                                    .size(11.0)
                                    .color(c_text()),
                            );
                            for tag in &f.attack {
                                ui.label(
                                    RichText::new(tag).size(10.0).color(c_muted()),
                                );
                            }
                        });
                        ui.label(
                            RichText::new(truncate(&f.detail, 160))
                                .size(10.5)
                                .color(c_muted()),
                        );
                    });
                ui.add_space(4.0);
            }
            if rep.findings.len() > 60 {
                ui.label(
                    RichText::new(format!(
                        "仅展示前 60 / {} 条线索，完整结果可通过 --intel-check --json 导出",
                        rep.findings.len()
                    ))
                    .size(11.0)
                    .color(c_muted()),
                );
            }
        });
        ui.add_space(10.0);

        // 尚未同步：来源与情报库都是空的，不再堆两张空卡片
        if total_iocs == 0 && d.intel_sources.is_empty() {
            return;
        }

        // 情报源状态与子源明细
        card(
            ui,
            &format!("情报来源 · {} 个", d.intel_sources.len()),
            |ui| {
                if d.intel_sources.is_empty() {
                    ui.label(
                        RichText::new("同步后在这里查看每个来源的状态")
                            .size(12.0)
                            .color(c_muted()),
                    );
                    return;
                }
                let mut any_children = false;
                for src in &d.intel_sources {
                    if !src.children.is_empty() {
                        any_children = true;
                    }
                    let col = match src.status.as_str() {
                        "成功" => c_green(),
                        "跳过" => c_yellow(),
                        _ => c_red(),
                    };
                    egui::Frame::none()
                        .fill(c_card2())
                        .rounding(Rounding::same(9.0))
                        .stroke(Stroke::new(1.0_f32, c_border()))
                        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            // 源标题行：名称 + 状态徽标 + IOC 数 + 更新时间
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(
                                    RichText::new(&src.name)
                                        .size(12.5)
                                        .strong()
                                        .color(c_text()),
                                );
                                egui::Frame::none()
                                    .fill(with_alpha(col, 30))
                                    .rounding(Rounding::same(5.0))
                                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(&src.status)
                                                .size(10.5)
                                                .strong()
                                                .color(col),
                                        );
                                    });
                                ui.label(
                                    RichText::new(format!("{} 条", src.count))
                                        .size(11.0)
                                        .strong()
                                        .color(c_accent()),
                                );
                                if !src.updated_at.is_empty() {
                                    ui.label(
                                        RichText::new(&src.updated_at)
                                            .size(10.5)
                                            .color(c_muted()),
                                    );
                                }
                            });
                            // 源摘要单独成行，避免与标题挤在一起
                            if !src.detail.is_empty() {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(&src.detail)
                                        .size(11.0)
                                        .color(c_muted()),
                                );
                            }
                            if src.children.is_empty() {
                                return;
                            }
                            let failed: Vec<&intel::SourceStatus> = src
                                .children
                                .iter()
                                .filter(|c| c.status != "成功")
                                .collect();
                            let ok_children: Vec<&intel::SourceStatus> = src
                                .children
                                .iter()
                                .filter(|c| c.status == "成功")
                                .collect();
                            if !failed.is_empty() {
                                ui.add_space(8.0);
                                for c in failed {
                                    egui::Frame::none()
                                        .fill(with_alpha(c_red(), 12))
                                        .rounding(Rounding::same(7.0))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(c_red(), 58)))
                                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                ui.label(
                                                    RichText::new("失败子源")
                                                        .size(10.5)
                                                        .strong()
                                                        .color(c_red()),
                                                );
                                                ui.label(
                                                    RichText::new(&c.name)
                                                        .size(11.0)
                                                        .strong()
                                                        .color(c_text()),
                                                );
                                            });
                                            if !c.detail.is_empty() {
                                                ui.label(
                                                    RichText::new(truncate(&c.detail, 180))
                                                        .size(10.5)
                                                        .color(mix(c_muted(), c_red(), 0.45)),
                                                );
                                            }
                                        });
                                    ui.add_space(4.0);
                                }
                            }
                            if !ok_children.is_empty() {
                                if self.intel_show_subs {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "成功子源 · {} 个",
                                            ok_children.len()
                                        ))
                                        .size(11.0)
                                        .strong()
                                        .color(c_green()),
                                    );
                                    ui.add_space(4.0);
                                    // 子源 chip 流式换行：手动按可用宽度打包成行，避免被卡片右边界裁切
                                    let avail_w = ui.available_width().max(160.0);
                                    let gap = 6.0_f32;
                                    let max_chip_w = (avail_w - 2.0).max(120.0);
                                    let mut rows: Vec<Vec<(f32, &str, usize)>> = Vec::new();
                                    let mut cur: Vec<(f32, &str, usize)> = Vec::new();
                                    let mut cur_w = 0.0_f32;
                                    for c in &ok_children {
                                        let count_w = c.count.to_string().len() as f32 * 6.0 + 2.0;
                                        let name_w: f32 = c
                                            .name
                                            .chars()
                                            .map(|ch| {
                                                if ch.is_ascii() {
                                                    10.5 * 0.58
                                                } else {
                                                    10.5
                                                }
                                            })
                                            .sum();
                                        // 预留左右内边距、名称与计数间距以及 fit_text_width 的省略号预算
                                        let w = (name_w + count_w + 36.0).min(max_chip_w);
                                        let needed =
                                            if cur.is_empty() { w } else { cur_w + gap + w };
                                        if !cur.is_empty() && needed > avail_w {
                                            rows.push(std::mem::take(&mut cur));
                                            cur_w = 0.0;
                                        }
                                        cur_w += if cur.is_empty() { w } else { gap + w };
                                        cur.push((w, c.name.as_str(), c.count));
                                    }
                                    if !cur.is_empty() {
                                        rows.push(cur);
                                    }
                                    for (ri, row) in rows.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = gap;
                                            for (w, name, count) in row {
                                                sub_chip(ui, name, *count, *w);
                                            }
                                        });
                                        if ri + 1 < rows.len() {
                                            ui.add_space(5.0);
                                        }
                                    }
                                } else {
                                    ui.add_space(5.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "成功子源 {} 个（展开下方明细查看各自条数）",
                                            ok_children.len()
                                        ))
                                        .size(10.5)
                                        .color(c_muted()),
                                    );
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
                if any_children {
                    if action_button_enabled(ui, if self.intel_show_subs {
                                    "收起子源明细"
                                } else {
                                    "展开全部子源明细"
                                }, false, true, "")
                    {
                        self.intel_show_subs = !self.intel_show_subs;
                    }
                }
                if d.intel_sources
                    .iter()
                    .any(|s| s.name == "ThreatFeeds.io" && s.children.is_empty())
                {
                    ui.label(
                        RichText::new(
                            "当前保存的情报为旧格式，重新同步后可查看 ThreatFeeds.io 每个免费源的成功 / 失败原因",
                        )
                        .size(10.5)
                        .color(c_yellow()),
                    );
                }
            },
        );
        ui.add_space(10.0);

        // IOC 浏览与搜索（分页 + 磁贴网格，与蜜罐列表体验一致）
        let mut copied_ioc: Option<String> = None;
        card(ui, &format!("情报库 · 共 {} 条", fmt_count(total_iocs as u64)), |ui| {
            ui.horizontal_wrapped(|ui| {
                let search_resp = text_input(
                    ui,
                    &mut self.intel_search,
                    "搜索 IP、域名、网址或文件特征",
                    280.0,
                );
                if search_resp.changed() {
                    self.intel_page = 0;
                }
                for (kind, count) in [
                    ("全部", total_iocs),
                    ("IP", d.intel_ips),
                    ("域名", d.intel_domains),
                    ("URL", d.intel_urls),
                    ("SHA-256", d.intel_hashes),
                ] {
                    let selected = self.intel_type_filter == kind;
                    let shown = match kind {
                        "URL" => "网址",
                        "SHA-256" => "文件特征",
                        k => k,
                    };
                    if seg_tab(ui, selected, &format!("{shown} {}", fmt_count(count as u64))) && !selected {
                        self.intel_type_filter = kind.to_string();
                        self.intel_page = 0;
                    }
                }
            });
            ui.add_space(6.0);
            let q = self.intel_search.trim().to_ascii_lowercase();
            let kind = self.intel_type_filter.clone();
            let matched = {
                let g = self.shared.lock().unwrap();
                let sets: [(&str, &std::collections::HashSet<String>); 4] = [
                    ("IP", &g.intel.ips),
                    ("域名", &g.intel.domains),
                    ("URL", &g.intel.urls),
                    ("SHA-256", &g.intel.sha256),
                ];
                let mut matched = 0usize;
                for (label, set) in sets {
                    if kind != "全部" && kind != label {
                        continue;
                    }
                    if q.is_empty() {
                        matched += set.len();
                    } else {
                        matched += set
                            .iter()
                            .filter(|v| v.to_ascii_lowercase().contains(&q))
                            .count();
                    }
                }
                matched
            };
            if matched == 0 {
                ui.label(
                    RichText::new("没有匹配的结果，换个关键字或类型试试")
                        .size(11.5)
                        .color(c_muted()),
                );
                return;
            }
            let page_count = ((matched + INTEL_PAGE_SIZE - 1) / INTEL_PAGE_SIZE).max(1);
            let mut page = self.intel_page.min(page_count - 1);
            if let Some(p) = list_pager(
                ui,
                page,
                page_count,
                &format!(
                    "匹配 {matched} 条 · 每页 {} 条 · 点击条目复制",
                    INTEL_PAGE_SIZE
                ),
                "intel_top",
            ) {
                page = p;
            }
            self.intel_page = page;
            ui.add_space(8.0);
            // 仅收集当前页 IOC，避免每帧克隆全量 8 万+ 数据
            let start = page * INTEL_PAGE_SIZE;
            let end = (start + INTEL_PAGE_SIZE).min(matched);
            let mut entries: Vec<(&'static str, String, Color32)> =
                Vec::with_capacity(end - start);
            {
                let g = self.shared.lock().unwrap();
                let sets: [(&'static str, &std::collections::HashSet<String>, Color32); 4] = [
                    ("IP", &g.intel.ips, c_blue()),
                    ("域名", &g.intel.domains, c_blue()),
                    ("URL", &g.intel.urls, c_yellow()),
                    ("SHA-256", &g.intel.sha256, c_red()),
                ];
                let mut buckets: Vec<(&'static str, Color32, Vec<&String>)> = Vec::new();
                for (label, set, col) in sets {
                    if kind != "全部" && kind != label {
                        continue;
                    }
                    let vals: Vec<&String> = if q.is_empty() {
                        set.iter().collect()
                    } else {
                        set.iter()
                            .filter(|v| v.to_ascii_lowercase().contains(&q))
                            .collect()
                    };
                    if !vals.is_empty() {
                        buckets.push((label, col, vals));
                    }
                }
                // 「全部」按类型轮询取数，避免 5 万条 IP 把域名/URL/哈希全部挤到末尾
                let mut cursors = vec![0usize; buckets.len()];
                let mut idx = 0usize;
                while idx < end {
                    let mut progressed = false;
                    for (bi, (label, col, vals)) in buckets.iter().enumerate() {
                        let ci = cursors[bi];
                        if ci >= vals.len() {
                            continue;
                        }
                        progressed = true;
                        if idx >= start {
                            entries.push((*label, vals[ci].clone(), *col));
                        }
                        cursors[bi] = ci + 1;
                        idx += 1;
                        if idx >= end {
                            break;
                        }
                    }
                    if !progressed {
                        break;
                    }
                }
            }
            // 磁贴网格：按面板宽度自适应列数，与蜜罐列表一致
            let avail = ui.available_width().max(240.0);
            let gap = 8.0_f32;
            let min_tile = 300.0_f32;
            let cols = (((avail + gap) / (min_tile + gap)).floor() as usize).max(1);
            let tile_w = ((avail - gap * (cols - 1) as f32) / cols as f32).max(140.0);
            for chunk in entries.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (label, value, col) in chunk {
                        if ioc_tile(ui, label, value, *col, tile_w) {
                            ui.output_mut(|o| o.copied_text = value.clone());
                            copied_ioc = Some(value.clone());
                        }
                    }
                });
                ui.add_space(6.0);
            }
        });
        if let Some(t) = copied_ioc {
            self.show_toast(format!("已复制：{}", truncate(&t, 64)), false);
        }
    }
}

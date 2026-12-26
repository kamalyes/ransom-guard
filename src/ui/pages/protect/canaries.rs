//! 防护中心 · 诱饵文件 / Canary files

#[allow(unused_imports)]
use crate::ui::*;

/// 蜜罐列表分页大小（避免 1000+ 诱饵一次性渲染卡顿）
pub(in crate::ui) const CANARY_PAGE_SIZE: usize = 120;

/// 蜜罐诱饵卡片：状态点 + 文件名 + 状态 + 目录类型/大小，被访问/攻击时追加进程行，双击复制完整路径
pub(in crate::ui) fn canary_tile(ui: &mut egui::Ui, info: &CanaryInfo, width: f32) -> bool {
    let tile_h = if info.hit_count > 0 { 78.0 } else { 58.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, tile_h), egui::Sense::click());
    let hovered = resp.hovered();
    let color = match info.state.as_str() {
        "已布防" => c_green(),
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        _ => c_yellow(),
    };
    let bg = if hovered { c_card_hover() } else { c_card2() };
    let p = ui.painter_at(rect);
    p.rect_filled(rect, Rounding::same(9.0), bg);
    p.rect_stroke(
        rect,
        Rounding::same(9.0),
        Stroke::new(1.0_f32, if hovered { with_alpha(color, 200) } else { c_border() }),
    );
    p.circle_filled(egui::pos2(rect.left() + 14.0, rect.top() + 19.0), 4.0, color);
    let state_w = 54.0_f32;
    let name = fit_text_width(&info.name, (width - 34.0 - state_w).max(60.0), 11.5);
    p.text(
        egui::pos2(rect.left() + 24.0, rect.top() + 19.0),
        Align2::LEFT_CENTER,
        name,
        FontId::proportional(11.5),
        c_text(),
    );
    p.text(
        egui::pos2(rect.right() - 10.0, rect.top() + 19.0),
        Align2::RIGHT_CENTER,
        &info.state,
        FontId::proportional(10.0),
        color,
    );
    let kind = if !info.category.is_empty() && info.category != "通用" {
        format!("{} · {} · .{}", info.category, fmt_size(info.size), info.ext)
    } else if info.nested {
        format!(
            "隐藏目录 {} · {}",
            fit_text_width(&info.nested_dir, 110.0, 10.0),
            fmt_size(info.size)
        )
    } else {
        format!("根目录 · {} · .{}", fmt_size(info.size), info.ext)
    };
    let meta = fit_text_width(&kind, (width - 34.0).max(60.0), 10.0);
    p.text(
        egui::pos2(rect.left() + 24.0, rect.top() + 40.0),
        Align2::LEFT_CENTER,
        meta,
        FontId::proportional(10.0),
        c_muted(),
    );
    if info.hit_count > 0 {
        let proc_line = format!(
            "{} · {} · {}",
            info.attacker_label(),
            info.last_action,
            info.short_time()
        );
        let proc_text = fit_text_width(&proc_line, (width - 34.0).max(60.0), 10.0);
        p.text(
            egui::pos2(rect.left() + 24.0, rect.top() + 60.0),
            Align2::LEFT_CENTER,
            proc_text,
            FontId::proportional(10.0),
            color,
        );
    }
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    let resp = resp.on_hover_ui(|ui| canary_tile_tooltip(ui, info));
    resp.double_clicked()
}

/// 清洗进程命令行：去除转义引号与多余空白，超长时截断
pub(in crate::ui) fn clean_process_detail(detail: &str, max_chars: usize) -> String {
    let cleaned = detail
        .replace("\\\"", "\"")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.is_empty() {
        "未记录命令行".to_string()
    } else {
        truncate(&cleaned, max_chars)
    }
}

/// 悬停信息行：左侧固定标签 + 右侧可换行内容
pub(in crate::ui) fn tooltip_row(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(RichText::new(label).size(10.5).color(c_muted()));
        ui.add(egui::Label::new(RichText::new(value).size(11.0).color(color)).wrap(true));
    });
}

/// 命令行详情块：等宽字体 + 面板底色，自动换行
pub(in crate::ui) fn tooltip_command(ui: &mut egui::Ui, detail: &str, max_chars: usize) {
    ui.label(RichText::new("命令行详情").size(10.5).color(c_muted()));
    ui.add_space(2.0);
    let text = clean_process_detail(detail, max_chars);
    egui::Frame::none()
        .fill(c_panel())
        .rounding(Rounding::same(6.0))
        .stroke(Stroke::new(1.0_f32, c_border()))
        .inner_margin(egui::Margin::symmetric(8.0, 6.0))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(&text)
                        .font(FontId::monospace(10.5))
                        .color(if text == "未记录命令行" { c_muted() } else { c_text() }),
                )
                .wrap(true),
            );
        });
}

/// 蜜罐访问与攻击溯源行悬停卡片
pub(in crate::ui) fn canary_trace_tooltip(ui: &mut egui::Ui, c: &CanaryInfo, action: &str, proc: &str) {
    ui.set_max_width(340.0);
    let state_col = match c.state.as_str() {
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        "访问触发" => c_yellow(),
        _ => c_accent(),
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new("攻击溯源").size(11.5).strong().color(c_text()));
        ui.label(RichText::new(c.short_time()).size(10.5).color(c_muted()));
    });
    ui.add_space(4.0);
    tooltip_row(ui, "诱饵", &c.name, c_text());
    if !c.category.is_empty() && c.category != "通用" {
        tooltip_row(ui, "分类", &c.category, c_accent());
    }
    let (phase, attack) = c.attack_phase();
    tooltip_row(ui, "阶段", &format!("{phase} · {attack}"), state_col);
    tooltip_row(ui, "路径", &c.path, c_muted());
    tooltip_row(ui, "操作", action, state_col);
    tooltip_row(ui, "状态", &c.state, state_col);
    tooltip_row(ui, "进程", proc, c_text());
    tooltip_row(ui, "命中", &format!("{} 次", c.hit_count), c_muted());
    ui.add_space(4.0);
    tooltip_command(ui, &c.last_process_detail, 220);
}

/// 蜜罐诱饵卡片悬停卡片
pub(in crate::ui) fn canary_tile_tooltip(ui: &mut egui::Ui, info: &CanaryInfo) {
    ui.set_max_width(340.0);
    let color = match info.state.as_str() {
        "已布防" => c_green(),
        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
        _ => c_yellow(),
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new("蜜罐诱饵").size(11.5).strong().color(c_text()));
        ui.label(RichText::new(&info.state).size(10.5).color(color));
    });
    ui.add_space(4.0);
    if !info.category.is_empty() && info.category != "通用" {
        tooltip_row(ui, "分类", &info.category, c_accent());
    }
    tooltip_row(ui, "路径", &info.path, c_muted());
    if info.hit_count > 0 {
        ui.add_space(4.0);
        tooltip_row(ui, "最近攻击", &info.attacker_label(), c_text());
        tooltip_row(
            ui,
            "时间",
            &format!("{} · {}", info.short_time(), info.last_action),
            color,
        );
        tooltip_row(ui, "命中", &format!("{} 次", info.hit_count), c_muted());
        ui.add_space(4.0);
        tooltip_command(ui, &info.last_process_detail, 200);
    }
    ui.add_space(5.0);
    ui.label(
        RichText::new("双击卡片复制完整路径")
            .size(10.0)
            .color(c_muted()),
    );
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_canaries(&mut self, ui: &mut egui::Ui, d: &Data) {
        let dirs_count = {
            let mut dirs: Vec<&str> = Vec::new();
            for c in &d.canaries {
                if !dirs.contains(&c.dir.as_str()) {
                    dirs.push(c.dir.as_str());
                }
            }
            dirs.len()
        };
        let armed = d.canaries.iter().filter(|c| c.state == "已布防").count();
        let abnormal = d.canaries.iter().filter(|c| c.is_alert()).count();
        page_header(ui, "诱饵文件", |ui| {
            ui.label(
                RichText::new(format!("共 {} 个 · 分布在 {} 个监控目录", d.canaries.len(), dirs_count))
                    .size(12.0)
                    .color(c_muted()),
            );
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new("在受保护的目录里放置伪装成文档、数据库备份的诱饵文件；正常软件不会碰它们，一旦被修改、改名或删除，立即拦截动手的进程")
                .size(12.5)
                .color(c_muted()),
        );
        ui.add_space(10.0);

        ui.columns(3, |cols| {
            let _ = stat_card(
                &mut cols[0],
                format!("{}", d.canaries.len()),
                "诱饵总数",
                c_accent(),
                format!("{} 个监控目录", dirs_count),
                108.0,
            );
            let _ = stat_card(
                &mut cols[1],
                format!("{}", armed),
                "完好",
                c_green(),
                "内容校验通过".to_string(),
                108.0,
            );
            let _ = stat_card(
                &mut cols[2],
                format!("{}", abnormal),
                "异常",
                if abnormal > 0 { c_red() } else { c_green() },
                if abnormal > 0 {
                    "被修改、改名或删除".to_string()
                } else {
                    "没有诱饵被动过".to_string()
                },
                108.0,
            );
        });
        ui.add_space(10.0);

        // 工具栏：搜索、仅看异常、导出溯源报告、重新部署
        let mut redeploy = false;
        let mut export_trace = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let resp = text_input(ui, &mut self.canary_search, "搜索文件名、目录或进程", 300.0);
            let _ = resp;
            ui.add_space(6.0);
            let mut only = self.canary_only_alert;
            if switch(ui, &mut only).changed() {
                self.canary_only_alert = only;
            }
            ui.label(
                RichText::new(if abnormal > 0 { format!("只看异常（{abnormal}）") } else { "只看异常".to_string() })
                    .size(13.0)
                    .color(c_text()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button_enabled(ui, "重新部署诱饵", false, true, "重写全部诱饵内容并恢复为已布防状态")
                {
                    redeploy = true;
                }
                if action_button_enabled(ui, "导出溯源报告", false, true, "导出攻击溯源报告 JSON：攻击者画像、分类统计、ATT&CK 阶段与命中记录")
                {
                    export_trace = true;
                }
            });
        });
        if export_trace {
            match export_canary_trace(&d.canaries) {
                Ok(p) => {
                    let msg = format!("已导出蜜罐溯源报告 → {}", p.display());
                    self.shared.lock().unwrap().log(msg);
                    self.show_toast_file("蜜罐溯源报告已导出", p.display().to_string());
                }
                Err(e) => {
                    let msg = format!("导出蜜罐溯源报告失败：{e}");
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, true);
                }
            }
        }
        if redeploy {
            let dirs = self
                .shared
                .lock()
                .unwrap()
                .settings
                .watch_dirs
                .clone();
            let (count, list) = if d.demo {
                let list = crate::engine::sensors::collect::demo::demo_canaries(&dirs);
                (list.len(), list)
            } else {
                let canary_dirs = platform::canary_dirs(&dirs);
                let count = crate::engine::sensors::watch::canary::redeploy_canaries(&canary_dirs);
                let list = crate::engine::sensors::watch::canary::list_canaries(&canary_dirs);
                (count, list)
            };
            {
                let mut s = self.shared.lock().unwrap();
                s.canaries = list;
                s.canary_count = count;
                if !d.demo {
                    s.log(format!("已重新部署蜜罐诱饵: {count} 个"));
                }
            }
            self.canary_page = 0;
            self.show_toast(format!("已重新部署 {count} 个诱饵"), false);
        }
        // 分类筛选：通用 / 数据库 / Redis / Kafka / ClickHouse / 中间件 / 金蝶 / 用友
        let mut cat_tabs: Vec<(String, usize)> = vec![("全部".to_string(), d.canaries.len())];
        for cat in std::iter::once(crate::domain::constants::canary::CANARY_CATEGORY_GENERAL)
            .chain(crate::domain::constants::canary::CANARY_CATEGORIES.iter().copied())
        {
            let n = d.canaries.iter().filter(|c| c.category == cat).count();
            if n > 0 {
                cat_tabs.push((cat.to_string(), n));
            }
        }
        // 只有一种分类（或没有诱饵）时分类条没有意义；之前选中的分类已不存在时回到「全部」
        if cat_tabs.len() <= 2 || !cat_tabs.iter().any(|(c, _)| *c == self.canary_category) {
            self.canary_category = "全部".to_string();
        }
        if cat_tabs.len() > 2 {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                for (cat, n) in &cat_tabs {
                    let active = self.canary_category == *cat;
                    if seg_tab(ui, active, &format!("{cat} {n}")) && !active {
                        self.canary_category = cat.clone();
                        self.canary_page = 0;
                    }
                }
            });
        }
        ui.add_space(8.0);

        if d.canaries.is_empty() {
            surface().show(ui, |ui| {
                ui.set_width(ui.available_width());
                empty_rich(
                    ui,
                    Icon::Bait,
                    "还没有部署诱饵",
                    if d.demo {
                        "演示模式不生成诱饵；正式运行后会在监控目录中自动部署"
                    } else {
                        "添加要保护的文件夹后，会自动在里面部署诱饵"
                    },
                );
                if !d.demo {
                    ui.vertical_centered(|ui| {
                        if action_button_enabled(ui, "添加监控目录", true, true, "前往高级设置添加要保护的文件夹") {
                            self.tab = Tab::Settings;
                        }
                    });
                    ui.add_space(18.0);
                }
            });
            return;
        }

        // 蜜罐访问与攻击溯源：攻击者画像 + 攻击阶段映射 + 命中时间线
        let q = self.canary_search.trim().to_lowercase();
        let trace_now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let report = crate::engine::sensors::watch::canary::build_canary_trace(&d.canaries, &trace_now);
        let mut hits: Vec<&CanaryInfo> = d
            .canaries
            .iter()
            .filter(|c| c.hit_count > 0)
            .filter(|c| self.canary_category == "全部" || c.category == self.canary_category)
            .filter(|c| {
                q.is_empty()
                    || c.name.to_lowercase().contains(&q)
                    || c.dir.to_lowercase().contains(&q)
                    || c.path.to_lowercase().contains(&q)
                    || c.category.to_lowercase().contains(&q)
                    || c.last_process.to_lowercase().contains(&q)
                    || c.last_process_detail.to_lowercase().contains(&q)
            })
            .collect();
        hits.sort_by(|a, b| b.last_time.cmp(&a.last_time));
        let trace_title = if report.hit_canaries == 0 {
            "蜜罐访问与攻击溯源".to_string()
        } else {
            format!(
                "蜜罐访问与攻击溯源 · {} 个命中诱饵 · {} 次访问",
                report.hit_canaries, report.total_hits
            )
        };
        let mut jump_pid: Option<u32> = None;
        card(ui, &trace_title, |ui| {
            if report.hit_canaries == 0 {
                ui.label(
                    RichText::new(
                        "暂未发现诱饵被访问或篡改；接入 --esf-feed 事件流可精确记录攻击进程 PID 与命令行",
                    )
                    .size(12.5)
                    .color(c_muted()),
                );
                return;
            }
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.label(
                    RichText::new(format!("活跃攻击进程 {}", report.attackers.len()))
                        .size(11.5)
                        .strong()
                        .color(c_accent()),
                );
                ui.label(
                    RichText::new(format!("命中诱饵 {}", report.hit_canaries))
                        .size(11.5)
                        .strong()
                        .color(c_text()),
                );
                ui.label(
                    RichText::new(format!("累计访问 {} 次", report.total_hits))
                        .size(11.5)
                        .color(c_muted()),
                );
                for stat in report.categories.iter().filter(|s| s.hit > 0) {
                    ui.label(
                        RichText::new(format!("{} {} 个", stat.category, stat.hit))
                            .size(10.5)
                            .color(c_muted()),
                    );
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("攻击者画像")
                    .size(12.0)
                    .strong()
                    .color(c_accent()),
            );
            for att in report.attackers.iter().take(4) {
                let phase_col = match att.phase.as_str() {
                    "数据破坏 / 勒索" => c_red(),
                    "凭据 / 数据收集" => c_yellow(),
                    _ => c_accent(),
                };
                egui::Frame::none()
                    .fill(c_card2())
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let proc_label = match att.pid {
                                Some(pid) => format!("{} (PID {})", att.process, pid),
                                None => att.process.clone(),
                            };
                            ui.label(
                                RichText::new(proc_label)
                                    .size(12.0)
                                    .strong()
                                    .color(c_text()),
                            );
                            ui.label(
                                RichText::new(format!("{} {}", att.phase, att.attack))
                                    .size(10.5)
                                    .strong()
                                    .color(phase_col),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "命中 {} 次 · {} 个诱饵",
                                    att.total_hits, att.hit_canaries
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                            if !att.categories.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "涉及分类：{}",
                                        att.categories.join(" / ")
                                    ))
                                    .size(11.0)
                                    .color(c_muted()),
                                );
                            }
                            let latest = if att.latest_time.len() >= 19 {
                                &att.latest_time[5..]
                            } else {
                                att.latest_time.as_str()
                            };
                            ui.label(
                                RichText::new(format!(
                                    "最近 {} · {} · {}",
                                    latest, att.latest_action, att.latest_target
                                ))
                                .size(11.0)
                                .color(c_muted()),
                            );
                        });
                        if !att.detail.is_empty() {
                            ui.label(
                                RichText::new(clean_process_detail(&att.detail, 160))
                                    .size(10.5)
                                    .color(c_muted()),
                            );
                        }
                    });
                ui.add_space(4.0);
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new("访问与攻击时间线")
                    .size(12.0)
                    .strong()
                    .color(c_accent()),
            );
            if hits.is_empty() {
                ui.label(
                    RichText::new("当前搜索或分类筛选下暂无命中记录")
                        .size(11.5)
                        .color(c_muted()),
                );
                return;
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for c in hits.iter().take(30) {
                    let col = match c.state.as_str() {
                        "已被篡改" | "已被删除" | "攻击已拦截" => c_red(),
                        "访问触发" => c_yellow(),
                        _ => c_accent(),
                    };
                    let action = if c.last_action.is_empty() {
                        c.state.as_str()
                    } else {
                        c.last_action.as_str()
                    };
                    let proc = c.attacker_label();
                    let (phase_short, phase_col) = match c.attack_phase().1 {
                        "T1486" => ("破坏 T1486", c_red()),
                        "T1552" => ("收集 T1552", c_yellow()),
                        "T1005" => ("探测 T1005", c_accent()),
                        _ => ("", c_muted()),
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.label(RichText::new(c.short_time()).size(11.0).color(c_muted()));
                        ui.label(RichText::new(action).size(11.0).strong().color(col));
                        ui.label(RichText::new(&proc).size(11.5).strong().color(c_text()));
                        if !phase_short.is_empty() {
                            ui.label(
                                RichText::new(phase_short)
                                    .size(10.0)
                                    .strong()
                                    .color(phase_col),
                            );
                        }
                        let cat_prefix = if c.category.is_empty() || c.category == "通用" {
                            String::new()
                        } else {
                            format!("[{}] ", c.category)
                        };
                        let rest = format!(
                            "诱饵 {}{} · {}{}",
                            cat_prefix,
                            c.name,
                            c.state,
                            if c.last_process_detail.is_empty() {
                                String::new()
                            } else {
                                format!(" · {}", clean_process_detail(&c.last_process_detail, 64))
                            }
                        );
                        ui.add(
                            egui::Label::new(RichText::new(rest).size(11.0).color(c_muted()))
                                .truncate(true),
                        )
                        .on_hover_ui(|ui| canary_trace_tooltip(ui, c, action, &proc));
                        if let Some(pid) = c.last_pid {
                            if ui
                                .small_button("定位")
                                .on_hover_text("跳转到活动监视并选中该进程，可继续取证或挂起")
                                .clicked()
                            {
                                jump_pid = Some(pid);
                            }
                        }
                    });
                }
                if hits.len() > 30 {
                    ui.label(
                        RichText::new(format!(
                            "仅显示最近 30 / {} 条匹配记录（全部命中 {} 条）",
                            hits.len(),
                            report.hit_canaries
                        ))
                        .size(11.0)
                        .color(c_muted()),
                    );
                }
            });
        });
        if let Some(pid) = jump_pid {
            self.proc_selected = Some(pid);
            self.tab = Tab::Process;
        }
        ui.add_space(8.0);
        let filtered: Vec<&CanaryInfo> = d
            .canaries
            .iter()
            .filter(|c| {
                if self.canary_only_alert && !c.is_alert() {
                    return false;
                }
                if self.canary_category != "全部" && c.category != self.canary_category {
                    return false;
                }
                if !q.is_empty() {
                    let hit = c.name.to_lowercase().contains(&q)
                        || c.dir.to_lowercase().contains(&q)
                        || c.path.to_lowercase().contains(&q)
                        || c.category.to_lowercase().contains(&q)
                        || c.last_process.to_lowercase().contains(&q)
                        || c.last_process_detail.to_lowercase().contains(&q);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .collect();
        if filtered.is_empty() {
            card(ui, "筛选结果", |ui| {
                ui.label(
                    RichText::new("没有匹配的诱饵，调整搜索关键字、分类或关闭「仅看异常」")
                        .size(13.0)
                        .color(c_muted()),
                );
            });
            return;
        }

        let page_count = ((filtered.len() + CANARY_PAGE_SIZE - 1) / CANARY_PAGE_SIZE).max(1);
        let mut page = self.canary_page.min(page_count - 1);
        if page_count > 1 {
            if let Some(p) = list_pager(
                ui,
                page,
                page_count,
                &format!("共 {} 个诱饵 · 每页 {} 个", filtered.len(), CANARY_PAGE_SIZE),
                "canary_top",
            ) {
                page = p;
            }
            ui.add_space(6.0);
        }
        self.canary_page = page;
        let start = page * CANARY_PAGE_SIZE;
        let end = (start + CANARY_PAGE_SIZE).min(filtered.len());
        let mut groups: Vec<(String, Vec<&CanaryInfo>)> = Vec::new();
        for c in &filtered[start..end] {
            let c = *c;
            if let Some(g) = groups.iter_mut().find(|g| g.0 == c.dir) {
                g.1.push(c);
            } else {
                groups.push((c.dir.clone(), vec![c]));
            }
        }

        let mut copied: Option<String> = None;
        for (dir, items) in &groups {
            let abnormal_n = items.iter().filter(|c| c.is_alert()).count();
            let title = if abnormal_n > 0 {
                format!("{} · 本页 {} 个诱饵 · {} 异常", dir, items.len(), abnormal_n)
            } else {
                format!("{} · 本页 {} 个诱饵", dir, items.len())
            };
            card(ui, &title, |ui| {
                let avail = ui.available_width().max(240.0);
                let gap = 10.0_f32;
                let min_tile = 250.0_f32;
                let cols = (((avail + gap) / (min_tile + gap)).floor() as usize).max(1);
                let tile_w = ((avail - gap * (cols - 1) as f32) / cols as f32).max(160.0);
                for chunk in items.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for info in chunk {
                            if canary_tile(ui, info, tile_w) {
                                copied = Some(info.path.clone());
                            }
                        }
                    });
                    ui.add_space(8.0);
                }
            });
            ui.add_space(8.0);
        }
        if let Some(path) = copied {
            ui.output_mut(|o| o.copied_text = path.clone());
            self.show_toast(format!("已复制诱饵路径：{}", truncate(&path, 40)), false);
        }
    }
}

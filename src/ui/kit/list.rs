//! 列表行、单元格、分页 / Lists & pagination

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Rounding, Sense, Stroke};

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ui::theme::{self, *};
#[allow(unused_imports)]
use crate::ui::*;

/// 页码按钮：方形自绘，当前页实心高亮，悬停淡描边，禁用态整体降透明
pub(crate) fn pager_btn(ui: &mut egui::Ui, label: &str, enabled: bool, active: bool, w: f32) -> bool {
    let h = 24.0f32;
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), sense);
    let hovered = enabled && resp.hovered();
    let (fill, border, fg) = if active {
        (Some(c_accent()), c_accent(), c_bg())
    } else if !enabled {
        (
            None,
            with_alpha(c_border(), 90),
            with_alpha(c_muted(), 130),
        )
    } else if hovered {
        (Some(c_card_hover()), with_alpha(c_accent(), 150), c_text())
    } else {
        (None, c_border(), c_text())
    };
    let p = ui.painter_at(rect);
    if let Some(f) = fill {
        p.rect_filled(rect, Rounding::same(6.0), f);
    }
    p.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, border));
    if label == "‹" || label == "›" {
        // 箭头用矢量绘制：字体里的 ‹ › 太细，禁用态几乎看不见，像个空白按钮
        let c = rect.center();
        let d = if label == "‹" { -1.0 } else { 1.0 };
        let pts = vec![
            egui::pos2(c.x - 2.0 * d, c.y - 4.5),
            egui::pos2(c.x + 2.5 * d, c.y),
            egui::pos2(c.x - 2.0 * d, c.y + 4.5),
        ];
        p.add(egui::Shape::line(pts, Stroke::new(1.6_f32, fg)));
    } else {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(if active { 11.5 } else { 11.0 }),
            fg,
        );
    }
    if hovered {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    enabled && resp.clicked()
}

/// 页码按钮宽度：按位数自适应，避免 4 位数被压扁
pub(crate) fn pager_page_w(p: usize) -> f32 {
    let digits = (p + 1).to_string().len() as f32;
    (digits * 6.6 + 15.0).max(28.0)
}

/// 生成页码按钮序列：首尾常驻，当前页附近展开，其余用省略号折叠
pub(crate) fn pager_page_items(page: usize, page_count: usize) -> Vec<Option<usize>> {
    if page_count <= 7 {
        return (0..page_count).map(Some).collect();
    }
    let mut range_start = page.saturating_sub(1);
    let mut range_end = (page + 1).min(page_count - 1);
    if page <= 2 {
        range_start = 0;
        range_end = 3.min(page_count - 1);
    }
    if page + 2 >= page_count {
        range_start = page_count.saturating_sub(4);
        range_end = page_count - 1;
    }
    let mut pages = vec![0, page_count - 1];
    for p in range_start..=range_end {
        pages.push(p);
    }
    pages.sort_unstable();
    pages.dedup();
    let mut items = Vec::new();
    let mut prev: Option<usize> = None;
    for p in pages {
        if let Some(last) = prev {
            if p > last + 1 {
                items.push(None);
            }
        }
        items.push(Some(p));
        prev = Some(p);
    }
    items
}

/// 通用分页条：左侧统计摘要，右侧「翻页 + 页码 + 跳页」，单行右对齐
pub(crate) fn list_pager(
    ui: &mut egui::Ui,
    page: usize,
    page_count: usize,
    summary: &str,
    id_source: &str,
) -> Option<usize> {
    let mut next = page;
    let jump_id = ui.id().with(("pager_jump", id_source));
    let mut jump_text = ui
        .memory(|m| m.data.get_temp::<String>(jump_id))
        .unwrap_or_default();
    let mut do_jump = false;

    // 顶部细分割线，与上方列表内容区隔开
    let (sep, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(sep, 0.0, with_alpha(c_border(), 140));
    ui.add_space(9.0);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.label(
            RichText::new(summary)
                .size(11.0)
                .color(c_muted()),
        );
        if page_count <= 1 {
            return;
        }

        let items = pager_page_items(page, page_count);
        let gap = 4.0f32;
        let arrow_w = 26.0f32;
        let dot_w = 14.0f32;
        let jump_w = 44.0f32;
        let mut ctrl_w = arrow_w * 2.0 + jump_w + gap;
        for it in &items {
            ctrl_w += match it {
                Some(p) => pager_page_w(*p),
                None => dot_w,
            } + gap;
        }
        // 可用宽度不足时收起页码，只保留上一页 / 下一页 / 跳页
        let avail = ui.available_width();
        let compact = avail < ctrl_w + 24.0;
        if compact {
            ctrl_w = arrow_w * 2.0 + jump_w + gap;
        }
        // 控件整体靠右，与卡片右侧内边距对齐
        ui.add_space((avail - ctrl_w).max(6.0));

        if pager_btn(ui, "‹", page > 0, false, arrow_w) {
            next = page.saturating_sub(1);
        }
        ui.add_space(gap);
        if !compact {
            for it in &items {
                match it {
                    Some(p) => {
                        if pager_btn(ui, &(p + 1).to_string(), true, *p == page, pager_page_w(*p))
                            && *p != page
                        {
                            next = *p;
                        }
                        ui.add_space(gap);
                    }
                    None => {
                        ui.allocate_ui_with_layout(
                            egui::vec2(dot_w, 24.0),
                            Layout::centered_and_justified(egui::Direction::LeftToRight),
                            |ui| {
                                ui.label(RichText::new("…").size(11.0).color(with_alpha(c_muted(), 170)));
                            },
                        );
                        ui.add_space(gap);
                    }
                }
            }
        }
        if pager_btn(ui, "›", page + 1 < page_count, false, arrow_w) {
            next = page + 1;
        }
        ui.add_space(gap);

        let edit = ui.add(
            egui::TextEdit::singleline(&mut jump_text)
                .desired_width(jump_w)
                .hint_text("跳页")
                .font(FontId::proportional(11.0))
                .margin(egui::vec2(6.0, 3.0)),
        );
        if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            do_jump = true;
        }
        edit.on_hover_text(format!("输入 1-{page_count} 后回车跳转"));
    });
    ui.add_space(2.0);

    if do_jump {
        if let Ok(n) = jump_text.trim().parse::<usize>() {
            let target = n.clamp(1, page_count) - 1;
            if target != page {
                next = target;
            }
        }
        jump_text.clear();
    }
    ui.memory_mut(|m| m.data.insert_temp(jump_id, jump_text));
    if next != page {
        Some(next)
    } else {
        None
    }
}

/// 列表行：固定行高、悬停底色、底部细分隔线；内容从左到右垂直居中排列。返回行响应（可点击）
pub(crate) fn list_row(ui: &mut egui::Ui, height: f32, add: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, height), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(6.0), c_card_hover());
    }
    ui.painter().hline(
        rect.x_range().shrink(4.0),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, mix(c_border(), c_card(), 0.35)),
    );
    let inner = rect.shrink2(egui::vec2(10.0, 0.0));
    let mut child = ui.child_ui(inner, Layout::left_to_right(Align::Center));
    child.spacing_mut().item_spacing.x = 10.0;
    child.set_clip_rect(inner.intersect(ui.clip_rect()));
    add(&mut child);
    resp
}

/// 列表单元格：固定宽度、单行截断，用于对齐成列
pub(crate) fn cell(ui: &mut egui::Ui, width: f32, text: &str, font: FontId, color: Color32) -> egui::Response {
    let shown = fit(ui.painter(), text, &font, width);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, CONTROL_H - 8.0), Sense::hover());
    ui.painter().text(rect.left_center(), Align2::LEFT_CENTER, shown, font, color);
    resp
}

/// 拆分一条处置日志 `时:分:秒 [级别] 标题 - 详情`：(时间, 级别, 标题, 详情)；没有级别 / 详情的行原样作标题
pub(crate) fn split_log_line(line: &str) -> (&str, Option<Severity>, &str, &str) {
    let (time, rest) = match line.split_once(' ') {
        Some((t, r)) if t.len() == 8 && t.as_bytes()[2] == b':' => (t, r),
        _ => ("", line),
    };
    let (sev, rest) = match rest.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((label, r)) => match label {
            "严重" => (Some(Severity::Critical), r),
            "高危" => (Some(Severity::High), r),
            "中危" => (Some(Severity::Medium), r),
            "提示" => (Some(Severity::Info), r),
            _ => (None, rest),
        },
        None => (None, rest),
    };
    let (title, detail) = rest.split_once(" - ").unwrap_or((rest, ""));
    (time, sev, title.trim(), detail.trim())
}

/// 时间线行：左侧时间、级别标签，标题加粗、详情灰色单行截断（悬停看全文）
pub(crate) fn log_entry_row(ui: &mut egui::Ui, line: &str) {
    let (time, sev, title, detail) = split_log_line(line);
    let h = if detail.is_empty() { 40.0 } else { 52.0 };
    list_row(ui, h, |ui| {
        cell(ui, 62.0, time, FontId::monospace(12.0), c_muted());
        match sev {
            Some(s) => tag(ui, s.label(), severity_color(s)),
            None => tag_pill(ui, "记录"),
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.add(egui::Label::new(RichText::new(title).size(13.5).strong().color(c_text())).truncate(true));
            if !detail.is_empty() {
                ui.add(egui::Label::new(RichText::new(detail).size(11.5).color(c_muted())).truncate(true)).on_hover_text(detail);
            }
        });
    });
}

#[cfg(test)]
mod log_line_tests {
    use super::*;

    #[test]
    fn splits_time_severity_title_detail() {
        let (t, s, title, detail) = split_log_line("02:26:01 [严重] 连接黑名单 C2 IP - 192.168.1.100:49660 -> 203.0.113.77:8000");
        assert_eq!((t, s, title, detail), ("02:26:01", Some(Severity::Critical), "连接黑名单 C2 IP", "192.168.1.100:49660 -> 203.0.113.77:8000"));
        let (t, s, title, detail) = split_log_line("02:24:30 文件克隆（回滚还原点）：新克隆 13");
        assert_eq!((t, s, title, detail), ("02:24:30", None, "文件克隆（回滚还原点）：新克隆 13", ""));
    }
}

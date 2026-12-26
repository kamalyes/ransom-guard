//! 安全日志 · 查杀记录

#[allow(unused_imports)]
use crate::ui::*;
use crate::engine::scan::history::{self, Entry};

const PAGE_SIZE: usize = 20;
const ROW_H: f32 = 56.0;

/// 查杀记录文件每 2 秒最多读一次，避免每帧读盘
fn cached(ui: &egui::Ui) -> Vec<Entry> {
    let id = egui::Id::new("scanlog_cache");
    let now = std::time::Instant::now();
    if let Some((t, v)) = ui.data(|m| m.get_temp::<(std::time::Instant, Vec<Entry>)>(id)) {
        if now.duration_since(t) < std::time::Duration::from_secs(2) {
            return v;
        }
    }
    let v = history::load();
    ui.data_mut(|m| m.insert_temp(id, (now, v.clone())));
    v
}

fn invalidate(ctx: &egui::Context) {
    ctx.data_mut(|m| m.remove::<(std::time::Instant, Vec<Entry>)>(egui::Id::new("scanlog_cache")));
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_scanlog(&mut self, ui: &mut egui::Ui, _d: &Data) {
        let list = cached(ui);
        let mut clear = false;
        page_header(ui, "查杀记录", |ui| {
            ui.label(RichText::new("每次查杀的时间、方式与结果，保留最近 100 次").size(12.0).color(c_muted()));
            if !list.is_empty() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    clear = action_button(ui, "清空记录", false, "");
                });
            }
        });
        ui.add_space(8.0);

        if list.is_empty() {
            let mut go = false;
            surface().show(ui, |ui| {
                ui.set_width(ui.available_width());
                empty_rich(ui, Icon::Search, "还没有查杀记录", "在首页进行一次快速查杀，或在防护设置里开启定时查杀");
                ui.vertical_centered(|ui| {
                    go = action_button(ui, "去查杀", true, "");
                });
                ui.add_space(18.0);
            });
            if go {
                self.tab = Tab::Home;
            }
            return;
        }

        let threats: usize = list.iter().map(|e| e.threats).sum();
        let open = list.iter().any(|e| e.threats > e.handled && !e.cancelled);
        let files: u64 = list.iter().map(|e| e.scanned).sum();
        let last = list.first().map(|e| short_time(&e.at)).unwrap_or_default();
        metric_row(
            ui,
            &[
                ("查杀次数", list.len().to_string(), c_text()),
                ("检查文件", fmt_count(files), c_text()),
                ("发现威胁", threats.to_string(), if open { c_red() } else { c_text() }),
                ("最近一次", last, c_text()),
            ],
        );
        ui.add_space(12.0);

        let page_id = egui::Id::new("scanlog_page");
        let page_count = list.len().div_ceil(PAGE_SIZE).max(1);
        let mut page = ui.data_mut(|m| *m.get_temp_mut_or(page_id, 0usize)).min(page_count - 1);
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let start = page * PAGE_SIZE;
            for e in &list[start..(start + PAGE_SIZE).min(list.len())] {
                scan_row(ui, e);
            }
            if page_count > 1 {
                ui.add_space(8.0);
                if let Some(p) = list_pager(ui, page, page_count, &format!("共 {} 次 · 每页 {PAGE_SIZE} 次", list.len()), "scanlog") {
                    page = p;
                }
            }
        });
        ui.data_mut(|m| m.insert_temp(page_id, page));

        if clear {
            self.guard(|app| {
                match history::clear() {
                    Ok(()) => app.show_toast("已清空查杀记录", false),
                    Err(e) => app.show_toast(e, true),
                }
            });
            invalidate(ui.ctx());
        }
    }
}

/// `2026-12-24 03:30:12` → `12-24 03:30`
fn short_time(at: &str) -> String {
    at.get(5..16).unwrap_or(at).to_string()
}

fn scan_row(ui: &mut egui::Ui, e: &Entry) {
    let danger = e.threats > 0 && e.handled < e.threats;
    let color = if danger {
        c_red()
    } else if e.cancelled {
        c_muted()
    } else {
        c_green()
    };
    list_row(ui, ROW_H, |ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let (r, _) = ui.allocate_exact_size(egui::vec2(32.0, 32.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 16.0, with_alpha(color, 26));
        icon(ui.painter(), if danger { Icon::Alert } else { Icon::ShieldCheck }, r.center(), 17.0, color);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(RichText::new(format!("{} · {}", e.mode, e.source)).size(13.5).strong().color(c_text()));
            ui.label(
                RichText::new(format!("检查 {} 个文件 · 用时 {}", fmt_count(e.scanned), e.elapsed_text()))
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(short_time(&e.at)).size(12.0).color(c_muted()));
            ui.add_space(12.0);
            ui.label(RichText::new(e.outcome()).size(12.5).color(if danger { c_red() } else { c_text() }));
        });
    });
}

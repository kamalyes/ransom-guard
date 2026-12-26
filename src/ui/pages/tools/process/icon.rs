//! 进程管理 · 进程图标

#[allow(unused_imports)]
use crate::ui::*;

/// 从可执行文件路径推导出所属 `.app` 包路径
pub(in crate::ui) fn app_bundle_path(exe: &str) -> Option<std::path::PathBuf> {
    let idx = exe.find(".app/")?;
    Some(std::path::PathBuf::from(&exe[..idx + 4]))
}

/// 画出进程图标：有纹理时贴图，否则用首字母色块占位
pub(in crate::ui) fn draw_proc_icon(ui: &mut egui::Ui, tex: Option<&egui::TextureHandle>, name: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
    match tex {
        Some(t) => {
            ui.painter().image(
                t.id(),
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
        }
        None => {
            let seed = name.bytes().fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
            let palette = [c_blue(), c_green(), c_yellow(), c_accent(), c_red()];
            let col = palette[(seed as usize) % palette.len()];
            ui.painter()
                .rect_filled(rect, Rounding::same(4.0), with_alpha(col, 52));
            let letter = name
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_else(|| "?".into());
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                letter,
                FontId::proportional(9.5),
                col,
            );
        }
    }
}

impl RansomGuardApp {
    /// 按需加载 .app 图标：命中缓存或已在加载中则跳过，否则起后台线程转换一次
    pub(in crate::ui) fn ensure_proc_icon(&mut self, ctx: &egui::Context, exe: &str) {
        let Some(app) = app_bundle_path(exe) else {
            return;
        };
        if self.proc_icons.contains_key(&app) || self.proc_icon_pending.contains(&app) {
            return;
        }
        self.proc_icon_pending.insert(app.clone());
        let ctx = ctx.clone();
        let queue = self.proc_icon_loaded.clone();
        std::thread::spawn(move || {
            let handle = load_app_icon(&ctx, &app);
            if let Ok(mut q) = queue.lock() {
                q.push((app, handle));
            }
            ctx.request_repaint();
        });
    }
}

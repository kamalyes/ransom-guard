//! 远程面板 · 配色与小组件

#[allow(unused_imports)]
use super::*;

pub(super) const RBG: Color32 = Color32::from_rgb(11, 17, 31);

pub(super) const PANEL: Color32 = Color32::from_rgb(8, 12, 24);

pub(super) const CARD: Color32 = Color32::from_rgb(17, 25, 44);

pub(super) const CARD2: Color32 = Color32::from_rgb(24, 35, 58);

pub(super) const CARD_HOVER: Color32 = Color32::from_rgb(31, 45, 74);

pub(super) const BORDER: Color32 = Color32::from_rgb(38, 53, 82);

pub(super) const TEXT: Color32 = Color32::from_rgb(236, 242, 250);

pub(super) const MUTED: Color32 = Color32::from_rgb(145, 163, 190);

pub(super) const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);

pub(super) const GREEN: Color32 = Color32::from_rgb(52, 211, 153);

pub(super) const AMBER: Color32 = Color32::from_rgb(251, 191, 36);

pub(super) const RED: Color32 = Color32::from_rgb(248, 113, 113);

pub(super) const BLUE: Color32 = Color32::from_rgb(96, 165, 250);

pub(super) fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

pub(super) fn rchip(ui: &mut egui::Ui, text: &str, col: Color32) {
    egui::Frame::none()
        .fill(with_alpha(col, 24))
        .rounding(egui::Rounding::same(11.0))
        .stroke(egui::Stroke::new(1.0_f32, with_alpha(col, 95)))
        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.0, col);
                ui.label(egui::RichText::new(text).size(10.8).strong().color(col));
            });
        });
}

pub(super) fn rbadge(ui: &mut egui::Ui, text: &str, col: Color32) {
    egui::Frame::none()
        .fill(with_alpha(col, 24))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(10.5).strong().color(col));
        });
}

pub(super) fn rgrid_header(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(10.5).strong().color(MUTED));
}

pub(super) fn remote_card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(CARD)
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 12.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, egui::Rounding::same(2.0), ACCENT);
                    ui.add_space(2.0);
                    ui.label(egui::RichText::new(title).size(12.5).strong().color(TEXT));
                });
                ui.add_space(8.0);
            }
            add(ui);
        });
}

pub(super) fn remote_stat(ui: &mut egui::Ui, value: String, label: &str, color: Color32, sub: String) {
    egui::Frame::none()
        .fill(CARD)
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(label).size(11.5).strong().color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                    let p = ui.painter();
                    p.circle_filled(r.center(), 11.0, with_alpha(color, 28));
                    p.circle_filled(r.center(), 3.5, color);
                });
            });
            ui.add_space(3.0);
            ui.label(egui::RichText::new(value).size(26.0).strong().color(color));
            ui.label(egui::RichText::new(sub).size(11.0).color(MUTED));
        });
}

pub(super) fn setup_remote_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for p in [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(p) {
            fonts
                .font_data
                .insert("cjk".into(), egui::FontData::from_owned(bytes));
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().insert(0, "cjk".into());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    // 与主界面一致：常驻实心滚动条 + 高对比色调，避免空闲时看不见滚动条
    style.spacing.scroll = egui::style::ScrollStyle {
        floating: false,
        bar_width: 8.0,
        handle_min_length: 36.0,
        bar_inner_margin: 4.0,
        bar_outer_margin: 4.0,
        foreground_color: true,
        ..egui::style::ScrollStyle::solid()
    };
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = RBG;
    v.window_fill = CARD;
    v.extreme_bg_color = CARD2;
    v.faint_bg_color = CARD;
    v.window_rounding = egui::Rounding::same(12.0);
    v.window_stroke = egui::Stroke::new(1.0_f32, BORDER);
    v.selection.bg_fill = with_alpha(ACCENT, 60);
    v.hyperlink_color = ACCENT;
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = egui::Rounding::same(8.0);
    }
    v.widgets.inactive.bg_fill = CARD2;
    v.widgets.inactive.weak_bg_fill = CARD2;
    v.widgets.hovered.bg_fill = CARD_HOVER;
    v.widgets.hovered.weak_bg_fill = CARD_HOVER;
    v.widgets.active.bg_fill = with_alpha(ACCENT, 50);
    v.widgets.active.weak_bg_fill = with_alpha(ACCENT, 50);
    style.visuals = v;
    ctx.set_style(style);
}

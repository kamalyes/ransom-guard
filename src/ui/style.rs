//! 字体与 egui 样式 / Fonts & style

#[allow(unused_imports)]
use crate::ui::*;

/// 粗体字族名（标题 / 数字 / 按钮），见 [`bold`]
pub(in crate::ui) const BOLD_FAMILY: &str = "bold";

/// 中文字体的上升部（ascent）普遍比字形实际高出一截，egui 按行框居中后字形整体偏上，
/// 按钮、标签、输入框里的文字都显得「飘」在上方。这里按字体把字形向下校正到视觉居中
pub(in crate::ui) fn cjk_font_tweak(path: &str) -> egui::FontTweak {
    let y_offset_factor = if path.contains("Hiragino") || path.contains("STHeiti") || path.contains("PingFang") {
        0.16
    } else {
        0.0
    };
    egui::FontTweak { y_offset_factor, ..Default::default() }
}

pub(in crate::ui) fn install_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    // (路径, 集合内序号)；冬青黑体 W3/W6 与微软雅黑 / 雅黑粗体是两端最清晰的中文字重组合，
    // 华文黑体 Light 过细，只作兜底
    let regular: &[(&str, u32)] = &[
        (r"C:\Windows\Fonts\msyh.ttc", 0),
        (r"C:\Windows\Fonts\msyh.ttf", 0),
        (r"C:\Windows\Fonts\Deng.ttf", 0),
        (r"C:\Windows\Fonts\simhei.ttf", 0),
        ("/System/Library/Fonts/Hiragino Sans GB.ttc", 0),
        ("/System/Library/Fonts/PingFang.ttc", 0),
        ("/System/Library/Fonts/STHeiti Medium.ttc", 1),
        ("/System/Library/Fonts/STHeiti Light.ttc", 1),
    ];
    let semibold: &[(&str, u32)] = &[
        (r"C:\Windows\Fonts\msyhbd.ttc", 0),
        (r"C:\Windows\Fonts\msyhbd.ttf", 0),
        (r"C:\Windows\Fonts\Dengb.ttf", 0),
        ("/System/Library/Fonts/Hiragino Sans GB.ttc", 2),
        ("/System/Library/Fonts/STHeiti Medium.ttc", 1),
    ];
    let load = |list: &[(&str, u32)]| {
        list.iter().find_map(|(path, index)| {
            std::fs::read(path).ok().map(|bytes| {
                let mut f = egui::FontData::from_owned(bytes);
                f.index = *index;
                f.tweak = cjk_font_tweak(path);
                f
            })
        })
    };
    let has_regular = if let Some(f) = load(regular) {
        fonts.font_data.insert("cjk".to_owned(), f);
        if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            fam.insert(0, "cjk".to_owned());
        }
        if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            fam.push("cjk".to_owned());
        }
        true
    } else {
        false
    };
    let mut bold_chain: Vec<String> = Vec::new();
    if let Some(f) = load(semibold) {
        fonts.font_data.insert("cjk-bold".to_owned(), f);
        bold_chain.push("cjk-bold".to_owned());
    }
    if has_regular {
        bold_chain.push("cjk".to_owned());
    }
    if let Some(fam) = fonts.families.get(&egui::FontFamily::Proportional) {
        bold_chain.extend(fam.iter().filter(|n| !bold_chain.contains(n)).cloned().collect::<Vec<_>>());
    }
    fonts.families.insert(egui::FontFamily::Name(BOLD_FAMILY.into()), bold_chain);
    ctx.set_fonts(fonts);
    apply_theme(ctx);
}

/// 按当前主题重建 egui 视觉样式（切换主题时即时调用）
pub(in crate::ui) fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.animation_time = 0.16;
    style.spacing.item_spacing = egui::vec2(12.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(40.0, 32.0);
    // 滚动条：常驻实心样式并保证对比度，浅色 / 深色主题下都能看清、能拖动
    // 之前误开 floating 且沿用 solid 的休眠透明度，空闲时滚动条完全透明，页面看起来无法滚动
    style.spacing.scroll = egui::style::ScrollStyle {
        floating: false,
        bar_width: 8.0,
        handle_min_length: 36.0,
        bar_inner_margin: 4.0,
        bar_outer_margin: 4.0,
        foreground_color: true,
        ..egui::style::ScrollStyle::solid()
    };
    style.interaction.tooltip_delay = 0.35;
    style.interaction.show_tooltips_only_when_still = true;
    let mut v = if theme::current_kind().is_light() {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    v.dark_mode = !theme::current_kind().is_light();
    v.override_text_color = Some(c_text());
    v.panel_fill = c_bg();
    v.window_fill = c_card();
    v.extreme_bg_color = c_card2();
    v.faint_bg_color = c_card();
    v.window_rounding = Rounding::same(12.0);
    v.menu_rounding = Rounding::same(10.0);
    v.window_stroke = Stroke::new(1.0_f32, c_border());
    v.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 10.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_black_alpha(120),
    };
    v.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 6.0),
        blur: 20.0,
        spread: 0.0,
        color: Color32::from_black_alpha(110),
    };
    v.selection.bg_fill = c_accent_dim();
    v.selection.stroke = Stroke::new(1.0_f32, c_accent());
    v.hyperlink_color = c_accent();
    v.warn_fg_color = c_yellow();
    v.error_fg_color = c_red();
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        // 5px 圆角：按钮保留圆润观感，同时让 14px 复选框不至于被画成圆形
        w.rounding = Rounding::same(5.0);
    }
    v.widgets.noninteractive.bg_fill = c_card();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, c_border());
    v.widgets.noninteractive.rounding = Rounding::same(8.0);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.2_f32, c_text());
    v.widgets.inactive.bg_fill = c_card2();
    v.widgets.inactive.weak_bg_fill = c_card2();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, c_border());
    v.widgets.inactive.fg_stroke = Stroke::new(1.2_f32, mix(c_text(), c_muted(), 0.30));
    v.widgets.inactive.expansion = 0.0;
    v.widgets.hovered.bg_fill = c_card_hover();
    v.widgets.hovered.weak_bg_fill = c_card_hover();
    v.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, with_alpha(c_accent(), 190));
    v.widgets.hovered.fg_stroke = Stroke::new(1.4_f32, c_text());
    v.widgets.hovered.expansion = 1.0;
    v.widgets.active.bg_fill = mix(c_accent_dim(), c_accent(), 0.18);
    v.widgets.active.weak_bg_fill = mix(c_accent_dim(), c_accent(), 0.18);
    v.widgets.active.bg_stroke = Stroke::new(1.4_f32, with_alpha(c_accent(), 235));
    v.widgets.active.fg_stroke = Stroke::new(1.5_f32, c_text());
    v.widgets.active.expansion = 0.5;
    style.visuals = v;
    ctx.set_style(style);
}

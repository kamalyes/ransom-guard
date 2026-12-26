//! 主题色系统 / Theme palettes
//!
//! 两套配色：云白（默认，浅色）与石墨（深色）。界面安静克制，颜色只用来表达状态：
//! 品牌橙 = 主操作 / 选中，绿 = 安全，琥珀 = 风险，红 = 攻击。渲染时从全局当前主题动态读取颜色。

use std::sync::atomic::{AtomicU8, Ordering};

use eframe::egui::Color32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeKind {
    Cloud,
    Graphite,
}

impl ThemeKind {
    pub const ALL: [ThemeKind; 2] = [ThemeKind::Cloud, ThemeKind::Graphite];

    pub fn id(self) -> &'static str {
        match self {
            ThemeKind::Cloud => "cloud",
            ThemeKind::Graphite => "graphite",
        }
    }

    /// 未知 / 旧版主题一律回到云白
    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "graphite" => ThemeKind::Graphite,
            _ => ThemeKind::Cloud,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeKind::Cloud => "云白",
            ThemeKind::Graphite => "石墨",
        }
    }

    pub fn is_light(self) -> bool {
        matches!(self, ThemeKind::Cloud)
    }

    fn next(self) -> Self {
        match self {
            ThemeKind::Cloud => ThemeKind::Graphite,
            ThemeKind::Graphite => ThemeKind::Cloud,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            ThemeKind::Cloud => Palette {
                // 冷灰底 + 纯白卡片 + 石板灰文字：中性色负责「干净」，品牌橙只点在主操作与选中态
                bg: Color32::from_rgb(243, 245, 248),
                panel: Color32::from_rgb(255, 255, 255),
                card: Color32::from_rgb(255, 255, 255),
                card2: Color32::from_rgb(247, 248, 250),
                card_hover: Color32::from_rgb(240, 243, 247),
                border: Color32::from_rgb(228, 231, 236),
                text: Color32::from_rgb(28, 33, 41),
                muted: Color32::from_rgb(118, 126, 138),
                accent: Color32::from_rgb(236, 98, 30),
                accent_dim: Color32::from_rgb(253, 240, 231),
                red: Color32::from_rgb(222, 61, 54),
                yellow: Color32::from_rgb(214, 140, 16),
                green: Color32::from_rgb(24, 158, 104),
                blue: Color32::from_rgb(47, 110, 235),
            },
            ThemeKind::Graphite => Palette {
                // 中性石墨（不带棕调），层级靠明度拉开
                bg: Color32::from_rgb(16, 18, 22),
                panel: Color32::from_rgb(21, 24, 29),
                card: Color32::from_rgb(27, 30, 36),
                card2: Color32::from_rgb(33, 37, 44),
                card_hover: Color32::from_rgb(40, 45, 53),
                border: Color32::from_rgb(46, 51, 60),
                text: Color32::from_rgb(232, 235, 240),
                muted: Color32::from_rgb(142, 150, 162),
                accent: Color32::from_rgb(250, 130, 60),
                accent_dim: Color32::from_rgb(58, 36, 22),
                red: Color32::from_rgb(240, 98, 88),
                yellow: Color32::from_rgb(236, 180, 60),
                green: Color32::from_rgb(56, 190, 128),
                blue: Color32::from_rgb(96, 150, 250),
            },
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub panel: Color32,
    pub card: Color32,
    pub card2: Color32,
    pub card_hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_dim: Color32,
    pub red: Color32,
    pub yellow: Color32,
    pub green: Color32,
    pub blue: Color32,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn current_kind() -> ThemeKind {
    match CURRENT.load(Ordering::Relaxed) {
        1 => ThemeKind::Graphite,
        _ => ThemeKind::Cloud,
    }
}

pub fn set_kind(kind: ThemeKind) {
    CURRENT.store(if kind == ThemeKind::Graphite { 1 } else { 0 }, Ordering::Relaxed);
}

pub fn next_kind() -> ThemeKind {
    current_kind().next()
}

pub fn palette() -> Palette {
    current_kind().palette()
}

pub fn c_bg() -> Color32 {
    palette().bg
}
pub fn c_panel() -> Color32 {
    palette().panel
}
pub fn c_card() -> Color32 {
    palette().card
}
pub fn c_card2() -> Color32 {
    palette().card2
}
pub fn c_card_hover() -> Color32 {
    palette().card_hover
}
pub fn c_border() -> Color32 {
    palette().border
}
pub fn c_text() -> Color32 {
    palette().text
}
pub fn c_muted() -> Color32 {
    palette().muted
}
pub fn c_accent() -> Color32 {
    palette().accent
}
pub fn c_accent_dim() -> Color32 {
    palette().accent_dim
}
pub fn c_red() -> Color32 {
    palette().red
}
pub fn c_yellow() -> Color32 {
    palette().yellow
}
pub fn c_green() -> Color32 {
    palette().green
}
pub fn c_blue() -> Color32 {
    palette().blue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_ids_roundtrip_and_old_themes_fall_back_to_cloud() {
        for kind in ThemeKind::ALL {
            assert_eq!(ThemeKind::from_id(kind.id()), kind);
            assert!(!kind.label().is_empty());
        }
        for old in ["slate", "abyss", "aurora", "light", "unknown", ""] {
            assert_eq!(ThemeKind::from_id(old), ThemeKind::Cloud);
        }
        assert!(ThemeKind::Cloud.is_light() && !ThemeKind::Graphite.is_light());
    }

    #[test]
    fn palettes_have_readable_contrast() {
        let lum = |c: Color32| 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
        let cloud = ThemeKind::Cloud.palette();
        assert!(lum(cloud.text) + 150.0 < lum(cloud.card));
        assert!(lum(cloud.muted) + 60.0 < lum(cloud.card));
        let dark = ThemeKind::Graphite.palette();
        assert!(lum(dark.text) > lum(dark.card) + 150.0);
        assert!(lum(dark.muted) > lum(dark.card) + 80.0);
    }
}

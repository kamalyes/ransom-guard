//! 主题色系统 / Theme palettes
//!
//! 内置 5 套配色：深空蓝（默认）、极光青、暗夜紫、暖阳琥珀、浅色明亮
//! 界面渲染通过全局当前主题动态读取颜色，切换后立即生效

use std::sync::atomic::{AtomicU8, Ordering};

use eframe::egui::Color32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeKind {
    Slate,
    Aurora,
    Violet,
    Ember,
    Abyss,
    Light,
}

impl ThemeKind {
    pub const ALL: [ThemeKind; 6] = [
        ThemeKind::Slate,
        ThemeKind::Aurora,
        ThemeKind::Violet,
        ThemeKind::Ember,
        ThemeKind::Abyss,
        ThemeKind::Light,
    ];

    pub fn id(self) -> &'static str {
        match self {
            ThemeKind::Slate => "slate",
            ThemeKind::Aurora => "aurora",
            ThemeKind::Violet => "violet",
            ThemeKind::Ember => "ember",
            ThemeKind::Abyss => "abyss",
            ThemeKind::Light => "light",
        }
    }

    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "aurora" => ThemeKind::Aurora,
            "violet" => ThemeKind::Violet,
            "ember" => ThemeKind::Ember,
            "abyss" => ThemeKind::Abyss,
            "light" => ThemeKind::Light,
            _ => ThemeKind::Slate,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeKind::Slate => "深空蓝",
            ThemeKind::Aurora => "极光青",
            ThemeKind::Violet => "暗夜紫",
            ThemeKind::Ember => "暖阳琥珀",
            ThemeKind::Abyss => "深渊红",
            ThemeKind::Light => "浅色明亮",
        }
    }

    pub fn is_light(self) -> bool {
        matches!(self, ThemeKind::Light)
    }

    fn next(self) -> Self {
        match self {
            ThemeKind::Slate => ThemeKind::Aurora,
            ThemeKind::Aurora => ThemeKind::Violet,
            ThemeKind::Violet => ThemeKind::Ember,
            ThemeKind::Ember => ThemeKind::Abyss,
            ThemeKind::Abyss => ThemeKind::Light,
            ThemeKind::Light => ThemeKind::Slate,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            ThemeKind::Slate => Palette {
                bg: Color32::from_rgb(11, 17, 31),
                panel: Color32::from_rgb(8, 12, 24),
                card: Color32::from_rgb(17, 25, 44),
                card2: Color32::from_rgb(24, 35, 58),
                card_hover: Color32::from_rgb(31, 45, 74),
                border: Color32::from_rgb(38, 53, 82),
                text: Color32::from_rgb(236, 242, 250),
                muted: Color32::from_rgb(145, 163, 190),
                accent: Color32::from_rgb(56, 189, 248),
                accent_dim: Color32::from_rgb(15, 42, 64),
                red: Color32::from_rgb(248, 113, 113),
                yellow: Color32::from_rgb(251, 191, 36),
                green: Color32::from_rgb(52, 211, 153),
                blue: Color32::from_rgb(96, 165, 250),
            },
            ThemeKind::Aurora => Palette {
                bg: Color32::from_rgb(7, 19, 22),
                panel: Color32::from_rgb(5, 13, 16),
                card: Color32::from_rgb(13, 29, 33),
                card2: Color32::from_rgb(19, 40, 45),
                card_hover: Color32::from_rgb(27, 53, 58),
                border: Color32::from_rgb(36, 71, 77),
                text: Color32::from_rgb(230, 247, 244),
                muted: Color32::from_rgb(134, 168, 166),
                accent: Color32::from_rgb(45, 212, 191),
                accent_dim: Color32::from_rgb(13, 60, 57),
                red: Color32::from_rgb(248, 113, 113),
                yellow: Color32::from_rgb(250, 204, 21),
                green: Color32::from_rgb(74, 222, 128),
                blue: Color32::from_rgb(56, 189, 248),
            },
            ThemeKind::Violet => Palette {
                bg: Color32::from_rgb(15, 12, 28),
                panel: Color32::from_rgb(10, 8, 20),
                card: Color32::from_rgb(24, 20, 43),
                card2: Color32::from_rgb(33, 27, 57),
                card_hover: Color32::from_rgb(44, 36, 74),
                border: Color32::from_rgb(58, 48, 94),
                text: Color32::from_rgb(241, 238, 252),
                muted: Color32::from_rgb(164, 155, 195),
                accent: Color32::from_rgb(167, 139, 250),
                accent_dim: Color32::from_rgb(50, 38, 86),
                red: Color32::from_rgb(251, 113, 133),
                yellow: Color32::from_rgb(251, 191, 36),
                green: Color32::from_rgb(52, 211, 153),
                blue: Color32::from_rgb(129, 140, 248),
            },
            ThemeKind::Ember => Palette {
                bg: Color32::from_rgb(22, 16, 10),
                panel: Color32::from_rgb(15, 11, 7),
                card: Color32::from_rgb(32, 24, 16),
                card2: Color32::from_rgb(43, 33, 22),
                card_hover: Color32::from_rgb(55, 43, 29),
                border: Color32::from_rgb(76, 60, 42),
                text: Color32::from_rgb(250, 243, 232),
                muted: Color32::from_rgb(190, 169, 144),
                accent: Color32::from_rgb(251, 146, 60),
                accent_dim: Color32::from_rgb(74, 44, 18),
                red: Color32::from_rgb(248, 113, 113),
                yellow: Color32::from_rgb(253, 224, 71),
                green: Color32::from_rgb(52, 211, 153),
                blue: Color32::from_rgb(96, 165, 250),
            },
            ThemeKind::Abyss => Palette {
                // 深渊红：接近 README 主视觉的血黑底，卡片与文字保留足够明度差
                bg: Color32::from_rgb(10, 6, 9),
                panel: Color32::from_rgb(7, 4, 7),
                card: Color32::from_rgb(28, 15, 22),
                card2: Color32::from_rgb(38, 19, 25),
                card_hover: Color32::from_rgb(52, 26, 35),
                border: Color32::from_rgb(78, 36, 52),
                text: Color32::from_rgb(249, 241, 244),
                muted: Color32::from_rgb(203, 176, 185),
                accent: Color32::from_rgb(255, 59, 92),
                accent_dim: Color32::from_rgb(64, 12, 24),
                red: Color32::from_rgb(255, 77, 106),
                yellow: Color32::from_rgb(255, 184, 48),
                green: Color32::from_rgb(64, 224, 170),
                blue: Color32::from_rgb(56, 214, 240),
            },
            ThemeKind::Light => Palette {
                bg: Color32::from_rgb(243, 246, 251),
                panel: Color32::from_rgb(233, 238, 246),
                card: Color32::from_rgb(255, 255, 255),
                card2: Color32::from_rgb(248, 250, 253),
                card_hover: Color32::from_rgb(238, 243, 250),
                border: Color32::from_rgb(208, 217, 230),
                text: Color32::from_rgb(24, 34, 52),
                muted: Color32::from_rgb(96, 113, 138),
                accent: Color32::from_rgb(37, 99, 235),
                accent_dim: Color32::from_rgb(219, 234, 254),
                red: Color32::from_rgb(220, 38, 38),
                yellow: Color32::from_rgb(180, 120, 10),
                green: Color32::from_rgb(5, 150, 105),
                blue: Color32::from_rgb(37, 99, 235),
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
        1 => ThemeKind::Aurora,
        2 => ThemeKind::Violet,
        3 => ThemeKind::Ember,
        4 => ThemeKind::Abyss,
        5 => ThemeKind::Light,
        _ => ThemeKind::Slate,
    }
}

pub fn set_kind(kind: ThemeKind) {
    let idx = match kind {
        ThemeKind::Slate => 0,
        ThemeKind::Aurora => 1,
        ThemeKind::Violet => 2,
        ThemeKind::Ember => 3,
        ThemeKind::Abyss => 4,
        ThemeKind::Light => 5,
    };
    CURRENT.store(idx, Ordering::Relaxed);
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
    fn theme_ids_roundtrip_and_fallback() {
        for kind in ThemeKind::ALL {
            assert_eq!(ThemeKind::from_id(kind.id()), kind);
            assert!(!kind.label().is_empty());
        }
        assert_eq!(ThemeKind::from_id("unknown"), ThemeKind::Slate);
        assert!(ThemeKind::Light.is_light());
    }

    #[test]
    fn light_palette_has_readable_contrast() {
        let p = ThemeKind::Light.palette();
        let lum = |c: Color32| 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
        assert!(lum(p.text) + 80.0 < lum(p.bg));
    }
}

//! 普通用户外壳 / Consumer shell
//!
//! 设计取向：
//! - 一屏只做一件事：首页只回答「现在安不安全」并给出一个主操作
//! - 颜色只表达状态：安全用品牌绿，风险用琥珀，攻击用红；其余全部中性灰
//! - 五个模块（首页 / 病毒查杀 / 防护中心 / 安全日志 / 安全工具）放在顶栏，每个页面只属于一个模块，
//!   模块内多个页面用二级页签切换；没有单独的「专业模式」
//! - 组件统一圆角 / 间距 / 字重，图标全部矢量绘制，浅色与深色主题都成立

use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, Rounding, Sense, Stroke, Vec2};

use super::theme::{self, *};
use super::kit::*;
use super::{apply_theme, trial, Data, RansomGuardApp, Tab, UpdateState};
use crate::config::save_settings;

/// 内容区最大宽度：只在超宽屏下限宽，其余随窗口铺满
pub(super) const CONTENT_MAX: f32 = 1760.0;

pub(super) fn is_consumer_tab(tab: Tab) -> bool {
    matches!(tab, Tab::Home | Tab::Quarantine | Tab::Protect)
}

/// 页面左右留白：随窗口宽度变化，窄窗口收紧
pub(super) fn page_pad(full: f32) -> f32 {
    if full < 900.0 {
        14.0
    } else if full < 1400.0 {
        28.0
    } else {
        40.0
    }
}

/// 顶栏的一级模块；每个页面都只属于一个模块
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Section {
    Home,
    Protect,
    Logs,
    Tools,
}

pub(super) const SECTIONS: [(Section, &str); 4] = [
    (Section::Home, "首页"),
    (Section::Protect, "防护中心"),
    (Section::Logs, "安全日志"),
    (Section::Tools, "安全工具"),
];

/// 模块下的二级页面（第一个是模块默认页）
pub(super) fn section_pages(s: Section) -> &'static [(Tab, &'static str)] {
    match s {
        Section::Home => &[(Tab::Home, "首页")],
        Section::Protect => &[
            (Tab::Protect, "防护设置"),
            (Tab::Virus, "病毒库"),
            (Tab::Vault, "文件保险箱"),
            (Tab::Canaries, "诱饵文件"),
            (Tab::Settings, "高级设置"),
        ],
        Section::Logs => &[(Tab::Alerts, "安全事件"), (Tab::ScanLog, "查杀记录"), (Tab::Quarantine, "隔离区"), (Tab::Flow, "攻击链路"), (Tab::Response, "处置记录")],
        Section::Tools => &[
            (Tab::Checks, "安全体检"),
            (Tab::Process, "进程管理"),
            (Tab::Startup, "启动项"),
            (Tab::Privacy, "隐私权限"),
            (Tab::Behavior, "行为分析"),
            (Tab::Network, "网络连接"),
            (Tab::Intel, "威胁情报"),
            (Tab::Shred, "文件粉碎"),
        ],
    }
}

pub(super) fn section_of(tab: Tab) -> Section {
    for (s, _) in SECTIONS {
        if section_pages(s).iter().any(|(t, _)| *t == tab) {
            return s;
        }
    }
    Section::Home
}

// ---------------------------------------------------------------- 组件

/// 柔光：多层同心圆叠出径向渐变；`strength` 为 1 时中心累计不透明度约 30
pub(super) fn glow(p: &egui::Painter, c: Pos2, r: f32, color: Color32, strength: f32) {
    let n = 10;
    for i in 0..n {
        let k = i as f32 / n as f32;
        let a = (5.5 * strength * (1.0 - k)) as u8;
        p.circle_filled(c, r * (1.0 - 0.6 * k), with_alpha(color, a.max(1)));
    }
}

// ---------------------------------------------------------------- 图标

/// 图标集：部分图标留给后续页面使用
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Icon {
    ShieldCheck,
    Search,
    Grid,
    Bell,
    Menu,
    Sun,
    Moon,
    Bolt,
    Disk,
    Folder,
    Archive,
    Check,
    Alert,
    Cross,
    Log,
    Chain,
    Bait,
    Radar,
    Cpu,
    Globe,
    Lock,
    Pulse,
    Bug,
    Gear,
    Monitor,
    Reply,
}

fn poly(p: &egui::Painter, pts: &[Pos2], s: Stroke) {
    p.add(egui::Shape::line(pts.to_vec(), s));
}

fn shield_pts(c: Pos2, k: f32) -> Vec<Pos2> {
    vec![
        c + egui::vec2(0.0, -0.46) * k,
        c + egui::vec2(0.38, -0.30) * k,
        c + egui::vec2(0.36, 0.08) * k,
        c + egui::vec2(0.18, 0.34) * k,
        c + egui::vec2(0.0, 0.46) * k,
        c + egui::vec2(-0.18, 0.34) * k,
        c + egui::vec2(-0.36, 0.08) * k,
        c + egui::vec2(-0.38, -0.30) * k,
        c + egui::vec2(0.0, -0.46) * k,
    ]
}

/// 线性图标；`k` 为图标边长
pub(super) fn icon(p: &egui::Painter, kind: Icon, c: Pos2, k: f32, col: Color32) {
    let w = (k / 12.0).clamp(1.3, 2.6);
    let s = Stroke::new(w, col);
    let v = |x: f32, y: f32| c + egui::vec2(x * k, y * k);
    match kind {
        Icon::ShieldCheck => {
            poly(p, &shield_pts(c, k), s);
            poly(p, &[v(-0.15, 0.0), v(-0.03, 0.12), v(0.17, -0.10)], s);
        }
        Icon::Search => {
            p.circle_stroke(v(-0.06, -0.06), 0.27 * k, s);
            p.line_segment([v(0.14, 0.14), v(0.38, 0.38)], Stroke::new(w * 1.2, col));
        }
        Icon::Grid => {
            for (x, y) in [(-0.21, -0.21), (0.21, -0.21), (-0.21, 0.21), (0.21, 0.21)] {
                p.rect_stroke(Rect::from_center_size(v(x, y), egui::vec2(0.3, 0.3) * k), Rounding::same(0.08 * k), s);
            }
        }
        Icon::Bell => {
            poly(
                p,
                &[v(-0.30, 0.18), v(-0.24, 0.10), v(-0.24, -0.08), v(-0.14, -0.28), v(0.0, -0.33), v(0.14, -0.28), v(0.24, -0.08), v(0.24, 0.10), v(0.30, 0.18), v(-0.30, 0.18)],
                s,
            );
            p.line_segment([v(-0.08, 0.30), v(0.08, 0.30)], s);
        }
        Icon::Menu => {
            for y in [-0.22, 0.0, 0.22] {
                p.line_segment([v(-0.30, y), v(0.30, y)], s);
            }
        }
        Icon::Sun => {
            p.circle_stroke(c, 0.16 * k, s);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let d = egui::vec2(a.cos(), a.sin());
                p.line_segment([c + d * 0.28 * k, c + d * 0.38 * k], s);
            }
        }
        Icon::Moon => {
            // 实心新月：整圆减去偏移的底色圆（图标只用在顶栏，底色即面板色）
            p.circle_filled(c, 0.30 * k, col);
            p.circle_filled(v(0.15, -0.11), 0.26 * k, c_panel());
        }
        Icon::Bolt => poly(p, &[v(0.06, -0.42), v(-0.22, 0.04), v(0.0, 0.04), v(-0.06, 0.42), v(0.22, -0.06), v(0.0, -0.06), v(0.06, -0.42)], s),
        Icon::Disk => {
            p.rect_stroke(Rect::from_center_size(c, egui::vec2(0.74, 0.5) * k), Rounding::same(0.1 * k), s);
            p.line_segment([v(-0.37, 0.06), v(0.37, 0.06)], s);
            p.circle_filled(v(0.22, 0.15), 0.04 * k, col);
        }
        Icon::Folder => poly(p, &[v(-0.38, -0.24), v(-0.12, -0.24), v(-0.04, -0.14), v(0.38, -0.14), v(0.38, 0.28), v(-0.38, 0.28), v(-0.38, -0.24)], s),
        Icon::Archive => {
            p.rect_stroke(Rect::from_min_max(v(-0.38, -0.30), v(0.38, -0.12)), Rounding::same(0.05 * k), s);
            poly(p, &[v(-0.32, -0.12), v(-0.32, 0.32), v(0.32, 0.32), v(0.32, -0.12)], s);
            p.line_segment([v(-0.10, 0.04), v(0.10, 0.04)], s);
        }
        Icon::Check => poly(p, &[v(-0.28, 0.02), v(-0.08, 0.22), v(0.30, -0.18)], Stroke::new(w * 1.3, col)),
        Icon::Alert => {
            p.line_segment([v(0.0, -0.26), v(0.0, 0.08)], Stroke::new(w * 1.3, col));
            p.circle_filled(v(0.0, 0.26), w * 0.9, col);
        }
        Icon::Cross => {
            let s2 = Stroke::new(w * 1.3, col);
            p.line_segment([v(-0.22, -0.22), v(0.22, 0.22)], s2);
            p.line_segment([v(0.22, -0.22), v(-0.22, 0.22)], s2);
        }
        Icon::Log => {
            p.rect_stroke(Rect::from_center_size(c, egui::vec2(0.6, 0.76) * k), Rounding::same(0.08 * k), s);
            for y in [-0.16, 0.0, 0.16] {
                p.line_segment([v(-0.16, y), v(0.16, y)], s);
            }
        }
        Icon::Chain => {
            p.circle_stroke(v(-0.24, 0.12), 0.12 * k, s);
            p.circle_stroke(v(0.0, -0.18), 0.12 * k, s);
            p.circle_stroke(v(0.26, 0.16), 0.12 * k, s);
            p.line_segment([v(-0.16, 0.03), v(-0.08, -0.09)], s);
            p.line_segment([v(0.08, -0.09), v(0.18, 0.06)], s);
        }
        Icon::Bait => {
            poly(p, &[v(-0.26, -0.34), v(0.12, -0.34), v(0.28, -0.18), v(0.28, 0.36), v(-0.26, 0.36), v(-0.26, -0.34)], s);
            p.circle_stroke(v(0.0, 0.06), 0.1 * k, s);
        }
        Icon::Radar => {
            p.circle_stroke(c, 0.36 * k, s);
            p.circle_stroke(c, 0.18 * k, s);
            p.line_segment([c, v(0.26, -0.26)], s);
        }
        Icon::Cpu => {
            p.rect_stroke(Rect::from_center_size(c, egui::vec2(0.5, 0.5) * k), Rounding::same(0.06 * k), s);
            for t in [-0.12, 0.12] {
                p.line_segment([v(t, -0.25), v(t, -0.38)], s);
                p.line_segment([v(t, 0.25), v(t, 0.38)], s);
                p.line_segment([v(-0.25, t), v(-0.38, t)], s);
                p.line_segment([v(0.25, t), v(0.38, t)], s);
            }
        }
        Icon::Globe => {
            p.circle_stroke(c, 0.36 * k, s);
            p.line_segment([v(-0.36, 0.0), v(0.36, 0.0)], s);
            let mut pts = Vec::new();
            for i in 0..=16 {
                let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::PI * i as f32 / 16.0;
                pts.push(v(a.cos() * 0.15, a.sin() * 0.36));
            }
            poly(p, &pts, s);
        }
        Icon::Lock => {
            p.rect_stroke(Rect::from_min_max(v(-0.28, -0.04), v(0.28, 0.36)), Rounding::same(0.06 * k), s);
            let mut pts = Vec::new();
            for i in 0..=12 {
                let a = std::f32::consts::PI + std::f32::consts::PI * i as f32 / 12.0;
                pts.push(v(a.cos() * 0.17, -0.12 + a.sin() * 0.2));
            }
            pts.insert(0, v(-0.17, -0.04));
            pts.push(v(0.17, -0.04));
            poly(p, &pts, s);
        }
        Icon::Pulse => poly(p, &[v(-0.40, 0.04), v(-0.18, 0.04), v(-0.08, -0.26), v(0.06, 0.30), v(0.16, 0.04), v(0.40, 0.04)], s),
        Icon::Bug => {
            p.circle_stroke(v(0.0, 0.06), 0.22 * k, s);
            p.circle_stroke(v(0.0, -0.22), 0.09 * k, s);
            for y in [-0.04, 0.10, 0.24] {
                p.line_segment([v(-0.22, y), v(-0.36, y - 0.04)], s);
                p.line_segment([v(0.22, y), v(0.36, y - 0.04)], s);
            }
        }
        Icon::Gear => {
            p.circle_stroke(c, 0.13 * k, s);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let d = egui::vec2(a.cos(), a.sin());
                p.line_segment([c + d * 0.24 * k, c + d * 0.36 * k], Stroke::new(w * 1.4, col));
            }
            p.circle_stroke(c, 0.26 * k, s);
        }
        Icon::Monitor => {
            p.rect_stroke(Rect::from_min_max(v(-0.38, -0.28), v(0.38, 0.18)), Rounding::same(0.06 * k), s);
            p.line_segment([v(-0.14, 0.34), v(0.14, 0.34)], s);
            p.line_segment([v(0.0, 0.18), v(0.0, 0.34)], s);
        }
        Icon::Reply => {
            poly(p, &[v(-0.10, -0.30), v(-0.34, -0.06), v(-0.10, 0.18)], s);
            poly(p, &[v(-0.34, -0.06), v(0.12, -0.06), v(0.32, 0.10), v(0.32, 0.32)], s);
        }
    }
}

/// 图标按钮（顶栏）
fn icon_button(ui: &mut egui::Ui, kind: Icon, tip: &str, badge: usize) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(36.0, 36.0), Sense::click());
    let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(10.0), with_alpha(c_card_hover(), (hover * 255.0) as u8));
    icon(p, kind, rect.center(), 20.0, mix(c_muted(), c_text(), 0.4 + 0.6 * hover));
    if badge > 0 {
        let txt = if badge > 99 { "99+".to_string() } else { badge.to_string() };
        let g = p.layout_no_wrap(txt, FontId::proportional(10.0), Color32::WHITE);
        let w = (g.size().x + 8.0).max(16.0);
        let br = Rect::from_center_size(rect.right_top() + egui::vec2(-8.0, 9.0), egui::vec2(w, 16.0));
        p.rect(br, Rounding::same(8.0), c_red(), Stroke::new(2.0_f32, c_panel()));
        p.galley(br.center() - g.size() / 2.0, g, Color32::WHITE);
    }
    resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 品牌标：圆角方块 + 白色盾牌
pub(super) fn brand_mark(p: &egui::Painter, rect: Rect) {
    let top = mix(c_accent(), Color32::WHITE, 0.12);
    let bottom = mix(c_accent(), Color32::BLACK, 0.12);
    // 圆角渐变：先画渐变，再用同色圆角框收边
    let r = Rounding::same(rect.height() * 0.28);
    p.rect_filled(rect, r, bottom);
    let inner = rect.shrink(1.0);
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(inner.left_top(), top);
    mesh.colored_vertex(inner.right_top(), top);
    mesh.colored_vertex(inner.left_bottom(), bottom);
    mesh.colored_vertex(inner.right_bottom(), bottom);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 2, 3);
    p.with_clip_rect(rect.shrink(rect.height() * 0.12)).add(egui::Shape::mesh(mesh));
    let k = rect.height() * 0.82;
    p.add(egui::Shape::convex_polygon(shield_pts(rect.center(), k)[..8].to_vec(), Color32::WHITE, Stroke::NONE));
    let c = rect.center();
    let v = |x: f32, y: f32| c + egui::vec2(x * k, y * k);
    poly(p, &[v(-0.14, 0.0), v(-0.03, 0.11), v(0.16, -0.10)], Stroke::new((k / 11.0).max(1.6), c_accent()));
}

/// 顶栏小提示胶囊，可点
fn notice_pill(ui: &mut egui::Ui, text: &str, col: Color32) -> bool {
    let g = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(12.0), col);
    let (r, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 22.0, 26.0), Sense::click());
    let hover = resp.hovered();
    ui.painter().rect(r, Rounding::same(13.0), with_alpha(col, if hover { 40 } else { 24 }), Stroke::new(1.0_f32, with_alpha(col, 90)));
    ui.painter().galley(r.center() - g.size() / 2.0, g, col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

// ---------------------------------------------------------------- 外壳

impl RansomGuardApp {
    /// 顶栏：品牌 · 模块导航 · 消息 / 主题 / 菜单
    pub(super) fn consumer_top_bar(&mut self, ctx: &egui::Context, d: &Data) {
        egui::TopBottomPanel::top("consumer_top")
            .exact_height(64.0)
            .frame(egui::Frame::none().fill(c_panel()))
            .show(ctx, |ui| {
                let bar = ui.max_rect();
                ui.painter().line_segment(
                    [bar.left_bottom() + egui::vec2(0.0, -0.5), bar.right_bottom() + egui::vec2(0.0, -0.5)],
                    Stroke::new(1.0_f32, c_border()),
                );
                ui.horizontal_centered(|ui| {
                    ui.add_space(24.0);
                    let (mark, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), Sense::hover());
                    brand_mark(ui.painter(), mark);
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("Ransom Guard").font(bold(16.0)).color(c_text()));
                    if bar.width() > 860.0 {
                        ui.label(egui::RichText::new("勒索防护").size(12.0).color(c_muted()));
                    }
                    ui.add_space(if bar.width() > 860.0 { 36.0 } else { 16.0 });
                    let scanning = self.home_scan_running();
                    // 未处理的高危事件直接标在「安全日志」上，不再另设铃铛入口
                    let unread = d.unacked;
                    let current = section_of(self.tab);
                    for (sec, label) in SECTIONS {
                        let tab = section_pages(sec)[0].0;
                        let active = current == sec;
                        let font = if active { bold(14.5) } else { FontId::proportional(14.5) };
                        let g = ui.painter().layout_no_wrap(label.to_string(), font, c_text());
                        let (r, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 28.0, 64.0), Sense::click());
                        let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
                        let col = if active { c_accent() } else { mix(c_muted(), c_text(), 0.55 + 0.45 * hover) };
                        let g = ui.painter().layout_no_wrap(
                            label.to_string(),
                            if active { bold(14.5) } else { FontId::proportional(14.5) },
                            col,
                        );
                        ui.painter().galley(r.center() - g.size() / 2.0, g, col);
                        if active {
                            let line = Rect::from_center_size(
                                egui::pos2(r.center().x, r.bottom() - 2.0),
                                egui::vec2(22.0, 3.0),
                            );
                            ui.painter().rect_filled(line, Rounding::same(1.5), c_accent());
                        }
                        if sec == Section::Home && scanning {
                            let t = ui.ctx().input(|i| i.time) as f32;
                            let a = (110.0 + 100.0 * (t * 4.0).sin()) as u8;
                            ui.painter().circle_filled(r.right_top() + egui::vec2(-10.0, 22.0), 3.5, with_alpha(c_accent(), a));
                        }
                        if sec == Section::Logs && unread > 0 {
                            let txt = if unread > 99 { "99+".to_string() } else { unread.to_string() };
                            let g = ui.painter().layout_no_wrap(txt, FontId::proportional(10.0), Color32::WHITE);
                            let w = (g.size().x + 8.0).max(16.0);
                            let br = Rect::from_center_size(r.right_top() + egui::vec2(2.0, 20.0), egui::vec2(w, 16.0));
                            ui.painter().rect(br, Rounding::same(8.0), c_red(), Stroke::new(2.0_f32, c_panel()));
                            ui.painter().galley(br.center() - g.size() / 2.0, g, Color32::WHITE);
                        }
                        let resp = if sec == Section::Logs && unread > 0 {
                            resp.on_hover_text(format!("{unread} 条高危 / 严重事件尚未处理"))
                        } else {
                            resp
                        };
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !active {
                            self.tab = tab;
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(20.0);
                        let menu = icon_button(ui, Icon::Menu, "更多", 0);
                        let menu_id = ui.make_persistent_id("consumer_menu");
                        if menu.clicked() {
                            ui.memory_mut(|m| m.toggle_popup(menu_id));
                        }
                        egui::popup::popup_below_widget(ui, menu_id, &menu, |ui| {
                            ui.set_min_width(180.0);
                            ui.add_space(4.0);
                            let item = |ui: &mut egui::Ui, kind: Icon, label: &str| -> bool {
                                let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), Sense::click());
                                if resp.hovered() {
                                    ui.painter().rect_filled(r, Rounding::same(8.0), c_card_hover());
                                }
                                icon(ui.painter(), kind, r.left_center() + egui::vec2(18.0, 0.0), 18.0, c_muted());
                                ui.painter().text(
                                    r.left_center() + egui::vec2(36.0, 0.0),
                                    Align2::LEFT_CENTER,
                                    label,
                                    FontId::proportional(13.5),
                                    c_text(),
                                );
                                resp.clicked()
                            };
                            if item(ui, Icon::Monitor, "实时大屏") {
                                self.enter_big_screen(ui.ctx());
                            }
                            ui.add_space(2.0);
                            divider(ui);
                            ui.add_space(2.0);
                            if item(ui, Icon::Cross, "退出程序") {
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            ui.add_space(4.0);
                        });
                        let light = theme::current_kind().is_light();
                        if icon_button(ui, if light { Icon::Moon } else { Icon::Sun }, if light { "切换到深色" } else { "切换到浅色" }, 0)
                            .clicked()
                        {
                            self.set_theme(ui.ctx(), if light { ThemeKind::Graphite } else { ThemeKind::Cloud });
                        }
                        if bar.width() > 1180.0 {
                            ui.add_space(6.0);
                            self.top_bar_notices(ui, d);
                        }
                    });
                });
            });
    }

    /// 顶栏右侧的状态提示（只在有事时出现）：体验期、可升级、演示模式、采集中断
    fn top_bar_notices(&mut self, ui: &mut egui::Ui, d: &Data) {
        if !d.collect_error.is_empty() && notice_pill(ui, "采集中断", c_red()) {
            self.tab = Tab::Checks;
        }
        let update = self.update_state.lock().ok().and_then(|g| match &*g {
            UpdateState::Available(info) => Some(format!("可升级 v{}", info.latest)),
            UpdateState::Installing(p) if p.done => Some("升级完成 · 待重启".into()),
            UpdateState::Installing(p) => Some(format!("升级中 {:.0}%", p.fraction() * 100.0)),
            _ => None,
        });
        if let Some(label) = update {
            if notice_pill(ui, &label, c_accent()) {
                self.tab = Tab::Settings;
            }
        }
        if let Some(ent) = trial::current() {
            if let Some(label) = ent.chip_label() {
                if notice_pill(ui, &label, if ent.restricted { c_red() } else { c_yellow() }) {
                    self.trial_gate = true;
                }
            }
        }
        if d.demo && notice_pill(ui, "演示模式", c_yellow()) {
            self.tab = Tab::Settings;
        }
    }

    /// 二级页签：模块下有多个页面时显示在顶栏下方
    pub(super) fn consumer_sub_nav(&mut self, ctx: &egui::Context) {
        let pages = section_pages(section_of(self.tab));
        if pages.len() < 2 {
            return;
        }
        egui::TopBottomPanel::top("consumer_sub")
            .exact_height(52.0)
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                let bar = ui.max_rect();
                ui.horizontal_centered(|ui| {
                    ui.add_space(page_pad(bar.width()));
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for (tab, label) in pages {
                        let active = self.tab == *tab;
                        let font = if active { bold(13.5) } else { FontId::proportional(13.5) };
                        let g = ui.painter().layout_no_wrap(label.to_string(), font.clone(), c_text());
                        let (r, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 30.0, 34.0), Sense::click());
                        let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
                        let p = ui.painter();
                        if active {
                            p.rect_filled(r, Rounding::same(17.0), c_accent_dim());
                        } else if hover > 0.0 {
                            p.rect_filled(r, Rounding::same(17.0), with_alpha(c_card_hover(), (255.0 * hover) as u8));
                        }
                        let col = if active { c_accent() } else { mix(c_muted(), c_text(), 0.4 + 0.6 * hover) };
                        let g = p.layout_no_wrap(label.to_string(), font, col);
                        p.galley(r.center() - g.size() / 2.0, g, col);
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            self.tab = *tab;
                        }
                    }
                });
            });
    }

    /// 切换并保存主题
    pub(super) fn set_theme(&mut self, ctx: &egui::Context, kind: ThemeKind) {
        theme::set_kind(kind);
        apply_theme(ctx);
        self.settings_draft.theme = kind.id().to_string();
        let mut saved = self.shared.lock().unwrap().settings.clone();
        saved.theme = kind.id().to_string();
        match save_settings(&saved) {
            Ok(()) => self.shared.lock().unwrap().settings.theme = saved.theme,
            Err(e) => self.show_toast(format!("主题已切换，但保存失败：{e}"), true),
        }
    }

    /// 主内容：居中限宽 + 整页滚动
    pub(super) fn consumer_body(&mut self, ui: &mut egui::Ui, d: &Data) -> (egui::Id, Vec2, Rect, f32) {
        let mut scroll = egui::ScrollArea::vertical().id_source("consumer_scroll").auto_shrink([false, false]);
        if self.doc_shots.is_some() {
            // 巡检长页面时可用 RANSOM_GUARD_DOC_SCROLL=<像素> 截页面下半部分
            let off = std::env::var("RANSOM_GUARD_DOC_SCROLL").ok().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            scroll = scroll.vertical_scroll_offset(off);
        }
        let out = scroll.show(ui, |ui| {
            ui.spacing_mut().item_spacing = egui::vec2(10.0, 6.0);
            let full = ui.available_width();
            let pad = page_pad(full);
            let w = (full - pad * 2.0).clamp(320.0, CONTENT_MAX);
            ui.add_space(if section_pages(section_of(self.tab)).len() > 1 { 8.0 } else { 26.0 });
            ui.horizontal(|ui| {
                ui.add_space(((full - w) / 2.0).max(pad));
                ui.vertical(|ui| {
                    ui.set_width(w);
                    match self.tab {
                        Tab::Home => self.tab_home(ui, d),
                        Tab::Protect => self.tab_protect(ui, d),
                        Tab::Quarantine => self.tab_quarantine(ui, d),
                        _ => {}
                    }
                });
            });
            ui.add_space(32.0);
        });
        (out.id, out.content_size, out.inner_rect, out.state.offset.y)
    }

    // ------------------------------------------------------------ 安全工具

}


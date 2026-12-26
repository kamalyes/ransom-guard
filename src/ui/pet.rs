//! 桌面小盾：常驻桌面的悬浮宠物 / Desktop pet
//!
//! 一个独立的置顶透明小窗：复用勒索现场 / 大屏的小守卫形象（[`paint_pet`]），心情随整体安全状态变化（与首页同一套判定），
//! 身下三盏灯显示摄像头 / 麦克风 / 录屏占用。单击打开主界面，按住拖动，右键菜单可快速查杀、隐藏或退出。
//!
//! 小盾是独立刷新的窗口（deferred viewport），直接读引擎状态：关闭主窗口只是把它隐藏，小盾照常工作；
//! 开机以 `--background` 启动时只出小盾不弹主窗口。

#[allow(unused_imports)]
use crate::ui::*;

use std::sync::atomic::{AtomicI64, Ordering};

use crate::engine::detect::sensor_use::{self, SensorKind, SensorUse};
use crate::engine::scan::ScanMode;

const SIZE: egui::Vec2 = egui::vec2(136.0, 160.0);
const REPAINT: Duration = Duration::from_millis(250);

enum PetAction {
    OpenMain,
    QuickScan,
    Hide,
    Quit,
}

/// 主界面与小盾窗口之间传递的状态：主界面写入只有它知道的数据，小盾写入要主界面处理的请求
#[derive(Default)]
pub(in crate::ui) struct PetLink {
    /// 上次查杀未处理的威胁数（首页状态判定要用）
    pending: usize,
    force_safe: bool,
    quick_scan: bool,
    hide: bool,
}

/// 一盏传感器灯的状态
struct Lamp {
    kind: SensorKind,
    users: Vec<SensorUse>,
    color: Color32,
}

fn lamps(active: &[SensorUse]) -> Vec<Lamp> {
    [SensorKind::Camera, SensorKind::Microphone, SensorKind::Screen]
        .into_iter()
        .map(|kind| {
            let users: Vec<SensorUse> = active.iter().filter(|u| u.kind == kind).cloned().collect();
            let worst = users.iter().filter_map(|u| sensor_use::classify(u).map(|v| v.severity)).max_by_key(|s| s.weight());
            let color = match (users.is_empty(), worst) {
                (true, _) => c_muted(),
                (false, None) => c_green(),
                (false, Some(Severity::High | Severity::Critical)) => c_red(),
                (false, Some(_)) => c_yellow(),
            };
            Lamp { kind, users, color }
        })
        .collect()
}

fn mood_of(status: Status, shield_on: bool) -> PetMood {
    match status {
        _ if !shield_on => PetMood::Sleep,
        Status::Safe => PetMood::Watch,
        Status::Risk => PetMood::Worried,
        Status::Attack => PetMood::Rage,
    }
}

/// 把主窗口叫到前台（主窗口可能被隐藏或最小化）
pub(in crate::ui) fn show_main(ctx: &egui::Context) {
    for cmd in [egui::ViewportCommand::Visible(true), egui::ViewportCommand::Minimized(false), egui::ViewportCommand::Focus] {
        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, cmd);
    }
    ctx.request_repaint_of(egui::ViewportId::ROOT);
}

/// 另一个界面进程启动时留下的「把主窗口叫出来」请求；每秒最多查一次文件
pub(in crate::ui) fn take_show_request() -> bool {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = chrono::Local::now().timestamp();
    if LAST.swap(now, Ordering::Relaxed) == now {
        return false;
    }
    let path = crate::config::ui_show_request_path();
    path.exists() && std::fs::remove_file(&path).is_ok()
}

impl RansomGuardApp {
    /// 主界面每帧调用：同步小盾需要的数据、处理小盾发来的请求，并按设置保持小盾窗口
    pub(in crate::ui) fn desktop_pet(&mut self, ctx: &egui::Context) {
        let (scan, hide) = {
            let mut link = self.pet_link.lock().unwrap();
            link.pending = self.pending().len();
            link.force_safe = self.doc_force_safe;
            (std::mem::take(&mut link.quick_scan), std::mem::take(&mut link.hide))
        };
        if scan {
            self.tab = Tab::Home;
            self.start_scan(ScanMode::Quick);
        }
        if hide {
            self.apply_quick(|s| s.desktop_pet = false);
            self.show_toast("已隐藏桌面小盾，可在「防护设置 → 通知与更新」重新打开", false);
        }
        if !self.settings_draft.desktop_pet || self.doc_shots.is_some() {
            return;
        }
        let mut builder = egui::ViewportBuilder::default()
            .with_title("Ransom Guard 小盾")
            .with_inner_size(SIZE)
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(false)
            .with_always_on_top()
            .with_taskbar(false);
        if let Some(screen) = ctx.input(|i| i.viewport().monitor_size) {
            builder = builder.with_position(egui::pos2(screen.x - SIZE.x - 24.0, screen.y - SIZE.y - 96.0));
        }
        let shared = self.shared.clone();
        let link = self.pet_link.clone();
        ctx.show_viewport_deferred(egui::ViewportId::from_hash_of("desktop-pet"), builder, move |ctx, _| {
            pet_frame(ctx, &shared, &link);
        });
    }
}

/// 小盾窗口的一帧：自己读引擎状态，主窗口隐藏时也照常刷新
fn pet_frame(ctx: &egui::Context, shared: &Arc<Mutex<Shared>>, link: &Arc<Mutex<PetLink>>) {
    ctx.request_repaint_after(REPAINT);
    if take_show_request() {
        show_main(ctx);
    }
    let (pending, force_safe) = {
        let l = link.lock().unwrap();
        (l.pending, l.force_safe)
    };
    let (status, title, shield_on, active) = {
        let s = shared.lock().unwrap();
        let shield_on = s.settings.shield_enabled;
        let (status, title, _) = overall_status(&s.alerts, shield_on, pending, force_safe);
        (status, title, shield_on, s.sensors_active.clone())
    };
    let mut action = None;
    egui::CentralPanel::default().frame(egui::Frame::none().fill(Color32::TRANSPARENT)).show(ctx, |ui| {
        action = draw_pet(ui, mood_of(status, shield_on), &title, &lamps(&active));
    });
    match action {
        Some(PetAction::OpenMain) => show_main(ctx),
        Some(PetAction::QuickScan) => {
            link.lock().unwrap().quick_scan = true;
            show_main(ctx);
        }
        Some(PetAction::Hide) => {
            link.lock().unwrap().hide = true;
            show_main(ctx);
        }
        // 引擎状态都在内存或已落盘，直接结束界面进程（后台守护进程不受影响）
        Some(PetAction::Quit) => std::process::exit(0),
        None => {}
    }
}

/// 截图场景「17-pet」：各状态并排展示（文档配图与自检用）
pub(in crate::ui) fn draw_pet_gallery(ctx: &egui::Context) -> (egui::Id, egui::Vec2, egui::Rect, f32) {
    let u = |kind, app: &str, id: &str| SensorUse { kind, app: app.into(), id: id.into() };
    let cases: [(PetMood, &str, Vec<SensorUse>); 5] = [
        (PetMood::Watch, "电脑很安全", vec![]),
        (PetMood::Happy, "电脑很安全", vec![u(SensorKind::Camera, "腾讯会议", "com.tencent.meeting"), u(SensorKind::Microphone, "腾讯会议", "com.tencent.meeting")]),
        (PetMood::Worried, "有风险待确认", vec![u(SensorKind::Screen, "AnyDesk", "com.philandro.anydesk")]),
        (PetMood::Rage, "已拦截一次攻击", vec![u(SensorKind::Microphone, "svchelper", "")]),
        (PetMood::Sleep, "防护已暂停", vec![]),
    ];
    egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(c_bg()))
        .show(ctx, |ui| {
            let full = ui.max_rect();
            let p = ui.painter();
            p.text(full.left_top() + egui::vec2(40.0, 40.0), egui::Align2::LEFT_TOP, "桌面小盾", FontId::proportional(26.0), c_text());
            p.text(
                full.left_top() + egui::vec2(40.0, 78.0),
                egui::Align2::LEFT_TOP,
                "常驻桌面角落，心情随防护状态变化；三盏灯依次是摄像头、麦克风、屏幕录制，绿色为可信程序在用，琥珀 / 红色为可疑程序在用",
                FontId::proportional(14.0),
                c_muted(),
            );
            let gap = (full.width() - 80.0 - SIZE.x * 5.0) / 4.0;
            for (i, (mood, title, active)) in cases.iter().enumerate() {
                let r = egui::Rect::from_min_size(
                    egui::pos2(full.left() + 40.0 + i as f32 * (SIZE.x + gap), full.top() + 140.0),
                    SIZE,
                );
                ui.painter().rect_filled(r.expand(10.0), Rounding::same(16.0), c_panel());
                ui.painter().rect_stroke(r.expand(10.0), Rounding::same(16.0), Stroke::new(1.0_f32, c_border()));
                ui.allocate_ui_at_rect(r, |ui| {
                    ui.push_id(("pet-case", i), |ui| {
                        ui.set_clip_rect(r);
                        let _ = draw_pet(ui, *mood, title, &lamps(active));
                    });
                });
            }
        });
    (egui::Id::new("pet_gallery"), egui::vec2(0.0, 0.0), ctx.screen_rect(), 0.0)
}

fn draw_pet(ui: &mut egui::Ui, mood: PetMood, title: &str, lamps: &[Lamp]) -> Option<PetAction> {
    let t = ui.input(|i| i.time) as f32;
    let full = ui.max_rect();
    let mut action = None;

    // —— 小守卫：按住拖动、单击打开主界面、右键菜单；巡逻时鼠标移上去会开心
    let body = egui::Rect::from_center_size(egui::pos2(full.center().x, full.top() + 50.0), egui::vec2(86.0, 94.0));
    let resp = ui.interact(body, ui.id().with("pet-body"), Sense::click_and_drag());
    if resp.drag_started() {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    if resp.clicked() {
        action = Some(PetAction::OpenMain);
    }
    resp.context_menu(|ui| {
        if ui.button("打开主界面").clicked() {
            action = Some(PetAction::OpenMain);
            ui.close_menu();
        }
        if ui.button("快速查杀").clicked() {
            action = Some(PetAction::QuickScan);
            ui.close_menu();
        }
        ui.separator();
        if ui.button("隐藏小盾").clicked() {
            action = Some(PetAction::Hide);
            ui.close_menu();
        }
        if ui.button("退出界面").clicked() {
            action = Some(PetAction::Quit);
            ui.close_menu();
        }
    });
    let mood = if mood == PetMood::Watch && resp.hovered() { PetMood::Happy } else { mood };
    paint_pet(ui.painter(), body, mood, t);

    // —— 传感器灯：悬停哪盏，底下的胶囊就换成它的状态（不弹提示，免得超出小盾窗口被截掉）
    let y = full.top() + 110.0;
    let mut caption = title.to_string();
    for (i, lamp) in lamps.iter().enumerate() {
        let lc = egui::pos2(full.center().x + (i as f32 - 1.0) * 28.0, y);
        let r = egui::Rect::from_center_size(lc, egui::vec2(24.0, 24.0));
        let lr = ui.interact(r, ui.id().with(("pet-lamp", i)), Sense::hover());
        let on = !lamp.users.is_empty();
        let p = ui.painter();
        p.circle_filled(lc, 10.5, if on { lamp.color } else { with_alpha(c_panel(), 235) });
        p.circle_stroke(lc, 10.5, Stroke::new(1.0_f32, if on { lamp.color } else { c_border() }));
        if on {
            let pulse = ((t * 2.4).sin() * 0.5 + 0.5) * 0.6;
            p.circle_stroke(lc, 10.5 + 2.0 + pulse * 2.5, Stroke::new(1.2_f32, with_alpha(lamp.color, (90.0 * (1.0 - pulse)) as u8)));
        }
        sensor_glyph(p, lamp.kind, lc, if on { Color32::WHITE } else { c_muted() });
        if lr.hovered() {
            caption = if on {
                let who: Vec<&str> = lamp.users.iter().map(|u| u.app.as_str()).collect();
                format!("{}：{}", lamp.kind.label(), who.join("、"))
            } else {
                format!("{}：未使用", lamp.kind.label())
            };
        }
    }

    // —— 状态文字（胶囊底，任何壁纸上都看得清）；按窗口宽度截断，保证完整落在小盾里
    let p = ui.painter();
    let font = FontId::proportional(11.5);
    let max_w = full.width() - 20.0;
    let mut n = caption.chars().count();
    let mut g = p.layout_no_wrap(caption.clone(), font.clone(), c_text());
    while g.size().x > max_w && n > 2 {
        n -= 1;
        g = p.layout_no_wrap(crate::util::text::truncate(&caption, n), font.clone(), c_text());
    }
    let pill = egui::Rect::from_center_size(egui::pos2(full.center().x, full.top() + 141.0), g.size() + egui::vec2(16.0, 7.0));
    p.rect_filled(pill, Rounding::same(pill.height() / 2.0), with_alpha(c_panel(), 240));
    p.rect_stroke(pill, Rounding::same(pill.height() / 2.0), Stroke::new(1.0_f32, c_border()));
    p.galley(pill.center() - g.size() / 2.0, g, c_text());
    action
}

/// 下半圆弧（`down` 为 true 时开口朝上，用于闭眼）；from / to 为 0..1 的半圆比例
fn arc(p: &egui::Painter, c: egui::Pos2, r: f32, from: f32, to: f32, s: Stroke, down: bool) {
    let pts: Vec<egui::Pos2> = (0..=12)
        .map(|i| {
            let a = std::f32::consts::PI * (from + (to - from) * i as f32 / 12.0);
            let y = if down { -a.sin() * r * 0.5 } else { a.sin() * r * 0.6 };
            c + egui::vec2(-a.cos() * r, y)
        })
        .collect();
    p.add(egui::Shape::line(pts, s));
}

/// 摄像头 / 麦克风 / 屏幕小图标
fn sensor_glyph(p: &egui::Painter, kind: SensorKind, c: egui::Pos2, col: Color32) {
    let s = Stroke::new(1.4_f32, col);
    let v = |x: f32, y: f32| egui::vec2(x, y) * 0.8;
    match kind {
        SensorKind::Camera => {
            let body = egui::Rect::from_center_size(c + v(-2.0, 0.0), v(11.0, 8.0));
            p.rect_stroke(body, Rounding::same(2.0), s);
            p.add(egui::Shape::convex_polygon(
                vec![c + v(4.0, -1.5), c + v(8.0, -4.0), c + v(8.0, 4.0), c + v(4.0, 1.5)],
                col,
                Stroke::NONE,
            ));
        }
        SensorKind::Microphone => {
            let cap = egui::Rect::from_center_size(c + v(0.0, -2.0), v(6.0, 10.0));
            p.rect_stroke(cap, Rounding::same(3.0), s);
            arc(p, c + v(0.0, 1.0), 4.4, 0.0, 1.0, s, false);
            p.line_segment([c + v(0.0, 4.5), c + v(0.0, 7.0)], s);
        }
        SensorKind::Screen => {
            let scr = egui::Rect::from_center_size(c + v(0.0, -1.5), v(14.0, 9.0));
            p.rect_stroke(scr, Rounding::same(1.5), s);
            p.line_segment([c + v(-3.0, 6.0), c + v(3.0, 6.0)], s);
            p.line_segment([c + v(0.0, 3.0), c + v(0.0, 6.0)], s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lamp_colors_follow_trust() {
        let u = |kind, app: &str, id: &str| SensorUse { kind, app: app.into(), id: id.into() };
        let l = lamps(&[
            u(SensorKind::Camera, "FaceTime", "com.apple.FaceTime"),
            u(SensorKind::Microphone, "rec", ""),
        ]);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].color, c_green());
        assert_eq!(l[1].color, c_red());
        assert!(l[2].users.is_empty());
        assert_eq!(l[2].color, c_muted());
    }
}

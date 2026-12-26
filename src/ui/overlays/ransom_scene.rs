//! 勒索现场全屏告警 / Ransomware lockdown overlay

#[allow(unused_imports)]
use crate::ui::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ui) enum PetMood {
    Happy,
    Watch,
    Worried,
    Rage,
    Sleep,
}

impl PetMood {
    pub(in crate::ui) fn color(self) -> Color32 {
        match self {
            PetMood::Happy => c_green(),
            PetMood::Watch => c_blue(),
            PetMood::Worried => c_yellow(),
            PetMood::Rage => c_red(),
            PetMood::Sleep => c_muted(),
        }
    }
}

pub(in crate::ui) fn ellipse_pts(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    n: usize,
    map: &impl Fn(f32, f32) -> egui::Pos2,
) -> Vec<egui::Pos2> {
    (0..n)
        .map(|i| {
            let a = std::f32::consts::TAU * (i as f32) / (n as f32);
            map(cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

pub(in crate::ui) fn arc_pts(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    start_deg: f32,
    end_deg: f32,
    steps: usize,
    map: &impl Fn(f32, f32) -> egui::Pos2,
) -> Vec<egui::Pos2> {
    (0..=steps)
        .map(|i| {
            let deg = start_deg + (end_deg - start_deg) * (i as f32 / steps as f32);
            let a = deg.to_radians();
            map(cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

/// 全屏告警锁定背景：当前主题底色 + 顶部红线 + 一圈细红框轻微呼吸
pub(in crate::ui) fn draw_lockdown_bg(p: &egui::Painter, rect: egui::Rect, t: f32) {
    p.rect_filled(rect, Rounding::same(0.0), c_bg());
    let red = c_red();
    let pulse = ((t * 2.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    p.rect_stroke(rect.shrink(1.0), Rounding::same(0.0), Stroke::new(2.0_f32, with_alpha(red, (90.0 + pulse * 80.0) as u8)));
    p.rect_filled(egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 3.0)), Rounding::same(0.0), red);
}

/// 全屏锁定下的大型狂暴小守卫：旋转锯齿红光环 + 火焰 + 疯狂抖动 + 乱飞感叹号
pub(in crate::ui) fn draw_racy_pet(p: &egui::Painter, rect: egui::Rect, t: f32) {
    let tau = std::f32::consts::TAU;
    let c = rect.center();
    let r = rect.width() * 0.56;

    // 旋转锯齿光环
    for i in 0..14 {
        let a = -t * 2.4 + i as f32 * tau / 14.0;
        let a2 = a + tau / 28.0;
        let tip = c + egui::vec2(a.cos() * r * 1.3, a.sin() * r * 1.32);
        let b1 = c + egui::vec2(a.cos() * r * 0.78, a.sin() * r * 0.78);
        let b2 = c + egui::vec2(a2.cos() * r * 0.78, a2.sin() * r * 0.78);
        let alpha = (70.0 + 70.0 * ((t * 5.0 + i as f32).sin() * 0.5 + 0.5)) as u8;
        p.add(egui::Shape::convex_polygon(
            vec![b1, tip, b2],
            with_alpha(c_red(), alpha),
            Stroke::NONE,
        ));
    }

    // 上升火焰粒子
    for k in 0..18 {
        let kf = k as f32;
        let ph = (t * 1.5 + kf * 0.37).fract();
        let fx = rect.left() + rect.width() * ((kf * 12.9898).sin().abs() * 0.72 + 0.14);
        let fy = rect.bottom() - ph * rect.height() * 0.95;
        let rr = (1.0 - ph) * rect.width() * 0.03 + 1.5;
        let col = mix(c_yellow(), c_red(), ph);
        p.circle_filled(
            egui::pos2(fx, fy),
            rr,
            with_alpha(col, (210.0 * (1.0 - ph)) as u8),
        );
    }

    // 疯狂抖动 + 呼吸放大
    let amp = rect.width() / 300.0;
    let jx = ((t * 39.0).sin() * 7.0 + (t * 13.0).sin() * 3.0) * amp;
    let jy = ((t * 47.0).cos() * 6.0 + (t * 17.0).sin() * 4.0) * amp;
    let pulse = 1.0 + (t * 9.0).sin() * 0.03;
    let pet_rect = egui::Rect::from_center_size(c + egui::vec2(jx, jy), rect.size() * pulse);
    paint_pet(p, pet_rect, PetMood::Rage, t);

    // 围绕宠物乱飞的感叹号
    for k in 0..5 {
        let kf = k as f32;
        let a = t * 1.9 + kf * tau / 5.0;
        let rr = rect.width() * (0.56 + 0.06 * (t * 3.0 + kf).sin());
        let pos = c
            + egui::vec2(
                a.cos() * rr * 1.05,
                a.sin() * rr * 0.98 - rect.height() * 0.08,
            );
        let sz = rect.width() * (0.07 + 0.025 * ((t * 6.0 + kf * 1.7).sin() * 0.5 + 0.5));
        p.text(
            pos,
            Align2::CENTER_CENTER,
            "!",
            FontId::proportional(sz),
            with_alpha(
                mix(c_yellow(), c_red(), (t * 2.0 + kf).sin() * 0.5 + 0.5),
                230,
            ),
        );
    }
}

/// 按给定矩形绘制宠物，尺寸自适应缩放（用于常规卡片与全屏敌情锁定）
pub(in crate::ui) fn paint_pet(p: &egui::Painter, rect: egui::Rect, mood: PetMood, t: f32) {
    let sx = rect.width() / 140.0;
    let sy = rect.height() / 152.0;

    let (ox, oy) = match mood {
        PetMood::Rage => ((t * 42.0).sin() * 1.8, 0.0_f32),
        PetMood::Happy => (0.0, -(t * 3.8).sin().abs() * 4.0),
        PetMood::Sleep => (0.0, (t * 1.1).sin() * 1.5),
        _ => (0.0, (t * 1.8).sin() * 3.0),
    };
    let off = egui::vec2(ox * sx, oy * sy);
    let map = move |x: f32, y: f32| rect.min + egui::vec2(x * sx, y * sy) + off;
    let col = mood.color();

    // 背景光晕 / 地面投影
    p.circle_filled(map(70.0, 62.0), 54.0 * sx, with_alpha(col, 18));
    p.add(egui::Shape::convex_polygon(
        ellipse_pts(70.0, 147.0, 38.0, 4.5, 24, &map),
        Color32::from_black_alpha(70),
        Stroke::NONE,
    ));

    let shell = Color32::from_rgb(226, 232, 240);
    let accent = match mood {
        PetMood::Rage => c_red(),
        PetMood::Worried => c_yellow(),
        PetMood::Sleep => Color32::from_rgb(148, 163, 184),
        _ => col,
    };

    // 脚、躯干、手臂
    for (x, y, w, h) in [
        (42.0, 131.0, 24.0, 13.0),
        (74.0, 131.0, 24.0, 13.0),
        (57.0, 98.0, 26.0, 36.0),
        (51.0, 106.0, 38.0, 14.0),
        (31.0, 101.0, 19.0, 11.0),
        (90.0, 101.0, 19.0, 11.0),
    ] {
        let r = egui::Rect::from_min_max(map(x, y), map(x + w, y + h));
        p.rect_filled(r, Rounding::same(3.5 * sx), shell);
    }

    // 绿色笔记本
    let base = egui::Rect::from_min_max(map(34.0, 123.0), map(106.0, 131.0));
    p.rect_filled(base, Rounding::same(2.5 * sx), Color32::from_rgb(21, 128, 61));
    let lid = egui::Rect::from_min_max(map(42.0, 102.0), map(98.0, 127.0));
    p.rect_filled(lid, Rounding::same(3.0 * sx), Color32::from_rgb(34, 197, 94));
    p.circle_filled(map(55.0, 116.0), 5.5 * sx, Color32::from_rgb(249, 115, 22));
    p.circle_filled(map(72.0, 114.0), 4.0 * sx, Color32::from_rgb(248, 250, 252));
    if mood == PetMood::Watch {
        let k = (t * 5.0).sin() * 0.5 + 0.5;
        p.circle_filled(
            map(86.0, 116.0),
            (1.5 + k * 1.2) * sx,
            Color32::from_rgb(253, 224, 71),
        );
    }

    // 显示器外壳与屏幕
    let back = egui::Rect::from_min_max(map(16.0, 27.0), map(122.0, 97.0));
    p.rect_filled(back, Rounding::same(12.0 * sx), Color32::from_rgb(148, 163, 184));
    let shell_r = egui::Rect::from_min_max(map(21.0, 20.0), map(121.0, 92.0));
    p.rect_filled(shell_r, Rounding::same(12.0 * sx), shell);
    let screen = egui::Rect::from_min_max(map(33.0, 31.0), map(109.0, 82.0));
    p.rect_filled(
        screen,
        Rounding::same(7.0 * sx),
        Color32::from_rgb(9, 15, 27),
    );
    p.rect_stroke(
        screen,
        Rounding::same(7.0 * sx),
        Stroke::new(1.5 * sx, Color32::from_rgb(15, 23, 42)),
    );
    // 屏幕反光
    p.add(egui::Shape::convex_polygon(
        vec![map(36.0, 34.0), map(66.0, 34.0), map(36.0, 58.0)],
        Color32::from_white_alpha(14),
        Stroke::NONE,
    ));

    // 巡检扫描线 / 工作中的代码行
    if mood == PetMood::Watch {
        let sy_line = 38.0 + ((t * 18.0).sin() * 0.5 + 0.5) * 36.0;
        p.line_segment(
            [map(37.0, sy_line), map(105.0, sy_line)],
            Stroke::new(1.4 * sx, with_alpha(c_blue(), 170)),
        );
    }
    if matches!(mood, PetMood::Watch | PetMood::Happy) {
        for (i, w) in [22.0_f32, 34.0, 14.0].iter().enumerate() {
            let y = 64.0 + i as f32 * 5.0;
            let r = egui::Rect::from_min_max(map(42.0, y), map(42.0 + w, y + 2.0));
            p.rect_filled(r, Rounding::same(1.0 * sx), with_alpha(c_green(), 150));
        }
    }
    if mood == PetMood::Rage {
        p.rect_filled(
            egui::Rect::from_min_max(map(33.0, 44.0), map(109.0, 48.0)),
            Rounding::same(1.0 * sx),
            with_alpha(c_red(), 140),
        );
        p.rect_filled(
            egui::Rect::from_min_max(map(33.0, 61.0), map(109.0, 64.0)),
            Rounding::same(1.0 * sx),
            with_alpha(Color32::from_rgb(34, 211, 238), 120),
        );
    }

    // 电源灯
    p.circle_filled(map(113.0, 86.0), 2.6 * sx, accent);

    let white = Color32::from_rgb(226, 240, 252);
    let eye_l = 54.0_f32;
    let eye_r = 84.0_f32;
    let eye_y = 57.0_f32;
    match mood {
        PetMood::Happy => {
            let stroke = Stroke::new(2.8 * sx, white);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::line(
                    arc_pts(cx, eye_y + 2.0, 8.0, 9.0, 200.0, 340.0, 8, &map),
                    stroke,
                ));
            }
            p.add(egui::Shape::line(
                arc_pts(70.0, 67.0, 9.0, 7.0, 20.0, 160.0, 8, &map),
                Stroke::new(2.2 * sx, white),
            ));
            for (x, y, r) in [(124.0, 34.0, 2.4_f32), (130.0, 44.0, 1.6), (24.0, 38.0, 1.8)] {
                p.circle_filled(map(x, y), r * sx, with_alpha(c_green(), 220));
            }
        }
        PetMood::Watch => {
            let stroke = Stroke::new(1.2 * sx, accent);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::convex_polygon(
                    vec![
                        map(cx, eye_y - 8.0),
                        map(cx + 7.0, eye_y),
                        map(cx, eye_y + 8.0),
                        map(cx - 7.0, eye_y),
                    ],
                    Color32::from_rgb(125, 211, 252),
                    stroke,
                ));
            }
            p.line_segment(
                [map(65.0, 68.0), map(75.0, 68.0)],
                Stroke::new(2.0 * sx, white),
            );
        }
        PetMood::Worried => {
            for cx in [eye_l, eye_r] {
                p.circle_filled(map(cx, eye_y), 6.5 * sx, white);
                p.circle_filled(
                    map(cx + (t * 2.5).sin() * 1.5, eye_y + 1.0),
                    2.5 * sx,
                    Color32::from_rgb(15, 23, 42),
                );
            }
            let brow = Stroke::new(2.2 * sx, with_alpha(c_yellow(), 230));
            p.line_segment([map(44.0, 48.0), map(61.0, 43.0)], brow);
            p.line_segment([map(79.0, 43.0), map(95.0, 48.0)], brow);
            p.add(egui::Shape::line(
                vec![
                    map(62.0, 69.0),
                    map(67.0, 67.0),
                    map(72.0, 70.0),
                    map(77.0, 68.0),
                ],
                Stroke::new(2.0 * sx, white),
            ));
            p.text(
                map(124.0, 30.0),
                Align2::CENTER_CENTER,
                "!",
                FontId::proportional(18.0 * sx),
                c_yellow(),
            );
        }
        PetMood::Rage => {
            let red = Color32::from_rgb(248, 113, 113);
            let brow = Stroke::new(3.0 * sx, red);
            p.line_segment([map(43.0, 43.0), map(62.0, 49.0)], brow);
            p.line_segment([map(96.0, 43.0), map(77.0, 49.0)], brow);
            for cx in [eye_l, eye_r] {
                p.add(egui::Shape::convex_polygon(
                    vec![
                        map(cx, eye_y - 7.0),
                        map(cx + 7.0, eye_y + 2.0),
                        map(cx, eye_y + 9.0),
                        map(cx - 7.0, eye_y + 2.0),
                    ],
                    Color32::from_rgb(251, 113, 133),
                    Stroke::new(1.0 * sx, red),
                ));
            }
            p.add(egui::Shape::line(
                vec![
                    map(61.0, 70.0),
                    map(65.5, 66.0),
                    map(70.0, 71.0),
                    map(74.5, 66.0),
                    map(79.0, 70.0),
                ],
                Stroke::new(2.2 * sx, red),
            ));
            p.text(
                map(126.0, 26.0),
                Align2::CENTER_CENTER,
                "!",
                FontId::proportional(22.0 * sx),
                c_red(),
            );
            // 火花
            for i in 0..3 {
                let a = t * 3.0 + i as f32 * 2.1;
                let cx = 70.0 + a.cos() * 48.0;
                let cy = 60.0 + a.sin() * 42.0;
                p.circle_filled(map(cx, cy), 1.8 * sx, with_alpha(c_accent(), 200));
            }
        }
        PetMood::Sleep => {
            let stroke = Stroke::new(2.6 * sx, Color32::from_rgb(203, 213, 225));
            for cx in [eye_l, eye_r] {
                p.line_segment(
                    [map(cx - 7.0, eye_y + 1.0), map(cx + 7.0, eye_y + 1.0)],
                    stroke,
                );
            }
            p.line_segment(
                [map(65.0, 69.0), map(75.0, 69.0)],
                Stroke::new(1.8 * sx, Color32::from_rgb(148, 163, 184)),
            );
            let z = (t * 0.8).fract();
            p.text(
                map(118.0 + z * 10.0, 32.0 - z * 12.0),
                Align2::CENTER_CENTER,
                "Z",
                FontId::proportional((13.0 + z * 4.0) * sx),
                with_alpha(Color32::from_rgb(148, 163, 184), (255.0 * (1.0 - z)) as u8),
            );
            p.text(
                map(108.0, 42.0),
                Align2::CENTER_CENTER,
                "z",
                FontId::proportional(11.0 * sx),
                Color32::from_rgb(148, 163, 184),
            );
        }
    }
}

/// 是否为勒索类严重告警（T1486 / T1485 / T1490，或标题/详情命中加密、蜜罐、批量改名）
pub(in crate::ui) fn is_ransom_alert(a: &Alert) -> bool {
    if a.severity != Severity::Critical {
        return false;
    }
    if a.attack
        .iter()
        .any(|t| t == "T1486" || t == "T1485" || t == "T1490")
    {
        return true;
    }
    ["加密", "勒索", "蜜罐", "批量改名", "批量重命名", "批量删除"]
        .iter()
        .any(|k| a.title.contains(k) || a.detail.contains(k))
}

/// 从告警详情中提取 `PID 123` / `PID: 123` 形式的进程号
pub(in crate::ui) fn parse_pid_from_text(text: &str) -> Option<u32> {
    let mut words = text.split_whitespace();
    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("pid") || word.eq_ignore_ascii_case("pid:") {
            let next = words.next()?;
            let digits: String = next.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        }
        if let Some(rest) = word
            .strip_prefix("PID:")
            .or_else(|| word.strip_prefix("PID："))
        {
            let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        }
    }
    None
}

impl RansomGuardApp {
    /// 绘制主界面并返回主滚动区域指标（id、内容尺寸、视口区域、当前纵向偏移），供布局测试验证
    /// 勒索现场：由真实严重勒索告警驱动的全屏应急界面
    /// 展示真实证据（最近命中路径 / 事件速率 / 封禁决策）与真实进程挂起状态，
    /// 按钮直接调用真实处置（SIGSTOP / SIGCONT / 结束进程 / 封禁 C2）。
    pub(in crate::ui) fn draw_ransom_scene(
        &mut self,
        ctx: &egui::Context,
        d: &Data,
        alert: &Alert,
        max_crit_id: u64,
        actions: &mut Vec<UiAction>,
    ) {
        if self.ransom_shown_for != alert.id {
            self.ransom_shown_for = alert.id;
            self.ransom_since = Instant::now();
            self.ransom_clear_armed = false;
        }
        let screen = ctx.screen_rect();
        let t = ctx.input(|i| i.time) as f32;
        let elapsed = self.ransom_since.elapsed().as_secs_f32();
        let danger_pids = { self.shared.lock().unwrap().danger_pids.clone() };
        // 告警可能来自场景引擎 / 文件后缀，本身没有 PID：依次用文本 PID、文件名归因、危险进程列表补齐
        let mut pid = alert.pid;
        let mut attribution = "告警携带";
        if pid.is_none() {
            pid = parse_pid_from_text(&alert.detail);
            if pid.is_some() {
                attribution = "告警文本";
            }
        }
        if pid.is_none() && !d.last_file_hit.is_empty() {
            if let Some((p, _, _)) =
                crate::engine::sensors::watch::canary::guess_process_for_watcher(
                    &d.procs,
                    &danger_pids,
                    &d.last_file_hit,
                )
            {
                pid = Some(p);
                attribution = "文件名归因";
            }
        }
        if pid.is_none() {
            if let Some(p) = danger_pids.iter().next().copied() {
                pid = Some(p);
                attribution = "危险进程列表";
            }
        }
        let (name, exe) = if let Some(p) = pid {
            match platform::process_identity(p) {
                Some((n, e)) => (n, e),
                None => {
                    // 进程可能已退出：仍保留 PID 供操作，名称退回最近一次快照
                    let name = d
                        .procs
                        .iter()
                        .find(|x| x.process_id == p)
                        .map(|x| x.name.clone())
                        .unwrap_or_else(|| "未知进程".to_string());
                    (name, String::new())
                }
            }
        } else {
            attribution = "未能归因";
            ("未知进程".to_string(), String::new())
        };
        let suspended = pid.and_then(platform::process_suspended).unwrap_or(false);

        // 真实证据：最近可疑命中 + 严重告警中提取到的文件路径
        let mut evidence: Vec<String> = Vec::new();
        if !d.last_file_hit.is_empty() {
            evidence.push(d.last_file_hit.clone());
        }
        for a in d.alerts.iter().rev() {
            if let Some(p) = crate::domain::flow::extract_path_from_detail(&a.detail) {
                if !evidence.iter().any(|x| x == &p) {
                    evidence.push(p);
                }
            }
            if evidence.len() >= 5 {
                break;
            }
        }
        let blocked = d.decisions.iter().filter(|x| x.active).count();
        let forensics = alert.auto_action.contains("取证");

        // 全部取自当前主题：云白下是浅色现场，石墨下是深色现场
        let txt = c_text();
        let muted = c_muted();
        let red = c_red();
        let red_soft = mix(c_red(), c_text(), 0.25);
        let green = c_green();
        let accent = c_accent();
        let card_bg: Color32 = c_card();
        let card_line: Color32 = with_alpha(c_red(), 110);

        let mut do_suspend = false;
        let mut do_resume = false;
        let mut do_kill = false;
        let mut do_block = false;
        let mut go_alerts = false;
        let mut do_remediate = false;
        let mut ack = false;

        egui::Area::new(egui::Id::new("ransom_scene"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                let painter = ui.painter_at(rect);
                // 当前主题底色，顶部一条红线提示告警；不做光晕 / 骷髅 / 扫描线
                painter.rect_filled(rect, Rounding::same(0.0), c_bg());
                painter.rect_filled(
                    egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 3.0)),
                    Rounding::same(0.0),
                    c_red(),
                );

                let k = (rect.width() / 1400.0).clamp(0.72, 1.15);
                ui.allocate_ui_at_rect(
                    rect.shrink2(egui::vec2(48.0 * k, 28.0 * k)),
                    |ui| {
                        ui.set_width(rect.width() - 96.0 * k);
                        // 顶部：来源 + 实时告警
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("RansomGuard").size(15.0 * k).strong().color(accent));
                            ui.label(
                                RichText::new("· 勒索现场")
                                    .size(15.0 * k)
                                    .color(muted),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let blink = ((t * 3.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                                ui.label(
                                    RichText::new("● 实时告警")
                                        .size(13.0 * k)
                                        .strong()
                                        .color(mix(red_soft, red, blink)),
                                );
                                ui.label(
                                    RichText::new(&alert.time).size(13.0 * k).color(muted),
                                );
                            });
                        });
                        ui.add_space(6.0 * k);
                        // 标题：真实状态决定文案
                        ui.label(
                            RichText::new(if suspended {
                                "勒索行为已被就地冻结"
                            } else {
                                "勒索行为正在发生"
                            })
                            .size((if rect.width() > 1180.0 { 38.0 } else { 26.0 }) * k)
                            .strong()
                            .color(if suspended { red_soft } else { red }),
                        );
                        // 长文本按可用宽度省略，不换行、不溢出
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} · PID {} · {} · 归因 {}",
                                    alert.title,
                                    pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into()),
                                    alert.detail,
                                    attribution
                                ))
                                .size(12.5 * k)
                                .color(muted),
                            )
                            .truncate(true),
                        );
                        // 截图模式会公开发布：镜像路径里的本机用户目录换成 /Users/demo
                        let exe = if self.doc_shots.is_some() {
                            match std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
                                Ok(h) if !h.is_empty() => exe.replace(&h, "/Users/demo"),
                                _ => exe.clone(),
                            }
                        } else {
                            exe.clone()
                        };
                        if !exe.is_empty() {
                            ui.add(
                                egui::Label::new(RichText::new(format!("进程镜像: {exe}")).size(12.0 * k).color(muted))
                                    .truncate(true),
                            );
                        }
                        ui.add_space(10.0 * k);
                        // 攻击链：真实进程 / 真实判定 / 真实 ATT&CK / 真实外联
                        let nodes: [(&str, String, bool); 4] = [
                            (
                                "01 · 入口 / 落地进程",
                                format!("{} · PID {}", truncate(&name, 14), pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into())),
                                pid.is_some(),
                            ),
                            ("02 · 行为判定", truncate(&alert.title, 18), true),
                            (
                                "03 · 批量加密",
                                if alert.attack.is_empty() {
                                    truncate(&alert.category, 16)
                                } else {
                                    alert.attack.join(" · ")
                                },
                                true,
                            ),
                            (
                                "04 · 外联 C2",
                                alert.ip.clone().unwrap_or_else(|| "未发现外联".into()),
                                alert.ip.is_some(),
                            ),
                        ];
                        ui.horizontal(|ui| {
                            // 间距全部手动控制，避免默认 item_spacing 叠加导致 4 张卡溢出右边缘
                            ui.spacing_mut().item_spacing.x = 0.0;
                            let gap = 8.0 * k;
                            let card_w = ((ui.available_width() - gap * 3.0) / 4.0).max(110.0);
                            for (i, (ttl, sub, hit)) in nodes.iter().enumerate() {
                                if i > 0 {
                                    ui.add_space(gap);
                                }
                                egui::Frame::none()
                                    .fill(if *hit {
                                        mix(c_card(), c_red(), 0.10)
                                    } else {
                                        c_card2()
                                    })
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        if *hit {
                                            with_alpha(c_red(), 150)
                                        } else {
                                            c_border()
                                        },
                                    ))
                                    .rounding(Rounding::same(10.0))
                                    .inner_margin(egui::Margin::symmetric(10.0 * k, 8.0 * k))
                                    .show(ui, |ui| {
                                        ui.set_width(card_w - 20.0 * k);
                                        ui.vertical(|ui| {
                                            ui.label(
                                                RichText::new(*ttl).size(11.0 * k).color(muted),
                                            );
                                            ui.label(
                                                RichText::new(sub)
                                                    .size(12.5 * k)
                                                    .strong()
                                                    .color(if *hit { red_soft } else { muted }),
                                            );
                                        });
                                    });
                            }
                        });
                        ui.add_space(10.0 * k);
                        // 主体两栏：真实证据 / 真实处置状态
                        let body_h = (ui.available_height() - 52.0 * k)
                            .min(300.0 * k)
                            .max(140.0);
                        ui.columns(2, |cols| {
                            let col_w = cols[0].available_width();
                            egui::Frame::none()
                                .fill(card_bg)
                                .stroke(Stroke::new(1.0_f32, card_line))
                                .rounding(Rounding::same(12.0))
                                .inner_margin(egui::Margin::same(12.0 * k))
                                .show(&mut cols[0], |ui| {
                                    ui.set_width(col_w - 24.0 * k);
                                    ui.set_min_height(body_h - 24.0 * k);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("加密现场 · 实时证据")
                                                .size(12.0 * k)
                                                .strong()
                                                .color(txt),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(if suspended {
                                                        "FROZEN · SIGSTOP"
                                                    } else {
                                                        "ACTIVE"
                                                    })
                                                    .size(12.0 * k)
                                                    .strong()
                                                    .color(if suspended { accent } else { red }),
                                                );
                                            },
                                        );
                                    });
                                    ui.add_space(6.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "可疑变更 {} 次 · 当前 {} 次/秒 · 已封禁 {} 条出站",
                                            d.file_suspicious, d.file_rate, blocked
                                        ))
                                        .size(12.0 * k)
                                        .color(muted),
                                    );
                                    ui.add_space(4.0 * k);
                                    // 实时加密信号强度（按事件速率，真实值）
                                    let rate = d.file_rate as f32;
                                    let strength = (rate / 40.0).clamp(0.03, 1.0);
                                    let (bar, _) = ui.allocate_exact_size(
                                        egui::vec2(ui.available_width(), 8.0 * k),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        bar,
                                        Rounding::same(4.0),
                                        c_card2(),
                                    );
                                    ui.painter().rect_filled(
                                        egui::Rect::from_min_size(
                                            bar.min,
                                            egui::vec2(bar.width() * strength, bar.height()),
                                        ),
                                        Rounding::same(4.0),
                                        red,
                                    );
                                    ui.add_space(8.0 * k);
                                    if evidence.is_empty() {
                                        ui.label(
                                            RichText::new("暂无文件路径证据")
                                                .size(12.0 * k)
                                                .color(muted),
                                        );
                                    }
                                    for p in evidence.iter().take(5) {
                                        ui.add(
                                            egui::Label::new(RichText::new(format!("› {p}")).size(12.0 * k).color(muted))
                                                .truncate(true),
                                        );
                                    }
                                    ui.add_space(6.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "进程 {} · {} · 镜像校验后才会执行处置",
                                            truncate(&name, 18),
                                            if suspended {
                                                "STOPPED（已冻结）"
                                            } else {
                                                "RUNNING（未冻结）"
                                            }
                                        ))
                                        .size(12.0 * k)
                                        .color(muted),
                                    );
                                });
                            egui::Frame::none()
                                .fill(card_bg)
                                .stroke(Stroke::new(1.0_f32, with_alpha(c_accent(), 140)))
                                .rounding(Rounding::same(12.0))
                                .inner_margin(egui::Margin::same(12.0 * k))
                                .show(&mut cols[1], |ui| {
                                    ui.set_width(col_w - 24.0 * k);
                                    ui.set_min_height(body_h - 24.0 * k);
                                    ui.label(
                                        RichText::new("处置接管")
                                            .size(12.0 * k)
                                            .strong()
                                            .color(txt),
                                    );
                                    ui.add_space(8.0 * k);
                                    let steps: [(bool, &str, String); 5] = [
                                        (true, "文件行为命中勒索特征", truncate(&alert.title, 14)),
                                        (
                                            !d.flow_chains.is_empty(),
                                            "攻击链已关联",
                                            format!("{} 条链路", d.flow_chains.len()),
                                        ),
                                        (
                                            suspended,
                                            "进程挂起",
                                            if suspended {
                                                "SIGSTOP 已生效".into()
                                            } else {
                                                "待执行".into()
                                            },
                                        ),
                                        (
                                            blocked > 0,
                                            "出站封禁",
                                            if blocked > 0 {
                                                format!("{blocked} 条生效")
                                            } else {
                                                "未封禁".into()
                                            },
                                        ),
                                        (
                                            forensics,
                                            "自动取证",
                                            if forensics { "已留存".into() } else { "未触发".into() },
                                        ),
                                    ];
                                    for (ok, label, note) in steps.iter() {
                                        ui.horizontal(|ui| {
                                            let (r, _) = ui.allocate_exact_size(
                                                egui::vec2(14.0 * k, 14.0 * k),
                                                egui::Sense::hover(),
                                            );
                                            let col = if *ok { green } else { muted };
                                            ui.painter().circle_stroke(
                                                r.center(),
                                                6.0 * k,
                                                Stroke::new(1.2_f32, col),
                                            );
                                            if *ok {
                                                ui.painter().circle_filled(r.center(), 3.0 * k, col);
                                            }
                                            ui.label(
                                                RichText::new(*label).size(12.5 * k).color(txt),
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(note)
                                                            .size(11.5 * k)
                                                            .color(muted),
                                                    );
                                                },
                                            );
                                        });
                                        ui.add_space(4.0 * k);
                                    }
                                    ui.add_space(4.0 * k);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} 次可疑写入已阻断",
                                            d.file_suspicious
                                        ))
                                        .size(20.0 * k)
                                        .strong()
                                        .color(if d.file_suspicious > 0 { green } else { txt }),
                                    );
                                    ui.label(
                                        RichText::new("数据保留在本机，处置动作写入审计哈希链")
                                            .size(11.5 * k)
                                            .color(muted),
                                    );
                                });
                        });
                        ui.add_space(12.0 * k);
                        // 真实现场摘要：待处理告警 / 诱饵 / 攻击链 / 生效封禁
                        ui.horizontal(|ui| {
                            let stats: [(&str, String); 4] = [
                                (
                                    "待处理告警",
                                    format!(
                                        "{}",
                                        d.alerts.iter().filter(|a| !a.acknowledged).count()
                                    ),
                                ),
                                ("蜜罐诱饵", format!("{}", d.canaries.len())),
                                ("攻击链", format!("{}", d.flow_chains.len())),
                                ("生效封禁", format!("{}", blocked)),
                            ];
                            for (i, (label, value)) in stats.iter().enumerate() {
                                if i > 0 {
                                    ui.add_space(30.0 * k);
                                }
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(value).size(18.0 * k).strong().color(txt),
                                    );
                                    ui.label(RichText::new(*label).size(11.0 * k).color(muted));
                                });
                            }
                        });
                        ui.add_space((ui.available_height() - 64.0 * k).max(8.0));
                        if pid.is_none() {
                            ui.label(
                                RichText::new("未能自动归因进程，可用「隔离并清除」处理危险文件与自启动项")
                                    .size(12.0 * k)
                                    .color(muted),
                            );
                            ui.add_space(6.0 * k);
                        }
                        // 一行操作：一个主操作（橙）、若干次操作（灰）、一个最终确认（红）
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(10.0, 6.0);
                            if suspended {
                                if scene_btn(ui, "恢复进程", SceneBtn::Primary, pid.is_some(), k) {
                                    do_resume = true;
                                }
                            } else if scene_btn(ui, "挂起进程", SceneBtn::Primary, pid.is_some(), k) {
                                do_suspend = true;
                            }
                            if scene_btn(ui, "结束进程", SceneBtn::Ghost, pid.is_some(), k) {
                                do_kill = true;
                            }
                            if alert.ip.is_some() && scene_btn(ui, "封禁 C2 出站", SceneBtn::Ghost, true, k) {
                                do_block = true;
                            }
                            let clear = if self.ransom_clear_armed { "再次点击确认清除" } else { "隔离并清除" };
                            if scene_btn(ui, clear, SceneBtn::Ghost, true, k) {
                                do_remediate = true;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if scene_btn(ui, "确认并解除", SceneBtn::Solid, true, k) {
                                    ack = true;
                                }
                                if scene_btn(ui, "查看告警", SceneBtn::Text, true, k) {
                                    go_alerts = true;
                                }
                            });
                        });
                    },
                );
            });

        if do_remediate {
            if !self.ransom_clear_armed {
                self.ransom_clear_armed = true;
            } else {
                self.remediation_reports = remediate::execute(&self.shared, false);
                self.remediation_plan = Some(remediate::plan(&self.shared));
                self.remediation_confirm = false;
                self.ransom_clear_armed = false;
                self.tab = Tab::Response;
                self.lock_cleared_for = max_crit_id;
                actions.push(UiAction::Ack(alert.id));
            }
        }
        if do_suspend {
            if let Some(p) = pid {
                self.apply_actions(vec![UiAction::Suspend(p)]);
            }
        }
        if do_resume {
            if let Some(p) = pid {
                self.apply_actions(vec![UiAction::Resume(p)]);
            }
        }
        if do_kill {
            if let Some(p) = pid {
                self.confirm = Some(ConfirmAction::Kill {
                    pid: p,
                    name: name.clone(),
                });
            }
        }
        if do_block {
            if let Some(ip) = alert.ip.clone() {
                actions.push(UiAction::Block(ip));
            }
        }
        if go_alerts {
            self.tab = Tab::Alerts;
            self.lock_cleared_for = max_crit_id;
        }
        if ack {
            self.lock_cleared_for = max_crit_id;
            actions.push(UiAction::Ack(alert.id));
        }
        let _ = elapsed;
    }
}

/// 勒索现场按钮：四种层级，颜色全部跟随当前主题
#[derive(Clone, Copy, PartialEq, Eq)]
enum SceneBtn {
    /// 主操作（品牌橙实心）
    Primary,
    /// 最终确认（红色实心）
    Solid,
    /// 次要操作（卡片底 + 细描边）
    Ghost,
    /// 纯文字链接
    Text,
}

fn scene_btn(ui: &mut egui::Ui, label: &str, kind: SceneBtn, enabled: bool, k: f32) -> bool {
    let orange = c_accent();
    let red = c_red();
    let font = FontId::new(13.0 * k, egui::FontFamily::Proportional);
    let text_w = ui.fonts(|f| f.layout_no_wrap(label.to_string(), font.clone(), Color32::WHITE).size().x);
    let size = egui::vec2((text_w + 36.0 * k).max(96.0 * k), 36.0 * k);
    let (rect, resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered() && enabled);
    let pressed = enabled && resp.is_pointer_button_down_on();
    let (fill, stroke, fg) = match kind {
        SceneBtn::Primary => (mix(orange, Color32::WHITE, 0.10 * hover), Stroke::NONE, Color32::WHITE),
        SceneBtn::Solid => (mix(red, Color32::WHITE, 0.10 * hover), Stroke::NONE, Color32::WHITE),
        SceneBtn::Text => (with_alpha(c_card_hover(), (hover * 255.0) as u8), Stroke::NONE, c_muted()),
        SceneBtn::Ghost => (
            mix(c_card(), c_card_hover(), hover),
            Stroke::new(1.0_f32, mix(c_border(), c_muted(), 0.35 * hover)),
            c_text(),
        ),
    };
    let fill = if pressed { mix(fill, Color32::BLACK, 0.12) } else { fill };
    let (fill, fg) = if enabled { (fill, fg) } else { (with_alpha(fill, 90), with_alpha(fg, 110)) };
    let p = ui.painter();
    p.rect(rect, Rounding::same(size.y / 2.0), fill, stroke);
    let font = if matches!(kind, SceneBtn::Primary | SceneBtn::Solid) { bold(13.0 * k) } else { font };
    p.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
    } else {
        false
    }
}

//! 文档截图自动化（仅在 RANSOM_GUARD_DOC_SHOTS 开启时生效）/ Doc screenshot automation

#[allow(unused_imports)]
use crate::ui::*;

/// 文档截图自动化：仅在设置 RANSOM_GUARD_DOC_SHOTS=<目录> 时启用，逐页截图 / 录制动画帧后自动退出
pub(in crate::ui) struct DocShots {
    pub(in crate::ui) dir: std::path::PathBuf,
    pub(in crate::ui) index: usize,
    pub(in crate::ui) wait_frames: u32,
    pub(in crate::ui) pending: Option<usize>,
    pub(in crate::ui) gif_frame: usize,
    pub(in crate::ui) next_at: Instant,
}

#[derive(Clone, Copy)]
pub(in crate::ui) enum ShotKind {
    Png,
    Gif { frames: usize, interval_ms: u64 },
}

#[derive(Clone, Copy)]
pub(in crate::ui) struct ShotScene {
    pub(in crate::ui) name: &'static str,
    pub(in crate::ui) kind: ShotKind,
}

pub(in crate::ui) const DOC_SHOT_SCENES: [ShotScene; 27] = [
    // 顺序与左侧导航从上到下完全一致
    ShotScene { name: "01-overview", kind: ShotKind::Png },
    ShotScene { name: "02-flow", kind: ShotKind::Png },
    ShotScene { name: "03-alerts", kind: ShotKind::Png },
    ShotScene { name: "04-checks", kind: ShotKind::Png },
    ShotScene { name: "05-canaries", kind: ShotKind::Png },
    ShotScene { name: "06-intel", kind: ShotKind::Png },
    ShotScene { name: "07-activity", kind: ShotKind::Png },
    ShotScene { name: "08-virus", kind: ShotKind::Png },
    ShotScene { name: "09-behavior", kind: ShotKind::Png },
    ShotScene { name: "10-network", kind: ShotKind::Png },
    ShotScene { name: "11-vault", kind: ShotKind::Png },
    ShotScene { name: "12-response", kind: ShotKind::Png },
    ShotScene { name: "13-settings", kind: ShotKind::Png },
    ShotScene {
        name: "demo-bigscreen",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
    ShotScene {
        name: "demo-lockdown",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
    ShotScene {
        name: "demo-pet-egg",
        kind: ShotKind::Gif { frames: 30, interval_ms: 60 },
    },
    ShotScene { name: "00-home", kind: ShotKind::Png },
    ShotScene { name: "00-scan", kind: ShotKind::Png },
    ShotScene { name: "00-protect", kind: ShotKind::Png },
    ShotScene { name: "00-tools", kind: ShotKind::Png },
    ShotScene { name: "14-password", kind: ShotKind::Png },
    ShotScene { name: "15-scanlog", kind: ShotKind::Png },
    ShotScene { name: "00-safe", kind: ShotKind::Png },
    ShotScene { name: "16-shred", kind: ShotKind::Png },
    ShotScene { name: "17-pet", kind: ShotKind::Png },
    ShotScene { name: "18-startup", kind: ShotKind::Png },
    ShotScene { name: "19-privacy", kind: ShotKind::Png },
];

/// 从 `from` 起下一个要截图的场景；`RANSOM_GUARD_DOC_SHOTS_ONLY=00-home,00-scan` 只截指定场景。
/// 没有剩余场景时返回场景总数
pub(in crate::ui) fn next_doc_scene(from: usize) -> usize {
    let only = std::env::var("RANSOM_GUARD_DOC_SHOTS_ONLY").unwrap_or_default();
    let wanted: Vec<&str> = only.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    (from..DOC_SHOT_SCENES.len())
        .find(|i| wanted.is_empty() || wanted.contains(&DOC_SHOT_SCENES[*i].name))
        .unwrap_or(DOC_SHOT_SCENES.len())
}

pub(in crate::ui) fn save_color_image_png(
    path: &std::path::Path,
    image: &egui::ColorImage,
) -> Result<(), String> {
    let [w, h] = image.size;
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), w as u32, h as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    let mut rgba = Vec::with_capacity(w * h * 4);
    for px in &image.pixels {
        rgba.extend_from_slice(&[px.r(), px.g(), px.b(), px.a()]);
    }
    writer.write_image_data(&rgba).map_err(|e| e.to_string())?;
    Ok(())
}

impl RansomGuardApp {
    pub(in crate::ui) fn doc_shot_apply(&mut self, idx: usize) {
        self.big_screen = false;
        self.big_pet_egg_until = None;
        self.settings_draft.shield_enabled = true;
        // 默认抑制全屏锁定，避免普通页面截图被遮挡；锁定场景再单独打开
        self.lock_cleared_for = u64::MAX;
        self.tab = match idx {
            1 => Tab::Flow,
            2 => Tab::Alerts,
            3 => Tab::Checks,
            4 => Tab::Canaries,
            5 => Tab::Intel,
            6 => Tab::Process,
            7 => Tab::Virus,
            8 => Tab::Behavior,
            9 => Tab::Network,
            10 => Tab::Vault,
            11 => Tab::Response,
            12 => Tab::Settings,
            16 => Tab::Home,
            17 => Tab::Home,
            18 => Tab::Protect,
            19 => Tab::Quarantine,
            20 => Tab::Settings,
            21 => Tab::ScanLog,
            23 => Tab::Shred,
            25 => Tab::Startup,
            26 => Tab::Privacy,
            _ => Tab::Home,
        };
        if idx == 17 {
            self.doc_shot_scan_demo();
        }
        if idx == 23 {
            self.shred_queue = vec![
                ShredItem { path: "/Users/demo/Desktop/2025 劳动合同（已签）.pdf".into(), files: 1, bytes: 2_413_000 },
                ShredItem { path: "/Users/demo/Documents/旧手机备份".into(), files: 1_284, bytes: 6_870_000_000 },
                ShredItem { path: "/Users/demo/Downloads/身份证正反面.jpg".into(), files: 1, bytes: 1_046_000 },
            ];
        }
        self.doc_force_safe = idx == 22;
        self.doc_pet_gallery = idx == 24;
        // 安全密码弹窗只属于自己的场景，切到别的场景时收起，避免遮挡后续截图
        if idx != 20 {
            self.locked_action = None;
        }
        // 活动监视页：选中本进程，展示详情面板与挂起 / 恢复入口
        if idx == 6 {
            let pid = std::process::id();
            self.proc_selected = Some(pid);
            self.proc_filter.clear();
            self.proc_only_abnormal = false;
        }
        match idx {
            13 => {
                self.big_screen = true;
            }
            14 => {
                self.lock_cleared_for = 0;
                // 截图用：注入一条真实结构的勒索告警，展示「勒索现场」（仅截图模式触发）
                let pid = std::process::id();
                self.shared.lock().unwrap().raise(
                    Severity::Critical,
                    "文件",
                    "蜜罐文件被批量改名（疑似加密，T1486）",
                    &format!(
                        "路径 /Users/demo/Documents/finance/2026-Q4-forecast.xlsx.locked · 进程 ransom-guard (PID {pid})"
                    ),
                    Some(pid),
                    Some("198.51.100.66".to_string()),
                    "doc-shot-ransom-scene".to_string(),
                );
            }
            20 => {
                // 安全密码弹窗：仅内存中设置密码（不写盘），展示受保护操作的验证框
                let mut sh = self.shared.lock().unwrap();
                if sh.settings.admin_password.is_empty() {
                    sh.settings.admin_password = crate::services::password::hash("doc-shot");
                }
                drop(sh);
                self.unlocked_until = None;
                if self.locked_action.is_none() {
                    self.locked_action = Some(Box::new(|_| {}));
                }
            }
            15 => {
                // 彩蛋截图：关闭大屏红色预警分支，让暴走彩蛋遮罩可展示
                self.settings_draft.shield_enabled = false;
                self.big_screen = true;
                self.big_pet_egg_until = Some(Instant::now() + Duration::from_secs(120));
            }
            _ => {}
        }
    }

    pub(in crate::ui) fn doc_shots_step(&mut self, ctx: &egui::Context) {
        ctx.request_repaint();
        // 截图模式强制保持场景状态，避免真实输入事件（鼠标/滚轮）干扰画面
        if let Some(idx) = self.doc_shots.as_ref().map(|s| s.index) {
            self.doc_shot_apply(idx);
        }
        // 读取上一帧截图结果
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(image) = captured {
            let mut finished = false;
            let mut next_idx = None;
            let mut error = None;
            if let Some(shots) = &mut self.doc_shots {
                if let Some(frame_no) = shots.pending.take() {
                    let scene = DOC_SHOT_SCENES[shots.index];
                    match scene.kind {
                        ShotKind::Png => {
                            let path = shots.dir.join(format!("{}.png", scene.name));
                            if let Err(e) = save_color_image_png(&path, &image) {
                                error = Some(format!("保存截图失败 {}: {e}", path.display()));
                            } else {
                                println!("截图已保存 {}", path.display());
                            }
                            shots.index = next_doc_scene(shots.index + 1);
                            shots.gif_frame = 0;
                            if shots.index >= DOC_SHOT_SCENES.len() {
                                finished = true;
                            } else {
                                shots.wait_frames = 42;
                                shots.next_at = Instant::now();
                                next_idx = Some(shots.index);
                            }
                        }
                        ShotKind::Gif { frames, interval_ms } => {
                            let frame_dir = shots.dir.join("frames").join(scene.name);
                            let _ = std::fs::create_dir_all(&frame_dir);
                            let path = frame_dir.join(format!("f{frame_no:02}.png"));
                            if let Err(e) = save_color_image_png(&path, &image) {
                                error = Some(format!("保存动画帧失败 {}: {e}", path.display()));
                            }
                            if frame_no + 1 >= frames {
                                println!(
                                    "动画帧已保存 {}（{} 帧）",
                                    frame_dir.display(),
                                    frames
                                );
                                shots.index = next_doc_scene(shots.index + 1);
                                shots.gif_frame = 0;
                                if shots.index >= DOC_SHOT_SCENES.len() {
                                    finished = true;
                                } else {
                                    shots.wait_frames = 42;
                                    shots.next_at = Instant::now();
                                    next_idx = Some(shots.index);
                                }
                            } else {
                                shots.gif_frame = frame_no + 1;
                                shots.next_at = Instant::now()
                                    + Duration::from_millis(interval_ms);
                            }
                        }
                    }
                }
            }
            if let Some(e) = error {
                eprintln!("{e}");
                std::process::exit(1);
            }
            if finished {
                println!("截图自动化完成");
                std::process::exit(0);
            }
            if let Some(idx) = next_idx {
                self.doc_shot_apply(idx);
            }
            return;
        }
        // 等待场景稳定后发起截图请求（Png 单帧 / Gif 逐帧）
        let now = Instant::now();
        let mut request = false;
        if let Some(shots) = &mut self.doc_shots {
            if shots.pending.is_none() {
                if shots.wait_frames == 0 {
                    if now >= shots.next_at {
                        let scene = DOC_SHOT_SCENES[shots.index];
                        let frame_no = match scene.kind {
                            ShotKind::Png => 0,
                            ShotKind::Gif { .. } => shots.gif_frame,
                        };
                        shots.pending = Some(frame_no);
                        request = true;
                    }
                } else {
                    shots.wait_frames -= 1;
                }
            }
        }
        if request {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
        }
    }
}

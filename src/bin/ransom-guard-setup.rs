//! RansomGuard 图形化安装向导 / GUI installer wizard
//!
//! Windows：复制程序到 Program Files，注册开机自启后台守护计划任务并创建快捷方式；
//! macOS：复制 App 到 /Applications，注册 LaunchDaemon（KeepAlive + watchdog）并启动
//! 安装逻辑复用包内脚本（install-windows.ps1 / install-macos.sh），本向导负责 UI 流程与结果反馈

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use eframe::egui;

const BG: egui::Color32 = egui::Color32::from_rgb(8, 12, 24);
const SURFACE: egui::Color32 = egui::Color32::from_rgb(16, 24, 43);
const SURFACE_2: egui::Color32 = egui::Color32::from_rgb(22, 33, 57);
const CARD: egui::Color32 = egui::Color32::from_rgb(18, 27, 48);
const BORDER: egui::Color32 = egui::Color32::from_rgb(38, 54, 86);
const TEXT: egui::Color32 = egui::Color32::from_rgb(232, 238, 248);
const MUTED: egui::Color32 = egui::Color32::from_rgb(143, 160, 188);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(56, 189, 248);
const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(8, 15, 28);
const GREEN: egui::Color32 = egui::Color32::from_rgb(52, 211, 153);
const RED: egui::Color32 = egui::Color32::from_rgb(248, 113, 113);
const AMBER: egui::Color32 = egui::Color32::from_rgb(251, 191, 36);

fn with_alpha(c: egui::Color32, a: u8) -> egui::Color32 {
    egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Welcome,
    Options,
    Installing,
    Done,
    Failed,
}

struct SetupApp {
    step: Step,
    source_dir: PathBuf,
    install_dir: String,
    admin: bool,
    launch_after: bool,
    log: String,
    error: String,
    auto_launched: bool,
    rx: Option<Receiver<Result<String, String>>>,
    started_at: f64,
}

impl SetupApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
        let source_dir = find_source_dir(&exe);
        Self {
            step: Step::Welcome,
            source_dir,
            install_dir: default_install_dir(),
            admin: is_admin(),
            launch_after: true,
            log: String::new(),
            error: String::new(),
            auto_launched: false,
            rx: None,
            started_at: 0.0,
        }
    }

    fn start_install(&mut self, ctx: &egui::Context) {
        self.step = Step::Installing;
        self.log.clear();
        self.error.clear();
        self.started_at = ctx.input(|i| i.time);
        let (tx, rx) = mpsc::channel();
        let src = self.source_dir.clone();
        std::thread::spawn(move || {
            let res = if cfg!(target_os = "windows") {
                install_windows(&src)
            } else if cfg!(target_os = "macos") {
                install_macos(&src)
            } else {
                Err("当前平台不支持图形安装".into())
            };
            let _ = tx.send(res);
        });
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    fn poll_install(&mut self, ctx: &egui::Context) {
        if self.step != Step::Installing {
            return;
        }
        let result = match &self.rx {
            Some(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    None
                }
                Err(TryRecvError::Disconnected) => {
                    Some(Err("安装线程异常中断".into()))
                }
            },
            None => None,
        };
        if let Some(res) = result {
            self.rx = None;
            match res {
                Ok(log) => {
                    self.log = log;
                    self.step = Step::Done;
                    if self.launch_after && !self.auto_launched {
                        self.auto_launched = true;
                        launch_app();
                    }
                }
                Err(e) => {
                    self.error = e;
                    self.step = Step::Failed;
                }
            }
        }
    }
}

impl eframe::App for SetupApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let quit_shortcut = ctx.input(|i| {
            i.key_pressed(egui::Key::Q)
                && (i.modifiers.command || i.modifiers.mac_cmd || i.modifiers.ctrl)
        });
        if quit_shortcut {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.poll_install(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG))
            .show(ctx, |ui| {
                // 背景装饰光斑
                let full = ui.max_rect();
                let p = ui.painter();
                p.circle_filled(
                    egui::pos2(full.right() - 40.0, full.top() + 20.0),
                    220.0,
                    with_alpha(ACCENT, 12),
                );
                p.circle_filled(
                    egui::pos2(full.left() + 80.0, full.bottom() + 40.0),
                    240.0,
                    with_alpha(egui::Color32::from_rgb(129, 140, 248), 10),
                );

                let content_w = (full.width() - 96.0).clamp(660.0, 820.0);
                let side = ((full.width() - content_w) / 2.0).max(32.0);
                let content_h = full.height();

                ui.horizontal(|ui| {
                    ui.add_space(side);
                    ui.vertical(|ui| {
                        ui.set_width(content_w);
                        ui.set_min_height(content_h - 48.0);
                        ui.add_space(26.0);
                        self.draw_header(ui);
                        ui.add_space(16.0);
                        draw_step_bar(ui, self.step);
                        ui.add_space(16.0);

                        // 主内容卡片
                        egui::Frame::none()
                            .fill(CARD)
                            .rounding(egui::Rounding::same(18.0))
                            .stroke(egui::Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::same(26.0))
                            .show(ui, |ui| {
                                ui.set_width(content_w - 52.0);
                                ui.set_min_height(336.0);
                                match self.step {
                                    Step::Welcome => self.page_welcome(ui),
                                    Step::Options => self.page_options(ui),
                                    Step::Installing => self.page_installing(ui, ctx),
                                    Step::Done => self.page_done(ui),
                                    Step::Failed => self.page_failed(ui),
                                }
                            });

                        ui.add_space(16.0);
                        self.draw_footer(ui, ctx);
                        ui.add_space(18.0);
                    });
                });
            });
    }
}

impl SetupApp {
    fn draw_header(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            // 品牌图标
            let (r, _) = ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(r, egui::Rounding::same(12.0), ACCENT);
            p.text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                "RG",
                egui::FontId::proportional(16.0),
                ACCENT_DARK,
            );
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("RansomGuard")
                            .size(20.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.add_space(6.0);
                    let (pr, _) = ui.allocate_exact_size(
                        egui::vec2(52.0, 20.0),
                        egui::Sense::hover(),
                    );
                    let pp = ui.painter();
                    pp.rect_filled(pr, egui::Rounding::same(10.0), SURFACE_2);
                    pp.rect_stroke(
                        pr,
                        egui::Rounding::same(10.0),
                        egui::Stroke::new(1.0_f32, BORDER),
                    );
                    pp.text(
                        pr.center(),
                        egui::Align2::CENTER_CENTER,
                        "v0.2.0",
                        egui::FontId::proportional(10.5),
                        MUTED,
                    );
                });
                ui.label(
                    egui::RichText::new("勒索防护与应急响应终端 · 安装向导")
                        .size(11.5)
                        .color(MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new("开发者 kamalyes · mryu168@163.com")
                        .size(11.5)
                        .color(MUTED),
                );
            });
        });
    }

    fn draw_footer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            match self.step {
                Step::Welcome => {
                    ui.label(
                        egui::RichText::new("全程约需 1 分钟 · 不会卸载已有配置与取证数据")
                            .size(11.5)
                            .color(MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_button(ui, "下一步：安装选项 →", ACCENT) {
                            self.step = Step::Options;
                        }
                        if secondary_button(ui, "取消") {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                }
                Step::Options => {
                    if secondary_button(ui, "← 上一步") {
                        self.step = Step::Welcome;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_install = self.admin || !cfg!(windows);
                        if primary_button_enabled(ui, "开始安装", ACCENT, can_install) {
                            self.start_install(ctx);
                        }
                        if secondary_button(ui, "取消") {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                }
                Step::Installing => {
                    ui.label(
                        egui::RichText::new("正在写入文件并注册系统后台守护，请勿关闭窗口")
                            .size(11.5)
                            .color(MUTED),
                    );
                }
                Step::Done => {
                    if secondary_button(ui, "再次启动界面") {
                        launch_app();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_button(ui, "完成并关闭", GREEN) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                }
                Step::Failed => {
                    if secondary_button(ui, "关闭") {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_button(ui, "返回重试", ACCENT) {
                            self.step = Step::Options;
                        }
                    });
                }
            }
        });
    }

    fn page_welcome(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new("欢迎安装 RansomGuard")
                .size(24.0)
                .strong()
                .color(TEXT),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("轻量级 Windows / macOS 勒索防护终端，把预警、取证与应急响应装进一个向导")
                .size(12.5)
                .color(MUTED),
        );
        ui.add_space(16.0);

        let features = [
            ("勒索防护", "加密行为引擎 · 精确定位进程 · 自动冻结与回滚", ACCENT),
            ("病毒查杀", "快速 / 全盘扫描 · 文件落地实时查杀与隔离", GREEN),
            ("后台保活", "系统守护 + watchdog 异常退出自动拉起", AMBER),
            ("应急取证", "严重告警保存现场 · 钉钉 / 企业微信推送", RED),
        ];
        ui.columns(2, |cols| {
            for (i, (title, desc, col)) in features.iter().enumerate() {
                let col_ui = &mut cols[i % 2];
                if i >= 2 {
                    col_ui.add_space(8.0);
                }
                egui::Frame::none()
                    .fill(SURFACE)
                    .rounding(egui::Rounding::same(10.0))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER))
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                    .show(col_ui, |ui| {
                        ui.set_min_height(50.0);
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(
                                egui::vec2(6.0, 34.0),
                                egui::Sense::hover(),
                            );
                            ui.painter().rect_filled(
                                r,
                                egui::Rounding::same(3.0),
                                *col,
                            );
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new(*title)
                                        .size(13.0)
                                        .strong()
                                        .color(TEXT),
                                );
                                ui.label(
                                    egui::RichText::new(*desc)
                                        .size(11.0)
                                        .color(MUTED),
                                );
                            });
                        });
                    });
            }
        });

        ui.add_space(16.0);
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("安装源")
                            .size(11.0)
                            .color(MUTED),
                    );
                    ui.label(
                        egui::RichText::new(self.source_dir.display().to_string())
                            .monospace()
                            .size(11.0)
                            .color(TEXT),
                    );
                });
            });
        ui.add_space(12.0);
        egui::Frame::none()
            .fill(with_alpha(ACCENT, 14))
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, with_alpha(ACCENT, 90)))
            .inner_margin(egui::Margin::symmetric(14.0, 9.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "向导将复制程序文件并注册系统级后台守护，需要管理员权限；不会删除已有配置与取证数据",
                    )
                    .size(11.5)
                    .color(TEXT),
                );
            });
    }

    fn page_options(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new("确认安装选项")
                .size(22.0)
                .strong()
                .color(TEXT),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("以下内容将由安装向导自动完成，确认后点击右下角「开始安装」")
                .size(12.0)
                .color(MUTED),
        );
        ui.add_space(14.0);

        section_label(ui, "安装位置");
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(&self.install_dir)
                        .monospace()
                        .size(12.5)
                        .color(TEXT),
                );
            });
        ui.add_space(14.0);

        section_label(ui, "后台守护与启动");
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::symmetric(14.0, 8.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.launch_after, "");
                    ui.label(
                        egui::RichText::new("安装完成后自动启动 RansomGuard 界面")
                            .size(12.5)
                            .color(TEXT),
                    );
                });
            });
        ui.add_space(6.0);
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                let (title, desc) = if cfg!(windows) {
                    (
                        "开机自启后台守护（已启用）",
                        "计划任务 RansomGuard · SYSTEM 账户 · watchdog 保活 · 失败自动重启",
                    )
                } else {
                    (
                        "开机自启后台守护（已启用）",
                        "LaunchDaemon com.kamalyes.ransom-guard · KeepAlive · watchdog 保活",
                    )
                };
                ui.label(egui::RichText::new(title).size(12.5).strong().color(TEXT));
                ui.label(egui::RichText::new(desc).size(11.0).color(MUTED));
            });
        ui.add_space(12.0);

        if !self.admin && cfg!(windows) {
            egui::Frame::none()
                .fill(with_alpha(AMBER, 18))
                .rounding(egui::Rounding::same(10.0))
                .stroke(egui::Stroke::new(1.0_f32, with_alpha(AMBER, 120)))
                .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("当前不是管理员权限，安装前需要提权重启向导")
                                .size(12.0)
                                .color(AMBER),
                        );
                        if secondary_button(ui, "以管理员身份重启") {
                            relaunch_elevated(ui.ctx());
                        }
                    });
                });
            ui.add_space(10.0);
        }

        section_label(ui, "将执行的操作");
        for line in [
            "复制 RansomGuard 程序、规则库、依赖库与脚本到安装目录",
            if cfg!(windows) {
                "注册开机自启计划任务并立即启动后台守护，创建开始菜单快捷方式"
            } else {
                "复制 App 到 /Applications，写入 LaunchDaemon 并立即启动后台守护"
            },
            "保留已有配置、审计日志与 forensics 取证文件，不覆盖用户数据",
        ] {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(5.0, 5.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 2.5, ACCENT);
                ui.add_space(4.0);
                ui.label(egui::RichText::new(line).size(11.5).color(MUTED));
            });
        }
    }

    fn page_installing(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            ui.add(egui::Spinner::new().size(42.0).color(ACCENT));
            ui.add_space(16.0);
            ui.label(
                egui::RichText::new("正在安装 RansomGuard")
                    .size(20.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("正在复制程序文件并注册后台守护，请稍候…")
                    .size(12.5)
                    .color(MUTED),
            );
            ui.add_space(24.0);
            let elapsed = (ctx.input(|i| i.time) - self.started_at).max(0.0) as f32;
            let w = 360.0_f32;
            let (r, _) = ui.allocate_exact_size(egui::vec2(w, 8.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(r, egui::Rounding::same(4.0), SURFACE_2);
            let frac = (elapsed / 6.0).min(0.92);
            let fill = egui::Rect::from_min_size(
                r.min,
                egui::vec2((r.width() * frac).max(12.0), r.height()),
            );
            p.rect_filled(fill, egui::Rounding::same(4.0), ACCENT);
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(if cfg!(windows) {
                    "install-windows.ps1 · 复制文件 → 注册计划任务 → 创建快捷方式 → 启用自我防护"
                } else {
                    "install-macos.sh · 复制 App → 写入 LaunchDaemon → 启用自我防护 → 启动守护"
                })
                .size(11.0)
                .color(MUTED),
            );
        });
    }

    fn page_done(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
            let p = ui.painter();
            p.circle_filled(r.center(), 22.0, with_alpha(GREEN, 40));
            p.circle_stroke(r.center(), 22.0, egui::Stroke::new(1.5_f32, GREEN));
            p.text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                "OK",
                egui::FontId::proportional(13.0),
                GREEN,
            );
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("安装完成")
                        .size(22.0)
                        .strong()
                        .color(TEXT),
                );
                ui.label(
                    egui::RichText::new("文件、快捷方式与后台守护均已就绪")
                        .size(12.0)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(14.0);

        ui.horizontal(|ui| {
            status_chip(ui, "文件已安装", GREEN);
            ui.add_space(8.0);
            status_chip(ui, "后台守护已启动", GREEN);
            ui.add_space(8.0);
            status_chip(ui, "watchdog 保活", ACCENT);
        });
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new("说明：本机管理员仍可通过系统计划任务 / launchd 停止守护；真正的不可终止需要签名内核驱动，本项目不提供")
                .size(11.0)
                .color(MUTED),
        );
        ui.add_space(12.0);
        section_label(ui, "安装日志");
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(150.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(if self.log.trim().is_empty() {
                                "（无额外输出）"
                            } else {
                                self.log.trim()
                            })
                            .monospace()
                            .size(11.0)
                            .color(TEXT),
                        );
                    });
            });
    }

    fn page_failed(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
            let p = ui.painter();
            p.circle_filled(r.center(), 22.0, with_alpha(RED, 40));
            p.circle_stroke(r.center(), 22.0, egui::Stroke::new(1.5_f32, RED));
            p.text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                "!",
                egui::FontId::proportional(20.0),
                RED,
            );
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("安装失败")
                        .size(22.0)
                        .strong()
                        .color(TEXT),
                );
                ui.label(
                    egui::RichText::new("请查看下方日志，修正后点击右下角「返回重试」")
                        .size(12.0)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(14.0);
        egui::Frame::none()
            .fill(with_alpha(RED, 16))
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, with_alpha(RED, 110)))
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(&self.error)
                        .size(12.0)
                        .color(RED),
                );
            });
        ui.add_space(12.0);
        section_label(ui, "安装日志");
        egui::Frame::none()
            .fill(SURFACE)
            .rounding(egui::Rounding::same(10.0))
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(150.0)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(if self.log.trim().is_empty() {
                                "（无输出）"
                            } else {
                                self.log.trim()
                            })
                            .monospace()
                            .size(11.0)
                            .color(TEXT),
                        );
                    });
            });
    }
}

fn section_label(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(11.5)
            .strong()
            .color(MUTED),
    );
    ui.add_space(5.0);
}

fn status_chip(ui: &mut egui::Ui, text: &str, col: egui::Color32) {
    egui::Frame::none()
        .fill(with_alpha(col, 26))
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, with_alpha(col, 140)))
        .inner_margin(egui::Margin::symmetric(10.0, 5.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.0).color(col));
        });
}

fn primary_button(ui: &mut egui::Ui, text: &str, col: egui::Color32) -> bool {
    primary_button_enabled(ui, text, col, true)
}

fn primary_button_enabled(ui: &mut egui::Ui, text: &str, col: egui::Color32, enabled: bool) -> bool {
    let btn = egui::Button::new(
        egui::RichText::new(text)
            .size(13.5)
            .strong()
            .color(if enabled { ACCENT_DARK } else { MUTED }),
    )
    .fill(if enabled { col } else { SURFACE_2 })
    .stroke(egui::Stroke::NONE)
    .rounding(egui::Rounding::same(9.0))
    .min_size(egui::vec2(142.0, 38.0));
    ui.add_enabled(enabled, btn).clicked()
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> bool {
    let btn = egui::Button::new(
        egui::RichText::new(text).size(12.5).color(TEXT),
    )
    .fill(SURFACE)
    .stroke(egui::Stroke::new(1.0_f32, BORDER))
    .rounding(egui::Rounding::same(9.0))
    .min_size(egui::vec2(96.0, 38.0));
    ui.add(btn).clicked()
}

fn draw_step_bar(ui: &mut egui::Ui, current: Step) {
    let items = [
        (Step::Welcome, "1", "欢迎"),
        (Step::Options, "2", "安装选项"),
        (Step::Installing, "3", "正在安装"),
        (Step::Done, "4", "完成"),
    ];
    let active_idx = match current {
        Step::Welcome => 0,
        Step::Options => 1,
        Step::Installing | Step::Failed => 2,
        Step::Done => 3,
    };
    egui::Frame::none()
        .fill(SURFACE)
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::symmetric(16.0, 10.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for (idx, (_, num, label)) in items.iter().enumerate() {
                    let is_done = idx < active_idx || current == Step::Done;
                    let is_active = idx == active_idx;
                    let (fill, fg, txt_col) = if is_done {
                        (with_alpha(GREEN, 30), GREEN, GREEN)
                    } else if is_active {
                        (ACCENT, ACCENT_DARK, TEXT)
                    } else {
                        (SURFACE_2, MUTED, MUTED)
                    };
                    let (r, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                    let p = ui.painter();
                    p.circle_filled(r.center(), 12.0, fill);
                    p.text(
                        r.center(),
                        egui::Align2::CENTER_CENTER,
                        if is_done && idx != active_idx { "✓" } else { *num },
                        egui::FontId::proportional(11.0),
                        fg,
                    );
                    ui.add_space(7.0);
                    ui.label(
                        egui::RichText::new(*label)
                            .size(12.0)
                            .strong()
                            .color(txt_col),
                    );
                    if idx + 1 < items.len() {
                        ui.add_space(12.0);
                        let (lr, _) = ui.allocate_exact_size(
                            egui::vec2(36.0, 2.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            lr,
                            egui::Rounding::same(1.0),
                            if idx < active_idx { with_alpha(GREEN, 120) } else { BORDER },
                        );
                        ui.add_space(12.0);
                    }
                }
            });
        });
}

fn find_source_dir(exe: &Path) -> PathBuf {
    let parent = exe.parent().unwrap_or(Path::new(".")).to_path_buf();
    for anc in exe.ancestors() {
        if anc.extension().and_then(|e| e.to_str()) == Some("app") {
            if let Some(dir) = anc.parent() {
                if dir.join("Ransom Guard.app").exists() || dir.join("install-macos.sh").exists() {
                    return dir.to_path_buf();
                }
            }
        }
    }
    parent
}

fn default_install_dir() -> String {
    if cfg!(target_os = "windows") {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        format!(r"{pf}\RansomGuard")
    } else {
        "/Applications/Ransom Guard.app".into()
    }
}

#[cfg(windows)]
fn is_admin() -> bool {
    use std::os::windows::process::CommandExt;
    Command::new("net")
        .arg("session")
        .creation_flags(0x0800_0000)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_admin() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn relaunch_elevated(ctx: &egui::Context) {
    if cfg!(windows) {
        if let Ok(exe) = std::env::current_exe() {
            let ps = format!(
                "Start-Process -FilePath '{}' -Verb RunAs",
                exe.display().to_string().replace('\'', "''")
            );
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps])
                .spawn();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    } else {
        let _ = ctx;
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn install_windows(src: &Path) -> Result<String, String> {
    let script = src.join("install-windows.ps1");
    if !script.exists() {
        return Err(format!("未找到安装脚本：{}", script.display()));
    }
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
    let mut log = String::new();
    log.push_str(&String::from_utf8_lossy(&out.stdout));
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(log)
    } else {
        Err(format!(
            "安装脚本退出码 {:?}：{}",
            out.status.code(),
            log.trim()
        ))
    }
}

fn install_macos(src: &Path) -> Result<String, String> {
    let script = src.join("install-macos.sh");
    if !script.exists() {
        return Err(format!("未找到安装脚本：{}", script.display()));
    }
    let out = if is_admin() {
        Command::new("bash").arg(&script).current_dir(src).output()
    } else {
        let cmd = format!(
            "cd {} && bash {}",
            shell_single_quote(&src.display().to_string()),
            shell_single_quote(&script.display().to_string())
        );
        let osa = format!(
            "do shell script {} with administrator privileges",
            applescript_quote(&cmd)
        );
        Command::new("/usr/bin/osascript").args(["-e", &osa]).output()
    }
    .map_err(|e| format!("启动安装命令失败: {e}"))?;
    let mut log = String::new();
    log.push_str(&String::from_utf8_lossy(&out.stdout));
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(log)
    } else {
        Err(format!(
            "安装脚本退出码 {:?}：{}",
            out.status.code(),
            log.trim()
        ))
    }
}

fn launch_app() {
    if cfg!(target_os = "macos") {
        // 通过 LaunchServices 打开应用包，复用 Dock 图标并避免额外进程图标
        let _ = Command::new("/usr/bin/open")
            .args(["-a", "/Applications/Ransom Guard.app"])
            .spawn();
        return;
    }
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let candidate = PathBuf::from(pf).join("RansomGuard").join("ransom-guard.exe");
    if candidate.exists() {
        let _ = Command::new(candidate).spawn();
    }
}

fn setup_style(ctx: &egui::Context) {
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
                fonts
                    .families
                    .entry(fam)
                    .or_default()
                    .insert(0, "cjk".into());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = BG;
    visuals.extreme_bg_color = SURFACE;
    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.hovered.bg_fill = SURFACE_2;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_2;
    visuals.widgets.active.bg_fill = SURFACE_2;
    visuals.widgets.active.weak_bg_fill = SURFACE_2;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    ctx.set_visuals(visuals);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(14.0, 8.0);
    });
}

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    if std::env::var_os("GALLIUM_DRIVER").is_none() {
        std::env::set_var("GALLIUM_DRIVER", "llvmpipe");
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 680.0])
            .with_min_inner_size([820.0, 620.0])
            .with_resizable(true)
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../assets/macos/icon.png"
                ))
                .unwrap_or_default(),
            )
            .with_title("RansomGuard 安装向导"),
        ..Default::default()
    };
    eframe::run_native(
        "RansomGuard Setup",
        options,
        Box::new(|cc| Box::new(SetupApp::new(cc))),
    )
}

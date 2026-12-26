//! 安全工具 · 隐私权限（对标 CleanMyMac「应用权限」、Objective-See 的 TCC 授权审计）/ Privacy permissions

#[allow(unused_imports)]
use crate::ui::*;

use crate::engine::detect::tcc::Grant;
use crate::platform::tcc::{self, Report};

/// 演示模式的样例数据（截图不暴露本机真实授权）
fn demo_report() -> Report {
    let g = |service: &str, client: &str, scope: &str, name: &str| Grant {
        service: service.into(),
        client: client.into(),
        is_path: client.starts_with('/'),
        scope: scope.into(),
        allowed: true,
        name: name.into(),
    };
    Report {
        grants: vec![
            g("kTCCServiceScreenCapture", "/private/tmp/.cache/updater", "所有用户", ""),
            g("kTCCServiceAccessibility", "/usr/bin/osascript", "所有用户", ""),
            g("kTCCServiceSystemPolicyAllFiles", "com.apple.Terminal", "所有用户", "Terminal"),
            g("kTCCServiceScreenCapture", "com.tencent.meeting", "所有用户", "腾讯会议"),
            g("kTCCServiceAccessibility", "com.raycast.macos", "所有用户", "Raycast"),
            g("kTCCServiceCamera", "us.zoom.xos", "当前用户", "zoom.us"),
            g("kTCCServiceMicrophone", "com.tencent.xinWeChat", "当前用户", "WeChat"),
            g("kTCCServiceSystemPolicyDocumentsFolder", "com.microsoft.Word", "当前用户", "Microsoft Word"),
            g("kTCCServiceSystemPolicyAllFiles", "com.kamalyes.ransom-guard", "所有用户", "Ransom Guard"),
        ],
        scopes: vec!["当前用户".into(), "所有用户".into()],
        unreadable: Vec::new(),
    }
}

/// 列表排序：可疑在前，其次高危权限，再按权限、程序名
fn rank(g: &Grant) -> (u8, u8, &'static str, String) {
    let risk = match g.risk().map(|r| r.0) {
        Some(Severity::Critical | Severity::High) => 0,
        Some(Severity::Medium) => 1,
        Some(Severity::Info) => 2,
        None => 3,
    };
    (risk, if g.high_power() { 0 } else { 1 }, g.label(), g.display_name().to_lowercase())
}

impl RansomGuardApp {
    /// 后台读取隐私授权（要复制并打开 TCC.db，不阻塞界面）
    pub(in crate::ui) fn privacy_reload(&mut self) {
        {
            let mut t = self.tasks.lock().unwrap();
            if t.privacy_loading {
                return;
            }
            t.privacy_loading = true;
        }
        let tasks = self.tasks.clone();
        std::thread::spawn(move || {
            let report = tcc::read();
            let mut t = tasks.lock().unwrap();
            t.privacy_report = Some(report);
            t.privacy_loading = false;
        });
    }

    pub(in crate::ui) fn tab_privacy(&mut self, ui: &mut egui::Ui, d: &Data) {
        let (loading, report) = if d.demo {
            (false, Some(demo_report()))
        } else {
            let t = self.tasks.lock().unwrap();
            (t.privacy_loading, t.privacy_report.clone())
        };
        if report.is_none() && !loading && !d.demo {
            self.privacy_reload();
        }
        let report = report.unwrap_or_default();
        let mut allowed: Vec<&Grant> = report.grants.iter().filter(|g| g.allowed).collect();
        allowed.sort_by_key(|g| rank(g));
        let denied = report.grants.len() - allowed.len();
        let risky = allowed.iter().filter(|g| matches!(g.risk(), Some((Severity::Critical | Severity::High | Severity::Medium, _)))).count();

        let mut refresh = false;
        page_header(ui, "隐私权限", |ui| {
            ui.add_space(8.0);
            ui.label(RichText::new("哪些程序能读全部文件、看屏幕、控制键鼠、用摄像头和麦克风").size(11.5).color(c_muted()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = if loading { "读取中…" } else { "刷新" };
                ui.add_enabled_ui(!loading && !d.demo, |ui| {
                    if button(ui, label, Btn::Ghost, egui::vec2(84.0, 32.0), 13.0).clicked() {
                        refresh = true;
                    }
                });
            });
        });
        if refresh {
            self.privacy_reload();
        }
        ui.add_space(8.0);

        if !report.unreadable.is_empty() {
            result_panel(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("有部分授权记录读不到").size(13.0).strong().color(c_yellow()));
                        for line in &report.unreadable {
                            ui.label(RichText::new(line).size(11.5).color(c_muted()));
                        }
                    });
                    if cfg!(target_os = "macos") {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if button(ui, "去开启", Btn::Solid(c_accent()), egui::vec2(96.0, 32.0), 13.0).clicked() {
                                tcc::open_settings("kTCCServiceSystemPolicyAllFiles");
                            }
                        });
                    }
                });
            });
            ui.add_space(12.0);
        }

        let title = if risky > 0 { format!("已授权 · {} 项，{} 项可疑", allowed.len(), risky) } else { format!("已授权 · {} 项", allowed.len()) };
        let mut revoke: Option<Grant> = None;
        let mut settings: Option<String> = None;
        card(ui, &title, |ui| {
            if allowed.is_empty() {
                if loading {
                    hint(ui, "正在读取授权记录…");
                } else if report.scopes.is_empty() {
                    hint(ui, "开启「完全磁盘访问」后才能列出 macOS 的隐私授权");
                } else {
                    empty_rich(ui, Icon::Check, "没有程序拿到隐私权限", "摄像头、麦克风、屏幕录制等都还没授权给任何程序");
                }
                return;
            }
            for g in &allowed {
                list_row(ui, 46.0, |ui| {
                    const PERM_W: f32 = 112.0;
                    const SCOPE_W: f32 = 72.0;
                    const TAG_W: f32 = 72.0;
                    const ACT_W: f32 = 64.0;
                    let w = ui.available_width();
                    let name_w = (w * 0.22).max(130.0);
                    let client_w = (w - name_w - PERM_W - SCOPE_W - TAG_W - ACT_W - 40.0).max(80.0);
                    cell(ui, name_w, &g.display_name(), bold(13.0), c_text());
                    cell(ui, PERM_W, g.label(), FontId::proportional(12.5), if g.high_power() { c_text() } else { c_muted() });
                    cell(ui, SCOPE_W, &g.scope, FontId::proportional(12.0), c_muted());
                    cell(ui, client_w, &g.client, FontId::proportional(12.0), c_muted()).on_hover_text(&g.client);
                    ui.allocate_ui_with_layout(egui::vec2(TAG_W, 28.0), Layout::left_to_right(Align::Center), |ui| {
                        // 没有标签时也占满列宽，保证操作列对齐
                        ui.set_min_size(egui::vec2(TAG_W, 28.0));
                        match g.risk() {
                            Some((sev, why)) => {
                                let label = match sev {
                                    Severity::Critical | Severity::High => "可疑",
                                    Severity::Medium => "留意",
                                    Severity::Info => "残留",
                                };
                                ui.scope(|ui| tag(ui, label, severity_color(sev))).response.on_hover_text(why);
                            }
                            None if g.is_self() => tag(ui, "本软件", c_green()),
                            None => {}
                        }
                    });
                    if g.is_self() {
                        return;
                    }
                    // macOS 命令行程序的授权 tccutil 撤不掉，直接带去系统设置对应页面
                    if cfg!(target_os = "macos") && g.is_path {
                        if button(ui, "去设置", Btn::Text, egui::vec2(ACT_W, 28.0), 12.5).clicked() {
                            settings = Some(g.service.clone());
                        }
                    } else if button(ui, "撤销", Btn::Text, egui::vec2(ACT_W, 28.0), 12.5).clicked() {
                        revoke = Some((*g).clone());
                    }
                });
            }
        });
        if let Some(service) = settings {
            if d.demo {
                self.show_toast("演示模式不会打开系统设置", false);
            } else {
                tcc::open_settings(&service);
            }
        }
        if let Some(grant) = revoke {
            self.confirm = Some(ConfirmAction::RevokePrivacy { grant });
        }
        ui.add_space(12.0);
        let mut tip = String::from("「可疑」是放在临时 / 下载 / 隐藏目录里的程序，「留意」是脚本解释器拿到了高危权限，「残留」是程序已删除但授权还在；新授予的可疑权限会实时告警。");
        if denied > 0 {
            tip.push_str(&format!("另有 {denied} 项已被拒绝，未列出。"));
        }
        hint(ui, &tip);
    }

    /// 确认后撤销授权
    pub(in crate::ui) fn privacy_revoke(&mut self, grant: Grant) {
        if self.shared.lock().unwrap().settings.demo {
            self.show_toast("演示模式不会修改隐私授权", false);
            return;
        }
        match tcc::revoke(&grant) {
            Ok(()) => {
                self.shared.lock().unwrap().log(format!("隐私权限: 已撤销 {} 的「{}」权限", grant.client, grant.label()));
                self.show_toast(format!("已撤销：{} · {}", truncate(&grant.display_name(), 24), grant.label()), false);
            }
            Err(e) => {
                self.show_toast(format!("撤销失败：{e}，已打开系统设置"), true);
                tcc::open_settings(&grant.service);
            }
        }
        self.privacy_reload();
    }
}

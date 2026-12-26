//! 首页（含查杀）/ Home & scan
//!
//! 面向普通用户：首页只回答「现在安不安全」并给出一个主操作；查杀在页面内原地进行
//! （进度环 → 结果）；防护中心用「标题 + 一句说明 + 开关」的行，一眼看懂每项防护做什么。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui::{self, Align2, Color32, FontId, Rect, RichText, Rounding, Sense, Stroke};

#[allow(unused_imports)]
use crate::ui::*;
use crate::config::save_settings;
use crate::engine::respond::remediate;
use crate::engine::scan::{self, Detection, Progress, Report, ScanMode};
use crate::domain::{Settings, Severity};

/// 首页 / 查杀页状态
#[derive(Default)]
pub struct HomeState {
    running: Option<Running>,
    /// 最近一次扫描结果
    last: Option<Finished>,
    /// 结果页已被用户关闭（回到选择扫描方式）
    result_closed: bool,
    /// 检出文件的处置结果：路径 → 说明
    handled: HashMap<PathBuf, String>,
    /// 最近一次手动查杀在查杀记录中的时间戳（处理威胁后同步「已处理」数）
    history_at: Option<String>,
    /// 结果列表中取消勾选的文件
    unselected: HashSet<PathBuf>,
    custom_path: String,
    /// 首页「自定义」位置输入是否展开
    custom_open: bool,
    /// 隔离区列表上次刷新时间（实时查杀会在后台新增条目）
    quarantine_at: Option<Instant>,
    /// 各扫描方式上次遍历的文件数（估算进度百分比）
    estimates: Option<HashMap<String, u64>>,
}

struct Running {
    mode: ScanMode,
    progress: Arc<Progress>,
    result: Arc<Mutex<Option<Report>>>,
    started: Instant,
    /// 预计文件总数（上次同类扫描的遍历数）；未知时显示不定进度
    estimate: Option<u64>,
}

struct Finished {
    mode: ScanMode,
    report: Report,
    at: String,
}

/// 整体安全状态
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum Status {
    Safe,
    Risk,
    Attack,
}

fn mode_key(m: &ScanMode) -> &'static str {
    match m {
        ScanMode::Quick => "quick",
        ScanMode::Full => "full",
        ScanMode::Custom(_) => "custom",
    }
}

fn estimates_path() -> PathBuf {
    crate::config::config_dir().join("scan_stats.json")
}

fn fmt_count(n: u64) -> String {
    if n >= 10_000 {
        format!("{:.1} 万", n as f64 / 10_000.0)
    } else {
        n.to_string()
    }
}

fn fmt_secs(s: u64) -> String {
    format!("{}:{:02}", s / 60, s % 60)
}

impl RansomGuardApp {
    // ------------------------------------------------------------ 扫描控制

    /// 首页 / 查杀页显示时定期刷新隔离区列表
    pub(in crate::ui) fn refresh_quarantine(&mut self) {
        if self.home.quarantine_at.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(5)) {
            self.quarantine_items = remediate::list_quarantine();
            self.home.quarantine_at = Some(Instant::now());
        }
    }

    pub(in crate::ui) fn home_scan_running(&self) -> bool {
        self.home.running.is_some()
    }

    fn estimates(&mut self) -> &mut HashMap<String, u64> {
        self.home.estimates.get_or_insert_with(|| {
            std::fs::read_to_string(estimates_path())
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default()
        })
    }

    pub(in crate::ui) fn start_scan(&mut self, mode: ScanMode) {
        if self.home.running.is_some() {
            return;
        }
        let db = self.shared.lock().unwrap().virus.clone();
        let progress = Progress::new();
        let result = Arc::new(Mutex::new(None));
        {
            let (mode, progress, result) = (mode.clone(), progress.clone(), result.clone());
            std::thread::Builder::new()
                .name("rg-scan".into())
                .spawn(move || {
                    let trusted = scan::load_trusted();
                    let report = scan::scan_cached(&mode, &db, &trusted, &progress);
                    *result.lock().unwrap() = Some(report);
                })
                .ok();
        }
        // 快速 / 全盘查杀同时检查正在运行的进程（病毒库哈希与规则），命中高危会直接产生告警；
        // 进程扫描只在这里发起，病毒库页不再单独提供入口
        if !matches!(mode, ScanMode::Custom(_)) {
            let shared = self.shared.clone();
            std::thread::Builder::new()
                .name("rg-proc-scan".into())
                .spawn(move || {
                    let _ = crate::engine::scan::virusdb::scan(&shared);
                })
                .ok();
        }
        let estimate = if matches!(mode, ScanMode::Custom(_)) { None } else { self.estimates().get(mode_key(&mode)).copied() };
        self.home.handled.clear();
        self.home.unselected.clear();
        self.home.result_closed = false;
        self.home.running = Some(Running { mode, progress, result, started: Instant::now(), estimate });
        self.home.custom_open = false;
        self.tab = Tab::Home;
    }

    /// 文档截图用：扫描临时目录中的无害样本（EICAR + 投放脚本特征 + 勒索信文本），展示检出列表后删除样本
    pub(in crate::ui) fn doc_shot_scan_demo(&mut self) {
        let dir = std::env::temp_dir().join(format!("rg-doc-scan-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("eicar.com"), scan::eicar());
        let _ = std::fs::write(dir.join("update.cmd"), "vssadmin delete shadows /all /quiet\r\nbcdedit /set {default} recoveryenabled No\r\n");
        let _ = std::fs::write(dir.join("_readme.txt"), scan::sample_ransom_note());
        let progress = Progress::new();
        let mut report = scan::scan(&ScanMode::Custom(vec![dir.clone()]), &Default::default(), &Default::default(), &progress);
        let _ = std::fs::remove_dir_all(&dir);
        // 截图里显示通用的下载目录，不暴露本机临时目录
        for d in &mut report.detections {
            if let Some(name) = d.path.file_name() {
                d.path = PathBuf::from("/Users/demo/Downloads").join(name);
            }
        }
        self.home.handled.clear();
        self.home.unselected.clear();
        self.home.result_closed = false;
        self.home.last = Some(Finished { mode: ScanMode::Custom(vec![PathBuf::from("/Users/demo/Downloads")]), report, at: chrono::Local::now().format("%m-%d %H:%M").to_string() });
    }

    pub(in crate::ui) fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(r) = &self.home.running else { return };
        if !r.progress.done.load(Ordering::Relaxed) {
            ctx.request_repaint_after(std::time::Duration::from_millis(60));
            return;
        }
        let Some(report) = r.result.lock().unwrap().take() else {
            ctx.request_repaint_after(std::time::Duration::from_millis(30));
            return;
        };
        let mode = r.mode.clone();
        self.home.running = None;
        if !report.cancelled && !matches!(mode, ScanMode::Custom(_)) {
            let scanned = report.scanned;
            self.estimates().insert(mode_key(&mode).to_string(), scanned);
            if let Ok(t) = serde_json::to_string(self.estimates()) {
                let _ = std::fs::write(estimates_path(), t);
            }
        }
        let entry = scan::history::Entry::new(mode.label(), "手动", &report);
        self.home.history_at = Some(entry.at.clone());
        scan::history::record(entry);
        let found = report.detections.len();
        let msg = if report.cancelled {
            format!("{}已停止：发现 {found} 个威胁", mode.label())
        } else if found == 0 {
            format!("{}完成，未发现威胁", mode.label())
        } else {
            format!("{}完成：发现 {found} 个威胁，请处理", mode.label())
        };
        self.shared.lock().unwrap().log(format!(
            "{msg}（遍历 {} 个文件，深度检查 {} 个，其中 {} 个未改动免读，用时 {}）",
            report.scanned,
            report.checked,
            report.cached,
            crate::util::text::fmt_elapsed(report.elapsed.as_millis() as u64)
        ));
        if self.tab != Tab::Home {
            self.show_toast(msg, found > 0);
        }
        self.home.last = Some(Finished { mode, report, at: chrono::Local::now().format("%m-%d %H:%M").to_string() });
    }

    pub(in crate::ui) fn pending(&self) -> Vec<Detection> {
        self.home
            .last
            .as_ref()
            .map(|f| f.report.detections.iter().filter(|d| !self.home.handled.contains_key(&d.path)).cloned().collect())
            .unwrap_or_default()
    }

    /// 隔离一批威胁并汇总提示；失败的留在待处理里并说明原因（例如系统保护文件只能信任）
    fn quarantine_detections(&mut self, dets: &[Detection]) {
        let (mut ok, mut fail) = (0usize, None::<String>);
        for d in dets {
            match scan::quarantine(d) {
                Ok(msg) => {
                    self.shared.lock().unwrap().log(format!("手动隔离 {} {}：{msg}", d.name, d.path.display()));
                    self.home.handled.insert(d.path.clone(), msg);
                    ok += 1;
                }
                Err(e) => {
                    self.shared.lock().unwrap().log(format!("手动隔离 {} {} 失败：{e}", d.name, d.path.display()));
                    fail.get_or_insert(e);
                }
            }
        }
        self.quarantine_items = remediate::list_quarantine();
        self.sync_history_handled();
        match fail {
            None => self.show_toast(format!("已隔离 {ok} 个威胁，可在安全日志 → 隔离区恢复"), false),
            Some(e) => {
                let failed = dets.len() - ok;
                self.show_toast(format!("已隔离 {ok} 个，{failed} 个未能隔离：{e}"), true)
            }
        }
    }

    /// 查杀记录里同步本次手动查杀已处理（隔离或信任）的威胁数
    fn sync_history_handled(&self) {
        if let Some(at) = &self.home.history_at {
            let n = self.home.handled.values().filter(|m| m.starts_with("已隔离") || m.starts_with("已信任") || m.starts_with("已注释")).count();
            scan::history::set_handled(at, n);
        }
    }

    fn trust_detection(&mut self, d: &Detection) {
        let msg = match scan::trust::trust_file(&d.sha256, &format!("{} · {}", d.name, d.path.display())) {
            Ok(()) => "已信任，今后不再报告".to_string(),
            Err(e) => e,
        };
        self.home.handled.insert(d.path.clone(), msg);
        self.sync_history_handled();
    }

    /// 开关即时生效并写入配置（同步到设置页草稿，不覆盖草稿里其它未保存的修改）
    pub(in crate::ui) fn apply_quick(&mut self, f: impl Fn(&mut Settings) + 'static) {
        self.guard(move |app| app.apply_quick_now(f));
    }

    /// 不经安全密码直接写入（仅用于设置密码本身等已验证过的场景）
    pub(in crate::ui) fn apply_quick_now(&mut self, f: impl Fn(&mut Settings)) {
        let mut saved = self.shared.lock().unwrap().settings.clone();
        f(&mut saved);
        f(&mut self.settings_draft);
        match save_settings(&saved) {
            Ok(()) => {
                self.shared.lock().unwrap().settings = saved;
            }
            Err(e) => self.show_toast(format!("保存设置失败: {e}"), true),
        }
    }

    // ------------------------------------------------------------ 首页

    pub(in crate::ui) fn status(&self, d: &Data) -> (Status, String, String) {
        let shield_on = self.shared.lock().unwrap().settings.shield_enabled;
        overall_status(&d.alerts, shield_on, self.pending().len(), self.doc_force_safe)
    }

    fn protected_days(&self) -> Option<i64> {
        let first = self.shared.lock().unwrap().settings.trial_first_run.clone();
        let date = chrono::NaiveDate::parse_from_str(first.get(..10)?, "%Y-%m-%d").ok()?;
        Some((chrono::Local::now().date_naive() - date).num_days().max(0) + 1)
    }

    pub(in crate::ui) fn tab_home(&mut self, ui: &mut egui::Ui, d: &Data) {
        self.refresh_quarantine();
        // 查杀只有首页一个入口：把文件夹 / 文件拖进窗口即自定义查杀；扫描中与结果都在首页展示
        let dropped: Vec<PathBuf> = ui.ctx().input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() && self.home.running.is_none() {
            self.start_scan(ScanMode::Custom(dropped));
        }
        if self.home.running.is_some() {
            self.scan_progress(ui);
            return;
        }
        if self.home.last.is_some() && !self.home.result_closed {
            self.scan_result(ui);
            return;
        }
        let (status, title, sub) = self.status(d);
        let color = status_color(status);
        let s = self.shared.lock().unwrap().settings.clone();
        let pending = self.pending();

        // ---- 状态主卡（宽屏右侧并排「防护状态」）
        let full_w = ui.available_width();
        let wide = full_w > 720.0;
        let side = full_w >= 1180.0;
        let gap = 16.0;
        let side_w = if side { (full_w * 0.28).clamp(340.0, 460.0) } else { 0.0 };
        let hero_h = if wide { 320.0 } else { 460.0 };
        let (row, _) = ui.allocate_exact_size(egui::vec2(full_w, hero_h), Sense::hover());
        let hero = if side { Rect::from_min_size(row.min, egui::vec2(full_w - side_w - gap, hero_h)) } else { row };
        if side {
            let rect = Rect::from_min_max(egui::pos2(row.right() - side_w, row.top()), row.max);
            if self.protect_panel(ui, rect, &s, d).clicked() {
                self.tab = Tab::Protect;
            }
        }
        let (g_from, g_to) = status_gradient(status);
        {
            // 状态主卡：整块状态色渐变（安全 暖橙 / 风险 深琥珀 / 攻击 红→玫红），一眼看出当前状态
            let p = ui.painter();
            // 彩色投影：同色系、多层外扩、逐层变淡，近似高斯模糊（单层会出现硬边色带）
            let glow = mix(g_to, Color32::BLACK, 0.15);
            let base = if is_light() { 9.0 } else { 16.0 };
            for k in 0..6 {
                let spread = 4.0 + k as f32 * 4.0;
                let a = (base * (1.0 - k as f32 / 6.0)) as u8;
                p.rect_filled(
                    hero.translate(egui::vec2(0.0, 10.0)).shrink2(egui::vec2(24.0 - spread, 6.0 - spread * 0.5)),
                    Rounding::same(RADIUS + 6.0 + spread),
                    with_alpha(glow, a),
                );
            }
            gradient_rect(p, hero, RADIUS + 6.0, g_from, g_to);
            // 右侧两道淡白色大圆弧做纵深，不抢文字
            // 雷达式细圆环：圆心与半径保证整圈落在卡片圆角之内
            let rc = egui::pos2(hero.right() - hero.height() * 0.46, hero.center().y);
            for (k, a) in [(0.14, 30u8), (0.26, 22), (0.38, 14)] {
                p.circle_stroke(rc, hero.height() * k, Stroke::new(1.5_f32, Color32::from_white_alpha(a)));
            }
        }
        let disc_c = if wide { egui::pos2(hero.left() + 170.0, hero.center().y) } else { egui::pos2(hero.center().x, hero.top() + 124.0) };
        let t = ui.ctx().input(|i| i.time) as f32;
        status_disc_on_color(ui.painter(), disc_c, 92.0, color, status, t);
        if status != Status::Safe {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
        }

        let text_rect = if wide {
            Rect::from_min_max(egui::pos2(hero.left() + 310.0, hero.top() + 58.0), egui::pos2(hero.right() - 36.0, hero.bottom() - 36.0))
        } else {
            Rect::from_min_max(egui::pos2(hero.left() + 24.0, hero.top() + 236.0), egui::pos2(hero.right() - 24.0, hero.bottom() - 20.0))
        };
        let align = if wide { egui::Align::Min } else { egui::Align::Center };
        // 子 Ui 不推进外层光标（allocate_ui_at_rect 会把光标移回文字区底部，导致下方卡片与主卡重叠）
        let mut text_ui = ui.child_ui(text_rect, egui::Layout::top_down(align));
        {
            let ui = &mut text_ui;
            {
                ui.label(RichText::new(&title).font(bold(30.0)).color(Color32::WHITE));
                ui.add_space(6.0);
                ui.label(RichText::new(&sub).size(14.0).color(Color32::from_white_alpha(225)));
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if let Some(days) = self.protected_days() {
                        tag_on_color(ui, &format!("已守护 {days} 天"));
                    }
                    let total = d.virus.hash_total() + d.virus.rules.len();
                    let db = if total == 0 {
                        "病毒库 · 内置特征".to_string()
                    } else {
                        format!("病毒库 · {}", d.virus.updated_at.get(..10).unwrap_or(&d.virus.updated_at))
                    };
                    tag_on_color(ui, &db);
                    let last = self.home.last.as_ref().map(|f| format!("上次查杀 · {}", f.at)).unwrap_or_else(|| "尚未查杀".into());
                    tag_on_color(ui, &last);
                });
                ui.add_space(22.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    if let Some(r) = &self.home.running {
                        let n = r.progress.scanned.load(Ordering::Relaxed);
                        let label = format!("{}中 · {}", r.mode.label(), fmt_count(n));
                        button(ui, &label, Btn::OnColor(g_to), egui::vec2(220.0, 48.0), 16.0);
                    } else if !s.shield_enabled {
                        if button(ui, "开启防护", Btn::OnColor(g_to), egui::vec2(180.0, 48.0), 16.0).clicked() {
                            self.apply_quick(|x| x.shield_enabled = true);
                            self.show_toast("实时防护已开启", false);
                        }
                    } else if !pending.is_empty() {
                        let label = format!("立即处理 {} 个威胁", pending.len());
                        if button(ui, &label, Btn::OnColor(g_to), egui::vec2(220.0, 48.0), 16.0)
                            .on_hover_text("全部移入隔离区，可随时恢复")
                            .clicked()
                        {
                            self.quarantine_detections(&pending);
                        }
                    } else if status != Status::Safe {
                        if button(ui, "查看详情", Btn::OnColor(g_to), egui::vec2(180.0, 48.0), 16.0).clicked() {
                            self.tab = Tab::Alerts;
                        }
                    } else if button(ui, "快速查杀", Btn::OnColor(g_to), egui::vec2(180.0, 48.0), 16.0)
                        .on_hover_text("检查下载、桌面、文档、临时目录与开机启动位置")
                        .clicked()
                    {
                        self.start_scan(ScanMode::Quick);
                    }
                    if self.home.running.is_none() {
                        if button(ui, "全盘查杀", Btn::GhostOnColor, egui::vec2(120.0, 48.0), 14.5).clicked() {
                            self.start_scan(ScanMode::Full);
                        }
                        if button(ui, "自定义", Btn::GhostOnColor, egui::vec2(96.0, 48.0), 14.5)
                            .on_hover_text("选择文件夹扫描，也可把文件夹拖进窗口")
                            .clicked()
                        {
                            self.home.custom_open = !self.home.custom_open;
                        }
                    }
                });
            }
        }

        ui.add_space(20.0);
        if self.home.custom_open {
            self.custom_scan_card(ui);
            ui.add_space(16.0);
        }
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let blocked_today = d.alerts.iter().filter(|a| a.time.starts_with(&today) && !a.auto_action.is_empty()).count();

        // ---- 最近动态（宽屏右侧并排「防护数据」）
        if side {
            let min_h = 292.0;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                // 两张卡等高：先画左侧，再按它的实际高度画右侧
                let left = ui
                    .allocate_ui_with_layout(egui::vec2(full_w - side_w - gap, min_h), egui::Layout::top_down(egui::Align::Min), |ui| {
                        self.home_recent(ui, d, min_h);
                    })
                    .response
                    .rect
                    .height();
                ui.allocate_ui_with_layout(egui::vec2(side_w, left), egui::Layout::top_down(egui::Align::Min), |ui| {
                    self.home_stats(ui, d, blocked_today, left);
                });
            });
        } else {
            self.home_recent(ui, d, 0.0);
        }
    }

    /// 首页右上：各防护层开关状态，整卡点击进入防护中心
    fn protect_panel(&mut self, ui: &mut egui::Ui, rect: Rect, s: &Settings, d: &Data) -> egui::Response {
        let resp = ui.interact(rect, ui.id().with("protect_panel"), Sense::click());
        let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
        let p = ui.painter();
        let rounding = Rounding::same(RADIUS + 2.0);
        if is_light() {
            p.rect_filled(rect.translate(egui::vec2(0.0, 3.0)), rounding, Color32::from_black_alpha(8));
        }
        p.rect(rect, rounding, c_card(), Stroke::new(1.0_f32, mix(c_border(), c_accent(), 0.4 * hover)));
        let on = s.shield_enabled;
        let layers: [(Icon, &str, bool, String); 5] = [
            (Icon::Bolt, "勒索行为拦截", s.auto_suspend || s.auto_kill, String::new()),
            (Icon::Search, "文件实时监控", s.realtime_scan, String::new()),
            (Icon::Bait, "诱饵文件", d.canary_count > 0, if d.canary_count > 0 { format!("{} 个布防", d.canary_count) } else { String::new() }),
            (Icon::Archive, "加密文件还原", s.auto_rollback, String::new()),
            (Icon::Globe, "恶意连接拦截", s.auto_block_ip, String::new()),
        ];
        let enabled = layers.iter().filter(|l| l.2).count();
        let x0 = rect.left() + 24.0;
        let x1 = rect.right() - 24.0;
        p.text(egui::pos2(x0, rect.top() + 30.0), Align2::LEFT_CENTER, "防护状态", bold(16.0), c_text());
        let (summary, scol) = if !on { ("已暂停".to_string(), c_yellow()) } else { (format!("{enabled} / {} 已开启", layers.len()), c_accent()) };
        p.text(egui::pos2(x1, rect.top() + 30.0), Align2::RIGHT_CENTER, summary, FontId::proportional(12.5), scol);
        let row_h = ((rect.height() - 60.0 - 44.0) / layers.len() as f32).max(30.0);
        for (i, (kind, name, active, extra)) in layers.iter().enumerate() {
            let y = rect.top() + 60.0 + row_h * (i as f32 + 0.5);
            let live = on && *active;
            let col = if live { c_accent() } else { c_muted() };
            p.circle_filled(egui::pos2(x0 + 15.0, y), 15.0, with_alpha(col, if live { 26 } else { 18 }));
            icon(p, *kind, egui::pos2(x0 + 15.0, y), 15.0, col);
            p.text(egui::pos2(x0 + 42.0, y), Align2::LEFT_CENTER, *name, FontId::proportional(13.5), c_text());
            let (label, lcol) = if !on {
                ("已暂停".to_string(), c_yellow())
            } else if *active {
                (if extra.is_empty() { "已开启".to_string() } else { extra.clone() }, c_accent())
            } else {
                ("未开启".to_string(), c_muted())
            };
            p.text(egui::pos2(x1, y), Align2::RIGHT_CENTER, label, FontId::proportional(12.5), lcol);
        }
        p.line_segment(
            [egui::pos2(x0, rect.bottom() - 44.0), egui::pos2(x1, rect.bottom() - 44.0)],
            Stroke::new(1.0_f32, c_border()),
        );
        p.text(
            egui::pos2(x0, rect.bottom() - 22.0),
            Align2::LEFT_CENTER,
            "管理防护项",
            FontId::proportional(13.0),
            mix(c_muted(), c_accent(), hover),
        );
        p.text(egui::pos2(x1, rect.bottom() - 22.0), Align2::RIGHT_CENTER, "›", FontId::proportional(16.0), mix(c_muted(), c_accent(), hover));
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    }

    /// 首页右下：防护数据，2 × 3 指标格
    fn home_stats(&mut self, ui: &mut egui::Ui, d: &Data, blocked_today: usize, min_h: f32) {
        let quarantine = self.quarantine_items.len();
        let feats = d.virus.hash_total() + d.virus.rules.len();
        let items: [(&str, String, Tab); 6] = [
            ("今日拦截", blocked_today.to_string(), Tab::Alerts),
            ("隔离区", quarantine.to_string(), Tab::Quarantine),
            ("运行进程", d.procs.len().to_string(), Tab::Process),
            ("网络连接", d.conns.len().to_string(), Tab::Network),
            ("诱饵文件", d.canary_count.to_string(), Tab::Canaries),
            ("病毒特征", fmt_count(feats as u64), Tab::Virus),
        ];
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(min_h - 40.0);
            heading(ui, "防护数据");
            ui.add_space(12.0);
            let w = ui.available_width();
            let cell = egui::vec2((w - 12.0) / 2.0, 78.0);
            for row in items.chunks(2) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    for (label, value, tab) in row {
                        let (r, resp) = ui.allocate_exact_size(cell, Sense::click());
                        let hover = ui.ctx().animate_bool(resp.id.with("h"), resp.hovered());
                        let p = ui.painter();
                        p.rect_filled(r, Rounding::same(10.0), mix(c_card2(), c_card_hover(), hover));
                        // 上标签、下数字，中间留足间距，数字与标签不再挤在一起
                        p.text(r.left_top() + egui::vec2(16.0, 14.0), Align2::LEFT_TOP, *label, FontId::proportional(12.5), c_muted());
                        p.text(r.left_top() + egui::vec2(16.0, 40.0), Align2::LEFT_TOP, value, bold(22.0), c_text());
                        p.text(r.right_center() + egui::vec2(-14.0, 0.0), Align2::RIGHT_CENTER, "›", FontId::proportional(16.0), with_alpha(c_muted(), (120.0 + 135.0 * hover) as u8));
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            self.tab = *tab;
                        }
                    }
                });
                ui.add_space(6.0);
            }
        });
    }

    /// 最近动态：最新 5 条安全事件
    fn home_recent(&mut self, ui: &mut egui::Ui, d: &Data, min_h: f32) {
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if min_h > 0.0 {
                ui.set_min_height(min_h - 40.0);
            }
            ui.horizontal(|ui| {
                heading(ui, "最近动态");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !d.alerts.is_empty() && button(ui, "全部 ›", Btn::Text, egui::vec2(64.0, 28.0), 13.0).clicked() {
                        self.tab = Tab::Alerts;
                    }
                });
            });
            ui.add_space(8.0);
            // 最近 50 条里同标题的事件合并成一行（×N，显示最新一次），首页只列 5 类
            let mut groups: Vec<(&crate::domain::Alert, usize)> = Vec::new();
            for a in d.alerts.iter().take(50) {
                if let Some(g) = groups.iter_mut().find(|(g, _)| g.title == a.title) {
                    g.1 += 1;
                } else if groups.len() < 5 {
                    groups.push((a, 1));
                }
            }
            if groups.is_empty() {
                empty_rich(ui, Icon::ShieldCheck, "一切正常", "最近没有安全事件");
            }
            let mut open: Option<u64> = None;
            for (i, (a, n)) in groups.iter().enumerate() {
                if i > 0 {
                    divider(ui);
                }
                if recent_row(ui, a, *n).clicked() {
                    open = Some(a.id);
                }
            }
            if let Some(id) = open {
                self.alert_expanded = Some(id);
                self.alert_filter = None;
                self.tab = Tab::Alerts;
            }
        });
    }

    // ------------------------------------------------------------ 病毒查杀


    fn scan_progress(&mut self, ui: &mut egui::Ui) {
        let Some(r) = &self.home.running else { return };
        let p = r.progress.clone();
        let (scanned, found) = (p.scanned.load(Ordering::Relaxed), p.found.load(Ordering::Relaxed));
        let current = p.current.lock().unwrap().clone();
        let elapsed = r.started.elapsed().as_secs();
        let label = r.mode.label();
        let frac = r.estimate.filter(|e| *e > 0).map(|e| (scanned as f32 / e as f32).min(0.99));
        let mut stop = false;
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(18.0);
                let (rect, _) = ui.allocate_exact_size(egui::vec2(200.0, 200.0), Sense::hover());
                let t = ui.ctx().input(|i| i.time) as f32;
                progress_ring(ui.painter(), rect.center(), 84.0, frac, if found > 0 { c_red() } else { c_accent() }, t);
                let center = match frac {
                    Some(f) => format!("{}%", (f * 100.0) as u32),
                    None => fmt_count(scanned),
                };
                ui.painter().text(rect.center() + egui::vec2(0.0, -8.0), Align2::CENTER_CENTER, center, bold(34.0), c_text());
                ui.painter().text(
                    rect.center() + egui::vec2(0.0, 24.0),
                    Align2::CENTER_CENTER,
                    if frac.is_some() { "已完成" } else { "个文件" },
                    FontId::proportional(12.5),
                    c_muted(),
                );
                ui.add_space(14.0);
                ui.label(RichText::new(format!("正在{label}…")).font(bold(20.0)).color(c_text()));
                ui.add_space(4.0);
                ui.label(RichText::new(crate::util::text::truncate_left(&current, 72)).size(12.0).color(c_muted()));
                ui.add_space(22.0);
                stat_row(
                    ui,
                    &[
                        ("已扫描", fmt_count(scanned), c_text()),
                        ("发现威胁", found.to_string(), if found > 0 { c_red() } else { c_text() }),
                        ("用时", fmt_secs(elapsed), c_text()),
                    ],
                );
                ui.add_space(22.0);
                if button(ui, "停止查杀", Btn::Ghost, egui::vec2(140.0, 40.0), 14.0).clicked() {
                    stop = true;
                }
                ui.add_space(12.0);
            });
        });
        if stop {
            p.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn scan_result(&mut self, ui: &mut egui::Ui) {
        let Some(f) = &self.home.last else { return };
        let r = f.report.clone();
        let mode_label = f.mode.label();
        let pending: Vec<Detection> = r.detections.iter().filter(|d| !self.home.handled.contains_key(&d.path)).cloned().collect();
        let summary = format!(
            "{mode_label} · 扫描 {} 个文件，用时 {}{}{}",
            fmt_count(r.scanned),
            crate::util::text::fmt_elapsed(r.elapsed.as_millis() as u64),
            if r.cached > 0 { format!("（{} 个未改动文件已跳过）", fmt_count(r.cached)) } else { String::new() },
            if r.cancelled { " · 已手动停止，结果不完整" } else { "" }
        );
        let mut trust: Option<Detection> = None;
        let mut reveal: Option<PathBuf> = None;
        let mut close = false;
        let mut trace_dir: Option<String> = None;

        if pending.is_empty() {
            surface().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(24.0);
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(150.0, 150.0), Sense::hover());
                    status_disc(ui.painter(), rect.center(), 62.0, c_accent(), Status::Safe, 0.0);
                    ui.add_space(10.0);
                    let title = if r.detections.is_empty() { "未发现威胁" } else { "威胁已全部处理" };
                    ui.label(RichText::new(title).font(bold(24.0)).color(c_text()));
                    ui.add_space(4.0);
                    ui.label(RichText::new(&summary).size(13.0).color(c_muted()));
                    if !r.detections.is_empty() {
                        ui.add_space(4.0);
                        hint(ui, "处理过的文件已移入隔离区，可在下方恢复");
                    }
                    ui.add_space(22.0);
                    if button(ui, "完成", Btn::Solid(c_accent()), egui::vec2(160.0, 44.0), 15.0).clicked() {
                        close = true;
                    }
                    ui.add_space(18.0);
                });
            });
        } else {
            surface().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(64.0, 64.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 28.0, with_alpha(c_red(), 30));
                    ui.painter().circle_filled(rect.center(), 20.0, c_red());
                    icon(ui.painter(), Icon::Alert, rect.center(), 22.0, Color32::WHITE);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.add_space(6.0);
                        ui.label(RichText::new(format!("发现 {} 个威胁", pending.len())).font(bold(24.0)).color(c_text()));
                        ui.label(RichText::new(&summary).size(12.5).color(c_muted()));
                    });
                });
                ui.add_space(16.0);
                // 磁盘上有勒索信：说明已经被勒索过，比隔离单个文件更要紧的是找回数据
                if let Some(note) = pending.iter().find(|d| d.name == "Ransom.Note") {
                    let notes = pending.iter().filter(|d| d.name == "Ransom.Note").count();
                    if infection_trace(ui, note, notes) {
                        trace_dir = note.path.parent().map(|p| p.display().to_string());
                    }
                    ui.add_space(14.0);
                }
                for (i, det) in pending.iter().enumerate() {
                    if i > 0 {
                        divider(ui);
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let mut sel = !self.home.unselected.contains(&det.path);
                        if check_box(ui, &mut sel) {
                            if sel {
                                self.home.unselected.remove(&det.path);
                            } else {
                                self.home.unselected.insert(det.path.clone());
                            }
                        }
                        ui.add_space(4.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 130.0).max(160.0));
                            ui.horizontal(|ui| {
                                let col = if det.severity == Severity::Critical { c_red() } else { c_yellow() };
                                tag(ui, det.severity.label(), col);
                                ui.label(RichText::new(&det.family).font(bold(14.5)).color(c_text()));
                                ui.label(RichText::new(&det.name).size(12.0).color(c_muted()));
                            });
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(crate::util::text::truncate_left(&det.path.display().to_string(), 90))
                                    .size(12.5)
                                    .color(c_text()),
                            );
                            ui.label(RichText::new(&det.detail).size(12.0).color(c_muted()));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if button(ui, "信任", Btn::Text, egui::vec2(52.0, 30.0), 13.0).on_hover_text("确认是误报：今后不再报告这个文件").clicked() {
                                trust = Some(det.clone());
                            }
                            if button(ui, "位置", Btn::Text, egui::vec2(52.0, 30.0), 13.0).on_hover_text("在文件管理器中显示").clicked() {
                                reveal = Some(det.path.clone());
                            }
                        });
                    });
                    ui.add_space(10.0);
                }
                ui.add_space(8.0);
            });
        }
        if let Some(dir) = trace_dir {
            self.family_dir = dir;
            self.tab = Tab::Response;
        }
        if let Some(det) = trust {
            self.trust_detection(&det);
        }
        if let Some(p) = reveal {
            reveal_in_file_manager(&p);
        }
        if close {
            self.home.result_closed = true;
        }
    }

    /// 查杀结果主操作条：固定在内容区顶部，长列表无需滚到底部即可处理
    pub(in crate::ui) fn scan_result_action_panel(&mut self, ctx: &egui::Context) {
        let Some(f) = &self.home.last else { return };
        if self.home.result_closed || self.home.running.is_some() {
            return;
        }
        let pending: Vec<Detection> = f
            .report
            .detections
            .iter()
            .filter(|d| !self.home.handled.contains_key(&d.path))
            .cloned()
            .collect();
        if pending.is_empty() {
            return;
        }
        let selected: Vec<Detection> = pending
            .iter()
            .filter(|d| !self.home.unselected.contains(&d.path))
            .cloned()
            .collect();
        let mut quarantine: Vec<Detection> = Vec::new();
        let mut close = false;
        egui::TopBottomPanel::top("scan_result_actions")
            .frame(egui::Frame::none().fill(c_bg()))
            .show(ctx, |ui| {
                let full = ui.available_width();
                let pad = shell::page_pad(full);
                let w = (full - pad * 2.0).clamp(320.0, shell::CONTENT_MAX);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(((full - w) * 0.5).max(pad));
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, 40.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_width(w);
                            hint(
                                ui,
                                format!("已选 {} / {} 项 · 处理后移入隔离区，可随时恢复", selected.len(), pending.len()),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                let none = selected.is_empty();
                                let go = ui.add_enabled_ui(!none, |ui| {
                                    button(ui, "立即处理", Btn::Solid(c_red()), egui::vec2(136.0, 38.0), 14.5)
                                });
                                if go.inner.clicked() {
                                    quarantine = selected.clone();
                                }
                                if button(ui, "暂不处理", Btn::Ghost, egui::vec2(104.0, 38.0), 13.5).clicked() {
                                    close = true;
                                }
                            });
                        },
                    );
                });
                ui.add_space(8.0);
                let bar = ui.max_rect();
                ui.painter().line_segment(
                    [bar.left_bottom(), bar.right_bottom()],
                    Stroke::new(1.0_f32, c_border()),
                );
            });
        if !quarantine.is_empty() {
            self.quarantine_detections(&quarantine);
        }
        if close {
            self.home.result_closed = true;
        }
    }

    #[cfg(test)]
    /// 测试用：注入指定数量的查杀检出项，验证结果列表滚动
    pub(in crate::ui) fn test_set_scan_detections(&mut self, n: usize) {
        let detections = (0..n)
            .map(|i| Detection {
                path: PathBuf::from(format!("/tmp/demo/virus-{i}.exe")),
                name: format!("virus-{i}.exe"),
                family: "测试家族".into(),
                severity: Severity::High,
                engine: crate::engine::scan::Engine::Signature,
                detail: "测试检出详情".into(),
                sha256: "0".repeat(64),
            })
            .collect();
        self.home.last = Some(Finished {
            mode: ScanMode::Quick,
            report: Report { detections, scanned: 1000, ..Default::default() },
            at: "12-24 06:00".into(),
        });
        self.home.result_closed = false;
    }

    /// 首页「自定义」展开的位置输入：输入路径或把文件夹拖进窗口
    fn custom_scan_card(&mut self, ui: &mut egui::Ui) {
        card(ui, "自定义查杀", |ui| {
            hint(ui, "输入文件夹路径，或者直接把文件夹拖进窗口");
            ui.add_space(8.0);
            let raw = self.home.custom_path.trim().to_string();
            let path = match raw.strip_prefix("~/") {
                Some(rest) => std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                    .map(PathBuf::from)
                    .unwrap_or_default()
                    .join(rest),
                None => PathBuf::from(&raw),
            };
            let ok = !raw.is_empty() && path.exists();
            let mut go = false;
            form_row(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let btn_w = ROW_ACTION_W;
                let w = (ui.available_width() - btn_w - 10.0).max(160.0);
                text_input(ui, &mut self.home.custom_path, "例如 ~/Downloads 或 D:\\共享资料", w);
                go = action_button_w(ui, "开始查杀", true, ok, "", btn_w);
            });
            if go {
                self.start_scan(ScanMode::Custom(vec![path]));
            }
        });
    }


    // ------------------------------------------------------------ 防护中心

}



// ---------------------------------------------------------------- 绘制

fn is_light() -> bool {
    crate::ui::theme::current_kind().is_light()
}

/// 整体安全状态：首页主卡与桌面小盾共用同一套判定
pub(in crate::ui) fn overall_status(alerts: &[crate::domain::Alert], shield_on: bool, pending: usize, force_safe: bool) -> (Status, String, String) {
    if force_safe {
        return (Status::Safe, "电脑很安全".into(), "实时防护运行中，勒索加密与恶意文件会被自动拦截".into());
    }
    let recent_attack = alerts.iter().take(50).find(|a| {
        !a.acknowledged && a.severity == Severity::Critical && (a.title.contains("勒索") || a.title.contains("恶意文件"))
    });
    let open: usize =
        alerts.iter().filter(|a| !a.acknowledged && matches!(a.severity, Severity::Critical | Severity::High)).count();
    if let Some(a) = recent_attack {
        let handled = !a.auto_action.is_empty() && !a.auto_action.contains("失败");
        return (
            Status::Attack,
            if handled { "已拦截一次攻击".into() } else { "发现威胁".into() },
            if handled {
                format!("{}，已自动处置，请确认处理结果", short_title(&a.title))
            } else {
                format!("{}，需要立即处理", short_title(&a.title))
            },
        );
    }
    if !shield_on {
        return (Status::Risk, "防护已暂停".into(), "实时防护已关闭，勒索加密与病毒将不会被拦截".into());
    }
    if pending > 0 {
        return (Status::Risk, format!("有 {pending} 个威胁待处理"), "上次查杀发现的威胁文件还没有处理".into());
    }
    if open > 0 {
        return (Status::Risk, "有风险待确认".into(), format!("{open} 条高危事件等待你确认"));
    }
    (Status::Safe, "电脑很安全".into(), "实时防护运行中，勒索加密与恶意文件会被自动拦截".into())
}

pub(in crate::ui) fn status_color(s: Status) -> Color32 {
    match s {
        Status::Safe => c_accent(),
        Status::Risk => c_yellow(),
        Status::Attack => c_red(),
    }
}

/// 主卡渐变色：(左上, 右下)。深色主题整体压暗，避免刺眼
fn status_gradient(s: Status) -> (Color32, Color32) {
    let (a, b) = match s {
        // 安全：品牌橙（降饱和，偏沉稳）；风险：深琥珀；遭受攻击：砖红 → 酒红
        Status::Safe => (Color32::from_rgb(246, 136, 66), Color32::from_rgb(220, 84, 34)),
        Status::Risk => (Color32::from_rgb(228, 152, 44), Color32::from_rgb(192, 108, 22)),
        Status::Attack => (Color32::from_rgb(230, 86, 80), Color32::from_rgb(176, 40, 70)),
    };
    if is_light() {
        (a, b)
    } else {
        (mix(a, Color32::BLACK, 0.22), mix(b, Color32::BLACK, 0.28))
    }
}

/// 彩色主卡上的状态圆盘：白色柔光与扩散圈 + 白色圆底 + 状态色盾牌 + 白色状态符号
fn status_disc_on_color(p: &egui::Painter, c: egui::Pos2, r: f32, color: Color32, status: Status, t: f32) {
    let k = (t * if status == Status::Safe { 0.35 } else { 0.8 }).fract();
    p.circle_stroke(c, r * (0.84 + 0.30 * k), Stroke::new(2.0_f32, Color32::from_white_alpha(((1.0 - k) * 110.0) as u8)));
    p.circle_filled(c, r * 0.86, Color32::from_white_alpha(36));
    p.circle_filled(c, r * 0.70, Color32::WHITE);
    let k = r * 0.70 * 1.15;
    let pts: Vec<egui::Pos2> = [(0.0, -0.40), (0.33, -0.27), (0.31, 0.06), (0.16, 0.29), (0.0, 0.40), (-0.16, 0.29), (-0.31, 0.06), (-0.33, -0.27)]
        .iter()
        .map(|(x, y)| c + egui::vec2(*x, *y) * k)
        .collect();
    p.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
    let mark = match status {
        Status::Safe => Icon::Check,
        Status::Risk => Icon::Alert,
        Status::Attack => Icon::Cross,
    };
    icon(p, mark, c + egui::vec2(0.0, r * 0.014), r * 0.70 * 0.62, Color32::WHITE);
}

/// 状态圆盘：柔光 + 双层圆 + 渐变主圆 + 白色盾牌 + 状态符号；风险 / 攻击状态带扩散外圈
fn status_disc(p: &egui::Painter, c: egui::Pos2, r: f32, color: Color32, status: Status, t: f32) {
    glow(p, c, r * 1.3, color, if is_light() { 1.0 } else { 0.8 });
    if status != Status::Safe {
        let k = (t * 0.8).fract();
        p.circle_stroke(c, r * (0.86 + 0.34 * k), Stroke::new(2.0_f32, with_alpha(color, ((1.0 - k) * 90.0) as u8)));
    }
    p.circle_filled(c, r * 0.86, with_alpha(color, if is_light() { 30 } else { 34 }));
    let inner = r * 0.70;
    let top = mix(color, Color32::WHITE, 0.16);
    let bottom = mix(color, Color32::BLACK, 0.10);
    let n = 48;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(c, mix(top, bottom, 0.5));
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let pt = c + egui::vec2(a.cos(), a.sin()) * inner;
        let k = ((pt.y - (c.y - inner)) / (2.0 * inner)).clamp(0.0, 1.0);
        mesh.colored_vertex(pt, mix(top, bottom, k));
        if i > 0 {
            mesh.add_triangle(0, i as u32, i as u32 + 1);
        }
    }
    p.add(egui::Shape::mesh(mesh));
    let k = inner * 1.15;
    let pts: Vec<egui::Pos2> = [(0.0, -0.40), (0.33, -0.27), (0.31, 0.06), (0.16, 0.29), (0.0, 0.40), (-0.16, 0.29), (-0.31, 0.06), (-0.33, -0.27)]
        .iter()
        .map(|(x, y)| c + egui::vec2(*x, *y) * k)
        .collect();
    p.add(egui::Shape::convex_polygon(pts, Color32::WHITE, Stroke::NONE));
    let mark = match status {
        Status::Safe => Icon::Check,
        Status::Risk => Icon::Alert,
        Status::Attack => Icon::Cross,
    };
    icon(p, mark, c + egui::vec2(0.0, inner * 0.02), inner * 0.62, color);
}

/// 进度环：已知总量时画实际进度，未知时画旋转弧
fn progress_ring(p: &egui::Painter, c: egui::Pos2, r: f32, frac: Option<f32>, color: Color32, t: f32) {
    p.circle_stroke(c, r, Stroke::new(10.0_f32, with_alpha(color, 30)));
    let (start, sweep) = match frac {
        Some(f) => (-std::f32::consts::FRAC_PI_2, f.max(0.02) * std::f32::consts::TAU),
        None => (t * 3.2, 1.6 + 0.6 * (t * 1.7).sin()),
    };
    let n = 64;
    let pts: Vec<egui::Pos2> = (0..=n)
        .map(|i| {
            let a = start + sweep * i as f32 / n as f32;
            c + egui::vec2(a.cos(), a.sin()) * r
        })
        .collect();
    if let (Some(a), Some(b)) = (pts.first().copied(), pts.last().copied()) {
        p.add(egui::Shape::line(pts, Stroke::new(10.0_f32, color)));
        p.circle_filled(a, 5.0, color);
        p.circle_filled(b, 5.0, color);
    }
}

/// 居中的多列统计
fn stat_row(ui: &mut egui::Ui, items: &[(&str, String, Color32)]) {
    let w = ui.available_width().min(520.0) / items.len() as f32;
    ui.horizontal(|ui| {
        ui.add_space(((ui.available_width() - w * items.len() as f32) / 2.0).max(0.0));
        ui.spacing_mut().item_spacing.x = 0.0;
        for (i, (k, v, col)) in items.iter().enumerate() {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 56.0), Sense::hover());
            let p = ui.painter();
            p.text(rect.center_top() + egui::vec2(0.0, 6.0), Align2::CENTER_TOP, v, bold(22.0), *col);
            p.text(rect.center_bottom() + egui::vec2(0.0, -4.0), Align2::CENTER_BOTTOM, *k, FontId::proportional(12.0), c_muted());
            if i > 0 {
                p.line_segment(
                    [rect.left_top() + egui::vec2(0.0, 12.0), rect.left_bottom() + egui::vec2(0.0, -12.0)],
                    Stroke::new(1.0_f32, c_border()),
                );
            }
        }
    });
}

/// 圆角勾选框；返回是否切换
fn check_box(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
    }
    let r = Rect::from_center_size(rect.center(), egui::vec2(18.0, 18.0));
    let p = ui.painter();
    if *on {
        p.rect_filled(r, Rounding::same(5.0), c_accent());
        icon(p, Icon::Check, r.center(), 16.0, Color32::WHITE);
    } else {
        p.rect(r, Rounding::same(5.0), c_card(), Stroke::new(1.5_f32, mix(c_border(), c_muted(), 0.4)));
    }
    resp.clicked()
}

/// 告警标题去掉「行为引擎: 」之类的前缀，便于普通用户阅读
fn short_title(t: &str) -> String {
    let t = t.split_once(": ").map(|(_, b)| b).unwrap_or(t);
    crate::util::text::truncate(t, 36)
}

fn reveal_in_file_manager(p: &std::path::Path) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg("-R").arg(p).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", p.display())).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let _ = std::process::Command::new("xdg-open").arg(p.parent().unwrap_or(p)).spawn();
}

/// 勒索感染痕迹提示条：说明已中招、疑似家族与解密途径，按钮直达家族识别；返回是否点击了按钮
fn infection_trace(ui: &mut egui::Ui, note: &Detection, notes: usize) -> bool {
    let red = c_red();
    let mut go = false;
    egui::Frame::none()
        .fill(with_alpha(red, if is_light() { 14 } else { 28 }))
        .stroke(Stroke::new(1.0_f32, with_alpha(red, 70)))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(16.0, 12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 17.0, with_alpha(red, 36));
                icon(ui.painter(), Icon::Alert, rect.center(), 17.0, red);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 150.0).max(160.0));
                    let title = if notes > 1 {
                        format!("发现勒索感染痕迹（{notes} 封勒索信）")
                    } else {
                        "发现勒索感染痕迹".to_string()
                    };
                    ui.label(RichText::new(title).font(bold(14.5)).color(red));
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{} · 先别支付赎金，按家族匹配免费解密工具", note.detail.trim_start_matches("勒索信（感染痕迹）").trim_start_matches(['，', '：'])))
                                .size(12.5)
                                .color(c_text()),
                        )
                        .wrap(true),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    go = button(ui, "识别家族与解密", Btn::Solid(red), egui::vec2(132.0, 34.0), 13.5)
                        .on_hover_text("打开处置记录 · 家族识别，自动填入勒索信所在目录")
                        .clicked();
                });
            });
        });
    go
}

/// 最近动态的一行：分类图标、标题（重复次数）、处置结果、时间；整行可点开事件详情
fn recent_row(ui: &mut egui::Ui, a: &crate::domain::Alert, repeat: usize) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 54.0), Sense::click());
    let hover = ui.ctx().animate_bool(resp.id, resp.hovered());
    let p = ui.painter();
    if hover > 0.0 {
        p.rect_filled(rect.expand2(egui::vec2(6.0, 0.0)), Rounding::same(8.0), with_alpha(c_accent(), (hover * 14.0) as u8));
    }
    let col = if a.severity == Severity::Info { c_muted() } else { severity_color(a.severity) };
    let ic = match a.category.as_str() {
        "文件" => Icon::Folder,
        "进程" => Icon::Cpu,
        "网络" => Icon::Globe,
        "查杀" => Icon::Bug,
        "持久化" => Icon::Gear,
        "隐私" => Icon::Lock,
        "外设" => Icon::Monitor,
        _ => Icon::Alert,
    };
    let c = egui::pos2(rect.left() + 17.0, rect.center().y);
    p.circle_filled(c, 17.0, with_alpha(col, 26));
    icon(p, ic, c, 16.0, col);

    let x = rect.left() + 46.0;
    let time = short_time(&a.time);
    let right = rect.right() - 22.0;
    let tw = p.layout_no_wrap(time.clone(), FontId::proportional(12.0), c_muted()).size().x;
    let max_chars = (((right - tw - 16.0) - x) / 13.5).max(6.0) as usize;
    let title = crate::util::text::truncate(&short_title(&a.title), max_chars).to_string();
    let g = p.layout_no_wrap(title, FontId::proportional(13.5), c_text());
    let tx = g.size().x;
    p.galley(egui::pos2(x, rect.top() + 9.0), g, c_text());
    if repeat > 1 {
        let label = format!("×{repeat}");
        let pos = egui::pos2(x + tx + 8.0, rect.top() + 9.0 + 8.5);
        let lw = p.layout_no_wrap(label.clone(), FontId::proportional(11.0), col).size().x;
        let pill = Rect::from_center_size(pos + egui::vec2(lw * 0.5 + 6.0, 0.0), egui::vec2(lw + 12.0, 17.0));
        p.rect_filled(pill, Rounding::same(8.5), with_alpha(col, 24));
        p.text(pill.center(), Align2::CENTER_CENTER, label, FontId::proportional(11.0), col);
    }
    let sub = if !a.auto_action.is_empty() {
        a.auto_action.clone()
    } else if let Some(t) = a.attack.first() {
        format!("{} · {t}", a.category)
    } else {
        a.category.clone()
    };
    p.text(
        egui::pos2(x, rect.top() + 36.0),
        Align2::LEFT_CENTER,
        crate::util::text::truncate(&sub, max_chars + 4),
        FontId::proportional(12.0),
        c_muted(),
    );
    p.text(egui::pos2(right, rect.center().y), Align2::RIGHT_CENTER, time, FontId::proportional(12.0), c_muted());
    p.text(
        egui::pos2(rect.right() - 4.0, rect.center().y),
        Align2::RIGHT_CENTER,
        "›",
        FontId::proportional(16.0),
        mix(c_muted(), c_accent(), hover),
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 告警时间压缩成「时:分」，跨天的带上月-日
fn short_time(t: &str) -> String {
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    match t.len() {
        19.. if t.starts_with(&today) => t[11..16].to_string(),
        19.. => t[5..16].to_string(),
        14 => t[6..11].to_string(),
        8 => t[..5].to_string(),
        _ => t.to_string(),
    }
}


pub mod remote;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Rounding, Sense, Stroke};

pub mod kit;
pub mod shell;
pub mod theme;

mod actions;
mod bigscreen;
mod data;
mod doc_shots;
mod frame;
mod icons;
mod overlays;
mod pet;
mod pages;
mod style;
mod tasks;
#[cfg(test)]
mod layout_tests;
#[allow(unused_imports)]
use self::{actions::*, bigscreen::*, data::*, doc_shots::*, frame::*, icons::*, overlays::*, pages::*, style::*};

use self::kit::*;
#[allow(unused_imports)]
use self::shell::*;
use self::theme::*;
use crate::config::{audit_path, config_path, sanitize_settings, save_settings};
use crate::services::audit::{export_activities, export_alerts, export_canary_trace};
use crate::services::intel;
use crate::services::license;
use crate::engine::scan::memscan;
use crate::services::notify;
use crate::engine::respond::remediate::{self, QuarantineItem, RemediationPlan, RemediationStep};
use crate::engine::respond::bouncer;
use crate::services::selfprotect;
use crate::services::trial;
use crate::services::update;
use crate::engine::respond::guard::validate_ip;
use crate::util::text::{truncate, truncate_left};
use crate::domain::*;
use crate::platform;
use crate::engine::state::Shared;

// 深色石板风：低饱和蓝黑底 + 细描边 + 彩色只用于状态与关键操作


/// 在线升级检查状态（后台线程写入，界面只读展示）
#[derive(Clone, Debug, PartialEq, Eq)]
enum UpdateState {
    Idle,
    Checking,
    Latest(String),
    Available(update::UpdateInfo),
    Blocked(String),
    Failed(String),
    /// 应用内升级中：进度快照（下载 / 校验 / hook / 安装）
    Installing(update::Progress),
    UpgradeFailed(String),
}





















#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Quarantine,
    Protect,
    Flow,
    Alerts,
    Checks,
    Canaries,
    Intel,
    Virus,
    Process,
    Behavior,
    Network,
    Vault,
    Response,
    Settings,
    ScanLog,
    Shred,
    Startup,
    Privacy,
}















pub struct RansomGuardApp {
    shared: Arc<Mutex<Shared>>,
    /// 界面后台任务状态（不属于引擎，见 [`tasks`]）
    tasks: Arc<Mutex<tasks::UiTasks>>,
    tab: Tab,
    home: HomeState,
    /// 文件粉碎：待粉碎列表与路径输入
    shred_queue: Vec<ShredItem>,
    shred_input: String,
    proc_filter: String,
    proc_sort: ProcSort,
    proc_sort_desc: bool,
    /// 活动监视当前维度视图（总览 / CPU / 内存 / 能耗 / 磁盘 / 网络）
    proc_view: ProcView,
    /// 进程图标纹理缓存（.app 包路径 → 图标）
    proc_icons: HashMap<std::path::PathBuf, Option<egui::TextureHandle>>,
    /// 正在后台加载图标的 .app 包路径
    proc_icon_pending: HashSet<std::path::PathBuf>,
    /// 后台线程加载完成的图标队列
    proc_icon_loaded: Arc<Mutex<Vec<(std::path::PathBuf, Option<egui::TextureHandle>)>>>,
    proc_only_abnormal: bool,
    proc_selected: Option<u32>,
    /// 活动监视底部趋势图历史
    proc_hist: ProcHistory,
    /// 活动监视进程列表独立滚动区域指标（供布局测试验证）
    proc_scroll_metrics: Option<(egui::Id, egui::Vec2, egui::Rect, f32)>,
    /// 活动监视底部趋势图实际高度（上一帧测量，用于给进程列表预留滚动高度）
    proc_chart_h: f32,
    /// 需要滚动定位到可视区域的进程 PID（来自「定位进程」快捷操作）
    proc_scroll_to: Option<u32>,
    /// 事件流向中展开详情的链路 ID
    expanded_chain: Option<String>,
    alert_filter: Option<Severity>,
    settings_draft: Settings,
    blacklist_text: String,
    dirs_text: String,
    exts_text: String,
    confirm: Option<ConfirmAction>,
    toast: Option<Toast>,
    /// 安全密码：待验证后执行的操作、本次解锁到期时间与输入框内容
    locked_action: Option<Box<dyn FnOnce(&mut RansomGuardApp)>>,
    unlocked_until: Option<std::time::Instant>,
    password_input: String,
    password_error: String,
    /// 「保存并应用」经密码验证后在下一帧执行
    save_requested: bool,
    /// 安全密码设置卡：当前 / 新 / 确认
    pw_form: [String; 3],
    /// 应急处置：计划、最近执行结果与隔离区列表
    remediation_plan: Option<RemediationPlan>,
    remediation_reports: Vec<RemediationStep>,
    quarantine_items: Vec<QuarantineItem>,
    quarantine_loaded: bool,
    remediation_confirm: bool,
    /// 全屏敌情锁定已确认过的严重告警最大 ID，出现更新的严重告警会再次锁定
    lock_cleared_for: u64,
    /// 是否处于实时大屏模式（隐藏侧栏与顶栏，全窗口态势展示）
    big_screen: bool,
    /// 大屏小守卫彩蛋到期时间（点击顶栏小守卫触发暴走动画）
    big_pet_egg_until: Option<Instant>,
    /// 列表批量编辑弹窗
    list_modal: Option<ListModal>,
    /// 三个列表的单条添加快捷输入
    blacklist_add: String,
    dirs_add: String,
    exts_add: String,
    /// 告警通知机器人模板预览开关与当前预览通道
    notify_preview_open: bool,
    notify_preview_channel: NotifyPreviewChannel,
    /// 蜜罐诱饵列表搜索与筛选
    canary_search: String,
    canary_only_alert: bool,
    canary_category: String,
    canary_page: usize,
    /// 威胁情报 IOC 搜索与类型筛选
    intel_search: String,
    intel_type_filter: String,
    intel_show_subs: bool,
    /// IOC 浏览分页页码（从 0 开始）
    intel_page: usize,
    /// 进程行为：PID 输入框与当前展示的 PID
    behavior_pid_input: String,
    behavior_pid: Option<u32>,
    /// 病毒库：搜索、子面板、在线地址与导入路径输入
    virus_search: String,
    virus_panel: VirusPanel,
    virus_url_input: String,
    virus_import_input: String,
    virus_key_input: String,
    /// 保险箱受保护目录与白名单进程文本（每行一个）
    vault_dirs_text: String,
    vault_procs_text: String,
    /// 内存密钥：已点开明文的密钥（算法+密钥串）集合，避免误展示
    revealed_keys: HashSet<String>,
    /// 已知明文分析：明文与对应密文的路径输入
    ks_plain: String,
    ks_cipher: String,
    /// 家族识别：待研判目录（留空用首个监控目录）
    family_dir: String,
    /// C3RB3R 应急恢复输入：副本路径 / 副本根目录 / 主材料 / 会话标记 / 期望 SHA-256 / 内存转储 / 指示器文件
    rescue_copy: String,
    rescue_root: String,
    rescue_master: String,
    rescue_marker: String,
    rescue_expected_sha: String,
    rescue_dump: String,
    indicator_path: String,
    /// 证据封存输入：源目录 / 新目标目录 / 待校验封存目录
    seal_source: String,
    seal_dest: String,
    seal_verify_dir: String,
    /// 新增托管业务表单
    vault_new_name: String,
    vault_new_cmd: String,
    vault_new_args: String,
    vault_new_dir: String,
    vault_new_auto: bool,
    /// 首次启动引导当前步骤；None 表示不展示
    onboarding: Option<usize>,
    /// 体验期结束后的激活弹窗（可先稍后处理，再从顶栏重新打开）
    trial_gate: bool,
    /// 激活弹窗内的授权码输入（与设置页草稿独立，避免未激活就被写入配置）
    trial_code: String,
    /// 在线升级检查状态（后台线程写、界面只读）
    update_state: Arc<Mutex<UpdateState>>,
    /// 本次运行是否已自动拉起过升级，避免每帧重复触发
    auto_upgrade_started: bool,
    /// 本次运行已推送过升级通知的版本号，避免重复打扰
    update_notified: Option<String>,
    /// 升级完成通知是否已推送
    upgrade_done_notified: bool,
    /// 自动重启的倒计时起点（安装完成后设置）
    auto_relaunch_at: Option<Instant>,
    /// 最近一次发现的更新信息（升级完成后通知复用）
    last_update_info: Option<update::UpdateInfo>,
    /// 勒索现场当前展示的告警 ID 与进入时间（用于入场动画）
    ransom_shown_for: u64,
    ransom_since: Instant,
    /// 勒索现场「隔离并清除」二次确认
    ransom_clear_armed: bool,
    /// 可选：文档截图自动化状态
    doc_shots: Option<DocShots>,
    /// 安全事件页当前展开的事件
    alert_expanded: Option<u64>,
    /// 截图模式：首页强制展示「安全」状态（宣传图 / README 用）
    doc_force_safe: bool,
    /// 截图场景「17-pet」：主窗口改画桌面小盾各状态
    doc_pet_gallery: bool,
    /// 与桌面小盾窗口共享的状态
    pet_link: Arc<Mutex<pet::PetLink>>,
    /// ⌘Q / 小盾菜单退出：关闭主窗口时真正结束进程，而不是隐藏到小盾
    quitting: bool,
    /// 开机自启（--background）：第一帧后隐藏主窗口，只留桌面小盾
    start_hidden: bool,
    /// macOS 内容铺到标题栏下时，顶部留给红绿灯按钮的高度；其他情况为 0
    titlebar_inset: f32,
    /// 桌面通知：已处理到的最大告警 ID（None 表示尚未初始化，首帧只记录不通知）
    notified_upto: Option<u64>,
    /// 上一次弹出桌面通知的时间，用于合并短时间内的多条事件
    notify_last: Option<Instant>,
}

impl RansomGuardApp {
    fn new(cc: &eframe::CreationContext<'_>, shared: Arc<Mutex<Shared>>) -> Self {
        let settings = shared.lock().unwrap().settings.clone();
        theme::set_kind(theme::ThemeKind::from_id(&settings.theme));
        install_style(&cc.egui_ctx);
        let max_existing_alert_id = shared
            .lock()
            .unwrap()
            .alerts
            .iter()
            .map(|a| a.id)
            .max()
            .unwrap_or(0);
        let blacklist_text = settings.blacklist.join(", ");
        let dirs_text = settings.watch_dirs.join(", ");
        let exts_text = settings.watch_exts.join(", ");
        // 体验期结束（或体验记录异常）时弹出激活窗口；截图模式不打扰
        let trial_restricted = trial::current()
            .map(|e| e.restricted)
            .unwrap_or(false);
        let trial_gate = trial_restricted
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none();
        // 首次启动且非截图模式时自动进入引导（激活弹窗优先）
        let onboarding = if !settings.onboarded
            && !trial_gate
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none()
        {
            Some(0)
        } else {
            None
        };
        let virus_url_default = settings.virus_update_url.clone();
        let vault_dirs_default = settings.vault_dirs.join("\n");
        let vault_procs_default = settings.vault_allowed_processes.join("\n");
        let mut app = Self {
            shared,
            tasks: Arc::new(Mutex::new(tasks::UiTasks::default())),
            tab: Tab::Home,
            home: HomeState::default(),
            shred_queue: Vec::new(),
            shred_input: String::new(),
            proc_filter: String::new(),
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            proc_view: ProcView::Overview,
            proc_icons: HashMap::new(),
            proc_icon_pending: HashSet::new(),
            revealed_keys: HashSet::new(),
            ks_plain: String::new(),
            ks_cipher: String::new(),
            family_dir: String::new(),
            rescue_copy: String::new(),
            rescue_root: String::new(),
            rescue_master: String::new(),
            rescue_marker: String::new(),
            rescue_expected_sha: String::new(),
            rescue_dump: String::new(),
            indicator_path: String::new(),
            seal_source: String::new(),
            seal_dest: String::new(),
            seal_verify_dir: String::new(),
            proc_icon_loaded: Arc::new(Mutex::new(Vec::new())),
            proc_only_abnormal: false,
            proc_selected: None,
            proc_hist: ProcHistory::default(),
            proc_scroll_metrics: None,
            proc_chart_h: 0.0,
            proc_scroll_to: None,
            expanded_chain: None,
            alert_filter: None,
            settings_draft: settings,
            blacklist_text,
            dirs_text,
            exts_text,
            confirm: None,
            toast: None,
            locked_action: None,
            unlocked_until: None,
            password_input: String::new(),
            password_error: String::new(),
            save_requested: false,
            pw_form: Default::default(),
            remediation_plan: None,
            remediation_reports: Vec::new(),
            quarantine_items: Vec::new(),
            quarantine_loaded: false,
            remediation_confirm: false,
            lock_cleared_for: max_existing_alert_id,
            big_screen: false,
            big_pet_egg_until: None,
            list_modal: None,
            blacklist_add: String::new(),
            dirs_add: String::new(),
            exts_add: String::new(),
            notify_preview_open: false,
            notify_preview_channel: NotifyPreviewChannel::DingTalk,
            canary_search: String::new(),
            canary_only_alert: false,
            canary_category: "全部".to_string(),
            canary_page: 0,
            intel_search: String::new(),
            intel_type_filter: "全部".to_string(),
            intel_show_subs: false,
            intel_page: 0,
            behavior_pid_input: String::new(),
            behavior_pid: None,
            virus_search: String::new(),
            virus_panel: VirusPanel::Hashes,
            virus_url_input: virus_url_default,
            virus_import_input: String::new(),
            virus_key_input: String::new(),
            vault_dirs_text: vault_dirs_default,
            vault_procs_text: vault_procs_default,
            vault_new_name: String::new(),
            vault_new_cmd: String::new(),
            vault_new_args: String::new(),
            vault_new_dir: String::new(),
            vault_new_auto: true,
            onboarding,
            trial_gate,
            trial_code: String::new(),
            update_state: Arc::new(Mutex::new(UpdateState::Idle)),
            auto_upgrade_started: false,
            update_notified: None,
            upgrade_done_notified: false,
            auto_relaunch_at: None,
            last_update_info: None,
            ransom_shown_for: 0,
            ransom_since: Instant::now(),
            ransom_clear_armed: false,
            doc_shots: None,
            alert_expanded: None,
            doc_force_safe: false,
            doc_pet_gallery: false,
            pet_link: Arc::default(),
            quitting: false,
            start_hidden: std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none() && std::env::args().any(|a| a == "--background"),
            titlebar_inset: titlebar_inset(std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_some()),
            notified_upto: None,
            notify_last: None,
        };
        if let Some(dir) = std::env::var_os("RANSOM_GUARD_DOC_SHOTS") {
            let dir = std::path::PathBuf::from(dir);
            let _ = std::fs::create_dir_all(&dir);
            // 截图统一使用默认主题「云白」；RANSOM_GUARD_DOC_SHOTS_THEME=graphite 截深色版
            theme::set_kind(theme::ThemeKind::from_id(
                &std::env::var("RANSOM_GUARD_DOC_SHOTS_THEME").unwrap_or_default(),
            ));
            install_style(&cc.egui_ctx);
            let first = next_doc_scene(0);
            app.doc_shots = Some(DocShots {
                dir,
                index: first,
                // RANSOM_GUARD_DOC_WARMUP_FRAMES：首张截图前多等几帧，让演示数据（告警、攻击链）先生成
                wait_frames: std::env::var("RANSOM_GUARD_DOC_WARMUP_FRAMES").ok().and_then(|v| v.parse().ok()).unwrap_or(70),
                pending: None,
                gif_frame: 0,
                next_at: Instant::now(),
            });
            app.doc_shot_apply(first);
            // 截图模式提前跑一次快速审计，保证「安全自检」页的审计指标块有内容
            {
                let mut audit = crate::engine::sensors::sysaudit::run_with(false);
                // 截图会公开发布：把本机用户名替换成 demo，避免泄露真实账户
                let me = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
                if !me.is_empty() {
                    let anon = |s: &str| s.replace(&me, "demo");
                    audit.current_users = audit.current_users.iter().map(|u| anon(u)).collect();
                    for s in &mut audit.sessions {
                        s.user = anon(&s.user);
                    }
                    audit.probe_note = anon(&audit.probe_note);
                    audit.message = anon(&audit.message);
                    audit.report = None;
                }
                if let Ok(mut t) = app.tasks.lock() {
                    t.sysaudit_message = audit.message.clone();
                    t.sysaudit = Some(audit);
                }
            }
            // 截图模式提前采集本进程行为画像，保证「进程行为」页面有完整内容
            let pid = std::process::id();
            app.behavior_pid = Some(pid);
            app.behavior_pid_input = pid.to_string();
            app.tasks.lock().unwrap().behavior_running = true;
            let shared = app.shared.clone();
            let tasks = app.tasks.clone();
            std::thread::spawn(move || {
                let b = crate::engine::detect::behavior::collect(&shared, pid);
                let mut t = tasks.lock().unwrap();
                t.behavior = Some(b);
                t.behavior_running = false;
            });
        }
        // 启动后后台检查一次新版本（演示 / 截图 / 显式关闭时不打扰）
        if !app.settings_draft.demo
            && app.settings_draft.update_check_enabled
            && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none()
            && std::env::var_os("RANSOM_GUARD_NO_UPDATE_CHECK").is_none()
        {
            app.spawn_update_check();
        }
        // 登录自启界面按配置对齐：后台守护由安装脚本注册的 LaunchDaemon / 计划任务负责
        if !app.settings_draft.demo && std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_none() {
            if let Err(e) = platform::autostart::apply(app.settings_draft.launch_ui_at_login) {
                app.show_toast(e, true);
            }
        }
        app
    }


    /// 应用内升级：后台线程跑「断点续传下载 → SHA256 校验 → 前 hook → 覆盖安装 → 后 hook」
    fn spawn_upgrade(&self, info: update::UpdateInfo) {
        // 直接取界面草稿：用户刚填写的 hook 不必先保存就能随本次升级生效
        let opts = update::UpgradeOptions {
            pre_hook: self.settings_draft.update_pre_hook.clone(),
            post_hook: self.settings_draft.update_post_hook.clone(),
            launch_ui_after: self.settings_draft.launch_ui_at_login
                || self.settings_draft.update_auto_relaunch,
        };
        let state = self.update_state.clone();
        if let Ok(mut g) = state.lock() {
            *g = UpdateState::Installing(update::Progress::new(&info.current, &info.latest));
        }
        let progress_state = state.clone();
        std::thread::spawn(move || {
            let mut on_progress = move |p: update::Progress| {
                if let Ok(mut g) = progress_state.lock() {
                    *g = UpdateState::Installing(p);
                }
            };
            if let Err(e) = update::upgrade(&info, &opts, &mut on_progress) {
                if let Ok(mut g) = state.lock() {
                    *g = UpdateState::UpgradeFailed(e);
                }
            }
        });
    }



    fn enter_big_screen(&mut self, ctx: &egui::Context) {
        self.big_screen = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(true));
    }

    fn exit_big_screen(&mut self, ctx: &egui::Context) {
        if self.big_screen {
            self.big_screen = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
        }
    }



























}

/// 界面定时重绘间隔：Windows 使用 Mesa 软件 OpenGL，降低频率以节省 CPU；macOS 保持流畅
#[cfg(target_os = "windows")]
const UI_REPAINT_MS: u64 = 1000;
#[cfg(not(target_os = "windows"))]
const UI_REPAINT_MS: u64 = 250;

impl eframe::App for RansomGuardApp {
    /// 清屏为全透明：桌面小盾窗口要透出桌面；主窗口在 update 里自己铺满背景与标题栏底
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 清屏是全透明（给桌面小盾用），主窗口先在最底层铺满主题背景，任何面板没铺到的地方也不会透出桌面
        ctx.layer_painter(egui::LayerId::background()).rect_filled(ctx.screen_rect(), Rounding::ZERO, c_bg());
        // macOS 标题栏区域：与顶栏同色，红绿灯按钮浮在上面
        if self.titlebar_inset > 0.0 {
            egui::TopBottomPanel::top("mac_titlebar")
                .exact_height(self.titlebar_inset)
                .show_separator_line(false)
                .frame(egui::Frame::none().fill(c_panel()))
                .show(ctx, |_| {});
        }
        self.poll_scan(ctx);
        // 支持 ⌘Q / Ctrl+Q 退出，避免 macOS 上缺少退出入口
        let quit_shortcut = ctx.input(|i| {
            i.key_pressed(egui::Key::Q)
                && (i.modifiers.command || i.modifiers.mac_cmd || i.modifiers.ctrl)
        });
        if quit_shortcut {
            self.quitting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // 开着桌面小盾时，关闭主窗口只是隐藏它：进程与小盾继续工作，单击小盾再叫回来
        if ctx.input(|i| i.viewport().close_requested())
            && self.settings_draft.desktop_pet
            && !self.quitting
            && self.doc_shots.is_none()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        // eframe 画完第一帧会强制显示主窗口，所以后台启动要在之后再隐藏；没开小盾时照常显示
        if std::mem::take(&mut self.start_hidden) && self.settings_draft.desktop_pet {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        if !self.settings_draft.desktop_pet && pet::take_show_request() {
            pet::show_main(ctx);
        }
        if self.doc_shots.is_some() {
            self.doc_shots_step(ctx);
        }
        // 发现新版本：按配置主动推送一次（每个版本每次运行只推一次）
        let available = self.update_state.lock().ok().and_then(|g| match &*g {
            UpdateState::Available(info) => Some(info.clone()),
            _ => None,
        });
        if let Some(info) = &available {
            self.last_update_info = Some(info.clone());
            if self.update_notified.as_deref() != Some(info.latest.as_str()) {
                self.update_notified = Some(info.latest.clone());
                if self.settings_draft.update_notify
                    && self.settings_draft.notify_enabled
                    && !self.settings_draft.demo
                {
                    let event = if self.settings_draft.update_auto_install && update::installable(info)
                    {
                        "开始自动升级"
                    } else {
                        "发现新版本"
                    };
                    let settings = self.settings_draft.clone();
                    let info = info.clone();
                    std::thread::spawn(move || notify::maybe_notify_update(&settings, event, &info));
                }
            }
        }
        // 自动安装：仅对本机开放的验签更新触发一次，避免每帧重复启动
        if self.settings_draft.update_auto_install
            && !self.auto_upgrade_started
            && !self.settings_draft.demo
        {
            if let Some(info) = available.clone().filter(|i| update::installable(i)) {
                self.auto_upgrade_started = true;
                self.show_toast(format!("发现新版本 v{}，开始自动升级", info.latest), false);
                self.spawn_upgrade(info);
            }
        }
        // 升级完成：推送通知，并按配置无人值守重启
        let install_done = self
            .update_state
            .lock()
            .ok()
            .map(|g| matches!(&*g, UpdateState::Installing(p) if p.done))
            .unwrap_or(false);
        if install_done {
            if !self.upgrade_done_notified {
                self.upgrade_done_notified = true;
                if self.settings_draft.update_notify
                    && self.settings_draft.notify_enabled
                    && !self.settings_draft.demo
                {
                    if let Some(info) = self.last_update_info.clone() {
                        let settings = self.settings_draft.clone();
                        std::thread::spawn(move || {
                            notify::maybe_notify_update(&settings, "升级完成", &info)
                        });
                    }
                }
            }
            if self.settings_draft.update_auto_relaunch {
                let at = *self
                    .auto_relaunch_at
                    .get_or_insert_with(|| Instant::now() + Duration::from_secs(8));
                if Instant::now() >= at {
                    update::relaunch();
                }
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        } else {
            self.auto_relaunch_at = None;
        }
        let _ = self.draw_with_scroll_metrics(ctx);
    }
}




/// 应用图标（运行时写入 macOS Dock / 窗口图标，与 AppIcon.icns 保持一致）
fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../../assets/macos/icon.png"))
        .unwrap_or_default()
}

/// macOS 标题栏高度（截图模式不铺到标题栏下，保持截图尺寸与内容不变）
const TITLEBAR_INSET: f32 = 28.0;

fn titlebar_inset(shot_mode: bool) -> f32 {
    if cfg!(target_os = "macos") && !shot_mode {
        TITLEBAR_INSET
    } else {
        0.0
    }
}

pub fn run(shared: Arc<Mutex<Shared>>) -> Result<(), eframe::Error> {
    let shot_mode = std::env::var_os("RANSOM_GUARD_DOC_SHOTS").is_some();
    // 截图巡检可临时指定窗口尺寸（如 900x620），用于验证小窗口下的布局
    let shot_size = std::env::var("RANSOM_GUARD_DOC_SIZE")
        .ok()
        .and_then(|v| {
            let (w, h) = v.split_once('x')?;
            Some([w.trim().parse().ok()?, h.trim().parse().ok()?])
        })
        .unwrap_or([1680.0, 1000.0]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(if shot_mode {
            shot_size
        } else {
            [1280.0, 800.0]
        })
        .with_min_inner_size([800.0, 500.0])
        .with_maximized(!shot_mode && cfg!(target_os = "windows"))
        .with_active(true)
        .with_icon(app_icon())
        .with_title("Ransom Guard · 勒索防护预警中心")
        // 桌面小盾要透明：macOS 上绘图表面的透明能力由主窗口决定，主窗口也须声明透明
        .with_transparent(true);
    // 透明窗口的系统标题栏也会透明：macOS 让内容铺到标题栏下面，由界面自己画不透明的标题栏底（见 TITLEBAR_INSET）
    if titlebar_inset(shot_mode) > 0.0 {
        viewport = viewport.with_fullsize_content_view(true).with_titlebar_shown(false).with_title_shown(false);
    }

    if shot_mode {
        viewport = viewport.with_always_on_top();
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Ransom Guard",
        options,
        Box::new(move |cc| Box::new(RansomGuardApp::new(cc, shared))),
    )
}


























































































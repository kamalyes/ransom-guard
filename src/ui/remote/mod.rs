//! 远程面板模式 / Remote panel mode
//!
//! 面板只访问 Control 的 HTTP/JSON + SSE 接口，不直连 Master 或 Agent；
//! P8a 先提供 `--check` 联调输出与最小 egui 集群视图

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use egui::{Color32, ColorImage};
use serde::de::DeserializeOwned;

use crate::domain::protocol::*;

mod client;
mod labels;
mod style;
mod viewer;
#[allow(unused_imports)]
use self::{client::*, labels::*, style::*, viewer::*};
pub use self::client::RemoteOptions;
















/// 运行远程面板：`check=true` 时只读查询并打印联调摘要
pub fn run(options: RemoteOptions) -> Result<(), String> {
    let client = RemoteClient::new(&options)?;
    if options.check {
        let data = fetch_all(&client)?;
        let overview = data.overview.unwrap_or_default();
        let drift = data.drift.clone().unwrap_or_default();
        println!(
            "control={} agents={} online={} alerts={} open={} policies={} active_policy=v{} hunts={} commands={} audits={} remote_sessions={} drift_in_sync={} drift_pending={} drift_failed={}",
            options.control_url.trim_end_matches('/'),
            overview.total_agents,
            overview.online_agents,
            overview.total_alerts,
            overview.open_alerts,
            data.policies.len(),
            overview.active_policy_version,
            data.hunts.len(),
            data.commands.len(),
            data.audits.len(),
            data.remote_sessions.len(),
            drift.in_sync,
            drift.pending,
            drift.failed
        );
        for agent in data.agents.iter().take(10) {
            println!(
                "agent {} host={} os={}/{} status={} policy=v{} alerts={}",
                agent.agent_id,
                agent.hostname,
                agent.os,
                agent.arch,
                agent_status_label(agent.status),
                agent.policy_version,
                agent.alert_count
            );
        }
        for alert in data.alerts.iter().take(10) {
            let attack = if alert.attack.is_empty() {
                String::new()
            } else {
                format!(" attack={}", alert.attack.join(","))
            };
            println!(
                "alert {} [{}] agent={} status={}{} title={}",
                alert.alert_uuid,
                severity_label(alert.severity),
                alert.agent_id,
                alert_status_label(alert.status),
                attack,
                alert.title
            );
        }
        for hunt in data.hunts.iter().take(5) {
            println!(
                "hunt {} status={} targets={}/{} results={} query={}",
                hunt.hunt_id,
                hunt_status_label(hunt.status),
                hunt.completed_targets,
                hunt.total_targets,
                hunt.result_count,
                hunt.query
            );
        }
        for cmd in data.commands.iter().take(5) {
            let detail = if !cmd.error.trim().is_empty() {
                &cmd.error
            } else {
                &cmd.result
            };
            println!(
                "command {} agent={} kind={} status={} approved_by={} detail={}",
                cmd.command_id,
                cmd.agent_id,
                command_kind_label(cmd.kind),
                command_status_label(cmd.status),
                cmd.approved_by,
                detail
            );
        }
        for rec in data.audits.iter().take(5) {
            println!(
                "audit seq={} actor={} action={} target={} hash={}",
                rec.seq,
                rec.actor,
                rec.action,
                rec.target,
                rec.hash.chars().take(12).collect::<String>()
            );
        }
        return Ok(());
    }

    let data = Arc::new(Mutex::new(PanelData::default()));
    let poll_client = client.clone();
    let poll_data = data.clone();
    thread::spawn(move || loop {
        let next = match fetch_all(&poll_client) {
            Ok(d) => d,
            Err(e) => PanelData {
                error: Some(e),
                ..Default::default()
            },
        };
        if let Ok(mut guard) = poll_data.lock() {
            *guard = next;
        }
        thread::sleep(Duration::from_secs(2));
    });

    let control_url = options.control_url.clone();
    let app_data = data.clone();
    let app_client = client.clone();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0, 680.0])
            .with_min_inner_size([760.0, 480.0])
            .with_maximized(cfg!(target_os = "windows"))
            .with_title("Ransom Guard · 集群控制台（Control）"),
        ..Default::default()
    };
    eframe::run_native(
        "Ransom Guard Control",
        native_options,
        Box::new(move |cc| {
            setup_remote_style(&cc.egui_ctx);
            Box::new(RemoteApp {
                data: app_data,
                control_url,
                client: app_client,
                remote_sessions: Vec::new(),
                remote_action_error: None,
                remote_reason: String::new(),
                remote_ttl_secs: 300,
                remote_auto_approve: false,
                remote_input_enabled: true,
                remote_agent_id: String::new(),
                viewer: None,
            })
        }),
    )
    .map_err(|e| format!("启动远程面板失败: {e}"))
}












enum RemoteAction {
    Create,
    Approve { session_id: String, approve: bool },
    Close { session_id: String },
    Connect(RemoteSession),
    Disconnect,
}

struct RemoteApp {
    data: Arc<Mutex<PanelData>>,
    control_url: String,
    client: RemoteClient,
    remote_sessions: Vec<RemoteSession>,
    remote_action_error: Option<String>,
    remote_reason: String,
    remote_ttl_secs: u32,
    remote_auto_approve: bool,
    remote_input_enabled: bool,
    remote_agent_id: String,
    viewer: Option<RemoteViewer>,
}

/// 远程面板定时重绘间隔：Windows 软件 OpenGL 下进一步降低重绘频率
#[cfg(target_os = "windows")]
const REMOTE_REPAINT_MS: u64 = 2000;
#[cfg(not(target_os = "windows"))]
const REMOTE_REPAINT_MS: u64 = 1000;

impl eframe::App for RemoteApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let repaint_ms = if self.viewer.is_some() { 80 } else { REMOTE_REPAINT_MS };
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));
        let (overview, agents, alerts, policies, drift, hunts, commands, audits, remote_sessions, error) = {
            let d = self.data.lock().unwrap();
            (
                d.overview.clone(),
                d.agents.clone(),
                d.alerts.clone(),
                d.policies.clone(),
                d.drift.clone(),
                d.hunts.clone(),
                d.commands.clone(),
                d.audits.clone(),
                d.remote_sessions.clone(),
                d.error.clone(),
            )
        };
        self.remote_sessions = remote_sessions.clone();
        if let Some(viewer) = &self.viewer {
            let still_active = remote_sessions.iter().any(|s| {
                s.session_id == viewer.session_id
                    && RemoteSessionStatus::try_from(s.status)
                        .map(|st| st == RemoteSessionStatus::Active)
                        .unwrap_or(false)
            });
            if !still_active && !remote_sessions.is_empty() {
                self.remote_action_error = Some(format!(
                    "远程桌面会话 {} 已结束",
                    viewer.session_id
                ));
                self.viewer = None;
            }
        }

        egui::TopBottomPanel::top("remote_header")
            .exact_height(62.0)
            .frame(egui::Frame::none().fill(PANEL))
            .show(ctx, |ui| {
                let r = ui.max_rect();
                ui.painter().line_segment(
                    [r.left_bottom(), r.right_bottom()],
                    egui::Stroke::new(1.0_f32, BORDER),
                );
                ui.horizontal_centered(|ui| {
                    ui.add_space(18.0);
                    let (lr, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
                    let p = ui.painter();
                    p.rect_filled(lr, egui::Rounding::same(10.0), ACCENT);
                    p.text(
                        lr.center(),
                        egui::Align2::CENTER_CENTER,
                        "RG",
                        egui::FontId::proportional(14.0),
                        Color32::from_rgb(7, 15, 29),
                    );
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            egui::RichText::new("RansomGuard 集群控制台")
                                .size(16.5)
                                .strong()
                                .color(TEXT),
                        );
                        ui.label(
                            egui::RichText::new("Control 无状态边缘 · 面板仅访问 Control API")
                                .size(10.5)
                                .color(MUTED),
                        );
                    });
                    ui.add_space(14.0);
                    if let Some(err) = &error {
                        rchip(ui, "Control 连接异常", RED);
                        let _ = err;
                    } else if overview.is_some() {
                        rchip(ui, "实时同步", GREEN);
                    } else {
                        rchip(ui, "连接中…", AMBER);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(18.0);
                        egui::Frame::none()
                            .fill(CARD)
                            .rounding(egui::Rounding::same(9.0))
                            .stroke(egui::Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!("Control · {}", self.control_url))
                                        .monospace()
                                        .size(10.5)
                                        .color(MUTED),
                                );
                            });
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(RBG))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_source("remote_main_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.add_space(16.0);
                            ui.vertical(|ui| {
                                ui.set_width((ui.available_width() - 16.0).max(220.0));
                                if let Some(err) = &error {
                                    egui::Frame::none()
                                        .fill(with_alpha(RED, 24))
                                        .rounding(egui::Rounding::same(10.0))
                                        .stroke(egui::Stroke::new(1.0_f32, with_alpha(RED, 120)))
                                        .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "连接 Control 失败：{err}"
                                                ))
                                                .size(12.0)
                                                .color(RED),
                                            );
                                        });
                                    ui.add_space(10.0);
                                }

                                if let Some(ov) = &overview {
                                    ui.columns(4, |cols| {
                                        remote_stat(
                                            &mut cols[0],
                                            format!("{}/{}", ov.online_agents, ov.total_agents),
                                            "在线 Agent",
                                            GREEN,
                                            format!("共 {} 台纳管终端", ov.total_agents),
                                        );
                                        remote_stat(
                                            &mut cols[1],
                                            format!("{}", ov.total_alerts),
                                            "告警总数",
                                            if ov.open_alerts > 0 { RED } else { ACCENT },
                                            format!("未确认 {}", ov.open_alerts),
                                        );
                                        remote_stat(
                                            &mut cols[2],
                                            format!("v{}", ov.active_policy_version),
                                            "生效策略版本",
                                            ACCENT,
                                            format!("策略版本 {} 个", policies.len()),
                                        );
                                        remote_stat(
                                            &mut cols[3],
                                            format!("{}", policies.len()),
                                            "策略总数",
                                            BLUE,
                                            "Master 状态中心（P8b）".into(),
                                        );
                                    });
                                } else if error.is_none() {
                                    ui.horizontal(|ui| {
                                        ui.add(egui::Spinner::new().size(18.0).color(ACCENT));
                                        ui.label(
                                            egui::RichText::new("正在从 Control 拉取集群数据…")
                                                .size(12.5)
                                                .color(MUTED),
                                        );
                                    });
                                }
                                ui.add_space(10.0);

                                let mut remote_actions: Vec<RemoteAction> = Vec::new();
                                remote_card(ui, &format!("远程桌面（{}）", remote_sessions.len()), |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(egui::RichText::new("目标 Agent").size(11.5).color(MUTED));
                                        let selected_label = if self.remote_agent_id.trim().is_empty() {
                                            "选择在线 Agent".to_string()
                                        } else {
                                            self.remote_agent_id.clone()
                                        };
                                        egui::ComboBox::from_id_source("remote_agent_combo")
                                            .selected_text(selected_label)
                                            .width(190.0)
                                            .show_ui(ui, |ui| {
                                                for a in &agents {
                                                    let online = AgentStatus::try_from(a.status)
                                                        .map(|s| s == AgentStatus::Online)
                                                        .unwrap_or(false);
                                                    if online {
                                                        ui.selectable_value(
                                                            &mut self.remote_agent_id,
                                                            a.agent_id.clone(),
                                                            format!("{} ({})", a.agent_id, a.hostname),
                                                        );
                                                    }
                                                }
                                            });
                                        ui.label(egui::RichText::new("理由").size(11.5).color(MUTED));
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.remote_reason)
                                                .desired_width(170.0)
                                                .hint_text("排障 / 支持"),
                                        );
                                        ui.label(egui::RichText::new("TTL 秒").size(11.5).color(MUTED));
                                        ui.add(
                                            egui::DragValue::new(&mut self.remote_ttl_secs)
                                                .clamp_range(30..=3600)
                                                .speed(10.0),
                                        );
                                        ui.checkbox(&mut self.remote_auto_approve, "自动批准");
                                        ui.checkbox(&mut self.remote_input_enabled, "允许键鼠");
                                        let can_create = !self.remote_agent_id.trim().is_empty();
                                        if ui
                                            .add_enabled(can_create, egui::Button::new("发起远程桌面"))
                                            .clicked()
                                        {
                                            remote_actions.push(RemoteAction::Create);
                                        }
                                    });
                                    ui.add_space(4.0);
                                    if let Some(err) = &self.remote_action_error {
                                        ui.label(egui::RichText::new(err).size(11.5).color(RED));
                                    }
                                    if remote_sessions.is_empty() {
                                        ui.label(
                                            egui::RichText::new("暂无远程桌面会话，选择在线 Agent 发起申请")
                                                .size(12.0)
                                                .color(MUTED),
                                        );
                                        return;
                                    }
                                    egui::Grid::new("remote_sessions_grid")
                                        .num_columns(8)
                                        .spacing([14.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "会话");
                                            rgrid_header(ui, "Agent");
                                            rgrid_header(ui, "状态");
                                            rgrid_header(ui, "申请人 / 审批人");
                                            rgrid_header(ui, "画面");
                                            rgrid_header(ui, "帧");
                                            rgrid_header(ui, "原因");
                                            rgrid_header(ui, "操作");
                                            ui.end_row();
                                            for s in &remote_sessions {
                                                ui.label(
                                                    egui::RichText::new(&s.session_id)
                                                        .size(11.0)
                                                        .color(TEXT)
                                                        .monospace(),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&s.agent_id)
                                                        .size(11.5)
                                                        .color(MUTED),
                                                );
                                                let status = RemoteSessionStatus::try_from(s.status)
                                                    .unwrap_or(RemoteSessionStatus::Unspecified);
                                                let col = match status {
                                                    RemoteSessionStatus::Active => GREEN,
                                                    RemoteSessionStatus::PendingApproval => AMBER,
                                                    RemoteSessionStatus::Failed
                                                    | RemoteSessionStatus::Rejected
                                                    | RemoteSessionStatus::Expired => RED,
                                                    _ => MUTED,
                                                };
                                                rbadge(ui, remote_status_label(s.status), col);
                                                let approver = if s.approved_by.trim().is_empty() {
                                                    "-"
                                                } else {
                                                    s.approved_by.as_str()
                                                };
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{} / {}",
                                                        s.requested_by, approver
                                                    ))
                                                    .size(11.0)
                                                    .color(MUTED),
                                                );
                                                let size = if s.width > 0 && s.height > 0 {
                                                    format!("{}x{}", s.width, s.height)
                                                } else {
                                                    "-".to_string()
                                                };
                                                ui.label(
                                                    egui::RichText::new(size)
                                                        .size(11.0)
                                                        .color(MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(s.frame_seq.to_string())
                                                        .size(11.0)
                                                        .color(ACCENT),
                                                );
                                                let detail = if !s.error.trim().is_empty() {
                                                    s.error.as_str()
                                                } else {
                                                    s.reason.as_str()
                                                };
                                                ui.label(
                                                    egui::RichText::new(detail)
                                                        .size(11.0)
                                                        .color(MUTED),
                                                );
                                                ui.horizontal(|ui| match status {
                                                    RemoteSessionStatus::PendingApproval => {
                                                        if ui.button("批准").clicked() {
                                                            remote_actions.push(RemoteAction::Approve {
                                                                session_id: s.session_id.clone(),
                                                                approve: true,
                                                            });
                                                        }
                                                        if ui.button("拒绝").clicked() {
                                                            remote_actions.push(RemoteAction::Approve {
                                                                session_id: s.session_id.clone(),
                                                                approve: false,
                                                            });
                                                        }
                                                    }
                                                    RemoteSessionStatus::Active => {
                                                        let connected = self
                                                            .viewer
                                                            .as_ref()
                                                            .map(|v| v.session_id == s.session_id)
                                                            .unwrap_or(false);
                                                        if connected {
                                                            if ui.button("断开").clicked() {
                                                                remote_actions
                                                                    .push(RemoteAction::Disconnect);
                                                            }
                                                        } else if ui.button("连接").clicked() {
                                                            remote_actions.push(
                                                                RemoteAction::Connect(s.clone()),
                                                            );
                                                        }
                                                        if ui.button("关闭").clicked() {
                                                            remote_actions.push(RemoteAction::Close {
                                                                session_id: s.session_id.clone(),
                                                            });
                                                        }
                                                    }
                                                    _ => {}
                                                });
                                                ui.end_row();
                                            }
                                        });
                                });
                                for action in remote_actions {
                                    match action {
                                        RemoteAction::Create => {
                                            let agent_id = self.remote_agent_id.trim().to_string();
                                            if agent_id.is_empty() {
                                                self.remote_action_error =
                                                    Some("请选择在线 Agent".to_string());
                                                continue;
                                            }
                                            match self.client.create_remote_session(
                                                &agent_id,
                                                &self.remote_reason,
                                                self.remote_ttl_secs,
                                                self.remote_auto_approve,
                                                15,
                                                self.remote_input_enabled,
                                            ) {
                                                Ok(session) => {
                                                    self.remote_action_error = None;
                                                    self.remote_reason.clear();
                                                    if session.status
                                                        == RemoteSessionStatus::Active as i32
                                                    {
                                                        let viewer = RemoteViewer::start(
                                                            &self.client,
                                                            &session,
                                                        );
                                                        self.viewer = Some(viewer);
                                                    }
                                                }
                                                Err(e) => {
                                                    self.remote_action_error = Some(format!(
                                                        "发起远程桌面失败: {e}"
                                                    ))
                                                }
                                            }
                                        }
                                        RemoteAction::Approve {
                                            session_id,
                                            approve,
                                        } => match self.client.approve_remote_session(
                                            &session_id, approve, "",
                                        ) {
                                            Ok(session) => {
                                                self.remote_action_error = None;
                                                if approve
                                                    && session.status
                                                        == RemoteSessionStatus::Active as i32
                                                {
                                                    let viewer = RemoteViewer::start(
                                                        &self.client,
                                                        &session,
                                                    );
                                                    self.viewer = Some(viewer);
                                                }
                                            }
                                            Err(e) => {
                                                self.remote_action_error =
                                                    Some(format!("审批失败: {e}"))
                                            }
                                        },
                                        RemoteAction::Close { session_id } => {
                                            match self.client.close_remote_session(&session_id, "")
                                            {
                                                Ok(_) => {
                                                    self.remote_action_error = None;
                                                    if self
                                                        .viewer
                                                        .as_ref()
                                                        .map(|v| v.session_id == session_id)
                                                        .unwrap_or(false)
                                                    {
                                                        self.viewer = None;
                                                    }
                                                }
                                                Err(e) => {
                                                    self.remote_action_error =
                                                        Some(format!("关闭会话失败: {e}"))
                                                }
                                            }
                                        }
                                        RemoteAction::Connect(session) => {
                                            let viewer =
                                                RemoteViewer::start(&self.client, &session);
                                            self.viewer = Some(viewer);
                                            self.remote_action_error = None;
                                        }
                                        RemoteAction::Disconnect => {
                                            self.viewer = None;
                                        }
                                    }
                                }
                                ui.add_space(10.0);

                                remote_card(ui, &format!("Agent 列表（{}）", agents.len()), |ui| {
                                    if agents.is_empty() {
                                        ui.label(
                                            egui::RichText::new("暂无 Agent 上报，请先启动 ransom-guard --mode agent 连接 Master / Control")
                                                .size(12.0)
                                                .color(MUTED),
                                        );
                                        return;
                                    }
                                    egui::Grid::new("remote_agents_grid")
                                        .num_columns(6)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "Agent");
                                            rgrid_header(ui, "主机");
                                            rgrid_header(ui, "系统");
                                            rgrid_header(ui, "状态");
                                            rgrid_header(ui, "策略");
                                            rgrid_header(ui, "告警数");
                                            ui.end_row();
                                            for a in &agents {
                                                ui.label(
                                                    egui::RichText::new(&a.agent_id)
                                                        .size(12.0)
                                                        .color(TEXT),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&a.hostname)
                                                        .size(12.0)
                                                        .color(TEXT),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!("{}/{}", a.os, a.arch))
                                                        .size(11.5)
                                                        .color(MUTED),
                                                );
                                                let online = AgentStatus::try_from(a.status)
                                                    .map(|s| s == AgentStatus::Online)
                                                    .unwrap_or(false);
                                                rbadge(
                                                    ui,
                                                    agent_status_label(a.status),
                                                    if online { GREEN } else { MUTED },
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!("v{}", a.policy_version))
                                                        .size(11.5)
                                                        .color(ACCENT),
                                                );
                                                ui.label(
                                                    egui::RichText::new(a.alert_count.to_string())
                                                        .size(12.0)
                                                        .color(if a.alert_count > 0 { AMBER } else { MUTED }),
                                                );
                                                ui.end_row();
                                            }
                                        });
                                });
                                ui.add_space(10.0);

                                remote_card(ui, &format!("告警（{}）", alerts.len()), |ui| {
                                    if alerts.is_empty() {
                                        ui.label(
                                            egui::RichText::new("暂无告警，集群运行平稳")
                                                .size(12.0)
                                                .color(MUTED),
                                        );
                                        return;
                                    }
                                    egui::Grid::new("remote_alerts_grid")
                                        .num_columns(5)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "级别");
                                            rgrid_header(ui, "Agent");
                                            rgrid_header(ui, "类别");
                                            rgrid_header(ui, "标题");
                                            rgrid_header(ui, "状态");
                                            ui.end_row();
                                            for a in &alerts {
                                                let col = match Severity::try_from(a.severity).unwrap_or(Severity::Info) {
                                                    Severity::Critical => RED,
                                                    Severity::High => ACCENT,
                                                    Severity::Medium => AMBER,
                                                    _ => MUTED,
                                                };
                                                rbadge(ui, severity_label(a.severity), col);
                                                ui.label(
                                                    egui::RichText::new(&a.agent_id)
                                                        .size(11.5)
                                                        .color(MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&a.category)
                                                        .size(11.5)
                                                        .color(MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&a.title)
                                                        .size(12.0)
                                                        .color(TEXT),
                                                );
                                                let open = AlertStatus::try_from(a.status)
                                                    .map(|s| s == AlertStatus::Open)
                                                    .unwrap_or(false);
                                                rbadge(
                                                    ui,
                                                    alert_status_label(a.status),
                                                    if open { AMBER } else { GREEN },
                                                );
                                                ui.end_row();
                                            }
                                        });
                                });
                                ui.add_space(10.0);

                                let drift_summary = drift
                                    .as_ref()
                                    .map(|d| {
                                        format!(
                                            "生效 v{} · 已同步 {} / 等待 {} / 失败 {}",
                                            d.active_version, d.in_sync, d.pending, d.failed
                                        )
                                    })
                                    .unwrap_or_else(|| "暂无漂移数据".to_string());
                                remote_card(ui, &format!("策略漂移（{drift_summary}）"), |ui| {
                                    let Some(d) = &drift else {
                                        ui.label(egui::RichText::new("暂无策略漂移数据").size(12.0).color(MUTED));
                                        return;
                                    };
                                    if d.agents.is_empty() {
                                        ui.label(egui::RichText::new("暂无 Agent 同步记录").size(12.0).color(MUTED));
                                        return;
                                    }
                                    egui::Grid::new("remote_drift_grid")
                                        .num_columns(5)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "Agent");
                                            rgrid_header(ui, "已应用");
                                            rgrid_header(ui, "生效版本");
                                            rgrid_header(ui, "状态");
                                            rgrid_header(ui, "原因");
                                            ui.end_row();
                                            for a in &d.agents {
                                                ui.label(egui::RichText::new(&a.agent_id).size(12.0).color(TEXT));
                                                ui.label(egui::RichText::new(format!("v{}", a.applied_version)).size(11.5).color(ACCENT));
                                                ui.label(egui::RichText::new(format!("v{}", a.active_version)).size(11.5).color(MUTED));
                                                let (col, label) = match PolicySyncState::try_from(a.state).unwrap_or(PolicySyncState::Unspecified) {
                                                    PolicySyncState::InSync => (GREEN, "已同步"),
                                                    PolicySyncState::Failed => (RED, "失败"),
                                                    _ => (AMBER, sync_state_label(a.state)),
                                                };
                                                rbadge(ui, label, col);
                                                ui.label(egui::RichText::new(&a.last_error).size(11.5).color(MUTED));
                                                ui.end_row();
                                            }
                                        });
                                });
                                ui.add_space(10.0);

                                remote_card(ui, &format!("Hunt 任务（{}）", hunts.len()), |ui| {
                                    if hunts.is_empty() {
                                        ui.label(egui::RichText::new("暂无 Hunt 任务").size(12.0).color(MUTED));
                                        return;
                                    }
                                    egui::Grid::new("remote_hunts_grid")
                                        .num_columns(5)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "Hunt");
                                            rgrid_header(ui, "查询");
                                            rgrid_header(ui, "状态");
                                            rgrid_header(ui, "进度");
                                            rgrid_header(ui, "命中");
                                            ui.end_row();
                                            for h in &hunts {
                                                ui.label(egui::RichText::new(&h.hunt_id).size(11.5).color(TEXT).monospace());
                                                ui.label(egui::RichText::new(&h.query).size(11.5).color(TEXT));
                                                let col = match HuntStatus::try_from(h.status).unwrap_or(HuntStatus::Unspecified) {
                                                    HuntStatus::Completed => GREEN,
                                                    HuntStatus::Failed | HuntStatus::Expired => RED,
                                                    HuntStatus::Partial => AMBER,
                                                    _ => BLUE,
                                                };
                                                rbadge(ui, hunt_status_label(h.status), col);
                                                ui.label(egui::RichText::new(format!("{}/{}", h.completed_targets, h.total_targets)).size(11.5).color(MUTED));
                                                ui.label(egui::RichText::new(h.result_count.to_string()).size(11.5).color(ACCENT));
                                                ui.end_row();
                                            }
                                        });
                                });
                                ui.add_space(10.0);

                                remote_card(ui, &format!("处置命令（{}）", commands.len()), |ui| {
                                    if commands.is_empty() {
                                        ui.label(egui::RichText::new("暂无处置命令").size(12.0).color(MUTED));
                                        return;
                                    }
                                    egui::Grid::new("remote_commands_grid")
                                        .num_columns(6)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "命令");
                                            rgrid_header(ui, "Agent");
                                            rgrid_header(ui, "类型");
                                            rgrid_header(ui, "状态");
                                            rgrid_header(ui, "审批");
                                            rgrid_header(ui, "结果 / 原因");
                                            ui.end_row();
                                            for c in &commands {
                                                ui.label(egui::RichText::new(&c.command_id).size(11.5).color(TEXT).monospace());
                                                ui.label(egui::RichText::new(&c.agent_id).size(11.5).color(MUTED));
                                                ui.label(egui::RichText::new(command_kind_label(c.kind)).size(11.5).color(TEXT));
                                                let col = match CommandStatus::try_from(c.status).unwrap_or(CommandStatus::Unspecified) {
                                                    CommandStatus::Succeeded => GREEN,
                                                    CommandStatus::Failed | CommandStatus::Rejected | CommandStatus::Expired => RED,
                                                    CommandStatus::PendingApproval => AMBER,
                                                    _ => BLUE,
                                                };
                                                rbadge(ui, command_status_label(c.status), col);
                                                let approver = if c.approved_by.trim().is_empty() { "-" } else { c.approved_by.as_str() };
                                                ui.label(egui::RichText::new(approver).size(11.5).color(MUTED));
                                                let detail = if !c.error.trim().is_empty() { &c.error } else { &c.result };
                                                ui.label(egui::RichText::new(detail).size(11.5).color(MUTED));
                                                ui.end_row();
                                            }
                                        });
                                });
                                ui.add_space(10.0);

                                remote_card(ui, &format!("审计链（最近 {} 条）", audits.len()), |ui| {
                                    if audits.is_empty() {
                                        ui.label(egui::RichText::new("暂无审计记录").size(12.0).color(MUTED));
                                        return;
                                    }
                                    egui::Grid::new("remote_audit_grid")
                                        .num_columns(5)
                                        .spacing([18.0, 8.0])
                                        .striped(true)
                                        .show(ui, |ui| {
                                            rgrid_header(ui, "序号");
                                            rgrid_header(ui, "操作者");
                                            rgrid_header(ui, "动作");
                                            rgrid_header(ui, "对象");
                                            rgrid_header(ui, "哈希");
                                            ui.end_row();
                                            for r in &audits {
                                                ui.label(egui::RichText::new(r.seq.to_string()).size(11.5).color(MUTED));
                                                ui.label(egui::RichText::new(&r.actor).size(11.5).color(TEXT));
                                                ui.label(egui::RichText::new(&r.action).size(11.5).color(ACCENT));
                                                ui.label(egui::RichText::new(&r.target).size(11.5).color(MUTED));
                                                ui.label(egui::RichText::new(r.hash.chars().take(12).collect::<String>()).size(11.0).color(MUTED).monospace());
                                                ui.end_row();
                                            }
                                        });
                                });
                            });
                        });
                        ui.add_space(16.0);
                    });
            });

        if self.viewer.is_some() {
            self.render_viewer(ctx);
        }
    }
}

impl RemoteApp {
    fn render_viewer(&mut self, ctx: &egui::Context) {
        let mut disconnect = false;
        let mut close = false;
        {
            let Some(viewer) = self.viewer.as_mut() else {
                return;
            };
            egui::Window::new(format!(
                "远程桌面 · {} · {}",
                viewer.agent_id, viewer.session_id
            ))
            .collapsible(false)
            .resizable(true)
            .default_size([960.0, 640.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let hint = if viewer.input_enabled {
                        "键鼠已开启，点击画面获取键盘焦点"
                    } else {
                        "只看模式"
                    };
                    ui.label(egui::RichText::new(hint).size(11.5).color(MUTED));
                    if ui.button("断开").clicked() {
                        disconnect = true;
                    }
                    if ui.button("关闭会话").clicked() {
                        close = true;
                    }
                });
                let err = viewer.error.lock().ok().and_then(|g| g.clone());
                if let Some(e) = err {
                    ui.label(egui::RichText::new(e).size(11.5).color(RED));
                }
                let new_frame = {
                    let guard = viewer.frame.lock().unwrap();
                    match &*guard {
                        Some((seq, img)) if *seq != viewer.last_seq => Some((*seq, img.clone())),
                        _ => None,
                    }
                };
                if let Some((seq, img)) = new_frame {
                    viewer.last_seq = seq;
                    match &mut viewer.texture {
                        Some(tex) => tex.set(img, egui::TextureOptions::LINEAR),
                        None => {
                            viewer.texture = Some(ctx.load_texture(
                                "remote_frame",
                                img,
                                egui::TextureOptions::LINEAR,
                            ))
                        }
                    }
                }
                if let Some(tex) = &viewer.texture {
                    let size = tex.size_vec2();
                    let max_w = ui.available_width().clamp(200.0, 1000.0);
                    let max_h = 540.0_f32;
                    let scale = (max_w / size.x.max(1.0))
                        .min(max_h / size.y.max(1.0))
                        .clamp(0.1, 1.0);
                    let display = size * scale;
                    let (rect, _) = ui.allocate_exact_size(display, egui::Sense::hover());
                    let id = ui.make_persistent_id("remote_canvas");
                    let response = ui.interact(rect, id, egui::Sense::click_and_drag());
                    ui.painter().image(
                        tex.id(),
                        rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                    if response.clicked() {
                        ui.memory_mut(|m| m.request_focus(id));
                    }
                    handle_remote_input(
                        ui,
                        viewer,
                        rect,
                        &response,
                        (size.x as u32, size.y as u32),
                    );
                } else {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0).color(ACCENT));
                        ui.label(
                            egui::RichText::new("等待首帧画面…").size(12.0).color(MUTED),
                        );
                    });
                }
            });
        }
        if disconnect {
            self.viewer = None;
        }
        if close {
            if let Some(viewer) = &self.viewer {
                let sid = viewer.session_id.clone();
                match self.client.close_remote_session(&sid, "") {
                    Ok(_) => self.viewer = None,
                    Err(e) => {
                        self.remote_action_error = Some(format!("关闭会话失败: {e}"));
                    }
                }
            }
        }
    }
}

// 远程面板主题色








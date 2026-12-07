//! 远程面板模式 / Remote panel mode
//!
//! 面板只访问 Control 的 HTTP/JSON + SSE 接口，不直连 Master 或 Agent；
//! P8a 先提供 `--check` 联调输出与最小 egui 集群视图

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use egui::Color32;
use serde::de::DeserializeOwned;

use crate::protocol::*;

#[derive(Clone, Debug)]
pub struct RemoteOptions {
    pub control_url: String,
    pub token: Option<String>,
    /// Control HTTPS 自签 CA 证书路径
    pub control_ca: Option<String>,
    pub check: bool,
}

impl Default for RemoteOptions {
    fn default() -> Self {
        Self {
            control_url: "http://127.0.0.1:8284".to_string(),
            token: None,
            control_ca: None,
            check: false,
        }
    }
}

#[derive(Clone)]
struct RemoteClient {
    base: String,
    token: Option<String>,
    ca_pem: Option<Vec<u8>>,
}

impl RemoteClient {
    fn new(options: &RemoteOptions) -> Result<Self, String> {
        let ca_pem = match options
            .control_ca
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(path) => Some(
                std::fs::read(path)
                    .map_err(|e| format!("读取 Control CA 证书 {path} 失败: {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            base: options.control_url.trim_end_matches('/').to_string(),
            token: options.token.clone().filter(|t| !t.trim().is_empty()),
            ca_pem,
        })
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let url = format!("{}{}", self.base, path);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = crate::core::http::get_with_ca(
            &url,
            &headers,
            2 * 1024 * 1024,
            self.ca_pem.as_deref(),
        )?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}: {}", resp.status, resp.text()));
        }
        resp.json::<T>()
    }

    fn overview(&self) -> Result<Overview, String> {
        self.get("/api/v1/overview")
    }

    fn agents(&self) -> Result<Vec<AgentSummary>, String> {
        let resp: ListAgentsResponse = self.get("/api/v1/agents")?;
        Ok(resp.agents)
    }

    fn alerts(&self) -> Result<Vec<AlertSummary>, String> {
        let resp: ListAlertsResponse = self.get("/api/v1/alerts?limit=100")?;
        Ok(resp.alerts)
    }

    fn policies(&self) -> Result<Vec<PolicyVersion>, String> {
        let resp: ListPoliciesResponse = self.get("/api/v1/policies")?;
        Ok(resp.policies)
    }

    fn drift(&self) -> Result<PolicyDrift, String> {
        self.get("/api/v1/policies/drift")
    }

    fn hunts(&self) -> Result<Vec<HuntTask>, String> {
        let resp: ListHuntsResponse = self.get("/api/v1/hunts")?;
        Ok(resp.hunts)
    }

    fn commands(&self) -> Result<Vec<CommandTask>, String> {
        let resp: ListCommandsResponse = self.get("/api/v1/commands?limit=100")?;
        Ok(resp.commands)
    }

    fn audits(&self) -> Result<Vec<AuditRecord>, String> {
        let resp: ListAuditResponse = self.get("/api/v1/audit?limit=100")?;
        Ok(resp.records)
    }
}

struct PanelData {
    overview: Option<Overview>,
    agents: Vec<AgentSummary>,
    alerts: Vec<AlertSummary>,
    policies: Vec<PolicyVersion>,
    drift: Option<PolicyDrift>,
    hunts: Vec<HuntTask>,
    commands: Vec<CommandTask>,
    audits: Vec<AuditRecord>,
    error: Option<String>,
}

impl Default for PanelData {
    fn default() -> Self {
        Self {
            overview: None,
            agents: Vec::new(),
            alerts: Vec::new(),
            policies: Vec::new(),
            drift: None,
            hunts: Vec::new(),
            commands: Vec::new(),
            audits: Vec::new(),
            error: None,
        }
    }
}

fn fetch_all(client: &RemoteClient) -> Result<PanelData, String> {
    Ok(PanelData {
        overview: Some(client.overview()?),
        agents: client.agents()?,
        alerts: client.alerts()?,
        policies: client.policies()?,
        drift: Some(client.drift()?),
        hunts: client.hunts()?,
        commands: client.commands()?,
        audits: client.audits()?,
        error: None,
    })
}

fn hunt_status_label(value: i32) -> &'static str {
    match HuntStatus::try_from(value).unwrap_or(HuntStatus::Unspecified) {
        HuntStatus::Pending => "等待",
        HuntStatus::Running => "执行中",
        HuntStatus::Completed => "已完成",
        HuntStatus::Partial => "部分完成",
        HuntStatus::Failed => "失败",
        HuntStatus::Expired => "已过期",
        HuntStatus::Unspecified => "未知",
    }
}

fn command_status_label(value: i32) -> &'static str {
    match CommandStatus::try_from(value).unwrap_or(CommandStatus::Unspecified) {
        CommandStatus::PendingApproval => "待审批",
        CommandStatus::Approved => "已批准",
        CommandStatus::Sent => "已下发",
        CommandStatus::Succeeded => "成功",
        CommandStatus::Failed => "失败",
        CommandStatus::Rejected => "已拒绝",
        CommandStatus::Expired => "已过期",
        CommandStatus::Unspecified => "未知",
    }
}

fn command_kind_label(value: i32) -> &'static str {
    match CommandKind::try_from(value).unwrap_or(CommandKind::Unspecified) {
        CommandKind::KillProcess => "结束进程",
        CommandKind::BlockIp => "封禁 IP",
        CommandKind::CollectForensics => "采集取证",
        CommandKind::Unspecified => "未知",
    }
}

fn sync_state_label(value: i32) -> &'static str {
    match PolicySyncState::try_from(value).unwrap_or(PolicySyncState::Unspecified) {
        PolicySyncState::InSync => "已同步",
        PolicySyncState::Pending => "等待",
        PolicySyncState::Failed => "失败",
        PolicySyncState::Unspecified => "未知",
    }
}

fn severity_label(value: i32) -> &'static str {
    match Severity::try_from(value).unwrap_or(Severity::Unspecified) {
        Severity::Critical => "严重",
        Severity::High => "高危",
        Severity::Medium => "中危",
        Severity::Info => "提示",
        Severity::Unspecified => "未知",
    }
}

fn agent_status_label(value: i32) -> &'static str {
    match AgentStatus::try_from(value).unwrap_or(AgentStatus::Unspecified) {
        AgentStatus::Online => "在线",
        AgentStatus::Offline => "离线",
        AgentStatus::Unspecified => "未知",
    }
}

fn alert_status_label(value: i32) -> &'static str {
    match AlertStatus::try_from(value).unwrap_or(AlertStatus::Unspecified) {
        AlertStatus::Open => "未确认",
        AlertStatus::Acknowledged => "已确认",
        AlertStatus::Unspecified => "未知",
    }
}

/// 运行远程面板：`check=true` 时只读查询并打印联调摘要
pub fn run(options: RemoteOptions) -> Result<(), String> {
    let client = RemoteClient::new(&options)?;
    if options.check {
        let data = fetch_all(&client)?;
        let overview = data.overview.unwrap_or_default();
        let drift = data.drift.clone().unwrap_or_default();
        println!(
            "control={} agents={} online={} alerts={} open={} policies={} active_policy=v{} hunts={} commands={} audits={} drift_in_sync={} drift_pending={} drift_failed={}",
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
            })
        }),
    )
    .map_err(|e| format!("启动远程面板失败: {e}"))
}

struct RemoteApp {
    data: Arc<Mutex<PanelData>>,
    control_url: String,
}

/// 远程面板定时重绘间隔：Windows 软件 OpenGL 下进一步降低重绘频率
#[cfg(target_os = "windows")]
const REMOTE_REPAINT_MS: u64 = 2000;
#[cfg(not(target_os = "windows"))]
const REMOTE_REPAINT_MS: u64 = 1000;

impl eframe::App for RemoteApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(REMOTE_REPAINT_MS));
        let (overview, agents, alerts, policies, drift, hunts, commands, audits, error) = {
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
                d.error.clone(),
            )
        };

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

                                remote_card(ui, &format!("Agent 列表（{}）", agents.len()), |ui| {
                                    if agents.is_empty() {
                                        ui.label(
                                            egui::RichText::new("暂无 Agent 上报，请先启动 ransom-guard-agent 连接 Master / Control")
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
    }
}

// 远程面板主题色
const RBG: Color32 = Color32::from_rgb(11, 17, 31);
const PANEL: Color32 = Color32::from_rgb(8, 12, 24);
const CARD: Color32 = Color32::from_rgb(17, 25, 44);
const CARD2: Color32 = Color32::from_rgb(24, 35, 58);
const CARD_HOVER: Color32 = Color32::from_rgb(31, 45, 74);
const BORDER: Color32 = Color32::from_rgb(38, 53, 82);
const TEXT: Color32 = Color32::from_rgb(236, 242, 250);
const MUTED: Color32 = Color32::from_rgb(145, 163, 190);
const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);
const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
const AMBER: Color32 = Color32::from_rgb(251, 191, 36);
const RED: Color32 = Color32::from_rgb(248, 113, 113);
const BLUE: Color32 = Color32::from_rgb(96, 165, 250);

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn rchip(ui: &mut egui::Ui, text: &str, col: Color32) {
    egui::Frame::none()
        .fill(with_alpha(col, 24))
        .rounding(egui::Rounding::same(11.0))
        .stroke(egui::Stroke::new(1.0_f32, with_alpha(col, 95)))
        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.0, col);
                ui.label(egui::RichText::new(text).size(10.8).strong().color(col));
            });
        });
}

fn rbadge(ui: &mut egui::Ui, text: &str, col: Color32) {
    egui::Frame::none()
        .fill(with_alpha(col, 24))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(10.5).strong().color(col));
        });
}

fn rgrid_header(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(10.5).strong().color(MUTED));
}

fn remote_card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(CARD)
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 12.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, egui::Rounding::same(2.0), ACCENT);
                    ui.add_space(2.0);
                    ui.label(egui::RichText::new(title).size(12.5).strong().color(TEXT));
                });
                ui.add_space(8.0);
            }
            add(ui);
        });
}

fn remote_stat(ui: &mut egui::Ui, value: String, label: &str, color: Color32, sub: String) {
    egui::Frame::none()
        .fill(CARD)
        .rounding(egui::Rounding::same(12.0))
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(label).size(11.5).strong().color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                    let p = ui.painter();
                    p.circle_filled(r.center(), 11.0, with_alpha(color, 28));
                    p.circle_filled(r.center(), 3.5, color);
                });
            });
            ui.add_space(3.0);
            ui.label(egui::RichText::new(value).size(26.0).strong().color(color));
            ui.label(egui::RichText::new(sub).size(11.0).color(MUTED));
        });
}

fn setup_remote_style(ctx: &egui::Context) {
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
                fonts.families.entry(fam).or_default().insert(0, "cjk".into());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = RBG;
    v.window_fill = CARD;
    v.extreme_bg_color = CARD2;
    v.faint_bg_color = CARD;
    v.window_rounding = egui::Rounding::same(12.0);
    v.window_stroke = egui::Stroke::new(1.0_f32, BORDER);
    v.selection.bg_fill = with_alpha(ACCENT, 60);
    v.hyperlink_color = ACCENT;
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = egui::Rounding::same(8.0);
    }
    v.widgets.inactive.bg_fill = CARD2;
    v.widgets.inactive.weak_bg_fill = CARD2;
    v.widgets.hovered.bg_fill = CARD_HOVER;
    v.widgets.hovered.weak_bg_fill = CARD_HOVER;
    v.widgets.active.bg_fill = with_alpha(ACCENT, 50);
    v.widgets.active.weak_bg_fill = with_alpha(ACCENT, 50);
    style.visuals = v;
    ctx.set_style(style);
}

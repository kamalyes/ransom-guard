//! Control HTTP 路由与转发 / Control HTTP routes and forwarding

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tonic::transport::Channel;

use crate::domain::protocol::control_service_client::ControlServiceClient;
use crate::domain::protocol::*;

use super::auth::Identity;
use super::{auth, errors, proxy, sse, web, AppState, ControlOptions};

pub async fn router(options: ControlOptions) -> Result<Router, String> {
    let client = proxy::connect(&options.master_addr, Some(&options.master_tls)).await?;
    let auth = auth::load_auth_mode(options.token.clone(), options.auth_config.as_deref())?;
    match &auth {
        auth::AuthMode::Open => println!("control auth: open (未配置 token / auth-config)"),
        auth::AuthMode::LegacyToken(_) => println!("control auth: legacy token (admin)"),
        auth::AuthMode::Rbac(rbac) => println!(
            "control auth: rbac (tokens={}, oidc={})",
            rbac.token_count(),
            rbac.oidc_enabled()
        ),
    }
    let state = AppState { client, auth };
    let app = Router::new()
        .route("/", get(web::index))
        .route("/console", get(web::index))
        .route("/devices", get(web::index))
        .route("/sessions", get(web::index))
        .route("/alerts", get(web::index))
        .route("/commands", get(web::index))
        .route("/audit", get(web::index))
        .route("/assets/*path", get(web::asset))
        .route("/favicon.ico", get(favicon))
        .route("/api/v1/healthz", get(healthz))
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/agents", get(list_agents))
        .route("/api/v1/agents/:agent_id", get(get_agent))
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/alerts/:alert_uuid/ack", post(ack_alert))
        .route("/api/v1/policies", get(list_policies).post(publish_policy))
        .route("/api/v1/policies/rollback", post(rollback_policy))
        .route("/api/v1/policies/drift", get(policy_drift))
        .route("/api/v1/hunts", get(list_hunts).post(create_hunt))
        .route("/api/v1/hunts/:hunt_id", get(get_hunt))
        .route("/api/v1/commands", get(list_commands).post(create_command))
        .route("/api/v1/commands/debug", post(debug_command))
        .route("/api/v1/commands/:command_id", get(get_command))
        .route("/api/v1/commands/:command_id/approve", post(approve_command))
        .route(
            "/api/v1/remote/sessions",
            get(list_remote_sessions).post(create_remote_session),
        )
        .route("/api/v1/remote/sessions/:session_id", get(get_remote_session))
        .route(
            "/api/v1/remote/sessions/:session_id/approve",
            post(approve_remote_session),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/close",
            post(close_remote_session),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/frame",
            get(get_remote_frame),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/frame.bin",
            get(get_remote_frame_bin),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/input",
            post(send_remote_input),
        )
        .route("/api/v1/remote/devices", get(list_remote_devices))
        .route(
            "/api/v1/remote/device-info/:agent_id",
            post(collect_device_info),
        )
        .route(
            "/api/v1/remote/access/:agent_id",
            get(get_remote_access).post(set_remote_access),
        )
        .route("/api/v1/remote/quick-connect", post(quick_connect_remote))
        .route(
            "/api/v1/remote/sessions/:session_id/files",
            get(list_remote_files),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/files/download",
            get(download_remote_file),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/files/upload",
            post(upload_remote_file),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/shell",
            post(open_remote_shell),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/shell/:shell_id/input",
            post(send_remote_shell_input),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/shell/:shell_id/output",
            get(read_remote_shell_output),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/shell/:shell_id/close",
            post(close_remote_shell),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/shell/:shell_id/resize",
            post(resize_remote_shell),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/media",
            get(get_remote_media).post(start_remote_media),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/media/stop",
            post(stop_remote_media),
        )
        .route(
            "/api/v1/remote/sessions/:session_id/media/send",
            post(send_remote_media),
        )
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/retention", get(get_retention))
        .route("/api/v1/retention/run", post(run_retention))
        .route("/api/v1/stream", get(stream))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_token,
        ))
        .with_state(state);
    Ok(app)
}

async fn favicon() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn healthz(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.get_overview(GetOverviewRequest {}).await {
        Ok(_) => Json(json!({"status": "ok", "master": "ok"})).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "degraded", "master": e.message()})),
        )
            .into_response(),
    }
}

async fn overview(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.get_overview(GetOverviewRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AgentQuery {
    pub status: Option<String>,
}

async fn list_agents(State(state): State<AppState>, Query(query): Query<AgentQuery>) -> Response {
    let status = match query.status.as_deref() {
        None | Some("") | Some("all") => AgentStatus::Unspecified,
        Some("online") => AgentStatus::Online,
        Some("offline") => AgentStatus::Offline,
        Some(_) => {
            return errors::json_error(
                StatusCode::BAD_REQUEST,
                "status 仅支持 online / offline / all",
            )
        }
    };
    let mut client = state.client.clone();
    match client
        .list_agents(ListAgentsRequest {
            status: status as i32,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn get_agent(State(state): State<AppState>, Path(agent_id): Path<String>) -> Response {
    let mut client = state.client.clone();
    match client.get_agent(GetAgentRequest { agent_id }).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AlertQuery {
    pub agent_id: Option<String>,
    pub min_severity: Option<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
}

fn parse_severity(raw: &str) -> Result<Severity, String> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "all" => Ok(Severity::Unspecified),
        "info" => Ok(Severity::Info),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(format!("min_severity 非法: {other}")),
    }
}

fn parse_alert_status(raw: &str) -> Result<AlertStatus, String> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "all" => Ok(AlertStatus::Unspecified),
        "open" => Ok(AlertStatus::Open),
        "acknowledged" => Ok(AlertStatus::Acknowledged),
        other => Err(format!("status 非法: {other}")),
    }
}

async fn list_alerts(State(state): State<AppState>, Query(query): Query<AlertQuery>) -> Response {
    let min_severity = match parse_severity(query.min_severity.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let status = match parse_alert_status(query.status.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let req = ListAlertsRequest {
        agent_id: query.agent_id.unwrap_or_default(),
        min_severity: min_severity as i32,
        status: status as i32,
        limit: query.limit.unwrap_or(0),
    };
    let mut client = state.client.clone();
    match client.list_alerts(req).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn ack_alert(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(alert_uuid): Path<String>,
) -> Response {
    let actor = identity.actor("");
    let mut client = state.client.clone();
    match client
        .ack_alert(AckAlertRequest { alert_uuid, actor })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn list_policies(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.list_policies(ListPoliciesRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn publish_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(mut req): Json<PublishPolicyRequest>,
) -> Response {
    req.actor = identity.actor(&req.actor);
    let mut client = state.client.clone();
    match client.publish_policy(req).await {
        Ok(resp) => (StatusCode::CREATED, Json(resp.into_inner())).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

fn value_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn value_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn value_string_map(v: Option<&Value>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(Value::Object(map)) = v {
        for (k, val) in map {
            let s = match val {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => continue,
                other => other.to_string(),
            };
            out.insert(k.clone(), s);
        }
    }
    out
}

fn parse_command_kind(v: Option<&Value>) -> Result<CommandKind, String> {
    match v {
        Some(Value::Number(n)) => {
            let code = n.as_i64().unwrap_or(0) as i32;
            CommandKind::try_from(code).map_err(|_| format!("kind 非法: {code}"))
        }
        Some(Value::String(s)) => {
            let key = s.trim().to_ascii_lowercase();
            match key.as_str() {
                "" => Ok(CommandKind::Unspecified),
                "kill_process" | "command_kind_kill_process" => Ok(CommandKind::KillProcess),
                "block_ip" | "command_kind_block_ip" => Ok(CommandKind::BlockIp),
                "collect_forensics" | "command_kind_collect_forensics" => {
                    Ok(CommandKind::CollectForensics)
                }
                "run_script" | "command_kind_run_script" => Ok(CommandKind::RunScript),
                "collect_device_info" | "command_kind_collect_device_info" => {
                    Ok(CommandKind::CollectDeviceInfo)
                }
                other => Err(format!("kind 非法: {other}")),
            }
        }
        None => Ok(CommandKind::Unspecified),
        _ => Err("kind 必须是字符串或枚举数字".into()),
    }
}

fn parse_command_status(raw: &str) -> Result<CommandStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(CommandStatus::Unspecified),
        "pending_approval" | "pending" => Ok(CommandStatus::PendingApproval),
        "approved" => Ok(CommandStatus::Approved),
        "sent" => Ok(CommandStatus::Sent),
        "succeeded" | "success" => Ok(CommandStatus::Succeeded),
        "failed" => Ok(CommandStatus::Failed),
        "rejected" => Ok(CommandStatus::Rejected),
        "expired" => Ok(CommandStatus::Expired),
        other => Err(format!("status 非法: {other}")),
    }
}

async fn rollback_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let target_version = body
        .get("targetVersion")
        .or_else(|| body.get("target_version"))
        .and_then(value_u64)
        .unwrap_or(0);
    let raw_actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("anonymous");
    let actor = identity.actor(raw_actor);
    let mut client = state.client.clone();
    match client
        .rollback_policy(RollbackPolicyRequest {
            target_version,
            actor,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn policy_drift(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.get_policy_drift(GetPolicyDriftRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn list_hunts(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.list_hunts(ListHuntsRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn create_hunt(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let query = body
        .get("query")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("anonymous");
    let actor = identity.actor(raw_actor);
    let expires_at_unix = body
        .get("expiresAtUnix")
        .or_else(|| body.get("expires_at_unix"))
        .and_then(value_u64)
        .map(|v| v as i64)
        .unwrap_or(0);
    let selector = match body.get("selector") {
        Some(Value::Object(sel)) => {
            let target_all = sel
                .get("targetAll")
                .or_else(|| sel.get("target_all"))
                .map(value_bool)
                .unwrap_or(false);
            let labels = value_string_map(sel.get("labels"));
            let agent_ids = sel
                .get("agentIds")
                .or_else(|| sel.get("agent_ids"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            Some(HuntSelector {
                target_all,
                labels,
                agent_ids,
            })
        }
        _ => None,
    };
    let mut client = state.client.clone();
    match client
        .create_hunt(CreateHuntRequest {
            query,
            selector,
            actor,
            expires_at_unix,
        })
        .await
    {
        Ok(resp) => (StatusCode::CREATED, Json(resp.into_inner())).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn get_hunt(State(state): State<AppState>, Path(hunt_id): Path<String>) -> Response {
    let mut client = state.client.clone();
    match client.get_hunt(GetHuntRequest { hunt_id }).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct CommandQuery {
    pub agent_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<u32>,
}

async fn list_commands(
    State(state): State<AppState>,
    Query(query): Query<CommandQuery>,
) -> Response {
    let status = match parse_command_status(query.status.as_deref().unwrap_or("")) {
        Ok(v) => v,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let mut client = state.client.clone();
    match client
        .list_commands(ListCommandsRequest {
            agent_id: query.agent_id.unwrap_or_default(),
            status: status as i32,
            limit: query.limit.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn create_command(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let kind = match parse_command_kind(body.get("kind")) {
        Ok(k) => k,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let agent_id = body
        .get("agentId")
        .or_else(|| body.get("agent_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let params = value_string_map(body.get("params"));
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("anonymous");
    let actor = identity.actor(raw_actor);
    let ttl_secs = body
        .get("ttlSecs")
        .or_else(|| body.get("ttl_secs"))
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let auto_approve = body
        .get("autoApprove")
        .or_else(|| body.get("auto_approve"))
        .map(value_bool)
        .unwrap_or(false);
    let mut client = state.client.clone();
    match client
        .create_command(CreateCommandRequest {
            agent_id,
            kind: kind as i32,
            params,
            reason,
            actor,
            ttl_secs,
            auto_approve,
        })
        .await
    {
        Ok(resp) => (StatusCode::CREATED, Json(resp.into_inner())).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

/// 等待命令进入终态或超时，返回当前命令快照
/// [EN] Wait until the command reaches a terminal state or times out, returning the latest snapshot
async fn wait_command_done(
    client: &mut ControlServiceClient<Channel>,
    created: &CommandTask,
    timeout_secs: u64,
) -> Response {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut current = created.clone();
    loop {
        let status = CommandStatus::try_from(current.status).unwrap_or(CommandStatus::Unspecified);
        if matches!(
            status,
            CommandStatus::Succeeded
                | CommandStatus::Failed
                | CommandStatus::Rejected
                | CommandStatus::Expired
        ) {
            return Json(current).into_response();
        }
        if tokio::time::Instant::now() >= deadline {
            return Json(current).into_response();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        match client
            .get_command(GetCommandRequest {
                command_id: created.command_id.clone(),
            })
            .await
        {
            Ok(resp) => current = resp.into_inner(),
            Err(e) => return errors::grpc_error(e),
        }
    }
}

/// 调试运行自定义脚本：需要审批权限，自动放行并等待执行结果，返回日志与设备信息
/// [EN] Debug-run a custom script: requires approve permission, auto-approves and waits for logs and device info
async fn debug_command(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let agent_id = body
        .get("agentId")
        .or_else(|| body.get("agent_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if agent_id.is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "agentId 不能为空");
    }
    let mut params = value_string_map(body.get("params"));
    let language = body
        .get("language")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| params.get("language").cloned())
        .unwrap_or_default();
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| params.get("code").cloned())
        .unwrap_or_default();
    if language.trim().is_empty() || code.trim().is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "language 与 code 不能为空");
    }
    params.insert("language".to_string(), language);
    params.insert("code".to_string(), code);
    params.insert("debug".to_string(), "1".to_string());
    if let Some(secs) = body
        .get("timeoutSecs")
        .or_else(|| body.get("timeout_secs"))
        .and_then(value_u64)
    {
        params.insert("timeout_secs".to_string(), secs.min(300).to_string());
    }
    if let Some(args) = body.get("args").and_then(|v| v.as_str()) {
        params.insert("args".to_string(), args.to_string());
    }
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or("web console debug run");
    let actor = identity.actor("");
    let mut client = state.client.clone();
    let created = match client
        .create_command(CreateCommandRequest {
            agent_id,
            kind: CommandKind::RunScript as i32,
            params,
            reason: reason.to_string(),
            actor,
            ttl_secs: 120,
            auto_approve: true,
        })
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(e) => return errors::grpc_error(e),
    };
    wait_command_done(&mut client, &created, 20).await
}

/// 采集指定设备信息：自动下发采集命令并等待返回主机、系统、网络与运行时
/// [EN] Collect device info: auto-dispatch the collection command and wait for host, OS, network and runtimes
async fn collect_device_info(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(agent_id): Path<String>,
) -> Response {
    let agent_id = agent_id.trim().to_string();
    if agent_id.is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "agent_id 不能为空");
    }
    let mut client = state.client.clone();
    let created = match client
        .create_command(CreateCommandRequest {
            agent_id,
            kind: CommandKind::CollectDeviceInfo as i32,
            params: HashMap::new(),
            reason: "web console device info".to_string(),
            actor: identity.actor(""),
            ttl_secs: 60,
            auto_approve: true,
        })
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(e) => return errors::grpc_error(e),
    };
    wait_command_done(&mut client, &created, 8).await
}

async fn get_command(
    State(state): State<AppState>,
    Path(command_id): Path<String>,
) -> Response {
    let mut client = state.client.clone();
    match client.get_command(GetCommandRequest { command_id }).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn approve_command(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(command_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let raw_actor = body.get("actor").and_then(|v| v.as_str()).unwrap_or("");
    let actor = identity.actor_strict(raw_actor);
    let approve = body.get("approve").map(value_bool).unwrap_or(false);
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut client = state.client.clone();
    match client
        .approve_command(ApproveCommandRequest {
            command_id,
            actor,
            approve,
            reason,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteSessionQuery {
    pub agent_id: Option<String>,
    pub limit: Option<u32>,
}

async fn list_remote_sessions(
    State(state): State<AppState>,
    Query(query): Query<RemoteSessionQuery>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .list_remote_sessions(ListRemoteSessionsRequest {
            agent_id: query.agent_id.unwrap_or_default(),
            limit: query.limit.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn create_remote_session(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let agent_id = body
        .get("agentId")
        .or_else(|| body.get("agent_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("anonymous");
    let actor = identity.actor(raw_actor);
    let ttl_secs = body
        .get("ttlSecs")
        .or_else(|| body.get("ttl_secs"))
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let auto_approve = body
        .get("autoApprove")
        .or_else(|| body.get("auto_approve"))
        .map(value_bool)
        .unwrap_or(false);
    let fps = body
        .get("fps")
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let input_enabled = body
        .get("inputEnabled")
        .or_else(|| body.get("input_enabled"))
        .map(value_bool)
        .unwrap_or(true);
    let mut client = state.client.clone();
    match client
        .create_remote_session(CreateRemoteSessionRequest {
            agent_id,
            reason,
            actor,
            ttl_secs,
            auto_approve,
            fps,
            input_enabled,
        })
        .await
    {
        Ok(resp) => (StatusCode::CREATED, Json(resp.into_inner())).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn get_remote_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .get_remote_session(GetRemoteSessionRequest { session_id })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn approve_remote_session(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let raw_actor = body.get("actor").and_then(|v| v.as_str()).unwrap_or("");
    let actor = identity.actor_strict(raw_actor);
    let approve = body.get("approve").map(value_bool).unwrap_or(false);
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut client = state.client.clone();
    match client
        .approve_remote_session(ApproveRemoteSessionRequest {
            session_id,
            actor,
            approve,
            reason,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn close_remote_session(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let raw_actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("anonymous");
    let actor = identity.actor(raw_actor);
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut client = state.client.clone();
    match client
        .close_remote_session(CloseRemoteSessionRequest {
            session_id,
            actor,
            reason,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteFrameQuery {
    pub after_seq: Option<u64>,
}

async fn get_remote_frame(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Query(query): Query<RemoteFrameQuery>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .get_remote_frame(GetRemoteFrameRequest {
            session_id,
            after_seq: query.after_seq.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

fn sniff_image_mime(data: &[u8]) -> &'static str {
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if data.starts_with(&[0x89, 0x50, 0x4e, 0x47]) {
        "image/png"
    } else {
        "application/octet-stream"
    }
}

/// 二进制画面帧：避免 base64 膨胀与 JSON 解析，配合前端 Blob URL 直接渲染
async fn get_remote_frame_bin(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Query(query): Query<RemoteFrameQuery>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .get_remote_frame(GetRemoteFrameRequest {
            session_id,
            after_seq: query.after_seq.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => {
            let frame = resp.into_inner();
            let mut headers = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_str(&frame.seq.to_string()) {
                headers.insert("x-frame-seq", value);
            }
            if let Ok(value) = HeaderValue::from_str(&frame.width.to_string()) {
                headers.insert("x-frame-width", value);
            }
            if let Ok(value) = HeaderValue::from_str(&frame.height.to_string()) {
                headers.insert("x-frame-height", value);
            }
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if frame.data.is_empty() {
                return (StatusCode::NO_CONTENT, headers).into_response();
            }
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(sniff_image_mime(&frame.data)),
            );
            (StatusCode::OK, headers, Bytes::from(frame.data)).into_response()
        }
        Err(e) => errors::grpc_error(e),
    }
}

async fn send_remote_input(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let event_value = body.get("event").cloned().unwrap_or(body);
    let event: RemoteInputEvent = match serde_json::from_value(event_value) {
        Ok(ev) => ev,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &format!("远程输入事件非法: {e}")),
    };
    let raw_actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .send_remote_input(SendRemoteInputRequest {
            session_id,
            event: Some(event),
            actor: raw_actor,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn list_remote_devices(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.list_remote_devices(ListRemoteDevicesRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn get_remote_access(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .get_remote_access(GetRemoteAccessRequest { agent_id })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn set_remote_access(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(agent_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let enabled = body.get("enabled").map(value_bool).unwrap_or(true);
    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rotate = body
        .get("rotate")
        .map(value_bool)
        .unwrap_or(password.trim().is_empty());
    let ttl_secs = body
        .get("ttlSecs")
        .or_else(|| body.get("ttl_secs"))
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let one_time = body
        .get("oneTime")
        .or_else(|| body.get("one_time"))
        .map(value_bool)
        .unwrap_or(false);
    let actor = identity.actor("admin");
    let mut client = state.client.clone();
    match client
        .set_remote_access(SetRemoteAccessRequest {
            agent_id,
            actor,
            enabled,
            password,
            rotate,
            ttl_secs,
            one_time,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn quick_connect_remote(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(body): Json<Value>,
) -> Response {
    let device_code = body
        .get("deviceCode")
        .or_else(|| body.get("device_code"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ttl_secs = body
        .get("ttlSecs")
        .or_else(|| body.get("ttl_secs"))
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let fps = body
        .get("fps")
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let input_enabled = body
        .get("inputEnabled")
        .or_else(|| body.get("input_enabled"))
        .map(value_bool)
        .unwrap_or(true);
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .quick_connect_remote(QuickConnectRemoteRequest {
            device_code,
            password,
            reason,
            actor,
            ttl_secs,
            fps,
            input_enabled,
        })
        .await
    {
        Ok(resp) => (StatusCode::CREATED, Json(resp.into_inner())).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RemotePathQuery {
    pub path: Option<String>,
    pub offset: Option<u64>,
}

async fn list_remote_files(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Query(query): Query<RemotePathQuery>,
) -> Response {
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .list_remote_files(ListRemoteFilesRequest {
            session_id,
            actor,
            path: query.path.unwrap_or_default(),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn download_remote_file(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Query(query): Query<RemotePathQuery>,
) -> Response {
    let path = query.path.unwrap_or_default();
    if path.trim().is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "path 不能为空");
    }
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .download_remote_file(DownloadRemoteFileRequest {
            session_id,
            actor,
            path,
            offset: query.offset.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn upload_remote_file(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let path = body
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if path.trim().is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "path 不能为空");
    }
    let encoded = body
        .get("dataBase64")
        .or_else(|| body.get("data_base64"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let data = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(d) => d,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &format!("文件数据 base64 非法: {e}")),
    };
    let overwrite = body.get("overwrite").map(value_bool).unwrap_or(true);
    let offset = body
        .get("offset")
        .and_then(value_u64)
        .unwrap_or(0);
    let eof = body.get("eof").map(value_bool).unwrap_or(true);
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .upload_remote_file(UploadRemoteFileRequest {
            session_id,
            actor,
            path,
            data,
            overwrite,
            offset,
            eof,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn open_remote_shell(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let cols = body
        .get("cols")
        .and_then(value_u64)
        .unwrap_or(120)
        .min(u32::MAX as u64) as u32;
    let rows = body
        .get("rows")
        .and_then(value_u64)
        .unwrap_or(40)
        .min(u32::MAX as u64) as u32;
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .open_remote_shell(OpenRemoteShellRequest {
            session_id,
            actor,
            cols,
            rows,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn send_remote_shell_input(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path((session_id, shell_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let encoded = body
        .get("dataBase64")
        .or_else(|| body.get("data_base64"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let data = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(d) => d,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &format!("终端输入 base64 非法: {e}")),
    };
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .send_remote_shell_input(SendRemoteShellInputRequest {
            session_id,
            shell_id,
            actor,
            data,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ShellOutputQuery {
    pub after: Option<u64>,
}

async fn read_remote_shell_output(
    State(state): State<AppState>,
    Path((session_id, shell_id)): Path<(String, String)>,
    Query(query): Query<ShellOutputQuery>,
) -> Response {
    let mut client = state.client.clone();
    match client
        .read_remote_shell_output(ReadRemoteShellOutputRequest {
            session_id,
            shell_id,
            after: query.after.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn close_remote_shell(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path((session_id, shell_id)): Path<(String, String)>,
) -> Response {
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .close_remote_shell(CloseRemoteShellRequest {
            session_id,
            shell_id,
            actor,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn resize_remote_shell(
    State(state): State<AppState>,
    Path((session_id, shell_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let cols = body
        .get("cols")
        .and_then(value_u64)
        .unwrap_or(120)
        .min(u32::MAX as u64) as u32;
    let rows = body
        .get("rows")
        .and_then(value_u64)
        .unwrap_or(40)
        .min(u32::MAX as u64) as u32;
    let mut client = state.client.clone();
    match client
        .resize_remote_shell(ResizeRemoteShellRequest {
            session_id,
            shell_id,
            cols,
            rows,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

fn parse_media_kind(raw: Option<&Value>) -> Result<RemoteMediaKind, String> {
    let text = match raw {
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0).to_string(),
        _ => String::new(),
    };
    match text.as_str() {
        "camera" | "video" | "1" | "remote_media_kind_camera" => Ok(RemoteMediaKind::Camera),
        "mic" | "microphone" | "audio" | "2" | "remote_media_kind_microphone" => {
            Ok(RemoteMediaKind::Microphone)
        }
        "operator_camera" | "operator_video" | "3" | "remote_media_kind_operator_camera" => {
            Ok(RemoteMediaKind::OperatorCamera)
        }
        "operator_mic" | "operator_microphone" | "4"
        | "remote_media_kind_operator_microphone" => Ok(RemoteMediaKind::OperatorMicrophone),
        other => Err(format!("媒体类型非法: {other}")),
    }
}

async fn start_remote_media(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let kind = match parse_media_kind(body.get("kind")) {
        Ok(k) => k,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let fps = body
        .get("fps")
        .and_then(value_u64)
        .unwrap_or(2)
        .min(u32::MAX as u64) as u32;
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .start_remote_media(StartRemoteMediaRequest {
            session_id,
            actor,
            kind: kind as i32,
            fps,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn stop_remote_media(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let kind = match parse_media_kind(body.get("kind")) {
        Ok(k) => k,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .stop_remote_media(StopRemoteMediaRequest {
            session_id,
            actor,
            kind: kind as i32,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn send_remote_media(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let kind = match parse_media_kind(body.get("kind")) {
        Ok(k) => k,
        Err(e) => return errors::json_error(StatusCode::BAD_REQUEST, &e),
    };
    if !matches!(
        kind,
        RemoteMediaKind::OperatorCamera | RemoteMediaKind::OperatorMicrophone
    ) {
        return errors::json_error(
            StatusCode::BAD_REQUEST,
            "媒体上行仅支持操作端摄像头或麦克风",
        );
    }
    let encoded = body
        .get("data")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("data_base64").and_then(|v| v.as_str()))
        .unwrap_or("");
    if encoded.is_empty() {
        return errors::json_error(StatusCode::BAD_REQUEST, "媒体数据不能为空");
    }
    let data = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(data) => data,
        Err(e) => {
            return errors::json_error(
                StatusCode::BAD_REQUEST,
                &format!("媒体数据 base64 非法: {e}"),
            )
        }
    };
    let width = body
        .get("width")
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let height = body
        .get("height")
        .and_then(value_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let mime = body
        .get("mime")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let actor = identity.actor("anonymous");
    let mut client = state.client.clone();
    match client
        .send_remote_media(SendRemoteMediaRequest {
            session_id,
            actor,
            kind: kind as i32,
            data,
            width,
            height,
            mime,
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RemoteMediaQuery {
    pub kind: Option<String>,
    pub after_seq: Option<u64>,
}

async fn get_remote_media(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Query(query): Query<RemoteMediaQuery>,
) -> Response {
    let kind = match query.kind.as_deref() {
        Some("camera") | Some("video") | Some("1") => RemoteMediaKind::Camera,
        Some("mic") | Some("microphone") | Some("audio") | Some("2") => {
            RemoteMediaKind::Microphone
        }
        other => {
            return errors::json_error(
                StatusCode::BAD_REQUEST,
                &format!("媒体类型非法: {}", other.unwrap_or("")),
            )
        }
    };
    let mut client = state.client.clone();
    match client
        .get_remote_media(GetRemoteMediaRequest {
            session_id,
            kind: kind as i32,
            after_seq: query.after_seq.unwrap_or(0),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<u32>,
    pub actor: Option<String>,
    pub action: Option<String>,
}

async fn list_audit(State(state): State<AppState>, Query(query): Query<AuditQuery>) -> Response {
    let mut client = state.client.clone();
    match client
        .list_audit(ListAuditRequest {
            limit: query.limit.unwrap_or(0),
            actor: query.actor.unwrap_or_default(),
            action: query.action.unwrap_or_default(),
        })
        .await
    {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn stream(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    sse::watch_stream(&mut client).await
}

async fn get_retention(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.get_retention(GetRetentionRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

async fn run_retention(State(state): State<AppState>) -> Response {
    let mut client = state.client.clone();
    match client.run_retention(RunRetentionRequest {}).await {
        Ok(resp) => Json(resp.into_inner()).into_response(),
        Err(e) => errors::grpc_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_enums() {
        assert_eq!(parse_severity("critical").unwrap(), Severity::Critical);
        assert_eq!(parse_severity("").unwrap(), Severity::Unspecified);
        assert!(parse_severity("bad").is_err());
        assert_eq!(parse_alert_status("open").unwrap(), AlertStatus::Open);
        assert!(parse_alert_status("closed").is_err());
        assert_eq!(parse_command_status("approved").unwrap(), CommandStatus::Approved);
        assert_eq!(parse_command_status("").unwrap(), CommandStatus::Unspecified);
        assert!(parse_command_status("bad").is_err());
        assert_eq!(
            parse_command_kind(Some(&json!("kill_process"))).unwrap(),
            CommandKind::KillProcess
        );
        assert_eq!(
            parse_command_kind(Some(&json!("COMMAND_KIND_BLOCK_IP"))).unwrap(),
            CommandKind::BlockIp
        );
        assert_eq!(
            parse_command_kind(Some(&json!("run_script"))).unwrap(),
            CommandKind::RunScript
        );
        assert_eq!(
            parse_command_kind(Some(&json!("collect_device_info"))).unwrap(),
            CommandKind::CollectDeviceInfo
        );
        assert!(parse_command_kind(Some(&json!("nope"))).is_err());
    }

    #[test]
    fn parses_body_helpers() {
        assert_eq!(value_u64(&json!("12")), Some(12));
        assert_eq!(value_u64(&json!(7)), Some(7));
        assert!(value_bool(&json!("true")));
        assert!(!value_bool(&json!("false")));
        let map = value_string_map(Some(&json!({"pid": 42, "label": "x"})));
        assert_eq!(map.get("pid").map(String::as_str), Some("42"));
        assert_eq!(map.get("label").map(String::as_str), Some("x"));
    }
}

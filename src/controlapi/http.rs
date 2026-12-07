//! Control HTTP 路由与转发 / Control HTTP routes and forwarding

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::protocol::*;

use super::auth::Identity;
use super::{auth, errors, proxy, sse, AppState, ControlOptions};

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
        .route("/api/v1/commands/:command_id", get(get_command))
        .route("/api/v1/commands/:command_id/approve", post(approve_command))
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/retention", get(get_retention))
        .route("/api/v1/retention/run", post(run_retention))
        .route("/api/v1/stream", get(stream))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_token,
        ))
        .with_state(state);
    Ok(app)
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

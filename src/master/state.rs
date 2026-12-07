//! Master 状态与调度中心 / Master state machine and scheduler (P8b)
//!
//! 内存索引 + 可选 PostgreSQL 写穿：存储写入成功后才更新内存并广播事件；
//! 存储异常返回明确 gRPC 错误，不伪造成功回执

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tonic::{Code, Status};

use crate::protocol::*;

use super::store::{LoadedData, PgStore};

/// 超过该秒数未心跳视为离线
pub const AGENT_OFFLINE_TIMEOUT_SECS: i64 = 15;
/// 审计哈希链创世值
pub const AUDIT_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const EVENT_CAPACITY: usize = 512;
const ALERT_PAGE_MAX: u32 = 500;
const RECENT_ALERT_LIMIT: usize = 20;
const LIST_LIMIT_DEFAULT: usize = 100;
const LIST_LIMIT_MAX: usize = 500;
const DEFAULT_COMMAND_TTL_SECS: i64 = 300;
const MAX_COMMAND_TTL_SECS: i64 = 86_400;
const DEFAULT_HUNT_TTL_SECS: i64 = 3600;
const MAX_AGENT_AUDIT_BATCH: usize = 200;

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 领域错误：由 gRPC 服务统一映射为明确的状态码
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    Invalid(String),
    NotFound(String),
    PermissionDenied(String),
    FailedPrecondition(String),
    Storage(String),
}

impl StateError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Self::Storage(msg.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(m)
            | Self::NotFound(m)
            | Self::PermissionDenied(m)
            | Self::FailedPrecondition(m)
            | Self::Storage(m) => m,
        }
    }

    pub fn to_status(&self) -> Status {
        match self {
            Self::Invalid(m) => Status::invalid_argument(m.clone()),
            Self::NotFound(m) => Status::not_found(m.clone()),
            Self::PermissionDenied(m) => Status::permission_denied(m.clone()),
            Self::FailedPrecondition(m) => Status::failed_precondition(m.clone()),
            Self::Storage(m) => Status::unavailable(m.clone()),
        }
    }

    pub fn code(&self) -> Code {
        self.to_status().code()
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for StateError {}

#[derive(Clone)]
pub struct SharedState {
    inner: Arc<Mutex<Inner>>,
}

/// 保留策略配置（Master 后台清理与手动清理共用）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionConfig {
    pub alerts_days: u32,
    pub audit_days: u32,
    pub commands_days: u32,
    pub hunts_days: u32,
    pub interval_secs: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            alerts_days: 30,
            audit_days: 90,
            commands_days: 90,
            hunts_days: 30,
            interval_secs: 3600,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PolicyState {
    ack_version: u64,
    error: String,
    reported_at: i64,
}

struct Inner {
    store: Option<PgStore>,
    agents: HashMap<String, AgentSummary>,
    policy_states: HashMap<String, PolicyState>,
    alerts: Vec<AlertSummary>,
    /// (agent_id, alert_uuid) 幂等键
    alert_keys: HashSet<(String, String)>,
    policies: Vec<PolicyVersion>,
    next_policy_version: u64,
    hunts: Vec<HuntTask>,
    hunt_results: Vec<HuntResultChunk>,
    commands: Vec<CommandTask>,
    audits: Vec<AuditRecord>,
    audit_last_hash: String,
    audit_last_seq: u64,
    audit_anchor_seq: u64,
    audit_anchor_hash: String,
    agent_audit_seen: HashSet<(String, String)>,
    retention: RetentionConfig,
    last_retention: Option<RetentionReport>,
    events: broadcast::Sender<ControlEvent>,
}

impl Inner {
    fn from_loaded(store: Option<PgStore>, loaded: LoadedData, events: broadcast::Sender<ControlEvent>) -> Self {
        let mut agents = HashMap::new();
        let mut policy_states = HashMap::new();
        for sa in loaded.agents {
            let id = sa.summary.agent_id.clone();
            policy_states.insert(
                id.clone(),
                PolicyState {
                    ack_version: sa.policy_ack_version,
                    error: sa.policy_error,
                    reported_at: sa.policy_reported_at,
                },
            );
            agents.insert(id, sa.summary);
        }
        let alert_keys = loaded
            .alerts
            .iter()
            .map(|a| (a.agent_id.clone(), a.alert_uuid.clone()))
            .collect();
        let next_policy_version = loaded.policies.iter().map(|p| p.version).max().unwrap_or(0) + 1;
        let (audit_anchor_seq, audit_anchor_hash) = loaded
            .audit_anchor
            .unwrap_or((0, AUDIT_GENESIS.to_string()));
        let audit_last_seq = loaded
            .audits
            .last()
            .map(|a| a.seq)
            .unwrap_or(audit_anchor_seq);
        let audit_last_hash = loaded
            .audits
            .last()
            .map(|a| a.hash.clone())
            .unwrap_or_else(|| audit_anchor_hash.clone());
        let agent_audit_seen = loaded.agent_audits.into_iter().collect();
        Self {
            store,
            agents,
            policy_states,
            alerts: loaded.alerts,
            alert_keys,
            policies: loaded.policies,
            next_policy_version,
            hunts: loaded.hunts,
            hunt_results: loaded.hunt_results,
            commands: loaded.commands,
            audits: loaded.audits,
            audit_last_hash,
            audit_last_seq,
            audit_anchor_seq,
            audit_anchor_hash,
            agent_audit_seen,
            retention: RetentionConfig::default(),
            last_retention: None,
            events,
        }
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 离线判定
pub fn is_offline(last_seen_unix: i64, now_unix: i64) -> bool {
    now_unix.saturating_sub(last_seen_unix) > AGENT_OFFLINE_TIMEOUT_SECS
}

fn effective_status(agent: &AgentSummary, now: i64) -> AgentStatus {
    if is_offline(agent.last_seen_unix, now) {
        AgentStatus::Offline
    } else {
        AgentStatus::Online
    }
}

fn severity_key(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "info",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
        Severity::Unspecified => "unspecified",
    }
}

fn severity_value(sev: Severity) -> i32 {
    sev as i32
}

fn truncate_text(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// 生成带前缀的唯一标识（Hunt / Command）
pub fn gen_token(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(count.to_be_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("{prefix}-{}", &digest[..16])
}

/// 生成命令一次性 nonce（32 位十六进制）
pub fn gen_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(b"nonce");
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(count.to_be_bytes());
    format!("{:x}", hasher.finalize())
}

/// 计算策略内容哈希
pub fn policy_hash(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// 计算单条审计记录哈希
pub fn audit_hash(
    prev_hash: &str,
    seq: u64,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
    at_unix: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(seq.to_string());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(target.as_bytes());
    hasher.update(b"|");
    hasher.update(detail.as_bytes());
    hasher.update(b"|");
    hasher.update(at_unix.to_string());
    format!("{:x}", hasher.finalize())
}

/// 校验按 seq 升序排列的审计哈希链（从创世哈希开始），返回通过校验的记录数
pub fn verify_audit_records(records: &[AuditRecord]) -> Result<usize, String> {
    verify_audit_records_from(records, AUDIT_GENESIS)
}

/// 从指定前序哈希开始校验审计链，用于保留策略清理后从锚点继续校验
pub fn verify_audit_records_from(records: &[AuditRecord], anchor_hash: &str) -> Result<usize, String> {
    let mut prev = anchor_hash.to_string();
    let mut count = 0usize;
    let mut last_seq = 0u64;
    for rec in records {
        if rec.seq <= last_seq {
            return Err(format!("审计序号乱序: seq={} 在 {} 之后", rec.seq, last_seq));
        }
        if rec.prev_hash != prev {
            return Err(format!("审计记录 seq={} 前序哈希不匹配", rec.seq));
        }
        let expected = audit_hash(
            &rec.prev_hash,
            rec.seq,
            &rec.actor,
            &rec.action,
            &rec.target,
            &rec.detail,
            rec.at_unix,
        );
        if expected != rec.hash {
            return Err(format!("审计记录 seq={} 哈希校验失败", rec.seq));
        }
        prev = rec.hash.clone();
        last_seq = rec.seq;
        count += 1;
    }
    Ok(count)
}

/// 带锚点的审计链校验：要求首条记录序号大于锚点序号且前序哈希等于锚点哈希
pub fn verify_audit_records_anchored(
    records: &[AuditRecord],
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<usize, String> {
    if let Some(first) = records.first() {
        if first.seq <= anchor_seq {
            return Err(format!(
                "审计记录 seq={} 不小于锚点序号 {}",
                first.seq, anchor_seq
            ));
        }
    }
    verify_audit_records_from(records, anchor_hash)
}

fn prepare_audit(
    prev_hash: &str,
    seq: u64,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> AuditRecord {
    let at = now_unix();
    let hash = audit_hash(prev_hash, seq, actor, action, target, detail, at);
    AuditRecord {
        seq,
        actor: actor.to_string(),
        action: action.to_string(),
        target: target.to_string(),
        detail: detail.to_string(),
        at_unix: at,
        prev_hash: prev_hash.to_string(),
        hash,
    }
}

fn next_audit_seq(inner: &Inner) -> u64 {
    inner.audit_last_seq + 1
}

fn blank_event(kind: EventKind) -> ControlEvent {
    ControlEvent {
        kind: kind as i32,
        agent: None,
        alert: None,
        policy: None,
        overview: None,
        hunt: None,
        command: None,
        audit: None,
        hunt_result: None,
    }
}

fn send_event(inner: &Inner, mut event: ControlEvent) {
    event.overview = Some(build_overview(inner, now_unix()));
    let _ = inner.events.send(event);
}

fn commit_audit(inner: &mut Inner, record: AuditRecord) {
    inner.audit_last_seq = record.seq;
    inner.audit_last_hash = record.hash.clone();
    inner.audits.push(record.clone());
    let mut event = blank_event(EventKind::Audit);
    event.audit = Some(record);
    send_event(inner, event);
}

fn build_overview(inner: &Inner, now: i64) -> Overview {
    let mut online = 0u32;
    for agent in inner.agents.values() {
        if effective_status(agent, now) == AgentStatus::Online {
            online += 1;
        }
    }
    let mut open = 0u32;
    let mut by_sev: HashMap<String, u32> = HashMap::new();
    for alert in &inner.alerts {
        if alert.status != AlertStatus::Acknowledged as i32 {
            open += 1;
        }
        let sev = Severity::try_from(alert.severity).unwrap_or(Severity::Unspecified);
        *by_sev.entry(severity_key(sev).to_string()).or_insert(0) += 1;
    }
    let active_policy_version = inner
        .policies
        .iter()
        .filter(|p| p.active)
        .map(|p| p.version)
        .max()
        .unwrap_or(0);
    Overview {
        total_agents: inner.agents.len() as u32,
        online_agents: online,
        total_alerts: inner.alerts.len() as u32,
        open_alerts: open,
        alerts_by_severity: by_sev,
        active_policy_version,
        updated_at_unix: now,
    }
}

fn selector_matches(selector: &HuntSelector, agent: &AgentSummary) -> bool {
    if selector.target_all {
        return true;
    }
    let has_ids = !selector.agent_ids.is_empty();
    let has_labels = !selector.labels.is_empty();
    if !has_ids && !has_labels {
        return true;
    }
    if has_ids && !selector.agent_ids.iter().any(|id| id.trim() == agent.agent_id) {
        return false;
    }
    for (k, v) in &selector.labels {
        if agent.labels.get(k) != Some(v) {
            return false;
        }
    }
    true
}

fn hunt_matches_agent(selector: Option<&HuntSelector>, agent: &AgentSummary) -> bool {
    match selector {
        Some(s) => selector_matches(s, agent),
        None => true,
    }
}

fn validate_command_params(kind: CommandKind, params: &HashMap<String, String>) -> Result<(), StateError> {
    match kind {
        CommandKind::Unspecified => Err(StateError::invalid("命令类型不能为空")),
        CommandKind::KillProcess => {
            let pid = params
                .get("pid")
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| StateError::invalid("kill_process 需要参数 pid"))?;
            let parsed = pid
                .parse::<u32>()
                .map_err(|_| StateError::invalid("pid 必须为正整数"))?;
            if parsed == 0 {
                return Err(StateError::invalid("pid 必须为正整数"));
            }
            Ok(())
        }
        CommandKind::BlockIp => {
            let ip = params
                .get("ip")
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| StateError::invalid("block_ip 需要参数 ip"))?;
            if ip.len() > 64 {
                return Err(StateError::invalid("ip 参数过长"));
            }
            Ok(())
        }
        CommandKind::CollectForensics => Ok(()),
    }
}

fn command_kind_key(kind: CommandKind) -> &'static str {
    match kind {
        CommandKind::KillProcess => "kill_process",
        CommandKind::BlockIp => "block_ip",
        CommandKind::CollectForensics => "collect_forensics",
        CommandKind::Unspecified => "unspecified",
    }
}

fn is_terminal_command(status: CommandStatus) -> bool {
    matches!(
        status,
        CommandStatus::Succeeded
            | CommandStatus::Failed
            | CommandStatus::Rejected
            | CommandStatus::Expired
    )
}

fn is_terminal_hunt(status: HuntStatus) -> bool {
    matches!(
        status,
        HuntStatus::Completed
            | HuntStatus::Partial
            | HuntStatus::Failed
            | HuntStatus::Expired
    )
}

impl SharedState {
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            inner: Arc::new(Mutex::new(Inner::from_loaded(
                None,
                LoadedData::default(),
                events,
            ))),
        }
    }

    /// 连接 PostgreSQL 并载入全部持久化状态
    pub fn open(dsn: &str) -> Result<Self, String> {
        let mut store = PgStore::open(dsn)?;
        let loaded = store.load()?;
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner::from_loaded(Some(store), loaded, events))),
        })
    }

    /// 是否启用了 PostgreSQL 持久化
    pub fn has_store(&self) -> bool {
        self.inner.lock().unwrap().store.is_some()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.inner.lock().unwrap().events.subscribe()
    }

    pub fn overview(&self) -> Overview {
        let inner = self.inner.lock().unwrap();
        build_overview(&inner, now_unix())
    }

    /// Agent 注册或重连：创建/更新档案并广播事件
    pub fn register(&self, req: RegisterRequest) -> Result<RegisterResponse, StateError> {
        let agent_id = req.agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let existing = inner.agents.get(&agent_id).cloned();
        let policy_state = inner.policy_states.get(&agent_id).cloned().unwrap_or_default();
        let registered_at = existing
            .as_ref()
            .map(|a| a.registered_at_unix)
            .filter(|v| *v > 0)
            .unwrap_or(now);
        let alert_count = existing.as_ref().map(|a| a.alert_count).unwrap_or(0);
        let policy_version = existing.as_ref().map(|a| a.policy_version).unwrap_or(0);
        let summary = AgentSummary {
            agent_id: agent_id.clone(),
            hostname: req.hostname,
            os: req.os,
            arch: req.arch,
            version: req.version,
            labels: req.labels,
            status: AgentStatus::Online as i32,
            last_seen_unix: now,
            policy_version,
            alert_count,
            registered_at_unix: registered_at,
        };
        if let Some(store) = inner.store.as_mut() {
            store
                .upsert_agent(
                    &summary,
                    policy_state.ack_version,
                    &policy_state.error,
                    policy_state.reported_at,
                )
                .map_err(StateError::storage)?;
        }
        inner.policy_states.entry(agent_id.clone()).or_insert(policy_state);
        inner.agents.insert(agent_id.clone(), summary.clone());
        let mut event = blank_event(EventKind::Agent);
        event.agent = Some(summary);
        send_event(&inner, event);
        let policy = inner
            .policies
            .iter()
            .rev()
            .find(|p| p.active)
            .map(|p| PolicyUpdate {
                version: p.version,
                content_hash: p.content_hash.clone(),
                content: p.content.clone(),
            });
        Ok(RegisterResponse {
            agent_id,
            policy,
            server_time_unix: now,
        })
    }

    /// 心跳：更新 last_seen，未知 Agent 自动补建档案
    pub fn heartbeat(&self, req: HeartbeatRequest) -> Result<HeartbeatResponse, StateError> {
        let agent_id = req.agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let policy_state = inner.policy_states.get(&agent_id).cloned().unwrap_or_default();
        let (summary, should_broadcast) = match inner.agents.get(&agent_id).cloned() {
            Some(mut agent) => {
                let was_offline = effective_status(&agent, now) != AgentStatus::Online;
                agent.last_seen_unix = now;
                agent.status = AgentStatus::Online as i32;
                agent.alert_count = req.alert_count;
                if req.policy_version > 0 {
                    agent.policy_version = req.policy_version;
                }
                let summary = agent;
                (summary, was_offline)
            }
            None => {
                let summary = AgentSummary {
                    agent_id: agent_id.clone(),
                    hostname: agent_id.clone(),
                    os: String::new(),
                    arch: String::new(),
                    version: String::new(),
                    labels: HashMap::new(),
                    status: AgentStatus::Online as i32,
                    last_seen_unix: now,
                    policy_version: req.policy_version,
                    alert_count: req.alert_count,
                    registered_at_unix: now,
                };
                (summary, true)
            }
        };
        if let Some(store) = inner.store.as_mut() {
            store
                .upsert_agent(
                    &summary,
                    policy_state.ack_version,
                    &policy_state.error,
                    policy_state.reported_at,
                )
                .map_err(StateError::storage)?;
        }
        inner
            .policy_states
            .entry(agent_id.clone())
            .or_insert(policy_state);
        inner.agents.insert(agent_id, summary.clone());
        if should_broadcast {
            let mut event = blank_event(EventKind::Agent);
            event.agent = Some(summary);
            send_event(&inner, event);
        }
        Ok(HeartbeatResponse {
            server_time_unix: now,
        })
    }

    /// 告警幂等入库：(agent_id, alert_uuid) 去重，返回新增条数
    pub fn ingest_alerts(&self, agent_id: &str, alerts: Vec<AlertItem>) -> Result<u32, StateError> {
        let agent_id = agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        if alerts.len() > 1000 {
            return Err(StateError::invalid("单批告警超过 1000 条限制"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let Some(existing_agent) = inner.agents.get(&agent_id).cloned() else {
            return Err(StateError::not_found(format!("Agent 未注册: {agent_id}")));
        };
        let mut accepted = 0u32;
        let mut new_alerts: Vec<AlertSummary> = Vec::new();
        let mut batch_keys: HashSet<(String, String)> = HashSet::new();
        for item in alerts {
            let uuid = item.alert_uuid.trim().to_string();
            if uuid.is_empty() {
                continue;
            }
            let key = (agent_id.clone(), uuid.clone());
            if inner.alert_keys.contains(&key) || !batch_keys.insert(key.clone()) {
                continue;
            }
            let severity = Severity::try_from(item.severity).unwrap_or(Severity::Unspecified);
            if severity == Severity::Unspecified {
                continue;
            }
            let occurred_at = if item.occurred_at_unix > 0 {
                item.occurred_at_unix
            } else {
                now
            };
            let alert = AlertSummary {
                alert_uuid: uuid,
                agent_id: agent_id.clone(),
                severity: severity as i32,
                category: item.category,
                title: item.title,
                detail: item.detail,
                occurred_at_unix: occurred_at,
                received_at_unix: now,
                status: AlertStatus::Open as i32,
                dedup_key: item.dedup_key,
                auto_action: item.auto_action,
                attack: item.attack,
            };
            new_alerts.push(alert);
            accepted += 1;
        }
        let total_for_agent = inner
            .alerts
            .iter()
            .filter(|a| a.agent_id == agent_id)
            .count() as u32
            + accepted;
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_alert_batch(&agent_id, &new_alerts, total_for_agent, now)
                .map_err(StateError::storage)?;
        }
        for alert in new_alerts {
            inner
                .alert_keys
                .insert((agent_id.clone(), alert.alert_uuid.clone()));
            inner.alerts.push(alert.clone());
            let mut event = blank_event(EventKind::Alert);
            event.alert = Some(alert);
            send_event(&inner, event);
        }
        if let Some(agent) = inner.agents.get_mut(&agent_id) {
            agent.alert_count = total_for_agent.max(existing_agent.alert_count);
            agent.last_seen_unix = now;
            agent.status = AgentStatus::Online as i32;
        }
        Ok(accepted)
    }

    pub fn list_agents(&self, status_filter: AgentStatus) -> Vec<AgentSummary> {
        let now = now_unix();
        let inner = self.inner.lock().unwrap();
        let mut agents: Vec<AgentSummary> = inner
            .agents
            .values()
            .map(|a| {
                let mut summary = a.clone();
                summary.status = effective_status(a, now) as i32;
                summary
            })
            .filter(|a| {
                status_filter == AgentStatus::Unspecified || a.status == status_filter as i32
            })
            .collect();
        agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        agents
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<AgentDetail> {
        let now = now_unix();
        let inner = self.inner.lock().unwrap();
        let agent = inner.agents.get(agent_id)?;
        let mut summary = agent.clone();
        summary.status = effective_status(agent, now) as i32;
        let mut recent: Vec<AlertSummary> = inner
            .alerts
            .iter()
            .filter(|a| a.agent_id == agent_id)
            .cloned()
            .collect();
        recent.sort_by(|a, b| b.received_at_unix.cmp(&a.received_at_unix));
        recent.truncate(RECENT_ALERT_LIMIT);
        Some(AgentDetail {
            summary: Some(summary),
            recent_alerts: recent,
        })
    }

    pub fn list_alerts(
        &self,
        agent_id: Option<&str>,
        min_severity: Severity,
        status_filter: AlertStatus,
        limit: u32,
    ) -> Vec<AlertSummary> {
        let inner = self.inner.lock().unwrap();
        let max = if limit == 0 {
            ALERT_PAGE_MAX
        } else {
            limit.min(ALERT_PAGE_MAX)
        };
        let min_val = severity_value(min_severity);
        let mut alerts: Vec<AlertSummary> = inner
            .alerts
            .iter()
            .filter(|a| agent_id.map(|id| a.agent_id == id).unwrap_or(true))
            .filter(|a| {
                min_severity == Severity::Unspecified
                    || severity_value(
                        Severity::try_from(a.severity).unwrap_or(Severity::Unspecified),
                    ) >= min_val
            })
            .filter(|a| {
                status_filter == AlertStatus::Unspecified || a.status == status_filter as i32
            })
            .cloned()
            .collect();
        alerts.sort_by(|a, b| {
            b.received_at_unix
                .cmp(&a.received_at_unix)
                .then_with(|| a.alert_uuid.cmp(&b.alert_uuid))
        });
        alerts.truncate(max as usize);
        alerts
    }

    pub fn ack_alert(&self, alert_uuid: &str) -> Result<AlertSummary, StateError> {
        self.ack_alert_by(alert_uuid, "anonymous")
    }

    /// 按操作者确认告警，操作者写入审计
    pub fn ack_alert_by(&self, alert_uuid: &str, actor: &str) -> Result<AlertSummary, StateError> {
        let uuid = alert_uuid.trim();
        if uuid.is_empty() {
            return Err(StateError::invalid("alert_uuid 不能为空"));
        }
        let actor = if actor.trim().is_empty() {
            "anonymous"
        } else {
            actor.trim()
        };
        let mut inner = self.inner.lock().unwrap();
        let existing = inner
            .alerts
            .iter()
            .find(|a| a.alert_uuid == uuid)
            .cloned()
            .ok_or_else(|| StateError::not_found(format!("告警不存在: {uuid}")))?;
        let changed = existing.status != AlertStatus::Acknowledged as i32;
        let mut updated = existing;
        updated.status = AlertStatus::Acknowledged as i32;
        if changed {
            let audit = prepare_audit(
                &inner.audit_last_hash,
                next_audit_seq(&inner),
                actor,
                "alert.ack",
                uuid,
                &truncate_text(&updated.title, 120),
            );
            if let Some(store) = inner.store.as_mut() {
                store
                    .persist_ack_alert(uuid, updated.status, &audit)
                    .map_err(StateError::storage)?;
            }
            if let Some(slot) = inner.alerts.iter_mut().find(|a| a.alert_uuid == uuid) {
                *slot = updated.clone();
            }
            commit_audit(&mut inner, audit);
        }
        let mut event = blank_event(EventKind::Alert);
        event.alert = Some(updated.clone());
        send_event(&inner, event);
        Ok(updated)
    }

    pub fn list_policies(&self) -> Vec<PolicyVersion> {
        let inner = self.inner.lock().unwrap();
        let mut policies = inner.policies.clone();
        policies.sort_by_key(|p| p.version);
        policies
    }

    /// 发布新策略：校验 YAML（复用本地规则 schema）、计算哈希、版本递增并设为唯一 active
    pub fn publish_policy(&self, content: &str, actor: &str) -> Result<PolicyVersion, StateError> {
        if content.trim().is_empty() {
            return Err(StateError::invalid("策略内容不能为空"));
        }
        crate::core::detect::schema::parse_rules_document(content)
            .map_err(|e| StateError::invalid(format!("策略内容校验失败: {e}")))?;
        let now = now_unix();
        let content_hash = policy_hash(content);
        let actor = if actor.trim().is_empty() {
            "anonymous"
        } else {
            actor.trim()
        };
        let mut inner = self.inner.lock().unwrap();
        let version = inner.next_policy_version;
        let policy = PolicyVersion {
            version,
            content_hash,
            content: content.to_string(),
            active: true,
            created_at_unix: now,
            created_by: actor.to_string(),
        };
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            actor,
            "policy.publish",
            &format!("v{version}"),
            &format!("hash={} bytes={}", &policy.content_hash[..12.min(policy.content_hash.len())], policy.content.len()),
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_policy_publish(&policy, &audit)
                .map_err(StateError::storage)?;
        }
        for p in &mut inner.policies {
            p.active = false;
        }
        inner.next_policy_version = version + 1;
        inner.policies.push(policy.clone());
        let mut event = blank_event(EventKind::Policy);
        event.policy = Some(policy.clone());
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(policy)
    }

    /// 回滚策略：target_version 为 0 时回滚到当前生效版本的上一版
    pub fn rollback_policy(&self, target_version: u64, actor: &str) -> Result<PolicyVersion, StateError> {
        let actor = if actor.trim().is_empty() {
            "anonymous"
        } else {
            actor.trim()
        };
        let mut inner = self.inner.lock().unwrap();
        let active = inner
            .policies
            .iter()
            .filter(|p| p.active)
            .max_by_key(|p| p.version)
            .cloned()
            .ok_or_else(|| StateError::FailedPrecondition("当前没有生效策略".into()))?;
        let target = if target_version == 0 {
            inner
                .policies
                .iter()
                .filter(|p| p.version < active.version)
                .max_by_key(|p| p.version)
                .cloned()
                .ok_or_else(|| StateError::FailedPrecondition("没有可回滚的历史版本".into()))?
        } else {
            inner
                .policies
                .iter()
                .find(|p| p.version == target_version)
                .cloned()
                .ok_or_else(|| StateError::not_found(format!("策略版本不存在: v{target_version}")))?
        };
        if target.version == active.version {
            return Err(StateError::FailedPrecondition(format!(
                "策略 v{} 已是当前生效版本",
                target.version
            )));
        }
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            actor,
            "policy.rollback",
            &format!("v{}", target.version),
            &format!("from=v{} to=v{}", active.version, target.version),
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_policy_rollback(target.version, &audit)
                .map_err(StateError::storage)?;
        }
        for p in &mut inner.policies {
            p.active = p.version == target.version;
        }
        let restored = inner
            .policies
            .iter()
            .find(|p| p.version == target.version)
            .cloned()
            .unwrap_or(target);
        let mut event = blank_event(EventKind::Policy);
        event.policy = Some(restored.clone());
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(restored)
    }

    /// Agent 回报策略应用结果：成功更新已应用版本，失败记录漂移原因且保留旧版本
    pub fn record_policy_ack(
        &self,
        agent_id: &str,
        version: u64,
        success: bool,
        error: &str,
    ) -> Result<(), StateError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        if version == 0 {
            return Err(StateError::invalid("policy_version 必须大于 0"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let Some(existing) = inner.agents.get(agent_id).cloned() else {
            return Err(StateError::not_found(format!("Agent 未注册: {agent_id}")));
        };
        let err_text = if success { String::new() } else { error.trim().to_string() };
        if !success {
            eprintln!("agent {agent_id} 应用策略 v{version} 失败: {err_text}");
        }
        let mut updated = existing.clone();
        updated.last_seen_unix = now;
        updated.status = AgentStatus::Online as i32;
        if success {
            updated.policy_version = version;
        }
        let new_state = PolicyState {
            ack_version: version,
            error: err_text.clone(),
            reported_at: now,
        };
        if let Some(store) = inner.store.as_mut() {
            store
                .update_policy_ack(
                    agent_id,
                    updated.policy_version,
                    version,
                    &err_text,
                    now,
                    now,
                )
                .map_err(StateError::storage)?;
        }
        inner.agents.insert(agent_id.to_string(), updated.clone());
        inner.policy_states.insert(agent_id.to_string(), new_state);
        let mut event = blank_event(EventKind::Agent);
        event.agent = Some(updated);
        send_event(&inner, event);
        Ok(())
    }

    /// 策略漂移汇总：已同步 / 等待 / 失败与每个 Agent 明细
    pub fn get_policy_drift(&self) -> PolicyDrift {
        let inner = self.inner.lock().unwrap();
        let active_version = inner
            .policies
            .iter()
            .filter(|p| p.active)
            .map(|p| p.version)
            .max()
            .unwrap_or(0);
        let mut agent_ids: Vec<String> = inner.agents.keys().cloned().collect();
        agent_ids.sort();
        let mut in_sync = 0u32;
        let mut pending = 0u32;
        let mut failed = 0u32;
        let mut agents = Vec::with_capacity(agent_ids.len());
        for id in agent_ids {
            let applied = inner.agents.get(&id).map(|a| a.policy_version).unwrap_or(0);
            let ps = inner.policy_states.get(&id).cloned().unwrap_or_default();
            let (state, last_error) = if active_version == 0 {
                if applied == 0 {
                    (PolicySyncState::InSync, String::new())
                } else {
                    (PolicySyncState::Pending, String::new())
                }
            } else if applied == active_version {
                (PolicySyncState::InSync, String::new())
            } else if ps.ack_version == active_version && !ps.error.trim().is_empty() {
                (PolicySyncState::Failed, ps.error.clone())
            } else {
                (PolicySyncState::Pending, String::new())
            };
            match state {
                PolicySyncState::InSync => in_sync += 1,
                PolicySyncState::Failed => failed += 1,
                _ => pending += 1,
            }
            agents.push(PolicySyncStatus {
                agent_id: id,
                applied_version: applied,
                active_version,
                state: state as i32,
                last_error,
                reported_at_unix: ps.reported_at,
            });
        }
        PolicyDrift {
            active_version,
            in_sync,
            pending,
            failed,
            agents,
        }
    }

    /// 创建 Hunt 任务：按选择器计算目标并通过 HUNT 事件下发给在线 Agent
    pub fn create_hunt(
        &self,
        query: &str,
        selector: Option<HuntSelector>,
        actor: &str,
        expires_at_unix: i64,
    ) -> Result<HuntTask, StateError> {
        let query = query.trim();
        if query.is_empty() {
            return Err(StateError::invalid("Hunt 查询关键字不能为空"));
        }
        if query.chars().count() > 256 {
            return Err(StateError::invalid("Hunt 查询关键字不能超过 256 字符"));
        }
        let now = now_unix();
        let expires = if expires_at_unix <= 0 {
            now + DEFAULT_HUNT_TTL_SECS
        } else {
            expires_at_unix
        };
        if expires <= now {
            return Err(StateError::invalid("Hunt 过期时间必须晚于当前时间"));
        }
        let selector_norm = selector.unwrap_or_default();
        let actor = if actor.trim().is_empty() {
            "anonymous"
        } else {
            actor.trim()
        };
        let mut inner = self.inner.lock().unwrap();
        let total_targets = inner
            .agents
            .values()
            .filter(|a| selector_matches(&selector_norm, a))
            .count() as u32;
        let status = if total_targets == 0 {
            HuntStatus::Completed as i32
        } else {
            HuntStatus::Pending as i32
        };
        let hunt = HuntTask {
            hunt_id: gen_token("hunt"),
            query: query.to_string(),
            selector: Some(selector_norm),
            status,
            created_by: actor.to_string(),
            created_at_unix: now,
            expires_at_unix: expires,
            total_targets,
            completed_targets: 0,
            result_count: 0,
        };
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            actor,
            "hunt.create",
            &hunt.hunt_id,
            &format!("query={} targets={}", truncate_text(query, 120), total_targets),
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_hunt_create(&hunt, &audit)
                .map_err(StateError::storage)?;
        }
        inner.hunts.push(hunt.clone());
        let mut event = blank_event(EventKind::Hunt);
        event.hunt = Some(hunt.clone());
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(hunt)
    }

    fn expire_due_locked(inner: &mut Inner) -> Result<(), StateError> {
        let now = now_unix();
        let expired_hunts: Vec<String> = inner
            .hunts
            .iter()
            .filter(|h| {
                matches!(
                    HuntStatus::try_from(h.status).unwrap_or(HuntStatus::Unspecified),
                    HuntStatus::Pending | HuntStatus::Running
                ) && h.expires_at_unix > 0
                    && now >= h.expires_at_unix
            })
            .map(|h| h.hunt_id.clone())
            .collect();
        for hunt_id in expired_hunts {
            let Some(hunt) = inner.hunts.iter().find(|h| h.hunt_id == hunt_id).cloned() else {
                continue;
            };
            let mut updated = hunt.clone();
            updated.status = if updated.completed_targets > 0 {
                HuntStatus::Partial as i32
            } else {
                HuntStatus::Expired as i32
            };
            if let Some(store) = inner.store.as_mut() {
                store
                    .persist_hunt_update(&updated)
                    .map_err(StateError::storage)?;
            }
            if let Some(slot) = inner.hunts.iter_mut().find(|h| h.hunt_id == hunt_id) {
                *slot = updated.clone();
            }
            let mut event = blank_event(EventKind::Hunt);
            event.hunt = Some(updated);
            send_event(inner, event);
        }

        let expired_commands: Vec<String> = inner
            .commands
            .iter()
            .filter(|c| {
                matches!(
                    CommandStatus::try_from(c.status).unwrap_or(CommandStatus::Unspecified),
                    CommandStatus::PendingApproval | CommandStatus::Approved
                ) && c.expires_at_unix > 0
                    && now >= c.expires_at_unix
            })
            .map(|c| c.command_id.clone())
            .collect();
        for command_id in expired_commands {
            let Some(command) = inner.commands.iter().find(|c| c.command_id == command_id).cloned() else {
                continue;
            };
            let mut updated = command.clone();
            updated.status = CommandStatus::Expired as i32;
            updated.completed_at_unix = now;
            if updated.error.trim().is_empty() {
                updated.error = "命令已过期（TTL）".to_string();
            }
            let audit = prepare_audit(
                &inner.audit_last_hash,
                next_audit_seq(inner),
                "system",
                "command.expire",
                &command_id,
                &format!(
                    "agent={} kind={} ttl_expired_at={}",
                    updated.agent_id,
                    command_kind_key(CommandKind::try_from(updated.kind).unwrap_or(CommandKind::Unspecified)),
                    updated.expires_at_unix
                ),
            );
            if let Some(store) = inner.store.as_mut() {
                store
                    .persist_command_update(&updated, Some(&audit))
                    .map_err(StateError::storage)?;
            }
            if let Some(slot) = inner.commands.iter_mut().find(|c| c.command_id == command_id) {
                *slot = updated.clone();
            }
            commit_audit(inner, audit);
            let mut event = blank_event(EventKind::Command);
            event.command = Some(updated);
            send_event(inner, event);
        }
        Ok(())
    }

    /// 过期清理：供后台任务或查询前调用
    pub fn expire_due(&self) -> Result<(), StateError> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)
    }

    pub fn list_hunts(&self) -> Result<Vec<HuntTask>, StateError> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        let mut hunts = inner.hunts.clone();
        hunts.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| a.hunt_id.cmp(&b.hunt_id))
        });
        Ok(hunts)
    }

    pub fn get_hunt(&self, hunt_id: &str) -> Result<HuntDetail, StateError> {
        let hunt_id = hunt_id.trim();
        if hunt_id.is_empty() {
            return Err(StateError::invalid("hunt_id 不能为空"));
        }
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        let hunt = inner
            .hunts
            .iter()
            .find(|h| h.hunt_id == hunt_id)
            .cloned()
            .ok_or_else(|| StateError::not_found(format!("Hunt 不存在: {hunt_id}")))?;
        let mut results: Vec<HuntResultChunk> = inner
            .hunt_results
            .iter()
            .filter(|r| r.hunt_id == hunt_id)
            .cloned()
            .collect();
        results.sort_by(|a, b| {
            a.agent_id
                .cmp(&b.agent_id)
                .then_with(|| a.seq.cmp(&b.seq))
        });
        Ok(HuntDetail {
            hunt: Some(hunt),
            results,
        })
    }

    /// 注册/重连后需要补发给该 Agent 的未完成 Hunt
    pub fn pending_hunts_for(&self, agent_id: &str) -> Vec<HuntTask> {
        let mut inner = self.inner.lock().unwrap();
        let _ = Self::expire_due_locked(&mut inner);
        let now = now_unix();
        let Some(agent) = inner.agents.get(agent_id).cloned() else {
            return Vec::new();
        };
        let mut out: Vec<HuntTask> = inner
            .hunts
            .iter()
            .filter(|h| {
                matches!(
                    HuntStatus::try_from(h.status).unwrap_or(HuntStatus::Unspecified),
                    HuntStatus::Pending | HuntStatus::Running
                ) && (h.expires_at_unix == 0 || now < h.expires_at_unix)
                    && hunt_matches_agent(h.selector.as_ref(), &agent)
                    && !inner
                        .hunt_results
                        .iter()
                        .any(|r| r.hunt_id == h.hunt_id && r.agent_id == agent_id && r.done)
            })
            .cloned()
            .collect();
        out.sort_by_key(|h| h.created_at_unix);
        out
    }

    /// 判断某个 Hunt 事件是否应下发给指定 Agent
    pub fn hunt_targets_agent(&self, hunt_id: &str, agent_id: &str) -> bool {
        let now = now_unix();
        let inner = self.inner.lock().unwrap();
        let Some(hunt) = inner.hunts.iter().find(|h| h.hunt_id == hunt_id) else {
            return false;
        };
        let Some(agent) = inner.agents.get(agent_id) else {
            return false;
        };
        if !matches!(
            HuntStatus::try_from(hunt.status).unwrap_or(HuntStatus::Unspecified),
            HuntStatus::Pending | HuntStatus::Running
        ) {
            return false;
        }
        if hunt.expires_at_unix > 0 && now >= hunt.expires_at_unix {
            return false;
        }
        hunt_matches_agent(hunt.selector.as_ref(), agent)
            && !inner
                .hunt_results
                .iter()
                .any(|r| r.hunt_id == hunt_id && r.agent_id == agent_id && r.done)
    }

    /// 接收 Agent 回传的 Hunt 结果分块，按 (hunt_id, agent_id, seq) 与完成标记去重
    pub fn record_hunt_result(&self, chunk: HuntResultChunk) -> Result<(), StateError> {
        let hunt_id = chunk.hunt_id.trim().to_string();
        let agent_id = chunk.agent_id.trim().to_string();
        if hunt_id.is_empty() || agent_id.is_empty() {
            return Err(StateError::invalid("hunt_id 与 agent_id 不能为空"));
        }
        if chunk.items.len() > 500 {
            return Err(StateError::invalid("单个 Hunt 结果分块超过 500 条限制"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        if !inner.agents.contains_key(&agent_id) {
            return Err(StateError::not_found(format!("Agent 未注册: {agent_id}")));
        }
        let Some(hunt) = inner.hunts.iter().find(|h| h.hunt_id == hunt_id).cloned() else {
            return Err(StateError::not_found(format!("Hunt 不存在: {hunt_id}")));
        };
        let status = HuntStatus::try_from(hunt.status).unwrap_or(HuntStatus::Unspecified);
        if is_terminal_hunt(status) {
            return Ok(());
        }
        if chunk.agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        if !hunt_matches_agent(hunt.selector.as_ref(), &inner.agents[&agent_id]) {
            return Err(StateError::invalid("Agent 不在该 Hunt 的目标范围"));
        }
        if inner.hunt_results.iter().any(|r| {
            r.hunt_id == hunt_id && r.agent_id == agent_id && r.seq == chunk.seq
        }) {
            return Ok(());
        }
        if inner
            .hunt_results
            .iter()
            .any(|r| r.hunt_id == hunt_id && r.agent_id == agent_id && r.done)
        {
            return Ok(());
        }
        let mut stored = chunk;
        stored.hunt_id = hunt_id.clone();
        stored.agent_id = agent_id.clone();
        if stored.reported_at_unix <= 0 {
            stored.reported_at_unix = now;
        }
        let mut updated = hunt.clone();
        if stored.done {
            updated.completed_targets = updated.completed_targets.saturating_add(1);
        }
        updated.result_count = updated
            .result_count
            .saturating_add(stored.items.len().min(u32::MAX as usize) as u32);
        if updated.completed_targets >= updated.total_targets && updated.total_targets > 0 {
            let all_failed = inner
                .hunt_results
                .iter()
                .filter(|r| r.hunt_id == hunt_id && r.done && r.agent_id != agent_id)
                .all(|r| !r.error.trim().is_empty())
                && (!stored.done || !stored.error.trim().is_empty());
            updated.status = if all_failed {
                HuntStatus::Failed as i32
            } else {
                HuntStatus::Completed as i32
            };
        } else {
            updated.status = HuntStatus::Running as i32;
        }
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_hunt_result(&stored, &updated)
                .map_err(StateError::storage)?;
        }
        inner.hunt_results.push(stored.clone());
        if let Some(slot) = inner.hunts.iter_mut().find(|h| h.hunt_id == hunt_id) {
            *slot = updated.clone();
        }
        let mut event = blank_event(EventKind::Hunt);
        event.hunt = Some(updated);
        event.hunt_result = Some(stored);
        send_event(&inner, event);
        Ok(())
    }

    /// 创建处置命令：默认待审批，auto_approve 时按策略自动放行
    #[allow(clippy::too_many_arguments)]
    pub fn create_command(
        &self,
        agent_id: &str,
        kind: CommandKind,
        params: HashMap<String, String>,
        reason: &str,
        actor: &str,
        ttl_secs: u32,
        auto_approve: bool,
    ) -> Result<CommandTask, StateError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        validate_command_params(kind, &params)?;
        let actor = if actor.trim().is_empty() {
            "anonymous"
        } else {
            actor.trim()
        };
        let now = now_unix();
        let ttl = if ttl_secs == 0 {
            DEFAULT_COMMAND_TTL_SECS
        } else {
            let ttl = ttl_secs as i64;
            if ttl > MAX_COMMAND_TTL_SECS {
                return Err(StateError::invalid(format!(
                    "ttl_secs 不能超过 {MAX_COMMAND_TTL_SECS} 秒"
                )));
            }
            ttl
        };
        let status = if auto_approve {
            CommandStatus::Approved
        } else {
            CommandStatus::PendingApproval
        };
        let mut inner = self.inner.lock().unwrap();
        if !inner.agents.contains_key(agent_id) {
            return Err(StateError::not_found(format!("Agent 未注册: {agent_id}")));
        }
        let command_id = gen_token("cmd");
        let command = CommandTask {
            command_id: command_id.clone(),
            agent_id: agent_id.to_string(),
            kind: kind as i32,
            params,
            status: status as i32,
            requested_by: actor.to_string(),
            approved_by: if auto_approve { "auto".to_string() } else { String::new() },
            reason: reason.trim().to_string(),
            nonce: gen_nonce(),
            created_at_unix: now,
            approved_at_unix: if auto_approve { now } else { 0 },
            expires_at_unix: now + ttl,
            sent_at_unix: 0,
            completed_at_unix: 0,
            result: String::new(),
            error: String::new(),
        };
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            actor,
            "command.create",
            &command_id,
            &format!(
                "agent={} kind={} auto_approve={}",
                agent_id,
                command_kind_key(kind),
                auto_approve
            ),
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_command_create(&command, &audit)
                .map_err(StateError::storage)?;
        }
        inner.commands.push(command.clone());
        let mut event = blank_event(EventKind::Command);
        event.command = Some(command.clone());
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(command)
    }

    /// 审批处置命令：另一操作员批准或拒绝
    pub fn approve_command(
        &self,
        command_id: &str,
        actor: &str,
        approve: bool,
        reason: &str,
    ) -> Result<CommandTask, StateError> {
        let command_id = command_id.trim();
        if command_id.is_empty() {
            return Err(StateError::invalid("command_id 不能为空"));
        }
        let actor = actor.trim();
        if actor.is_empty() {
            return Err(StateError::invalid("审批人不能为空"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        let Some(command) = inner.commands.iter().find(|c| c.command_id == command_id).cloned() else {
            return Err(StateError::not_found(format!("处置命令不存在: {command_id}")));
        };
        let status = CommandStatus::try_from(command.status).unwrap_or(CommandStatus::Unspecified);
        if status != CommandStatus::PendingApproval {
            return Err(StateError::FailedPrecondition(match status {
                CommandStatus::Expired => format!("命令 {command_id} 已过期，无法审批"),
                other => format!("命令 {command_id} 当前状态不允许审批: {other:?}"),
            }));
        }
        if command.requested_by.trim() == actor {
            return Err(StateError::PermissionDenied(
                "审批人不能与申请人相同（双人复核）".into(),
            ));
        }
        let mut updated = command.clone();
        let decision = if approve {
            CommandStatus::Approved
        } else {
            CommandStatus::Rejected
        };
        updated.status = decision as i32;
        updated.approved_by = actor.to_string();
        updated.approved_at_unix = now;
        if !reason.trim().is_empty() {
            updated.reason = if updated.reason.trim().is_empty() {
                reason.trim().to_string()
            } else {
                format!("{}；审批: {}", updated.reason.trim(), reason.trim())
            };
        }
        if !approve {
            updated.completed_at_unix = now;
            updated.error = if reason.trim().is_empty() {
                "审批被拒绝".to_string()
            } else {
                reason.trim().to_string()
            };
        }
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            actor,
            if approve { "command.approve" } else { "command.reject" },
            command_id,
            &truncate_text(reason.trim(), 200),
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_command_update(&updated, Some(&audit))
                .map_err(StateError::storage)?;
        }
        if let Some(slot) = inner.commands.iter_mut().find(|c| c.command_id == command_id) {
            *slot = updated.clone();
        }
        let mut event = blank_event(EventKind::Command);
        event.command = Some(updated.clone());
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(updated)
    }

    pub fn list_commands(
        &self,
        agent_id: Option<&str>,
        status_filter: CommandStatus,
        limit: u32,
    ) -> Result<Vec<CommandTask>, StateError> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        let max = if limit == 0 {
            LIST_LIMIT_DEFAULT
        } else {
            (limit as usize).min(LIST_LIMIT_MAX)
        };
        let mut commands: Vec<CommandTask> = inner
            .commands
            .iter()
            .filter(|c| agent_id.map(|id| c.agent_id == id).unwrap_or(true))
            .filter(|c| {
                status_filter == CommandStatus::Unspecified || c.status == status_filter as i32
            })
            .cloned()
            .collect();
        commands.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| a.command_id.cmp(&b.command_id))
        });
        commands.truncate(max);
        Ok(commands)
    }

    pub fn get_command(&self, command_id: &str) -> Result<CommandTask, StateError> {
        let command_id = command_id.trim();
        if command_id.is_empty() {
            return Err(StateError::invalid("command_id 不能为空"));
        }
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        inner
            .commands
            .iter()
            .find(|c| c.command_id == command_id)
            .cloned()
            .ok_or_else(|| StateError::not_found(format!("处置命令不存在: {command_id}")))
    }

    /// 注册/重连后需要补发给该 Agent 的已批准或已下发命令
    pub fn pending_commands_for(&self, agent_id: &str) -> Vec<CommandTask> {
        let mut inner = self.inner.lock().unwrap();
        let _ = Self::expire_due_locked(&mut inner);
        let now = now_unix();
        let mut out: Vec<CommandTask> = inner
            .commands
            .iter()
            .filter(|c| {
                c.agent_id == agent_id
                    && matches!(
                        CommandStatus::try_from(c.status).unwrap_or(CommandStatus::Unspecified),
                        CommandStatus::Approved | CommandStatus::Sent
                    )
                    && (c.expires_at_unix == 0 || now < c.expires_at_unix)
            })
            .cloned()
            .collect();
        out.sort_by_key(|c| c.created_at_unix);
        out
    }

    /// 下发前将命令标记为 SENT；已过期或非可下发状态返回 false
    pub fn mark_command_sent(&self, command_id: &str, agent_id: &str) -> Result<bool, StateError> {
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let Some(command) = inner.commands.iter().find(|c| c.command_id == command_id).cloned() else {
            return Ok(false);
        };
        if command.agent_id != agent_id {
            return Ok(false);
        }
        if command.expires_at_unix > 0 && now >= command.expires_at_unix {
            let _ = Self::expire_due_locked(&mut inner);
            return Ok(false);
        }
        let status = CommandStatus::try_from(command.status).unwrap_or(CommandStatus::Unspecified);
        match status {
            CommandStatus::Sent => Ok(true),
            CommandStatus::Approved => {
                let mut updated = command.clone();
                updated.status = CommandStatus::Sent as i32;
                updated.sent_at_unix = now;
                if let Some(store) = inner.store.as_mut() {
                    store
                        .persist_command_update(&updated, None)
                        .map_err(StateError::storage)?;
                }
                if let Some(slot) = inner.commands.iter_mut().find(|c| c.command_id == command_id) {
                    *slot = updated.clone();
                }
                let mut event = blank_event(EventKind::Command);
                event.command = Some(updated);
                send_event(&inner, event);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// 接收 Agent 回传的命令执行结果：终态幂等，nonce 校验，结果写入审计
    pub fn record_command_result(&self, result: CommandResult) -> Result<(), StateError> {
        let command_id = result.command_id.trim().to_string();
        let agent_id = result.agent_id.trim().to_string();
        if command_id.is_empty() || agent_id.is_empty() {
            return Err(StateError::invalid("command_id 与 agent_id 不能为空"));
        }
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        let Some(command) = inner.commands.iter().find(|c| c.command_id == command_id).cloned() else {
            // 过期清理或历史命令：结果直接确认，避免 Agent outbox 无限重试
            return Ok(());
        };
        if command.agent_id != agent_id {
            return Err(StateError::invalid("命令结果中的 agent_id 与目标不一致"));
        }
        if !command.nonce.is_empty() && result.nonce != command.nonce {
            return Err(StateError::invalid("命令结果 nonce 不匹配"));
        }
        let status = CommandStatus::try_from(command.status).unwrap_or(CommandStatus::Unspecified);
        if is_terminal_command(status) {
            return Ok(());
        }
        if status == CommandStatus::PendingApproval {
            return Ok(());
        }
        Self::expire_due_locked(&mut inner)?;
        // 重新读取，避免上面过期清理修改了状态
        let Some(command) = inner.commands.iter().find(|c| c.command_id == command_id).cloned() else {
            return Ok(());
        };
        let status = CommandStatus::try_from(command.status).unwrap_or(CommandStatus::Unspecified);
        if is_terminal_command(status) {
            return Ok(());
        }
        let mut updated = command.clone();
        let expired_locally = !result.success && result.error.contains("过期");
        updated.status = if result.success {
            CommandStatus::Succeeded as i32
        } else if expired_locally {
            CommandStatus::Expired as i32
        } else {
            CommandStatus::Failed as i32
        };
        updated.completed_at_unix = now;
        updated.result = result.result.trim().to_string();
        updated.error = result.error.trim().to_string();
        let detail = if result.success {
            format!(
                "success agent={agent_id} result={}",
                truncate_text(updated.result.trim(), 200)
            )
        } else {
            format!(
                "failed agent={agent_id} error={}",
                truncate_text(updated.error.trim(), 200)
            )
        };
        let audit = prepare_audit(
            &inner.audit_last_hash,
            next_audit_seq(&inner),
            &format!("agent:{agent_id}"),
            "command.result",
            &command_id,
            &detail,
        );
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_command_update(&updated, Some(&audit))
                .map_err(StateError::storage)?;
        }
        if let Some(slot) = inner.commands.iter_mut().find(|c| c.command_id == command_id) {
            *slot = updated.clone();
        }
        let mut event = blank_event(EventKind::Command);
        event.command = Some(updated);
        send_event(&inner, event);
        commit_audit(&mut inner, audit);
        Ok(())
    }

    /// 合并 Agent 补传的本地审计：按 (agent_id, audit_uuid) 去重后追加进 Master 哈希链
    pub fn ingest_agent_audits(
        &self,
        agent_id: &str,
        items: Vec<AgentAuditItem>,
    ) -> Result<u32, StateError> {
        let agent_id = agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(StateError::invalid("agent_id 不能为空"));
        }
        if items.len() > MAX_AGENT_AUDIT_BATCH {
            return Err(StateError::invalid(format!(
                "单批 Agent 审计超过 {MAX_AGENT_AUDIT_BATCH} 条限制"
            )));
        }
        let mut inner = self.inner.lock().unwrap();
        if !inner.agents.contains_key(&agent_id) {
            return Err(StateError::not_found(format!("Agent 未注册: {agent_id}")));
        }
        let now = now_unix();
        let mut prev_hash = inner.audit_last_hash.clone();
        let mut next_seq = next_audit_seq(&inner);
        let mut new_items: Vec<AgentAuditItem> = Vec::new();
        let mut new_records: Vec<AuditRecord> = Vec::new();
        let mut new_keys: Vec<(String, String)> = Vec::new();
        let mut seen_in_batch: HashSet<String> = HashSet::new();
        for item in items {
            let uuid = item.audit_uuid.trim().to_string();
            if uuid.is_empty() || !seen_in_batch.insert(uuid.clone()) {
                continue;
            }
            let key = (agent_id.clone(), uuid.clone());
            if inner.agent_audit_seen.contains(&key) {
                continue;
            }
            let action = if item.action.trim().is_empty() {
                "event".to_string()
            } else {
                truncate_text(item.action.trim(), 64)
            };
            let detail = if item.occurred_at_unix > 0 {
                format!(
                    "uuid={} occurred_at={} {}",
                    uuid,
                    item.occurred_at_unix,
                    truncate_text(&item.detail, 300)
                )
            } else {
                format!("uuid={} {}", uuid, truncate_text(&item.detail, 300))
            };
            let record = prepare_audit(
                &prev_hash,
                next_seq,
                &format!("agent:{agent_id}"),
                &action,
                &agent_id,
                &detail,
            );
            prev_hash = record.hash.clone();
            next_seq += 1;
            new_items.push(AgentAuditItem {
                audit_uuid: uuid,
                action: item.action,
                detail: item.detail,
                occurred_at_unix: item.occurred_at_unix,
            });
            new_records.push(record);
            new_keys.push(key);
        }
        if new_items.is_empty() {
            return Ok(0);
        }
        let _ = now;
        if let Some(store) = inner.store.as_mut() {
            store
                .persist_agent_audits(&agent_id, &new_items, &new_records)
                .map_err(StateError::storage)?;
        }
        for key in new_keys {
            inner.agent_audit_seen.insert(key);
        }
        let merged = new_records.len() as u32;
        for record in new_records {
            commit_audit(&mut inner, record);
        }
        Ok(merged)
    }

    /// 查询审计记录：按 seq 倒序，可按操作者与动作精确过滤
    pub fn list_audit(
        &self,
        limit: u32,
        actor: &str,
        action: &str,
    ) -> Vec<AuditRecord> {
        let inner = self.inner.lock().unwrap();
        let max = if limit == 0 {
            LIST_LIMIT_DEFAULT
        } else {
            (limit as usize).min(LIST_LIMIT_MAX)
        };
        let actor = actor.trim();
        let action = action.trim();
        let mut records: Vec<AuditRecord> = inner
            .audits
            .iter()
            .filter(|r| actor.is_empty() || r.actor == actor)
            .filter(|r| action.is_empty() || r.action == action)
            .cloned()
            .collect();
        records.sort_by(|a, b| b.seq.cmp(&a.seq));
        records.truncate(max);
        records
    }

    /// 读取全量审计链（升序）用于校验
    pub fn audit_records_ascending(&self) -> Vec<AuditRecord> {
        let inner = self.inner.lock().unwrap();
        let mut records = inner.audits.clone();
        records.sort_by_key(|r| r.seq);
        records
    }

    /// 当前审计链锚点（已清理前缀的最后 seq 与 hash）
    pub fn audit_anchor(&self) -> (u64, String) {
        let inner = self.inner.lock().unwrap();
        (inner.audit_anchor_seq, inner.audit_anchor_hash.clone())
    }

    /// 从当前锚点校验保留区间的审计哈希链
    pub fn verify_audit_chain(&self) -> Result<usize, String> {
        let inner = self.inner.lock().unwrap();
        verify_audit_records_anchored(
            &inner.audits,
            inner.audit_anchor_seq,
            &inner.audit_anchor_hash,
        )
    }

    /// 设置保留策略配置
    pub fn set_retention_config(&self, config: RetentionConfig) {
        let mut inner = self.inner.lock().unwrap();
        inner.retention = config;
    }

    pub fn retention_config(&self) -> RetentionConfig {
        self.inner.lock().unwrap().retention.clone()
    }

    /// 读取保留策略状态
    pub fn retention_status(&self) -> RetentionStatus {
        let inner = self.inner.lock().unwrap();
        RetentionStatus {
            policy: Some(RetentionPolicyConfig {
                alerts_days: inner.retention.alerts_days,
                audit_days: inner.retention.audit_days,
                commands_days: inner.retention.commands_days,
                hunts_days: inner.retention.hunts_days,
                interval_secs: inner.retention.interval_secs.min(u32::MAX as u64) as u32,
            }),
            last_run: inner.last_retention.clone(),
            audit_anchor_seq: inner.audit_anchor_seq,
            audit_anchor_hash: inner.audit_anchor_hash.clone(),
        }
    }

    /// 按当前时间执行保留清理
    pub fn apply_retention(&self) -> Result<RetentionReport, StateError> {
        self.apply_retention_at(now_unix())
    }

    /// 在指定时间点执行保留清理（便于测试）：先落库，成功后更新内存；审计链保留锚点
    pub fn apply_retention_at(&self, now: i64) -> Result<RetentionReport, StateError> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire_due_locked(&mut inner)?;
        let config = inner.retention.clone();
        let cutoff = |days: u32| -> Option<i64> {
            if days == 0 {
                None
            } else {
                Some(now.saturating_sub((days as i64).saturating_mul(86_400)))
            }
        };
        let alerts_cutoff = cutoff(config.alerts_days);
        let commands_cutoff = cutoff(config.commands_days);
        let hunts_cutoff = cutoff(config.hunts_days);
        let audit_cutoff = cutoff(config.audit_days);

        let old_alert_uuids: HashSet<String> = match alerts_cutoff {
            Some(c) => inner
                .alerts
                .iter()
                .filter(|a| a.received_at_unix < c)
                .map(|a| a.alert_uuid.clone())
                .collect(),
            None => HashSet::new(),
        };
        let old_command_ids: HashSet<String> = match commands_cutoff {
            Some(c) => inner
                .commands
                .iter()
                .filter(|cmd| {
                    let status =
                        CommandStatus::try_from(cmd.status).unwrap_or(CommandStatus::Unspecified);
                    let ts = if cmd.completed_at_unix > 0 {
                        cmd.completed_at_unix
                    } else {
                        cmd.created_at_unix
                    };
                    is_terminal_command(status) && ts < c
                })
                .map(|cmd| cmd.command_id.clone())
                .collect(),
            None => HashSet::new(),
        };
        let old_hunt_ids: HashSet<String> = match hunts_cutoff {
            Some(c) => inner
                .hunts
                .iter()
                .filter(|h| {
                    let status = HuntStatus::try_from(h.status).unwrap_or(HuntStatus::Unspecified);
                    is_terminal_hunt(status) && h.created_at_unix < c
                })
                .map(|h| h.hunt_id.clone())
                .collect(),
            None => HashSet::new(),
        };
        let hunt_results_deleted = inner
            .hunt_results
            .iter()
            .filter(|r| old_hunt_ids.contains(&r.hunt_id))
            .count() as u32;

        let audit_prune_count = match audit_cutoff {
            Some(c) => inner
                .audits
                .iter()
                .take_while(|a| a.at_unix < c)
                .count(),
            None => 0,
        };
        let new_anchor = if audit_prune_count > 0 {
            inner
                .audits
                .get(audit_prune_count - 1)
                .map(|a| (a.seq, a.hash.clone()))
        } else {
            None
        };

        let has_changes = !old_alert_uuids.is_empty()
            || !old_command_ids.is_empty()
            || !old_hunt_ids.is_empty()
            || audit_prune_count > 0;
        if has_changes {
            let plan = super::store::PurgePlan {
                alerts_cutoff,
                commands_cutoff,
                hunts_cutoff,
                audit_prune_seq: new_anchor.as_ref().map(|(seq, _)| *seq),
                audit_anchor: new_anchor.clone(),
            };
            if let Some(store) = inner.store.as_mut() {
                store.purge_before(&plan).map_err(StateError::storage)?;
            }
            if !old_alert_uuids.is_empty() {
                inner.alerts.retain(|a| !old_alert_uuids.contains(&a.alert_uuid));
                inner
                    .alert_keys
                    .retain(|(_, uuid)| !old_alert_uuids.contains(uuid));
            }
            if !old_command_ids.is_empty() {
                inner
                    .commands
                    .retain(|c| !old_command_ids.contains(&c.command_id));
            }
            if !old_hunt_ids.is_empty() {
                inner.hunts.retain(|h| !old_hunt_ids.contains(&h.hunt_id));
                inner
                    .hunt_results
                    .retain(|r| !old_hunt_ids.contains(&r.hunt_id));
            }
            if let Some((seq, hash)) = new_anchor {
                inner.audits.drain(..audit_prune_count);
                inner.audit_anchor_seq = seq;
                inner.audit_anchor_hash = hash;
            }
        }

        let report = RetentionReport {
            ran_at_unix: now,
            alerts_deleted: old_alert_uuids.len().min(u32::MAX as usize) as u32,
            commands_deleted: old_command_ids.len().min(u32::MAX as usize) as u32,
            hunts_deleted: old_hunt_ids.len().min(u32::MAX as usize) as u32,
            hunt_results_deleted,
            audit_deleted: audit_prune_count.min(u32::MAX as usize) as u32,
            audit_anchor_seq: inner.audit_anchor_seq,
            audit_anchor_hash: inner.audit_anchor_hash.clone(),
            remaining_alerts: inner.alerts.len().min(u32::MAX as usize) as u32,
            remaining_commands: inner.commands.len().min(u32::MAX as usize) as u32,
            remaining_hunts: inner.hunts.len().min(u32::MAX as usize) as u32,
            remaining_audits: inner.audits.len().min(u32::MAX as usize) as u32,
        };
        inner.last_retention = Some(report.clone());
        if has_changes {
            let event = blank_event(EventKind::Overview);
            send_event(&inner, event);
        }
        Ok(report)
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use std::time::Duration;

    fn register_req(id: &str) -> RegisterRequest {
        RegisterRequest {
            agent_id: id.to_string(),
            hostname: "host-1".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            version: "0.2.0".into(),
            labels: HashMap::from([("env".to_string(), "test".to_string())]),
        }
    }

    fn alert_item(uuid: &str) -> AlertItem {
        AlertItem {
            alert_uuid: uuid.to_string(),
            severity: Severity::Critical as i32,
            category: "文件".into(),
            title: "诱饵文件被篡改".into(),
            detail: "detail".into(),
            occurred_at_unix: 100,
            dedup_key: format!("canary:{uuid}"),
            auto_action: String::new(),
            attack: Vec::new(),
        }
    }

    fn sample_policy(pattern: &str) -> String {
        format!(
            "version: 1\ncommand_rules:\n  - pattern: \"{pattern}\"\n    title: \"测试\"\n    severity: high\n"
        )
    }

    #[test]
    fn register_heartbeat_and_offline_detection() {
        let state = SharedState::new();
        let resp = state.register(register_req("a1")).unwrap();
        assert_eq!(resp.agent_id, "a1");
        let agents = state.list_agents(AgentStatus::Online);
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].hostname, "host-1");
        assert_eq!(agents[0].status, AgentStatus::Online as i32);
        assert!(is_offline(100, 100 + AGENT_OFFLINE_TIMEOUT_SECS + 1));
        assert!(!is_offline(100, 100 + AGENT_OFFLINE_TIMEOUT_SECS));

        let hb = state.heartbeat(HeartbeatRequest {
            agent_id: "a1".into(),
            alert_count: 2,
            policy_version: 3,
        });
        assert!(hb.is_ok());
        let detail = state.get_agent("a1").unwrap();
        let summary = detail.summary.unwrap();
        assert_eq!(summary.alert_count, 2);
        assert_eq!(summary.policy_version, 3);
    }

    #[test]
    fn alerts_are_idempotent_and_ackable() {
        let state = SharedState::new();
        state.register(register_req("a1")).unwrap();
        assert!(state.ingest_alerts("missing", vec![alert_item("u1")]).is_err());
        assert_eq!(state.ingest_alerts("a1", vec![alert_item("u1")]).unwrap(), 1);
        assert_eq!(state.ingest_alerts("a1", vec![alert_item("u1")]).unwrap(), 0);
        let alerts = state.list_alerts(None, Severity::Critical, AlertStatus::Open, 10);
        assert_eq!(alerts.len(), 1);
        let overview = state.overview();
        assert_eq!(overview.total_alerts, 1);
        assert_eq!(overview.open_alerts, 1);
        assert_eq!(overview.alerts_by_severity.get("critical"), Some(&1));

        let acked = state.ack_alert("u1").unwrap();
        assert_eq!(acked.status, AlertStatus::Acknowledged as i32);
        assert_eq!(state.overview().open_alerts, 0);
        assert!(state.ack_alert("u1").is_ok());
        assert!(state.ack_alert("none").is_err());
    }

    #[test]
    fn policy_versions_rollback_and_drift_flow() {
        let state = SharedState::new();
        let good = sample_policy("evil");
        assert!(state.publish_policy("", "alice").is_err());
        assert!(state.publish_policy("bad: [yaml", "alice").is_err());
        let p1 = state.publish_policy(&good, "alice").unwrap();
        assert_eq!(p1.version, 1);
        assert!(p1.active);
        assert!(!p1.content_hash.is_empty());
        assert_eq!(p1.created_by, "alice");
        let p2 = state.publish_policy(&good, "bob").unwrap();
        assert_eq!(p2.version, 2);
        let policies = state.list_policies();
        assert_eq!(policies.len(), 2);
        assert!(!policies[0].active);
        assert!(policies[1].active);
        assert_eq!(state.overview().active_policy_version, 2);

        let resp = state.register(register_req("a1")).unwrap();
        assert_eq!(resp.policy.unwrap().version, 2);
        state.record_policy_ack("a1", 2, true, "").unwrap();
        assert_eq!(state.get_agent("a1").unwrap().summary.unwrap().policy_version, 2);
        assert!(state.record_policy_ack("none", 2, true, "").is_err());

        // 回滚到上一版本 v1
        let rolled = state.rollback_policy(0, "alice").unwrap();
        assert_eq!(rolled.version, 1);
        assert!(rolled.active);
        let drift = state.get_policy_drift();
        assert_eq!(drift.active_version, 1);
        assert_eq!(drift.pending, 1);
        assert_eq!(drift.in_sync, 0);
        assert_eq!(drift.agents[0].state, PolicySyncState::Pending as i32);

        // 失败回执进入 FAILED 漂移
        state.record_policy_ack("a1", 1, false, "哈希校验失败").unwrap();
        let drift = state.get_policy_drift();
        assert_eq!(drift.failed, 1);
        assert_eq!(drift.agents[0].last_error, "哈希校验失败");
        // 成功回执恢复同步
        state.record_policy_ack("a1", 1, true, "").unwrap();
        let drift = state.get_policy_drift();
        assert_eq!(drift.in_sync, 1);
        assert_eq!(drift.failed, 0);
        assert!(state.rollback_policy(1, "alice").is_err());
        assert!(state.rollback_policy(9, "alice").is_err());
    }

    #[test]
    fn hunt_selector_delivery_and_result_aggregation() {
        let state = SharedState::new();
        state.register(register_req("a1")).unwrap();
        let mut req2 = register_req("a2");
        req2.labels = HashMap::from([("env".to_string(), "prod".to_string())]);
        state.register(req2).unwrap();

        let selector = HuntSelector {
            target_all: false,
            labels: HashMap::from([("env".to_string(), "test".to_string())]),
            agent_ids: Vec::new(),
        };
        let hunt = state.create_hunt("evil", Some(selector), "alice", 0).unwrap();
        assert_eq!(hunt.total_targets, 1);
        assert_eq!(hunt.status, HuntStatus::Pending as i32);
        let pending = state.pending_hunts_for("a1");
        assert_eq!(pending.len(), 1);
        assert!(state.pending_hunts_for("a2").is_empty());

        let chunk = HuntResultChunk {
            hunt_id: hunt.hunt_id.clone(),
            agent_id: "a1".into(),
            seq: 0,
            done: true,
            total: 1,
            truncated: false,
            items: vec![HuntResultItem {
                kind: "process".into(),
                title: "evil.exe".into(),
                detail: "pid=1".into(),
                fields: HashMap::new(),
            }],
            error: String::new(),
            reported_at_unix: 0,
        };
        state.record_hunt_result(chunk.clone()).unwrap();
        // 重复分块幂等
        state.record_hunt_result(chunk).unwrap();
        let detail = state.get_hunt(&hunt.hunt_id).unwrap();
        let task = detail.hunt.unwrap();
        assert_eq!(task.status, HuntStatus::Completed as i32);
        assert_eq!(task.completed_targets, 1);
        assert_eq!(task.result_count, 1);
        assert_eq!(detail.results.len(), 1);
        // 非目标 Agent 结果被拒（新建一个仅面向 a1 的 Hunt，未完成时校验）
        let hunt2 = state
            .create_hunt(
                "evil",
                Some(HuntSelector {
                    target_all: false,
                    labels: HashMap::new(),
                    agent_ids: vec!["a1".into()],
                }),
                "alice",
                0,
            )
            .unwrap();
        let bad = HuntResultChunk {
            hunt_id: hunt2.hunt_id.clone(),
            agent_id: "a2".into(),
            seq: 0,
            done: true,
            total: 0,
            truncated: false,
            items: Vec::new(),
            error: "失败".into(),
            reported_at_unix: 0,
        };
        assert!(state.record_hunt_result(bad).is_err());
        assert!(state.create_hunt("", None, "alice", 0).is_err());
        assert!(state.create_hunt("q", None, "alice", now_unix() - 10).is_err());
    }

    #[test]
    fn command_approval_dual_control_ttl_and_results() {
        let state = SharedState::new();
        state.register(register_req("a1")).unwrap();
        let mut params = HashMap::new();
        params.insert("pid".to_string(), "4".to_string());
        let cmd = state
            .create_command("a1", CommandKind::KillProcess, params, "测试处置", "alice", 300, false)
            .unwrap();
        assert_eq!(cmd.status, CommandStatus::PendingApproval as i32);
        assert!(!cmd.nonce.is_empty());
        assert!(state
            .approve_command(&cmd.command_id, "alice", true, "自己批")
            .is_err());
        let approved = state
            .approve_command(&cmd.command_id, "bob", true, "同意")
            .unwrap();
        assert_eq!(approved.status, CommandStatus::Approved as i32);
        assert_eq!(approved.approved_by, "bob");
        let pending = state.pending_commands_for("a1");
        assert_eq!(pending.len(), 1);
        assert!(state.mark_command_sent(&cmd.command_id, "a1").unwrap());
        assert!(!state.mark_command_sent(&cmd.command_id, "a2").unwrap());
        let res = CommandResult {
            command_id: cmd.command_id.clone(),
            agent_id: "a1".into(),
            success: false,
            result: String::new(),
            error: "受保护进程".into(),
            nonce: cmd.nonce.clone(),
            executed_at_unix: now_unix(),
        };
        state.record_command_result(res.clone()).unwrap();
        // 终态幂等，不被覆盖
        let mut second = res;
        second.success = true;
        state.record_command_result(second).unwrap();
        let got = state.get_command(&cmd.command_id).unwrap();
        assert_eq!(got.status, CommandStatus::Failed as i32);
        assert_eq!(got.error, "受保护进程");
        // nonce 不匹配的结果被拒绝
        let bad_nonce = CommandResult {
            command_id: cmd.command_id.clone(),
            agent_id: "a1".into(),
            success: true,
            result: "伪造".into(),
            error: String::new(),
            nonce: "wrong-nonce".into(),
            executed_at_unix: now_unix(),
        };
        assert!(state.record_command_result(bad_nonce).is_err());

        // 拒绝审批与自动放行
        let rejected = state
            .create_command(
                "a1",
                CommandKind::CollectForensics,
                HashMap::new(),
                "拒绝测试",
                "alice",
                300,
                false,
            )
            .unwrap();
        let rejected = state
            .approve_command(&rejected.command_id, "bob", false, "不允许执行")
            .unwrap();
        assert_eq!(rejected.status, CommandStatus::Rejected as i32);
        assert!(rejected.error.contains("不允许执行"));
        let auto = state
            .create_command(
                "a1",
                CommandKind::CollectForensics,
                HashMap::new(),
                "自动放行",
                "alice",
                300,
                true,
            )
            .unwrap();
        assert_eq!(auto.status, CommandStatus::Approved as i32);
        assert_eq!(auto.approved_by, "auto");

        // TTL 过期：待审批命令自动失效且不可审批
        let mut params2 = HashMap::new();
        params2.insert("ip".to_string(), "203.0.113.9".to_string());
        let expiring = state
            .create_command("a1", CommandKind::BlockIp, params2, "短 TTL", "alice", 1, false)
            .unwrap();
        sleep(Duration::from_millis(1100));
        let listed = state
            .list_commands(Some("a1"), CommandStatus::Unspecified, 10)
            .unwrap();
        let got = listed
            .iter()
            .find(|c| c.command_id == expiring.command_id)
            .unwrap();
        assert_eq!(got.status, CommandStatus::Expired as i32);
        assert!(state
            .approve_command(&expiring.command_id, "bob", true, "迟到")
            .is_err());
        assert!(state
            .create_command("missing", CommandKind::CollectForensics, HashMap::new(), "", "alice", 60, true)
            .is_err());
    }

    #[test]
    fn hunt_expires_and_ignores_late_results() {
        let state = SharedState::new();
        state.register(register_req("a1")).unwrap();
        let hunt = state
            .create_hunt("evil", None, "alice", now_unix() + 1)
            .unwrap();
        assert_eq!(state.pending_hunts_for("a1").len(), 1);
        sleep(Duration::from_millis(1100));
        let hunts = state.list_hunts().unwrap();
        let got = hunts.iter().find(|h| h.hunt_id == hunt.hunt_id).unwrap();
        assert_eq!(got.status, HuntStatus::Expired as i32);
        assert!(state.pending_hunts_for("a1").is_empty());
        let chunk = HuntResultChunk {
            hunt_id: hunt.hunt_id.clone(),
            agent_id: "a1".into(),
            seq: 0,
            done: true,
            total: 1,
            truncated: false,
            items: vec![HuntResultItem {
                kind: "process".into(),
                title: "late.exe".into(),
                detail: String::new(),
                fields: HashMap::new(),
            }],
            error: String::new(),
            reported_at_unix: 0,
        };
        state.record_hunt_result(chunk).unwrap();
        let detail = state.get_hunt(&hunt.hunt_id).unwrap();
        assert!(detail.results.is_empty());
        assert_eq!(detail.hunt.unwrap().result_count, 0);
    }

    #[test]
    fn audit_chain_records_agent_audits_and_verifies() {
        let state = SharedState::new();
        state.register(register_req("a1")).unwrap();
        let p = state.publish_policy(&sample_policy("evil"), "alice").unwrap();
        assert_eq!(p.version, 1);
        let items = vec![
            AgentAuditItem {
                audit_uuid: "u1".into(),
                action: "agent.startup".into(),
                detail: "started".into(),
                occurred_at_unix: 10,
            },
            AgentAuditItem {
                audit_uuid: "u2".into(),
                action: "policy.apply".into(),
                detail: "v1".into(),
                occurred_at_unix: 11,
            },
        ];
        assert_eq!(state.ingest_agent_audits("a1", items.clone()).unwrap(), 2);
        assert_eq!(state.ingest_agent_audits("a1", items).unwrap(), 0);
        let records = state.audit_records_ascending();
        assert!(records.len() >= 3);
        assert_eq!(verify_audit_records(&records).unwrap(), records.len());
        let latest = state.list_audit(2, "", "");
        assert_eq!(latest.len(), 2);
        assert!(latest[0].seq > latest[1].seq);
        assert_eq!(state.list_audit(10, "agent:a1", "").len(), 2);
        assert_eq!(state.list_audit(10, "", "policy.publish").len(), 1);
    }
}

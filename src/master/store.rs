//! Master PostgreSQL 持久化 / Master PostgreSQL persistence
//!
//! 负责建表迁移、启动加载与写穿持久化；所有实体复用 proto 生成类型，
//! 列表字段（标签、选择器、参数、结果项）以 JSON 文本存储，SQL 字面量统一转义

use crate::domain::protocol::*;

use super::pg::PgClient;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agents (
  agent_id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  labels TEXT NOT NULL DEFAULT '{}',
  status INTEGER NOT NULL DEFAULT 0,
  last_seen_unix BIGINT NOT NULL DEFAULT 0,
  policy_version BIGINT NOT NULL DEFAULT 0,
  alert_count INTEGER NOT NULL DEFAULT 0,
  registered_at_unix BIGINT NOT NULL DEFAULT 0,
  policy_ack_version BIGINT NOT NULL DEFAULT 0,
  policy_error TEXT NOT NULL DEFAULT '',
  policy_reported_at BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS policy_versions (
  version BIGINT PRIMARY KEY,
  content_hash TEXT NOT NULL,
  content TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_unix BIGINT NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS alerts (
  alert_uuid TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  severity INTEGER NOT NULL DEFAULT 0,
  category TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  occurred_at_unix BIGINT NOT NULL DEFAULT 0,
  received_at_unix BIGINT NOT NULL DEFAULT 0,
  status INTEGER NOT NULL DEFAULT 0,
  dedup_key TEXT NOT NULL DEFAULT '',
  auto_action TEXT NOT NULL DEFAULT '',
  attack TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id);
CREATE INDEX IF NOT EXISTS idx_alerts_received ON alerts(received_at_unix DESC);
CREATE TABLE IF NOT EXISTS hunts (
  hunt_id TEXT PRIMARY KEY,
  query TEXT NOT NULL,
  selector TEXT NOT NULL DEFAULT '{}',
  status INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at_unix BIGINT NOT NULL DEFAULT 0,
  expires_at_unix BIGINT NOT NULL DEFAULT 0,
  total_targets INTEGER NOT NULL DEFAULT 0,
  completed_targets INTEGER NOT NULL DEFAULT 0,
  result_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hunt_results (
  hunt_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  seq BIGINT NOT NULL,
  done BOOLEAN NOT NULL DEFAULT FALSE,
  total INTEGER NOT NULL DEFAULT 0,
  truncated BOOLEAN NOT NULL DEFAULT FALSE,
  items TEXT NOT NULL DEFAULT '[]',
  error TEXT NOT NULL DEFAULT '',
  reported_at_unix BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (hunt_id, agent_id, seq)
);
CREATE TABLE IF NOT EXISTS commands (
  command_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  kind INTEGER NOT NULL DEFAULT 0,
  params TEXT NOT NULL DEFAULT '{}',
  status INTEGER NOT NULL DEFAULT 0,
  requested_by TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  nonce TEXT NOT NULL DEFAULT '',
  created_at_unix BIGINT NOT NULL DEFAULT 0,
  approved_at_unix BIGINT NOT NULL DEFAULT 0,
  expires_at_unix BIGINT NOT NULL DEFAULT 0,
  sent_at_unix BIGINT NOT NULL DEFAULT 0,
  completed_at_unix BIGINT NOT NULL DEFAULT 0,
  result TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_commands_agent ON commands(agent_id);
CREATE TABLE IF NOT EXISTS audit_log (
  seq BIGINT PRIMARY KEY,
  actor TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  at_unix BIGINT NOT NULL DEFAULT 0,
  prev_hash TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_audits (
  agent_id TEXT NOT NULL,
  audit_uuid TEXT NOT NULL,
  PRIMARY KEY (agent_id, audit_uuid)
);
CREATE TABLE IF NOT EXISTS audit_anchor (
  id INTEGER PRIMARY KEY,
  pruned_seq BIGINT NOT NULL DEFAULT 0,
  pruned_hash TEXT NOT NULL DEFAULT ''
);
"#;

/// 保留清理计划：按截止时间删除历史数据并推进审计锚点
#[derive(Clone, Debug, Default)]
pub struct PurgePlan {
    pub alerts_cutoff: Option<i64>,
    pub commands_cutoff: Option<i64>,
    pub hunts_cutoff: Option<i64>,
    /// 删除 seq <= 该值的审计记录
    pub audit_prune_seq: Option<u64>,
    pub audit_anchor: Option<(u64, String)>,
}

/// 从数据库恢复的 Agent 记录：摘要之外附带策略回执状态
#[derive(Clone, Debug)]
pub struct StoredAgent {
    pub summary: AgentSummary,
    pub policy_ack_version: u64,
    pub policy_error: String,
    pub policy_reported_at: i64,
}

/// 启动时从 PostgreSQL 一次性载入的全部状态
#[derive(Clone, Debug, Default)]
pub struct LoadedData {
    pub agents: Vec<StoredAgent>,
    pub alerts: Vec<AlertSummary>,
    pub policies: Vec<PolicyVersion>,
    pub hunts: Vec<HuntTask>,
    pub hunt_results: Vec<HuntResultChunk>,
    pub commands: Vec<CommandTask>,
    pub audits: Vec<AuditRecord>,
    pub audit_anchor: Option<(u64, String)>,
    pub agent_audits: Vec<(String, String)>,
}

pub struct PgStore {
    client: PgClient,
}

fn sql_str(v: &str) -> String {
    format!("'{}'", v.replace('\0', "").replace('\'', "''"))
}

fn sql_bool(v: bool) -> &'static str {
    if v {
        "TRUE"
    } else {
        "FALSE"
    }
}

fn sql_json<T: serde::Serialize>(v: &T) -> String {
    sql_str(&serde_json::to_string(v).unwrap_or_else(|_| "null".to_string()))
}

fn cell(row: &[Option<String>], idx: usize) -> String {
    row.get(idx)
        .and_then(|v| v.as_ref())
        .cloned()
        .unwrap_or_default()
}

fn cell_i64(row: &[Option<String>], idx: usize) -> i64 {
    cell(row, idx).trim().parse::<i64>().unwrap_or(0)
}

fn cell_u64(row: &[Option<String>], idx: usize) -> u64 {
    cell(row, idx).trim().parse::<u64>().unwrap_or(0)
}

fn cell_bool(row: &[Option<String>], idx: usize) -> bool {
    matches!(cell(row, idx).trim(), "t" | "true" | "1" | "TRUE")
}

fn audit_insert(a: &AuditRecord) -> String {
    format!(
        "INSERT INTO audit_log (seq, actor, action, target, detail, at_unix, prev_hash, hash) VALUES ({}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (seq) DO NOTHING",
        a.seq,
        sql_str(&a.actor),
        sql_str(&a.action),
        sql_str(&a.target),
        sql_str(&a.detail),
        a.at_unix,
        sql_str(&a.prev_hash),
        sql_str(&a.hash),
    )
}

fn agent_upsert_sql(
    agent: &AgentSummary,
    policy_ack_version: u64,
    policy_error: &str,
    policy_reported_at: i64,
) -> String {
    format!(
        "INSERT INTO agents (agent_id, hostname, os, arch, version, labels, status, last_seen_unix, policy_version, alert_count, registered_at_unix, policy_ack_version, policy_error, policy_reported_at) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (agent_id) DO UPDATE SET hostname=EXCLUDED.hostname, os=EXCLUDED.os, arch=EXCLUDED.arch, version=EXCLUDED.version, labels=EXCLUDED.labels, status=EXCLUDED.status, last_seen_unix=EXCLUDED.last_seen_unix, policy_version=EXCLUDED.policy_version, alert_count=EXCLUDED.alert_count, registered_at_unix=EXCLUDED.registered_at_unix, policy_ack_version=EXCLUDED.policy_ack_version, policy_error=EXCLUDED.policy_error, policy_reported_at=EXCLUDED.policy_reported_at",
        sql_str(&agent.agent_id),
        sql_str(&agent.hostname),
        sql_str(&agent.os),
        sql_str(&agent.arch),
        sql_str(&agent.version),
        sql_json(&agent.labels),
        agent.status,
        agent.last_seen_unix,
        agent.policy_version,
        agent.alert_count,
        agent.registered_at_unix,
        policy_ack_version,
        sql_str(policy_error),
        policy_reported_at,
    )
}

fn hunt_update_sql(h: &HuntTask) -> String {
    format!(
        "UPDATE hunts SET status={}, total_targets={}, completed_targets={}, result_count={} WHERE hunt_id={}",
        h.status,
        h.total_targets,
        h.completed_targets,
        h.result_count,
        sql_str(&h.hunt_id),
    )
}

fn command_update_sql(c: &CommandTask) -> String {
    format!(
        "UPDATE commands SET kind={}, params={}, status={}, requested_by={}, approved_by={}, reason={}, nonce={}, created_at_unix={}, approved_at_unix={}, expires_at_unix={}, sent_at_unix={}, completed_at_unix={}, result={}, error={} WHERE command_id={}",
        c.kind,
        sql_json(&c.params),
        c.status,
        sql_str(&c.requested_by),
        sql_str(&c.approved_by),
        sql_str(&c.reason),
        sql_str(&c.nonce),
        c.created_at_unix,
        c.approved_at_unix,
        c.expires_at_unix,
        c.sent_at_unix,
        c.completed_at_unix,
        sql_str(&c.result),
        sql_str(&c.error),
        sql_str(&c.command_id),
    )
}

impl PgStore {
    /// 连接 PostgreSQL 并执行幂等建表迁移
    pub fn open(dsn: &str) -> Result<Self, String> {
        let mut client = PgClient::connect(dsn)?;
        client
            .execute(SCHEMA_SQL)
            .map_err(|e| format!("初始化 Master 数据库失败: {e}"))?;
        Ok(Self { client })
    }

    /// 启动时加载全部实体
    pub fn load(&mut self) -> Result<LoadedData, String> {
        let mut data = LoadedData::default();

        let rows = self
            .client
            .query("SELECT agent_id, hostname, os, arch, version, labels, status, last_seen_unix, policy_version, alert_count, registered_at_unix, policy_ack_version, policy_error, policy_reported_at FROM agents ORDER BY agent_id")?;
        for row in rows {
            let labels: std::collections::HashMap<String, String> =
                serde_json::from_str(&cell(&row, 5)).unwrap_or_default();
            data.agents.push(StoredAgent {
                summary: AgentSummary {
                    agent_id: cell(&row, 0),
                    hostname: cell(&row, 1),
                    os: cell(&row, 2),
                    arch: cell(&row, 3),
                    version: cell(&row, 4),
                    labels,
                    status: cell_i64(&row, 6) as i32,
                    last_seen_unix: cell_i64(&row, 7),
                    policy_version: cell_u64(&row, 8),
                    alert_count: cell_u64(&row, 9) as u32,
                    registered_at_unix: cell_i64(&row, 10),
                },
                policy_ack_version: cell_u64(&row, 11),
                policy_error: cell(&row, 12),
                policy_reported_at: cell_i64(&row, 13),
            });
        }

        let rows = self
            .client
            .query("SELECT alert_uuid, agent_id, severity, category, title, detail, occurred_at_unix, received_at_unix, status, dedup_key, auto_action, attack FROM alerts ORDER BY received_at_unix, alert_uuid")?;
        for row in rows {
            let attack: Vec<String> = serde_json::from_str(&cell(&row, 11)).unwrap_or_default();
            data.alerts.push(AlertSummary {
                alert_uuid: cell(&row, 0),
                agent_id: cell(&row, 1),
                severity: cell_i64(&row, 2) as i32,
                category: cell(&row, 3),
                title: cell(&row, 4),
                detail: cell(&row, 5),
                occurred_at_unix: cell_i64(&row, 6),
                received_at_unix: cell_i64(&row, 7),
                status: cell_i64(&row, 8) as i32,
                dedup_key: cell(&row, 9),
                auto_action: cell(&row, 10),
                attack,
            });
        }

        let rows = self
            .client
            .query("SELECT version, content_hash, content, active, created_at_unix, created_by FROM policy_versions ORDER BY version")?;
        for row in rows {
            data.policies.push(PolicyVersion {
                version: cell_u64(&row, 0),
                content_hash: cell(&row, 1),
                content: cell(&row, 2),
                active: cell_bool(&row, 3),
                created_at_unix: cell_i64(&row, 4),
                created_by: cell(&row, 5),
            });
        }

        let rows = self
            .client
            .query("SELECT hunt_id, query, selector, status, created_by, created_at_unix, expires_at_unix, total_targets, completed_targets, result_count FROM hunts ORDER BY created_at_unix, hunt_id")?;
        for row in rows {
            let selector: HuntSelector = serde_json::from_str(&cell(&row, 2)).map_err(|e| {
                format!("解析 Hunt 选择器失败 ({}): {e}", cell(&row, 0))
            })?;
            data.hunts.push(HuntTask {
                hunt_id: cell(&row, 0),
                query: cell(&row, 1),
                selector: Some(selector),
                status: cell_i64(&row, 3) as i32,
                created_by: cell(&row, 4),
                created_at_unix: cell_i64(&row, 5),
                expires_at_unix: cell_i64(&row, 6),
                total_targets: cell_u64(&row, 7) as u32,
                completed_targets: cell_u64(&row, 8) as u32,
                result_count: cell_u64(&row, 9) as u32,
            });
        }

        let rows = self
            .client
            .query("SELECT hunt_id, agent_id, seq, done, total, truncated, items, error, reported_at_unix FROM hunt_results ORDER BY hunt_id, agent_id, seq")?;
        for row in rows {
            let items: Vec<HuntResultItem> = serde_json::from_str(&cell(&row, 6)).unwrap_or_default();
            data.hunt_results.push(HuntResultChunk {
                hunt_id: cell(&row, 0),
                agent_id: cell(&row, 1),
                seq: cell_u64(&row, 2),
                done: cell_bool(&row, 3),
                total: cell_u64(&row, 4) as u32,
                truncated: cell_bool(&row, 5),
                items,
                error: cell(&row, 7),
                reported_at_unix: cell_i64(&row, 8),
            });
        }

        let rows = self
            .client
            .query("SELECT command_id, agent_id, kind, params, status, requested_by, approved_by, reason, nonce, created_at_unix, approved_at_unix, expires_at_unix, sent_at_unix, completed_at_unix, result, error FROM commands ORDER BY created_at_unix, command_id")?;
        for row in rows {
            let params: std::collections::HashMap<String, String> =
                serde_json::from_str(&cell(&row, 3)).unwrap_or_default();
            data.commands.push(CommandTask {
                command_id: cell(&row, 0),
                agent_id: cell(&row, 1),
                kind: cell_i64(&row, 2) as i32,
                params,
                status: cell_i64(&row, 4) as i32,
                requested_by: cell(&row, 5),
                approved_by: cell(&row, 6),
                reason: cell(&row, 7),
                nonce: cell(&row, 8),
                created_at_unix: cell_i64(&row, 9),
                approved_at_unix: cell_i64(&row, 10),
                expires_at_unix: cell_i64(&row, 11),
                sent_at_unix: cell_i64(&row, 12),
                completed_at_unix: cell_i64(&row, 13),
                result: cell(&row, 14),
                error: cell(&row, 15),
            });
        }

        let rows = self
            .client
            .query("SELECT seq, actor, action, target, detail, at_unix, prev_hash, hash FROM audit_log ORDER BY seq")?;
        for row in rows {
            data.audits.push(AuditRecord {
                seq: cell_u64(&row, 0),
                actor: cell(&row, 1),
                action: cell(&row, 2),
                target: cell(&row, 3),
                detail: cell(&row, 4),
                at_unix: cell_i64(&row, 5),
                prev_hash: cell(&row, 6),
                hash: cell(&row, 7),
            });
        }

        let rows = self
            .client
            .query("SELECT pruned_seq, pruned_hash FROM audit_anchor WHERE id = 1")?;
        if let Some(row) = rows.first() {
            let seq = cell_u64(row, 0);
            if seq > 0 {
                data.audit_anchor = Some((seq, cell(row, 1)));
            }
        }

        let rows = self
            .client
            .query("SELECT agent_id, audit_uuid FROM agent_audits")?;
        for row in rows {
            data.agent_audits.push((cell(&row, 0), cell(&row, 1)));
        }

        Ok(data)
    }

    /// 执行保留清理：删除过期告警/终态命令/已结束 Hunt 及其结果/审计前缀，并更新审计锚点
    pub fn purge_before(&mut self, plan: &PurgePlan) -> Result<(), String> {
        let mut stmts = Vec::new();
        if let Some(cutoff) = plan.alerts_cutoff {
            stmts.push(format!(
                "DELETE FROM alerts WHERE received_at_unix < {cutoff}"
            ));
        }
        if let Some(cutoff) = plan.commands_cutoff {
            stmts.push(format!(
                "DELETE FROM commands WHERE status IN (4, 5, 6, 7) AND (CASE WHEN completed_at_unix > 0 THEN completed_at_unix ELSE created_at_unix END) < {cutoff}"
            ));
        }
        if let Some(cutoff) = plan.hunts_cutoff {
            stmts.push(format!(
                "DELETE FROM hunt_results WHERE hunt_id IN (SELECT hunt_id FROM hunts WHERE status IN (3, 4, 5, 6) AND created_at_unix < {cutoff})"
            ));
            stmts.push(format!(
                "DELETE FROM hunts WHERE status IN (3, 4, 5, 6) AND created_at_unix < {cutoff}"
            ));
        }
        if let Some(seq) = plan.audit_prune_seq {
            stmts.push(format!("DELETE FROM audit_log WHERE seq <= {seq}"));
        }
        if let Some((seq, hash)) = &plan.audit_anchor {
            stmts.push(format!(
                "INSERT INTO audit_anchor (id, pruned_seq, pruned_hash) VALUES (1, {seq}, {}) ON CONFLICT (id) DO UPDATE SET pruned_seq=EXCLUDED.pruned_seq, pruned_hash=EXCLUDED.pruned_hash",
                sql_str(hash),
            ));
        }
        if stmts.is_empty() {
            return Ok(());
        }
        if stmts.len() == 1 {
            self.client
                .execute(&stmts[0])
                .map_err(|e| format!("执行保留清理失败: {e}"))
        } else {
            self.client
                .transaction(&stmts)
                .map_err(|e| format!("执行保留清理失败: {e}"))
        }
    }

    pub fn upsert_agent(&mut self, agent: &AgentSummary, ack_version: u64, error: &str, reported_at: i64) -> Result<(), String> {
        let sql = agent_upsert_sql(agent, ack_version, error, reported_at);
        self.client.execute(&sql).map_err(|e| format!("持久化 Agent 失败: {e}"))
    }

    pub fn update_policy_ack(
        &mut self,
        agent_id: &str,
        applied_version: u64,
        ack_version: u64,
        error: &str,
        reported_at: i64,
        last_seen: i64,
    ) -> Result<(), String> {
        let sql = format!(
            "UPDATE agents SET policy_version={}, policy_ack_version={}, policy_error={}, policy_reported_at={}, last_seen_unix={} WHERE agent_id={}",
            applied_version,
            ack_version,
            sql_str(error),
            reported_at,
            last_seen,
            sql_str(agent_id),
        );
        self.client.execute(&sql).map_err(|e| format!("持久化策略回执失败: {e}"))
    }

    pub fn persist_alert_batch(
        &mut self,
        agent_id: &str,
        alerts: &[AlertSummary],
        total_alert_count: u32,
        now: i64,
    ) -> Result<(), String> {
        let mut stmts = Vec::with_capacity(alerts.len() + 1);
        for a in alerts {
            stmts.push(format!(
                "INSERT INTO alerts (alert_uuid, agent_id, severity, category, title, detail, occurred_at_unix, received_at_unix, status, dedup_key, auto_action, attack) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (alert_uuid) DO NOTHING",
                sql_str(&a.alert_uuid),
                sql_str(&a.agent_id),
                a.severity,
                sql_str(&a.category),
                sql_str(&a.title),
                sql_str(&a.detail),
                a.occurred_at_unix,
                a.received_at_unix,
                a.status,
                sql_str(&a.dedup_key),
                sql_str(&a.auto_action),
                sql_json(&a.attack),
            ));
        }
        stmts.push(format!(
            "UPDATE agents SET alert_count={}, last_seen_unix={} WHERE agent_id={}",
            total_alert_count,
            now,
            sql_str(agent_id),
        ));
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化告警批次失败: {e}"))
    }

    pub fn persist_ack_alert(&mut self, alert_uuid: &str, status: i32, audit: &AuditRecord) -> Result<(), String> {
        let stmts = vec![
            format!(
                "UPDATE alerts SET status={} WHERE alert_uuid={}",
                status,
                sql_str(alert_uuid)
            ),
            audit_insert(audit),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化告警确认失败: {e}"))
    }

    pub fn persist_policy_publish(&mut self, policy: &PolicyVersion, audit: &AuditRecord) -> Result<(), String> {
        let stmts = vec![
            "UPDATE policy_versions SET active=FALSE WHERE active=TRUE".to_string(),
            format!(
                "INSERT INTO policy_versions (version, content_hash, content, active, created_at_unix, created_by) VALUES ({}, {}, {}, {}, {}, {}) ON CONFLICT (version) DO UPDATE SET content_hash=EXCLUDED.content_hash, content=EXCLUDED.content, active=EXCLUDED.active, created_at_unix=EXCLUDED.created_at_unix, created_by=EXCLUDED.created_by",
                policy.version,
                sql_str(&policy.content_hash),
                sql_str(&policy.content),
                sql_bool(policy.active),
                policy.created_at_unix,
                sql_str(&policy.created_by),
            ),
            audit_insert(audit),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化策略发布失败: {e}"))
    }

    pub fn persist_policy_rollback(&mut self, version: u64, audit: &AuditRecord) -> Result<(), String> {
        let stmts = vec![
            "UPDATE policy_versions SET active=FALSE WHERE active=TRUE".to_string(),
            format!("UPDATE policy_versions SET active=TRUE WHERE version={version}"),
            audit_insert(audit),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化策略回滚失败: {e}"))
    }

    pub fn persist_hunt_create(&mut self, hunt: &HuntTask, audit: &AuditRecord) -> Result<(), String> {
        let selector = hunt.selector.clone().unwrap_or_default();
        let stmts = vec![
            format!(
                "INSERT INTO hunts (hunt_id, query, selector, status, created_by, created_at_unix, expires_at_unix, total_targets, completed_targets, result_count) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (hunt_id) DO UPDATE SET query=EXCLUDED.query, selector=EXCLUDED.selector",
                sql_str(&hunt.hunt_id),
                sql_str(&hunt.query),
                sql_json(&selector),
                hunt.status,
                sql_str(&hunt.created_by),
                hunt.created_at_unix,
                hunt.expires_at_unix,
                hunt.total_targets,
                hunt.completed_targets,
                hunt.result_count,
            ),
            audit_insert(audit),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化 Hunt 失败: {e}"))
    }

    pub fn persist_hunt_result(&mut self, chunk: &HuntResultChunk, hunt: &HuntTask) -> Result<(), String> {
        let stmts = vec![
            format!(
                "INSERT INTO hunt_results (hunt_id, agent_id, seq, done, total, truncated, items, error, reported_at_unix) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (hunt_id, agent_id, seq) DO NOTHING",
                sql_str(&chunk.hunt_id),
                sql_str(&chunk.agent_id),
                chunk.seq,
                sql_bool(chunk.done),
                chunk.total,
                sql_bool(chunk.truncated),
                sql_json(&chunk.items),
                sql_str(&chunk.error),
                chunk.reported_at_unix,
            ),
            hunt_update_sql(hunt),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化 Hunt 结果失败: {e}"))
    }

    pub fn persist_hunt_update(&mut self, hunt: &HuntTask) -> Result<(), String> {
        let sql = hunt_update_sql(hunt);
        self.client.execute(&sql).map_err(|e| format!("更新 Hunt 失败: {e}"))
    }

    pub fn persist_command_create(&mut self, command: &CommandTask, audit: &AuditRecord) -> Result<(), String> {
        let stmts = vec![
            format!(
                "INSERT INTO commands (command_id, agent_id, kind, params, status, requested_by, approved_by, reason, nonce, created_at_unix, approved_at_unix, expires_at_unix, sent_at_unix, completed_at_unix, result, error) VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (command_id) DO NOTHING",
                sql_str(&command.command_id),
                sql_str(&command.agent_id),
                command.kind,
                sql_json(&command.params),
                command.status,
                sql_str(&command.requested_by),
                sql_str(&command.approved_by),
                sql_str(&command.reason),
                sql_str(&command.nonce),
                command.created_at_unix,
                command.approved_at_unix,
                command.expires_at_unix,
                command.sent_at_unix,
                command.completed_at_unix,
                sql_str(&command.result),
                sql_str(&command.error),
            ),
            audit_insert(audit),
        ];
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化处置命令失败: {e}"))
    }

    pub fn persist_command_update(&mut self, command: &CommandTask, audit: Option<&AuditRecord>) -> Result<(), String> {
        let mut stmts = vec![command_update_sql(command)];
        if let Some(a) = audit {
            stmts.push(audit_insert(a));
        }
        if stmts.len() == 1 {
            self.client.execute(&stmts[0]).map_err(|e| format!("更新处置命令失败: {e}"))
        } else {
            self.client
                .transaction(&stmts)
                .map_err(|e| format!("更新处置命令失败: {e}"))
        }
    }

    pub fn persist_agent_audits(
        &mut self,
        agent_id: &str,
        items: &[AgentAuditItem],
        audits: &[AuditRecord],
    ) -> Result<(), String> {
        let mut stmts = Vec::with_capacity(items.len() + audits.len());
        for item in items {
            stmts.push(format!(
                "INSERT INTO agent_audits (agent_id, audit_uuid) VALUES ({}, {}) ON CONFLICT (agent_id, audit_uuid) DO NOTHING",
                sql_str(agent_id),
                sql_str(&item.audit_uuid),
            ));
        }
        for a in audits {
            stmts.push(audit_insert(a));
        }
        if stmts.is_empty() {
            return Ok(());
        }
        self.client
            .transaction(&stmts)
            .map_err(|e| format!("持久化 Agent 审计失败: {e}"))
    }

    pub fn persist_audit(&mut self, audit: &AuditRecord) -> Result<(), String> {
        self.client
            .execute(&audit_insert(audit))
            .map_err(|e| format!("持久化审计记录失败: {e}"))
    }
}

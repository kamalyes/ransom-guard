//! Agent 本地 SQLite outbox / Agent-local SQLite outbox
//!
//! 离线缓存待上报的告警、本地审计与命令结果；按批次序号上行，收到 Master OutboxAck 后按 UUID 清理，
//! 重连后可幂等重放；按严重度与容量上限丢弃低价值旧告警，避免磁盘无限增长

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::domain::protocol::*;

const MAX_ALERT_OUTBOX: i64 = 2000;
const MAX_AUDIT_OUTBOX: i64 = 2000;
const MAX_COMMAND_OUTBOX: i64 = 500;

static UUID_COUNTER: AtomicU64 = AtomicU64::new(1);
/// 进程内串行化 outbox 初始化，避免并发 open 同时切 WAL / 建表互相触发 SQLITE_BUSY
static OPEN_LOCK: Mutex<()> = Mutex::new(());

/// 默认 outbox 路径：环境变量 `RANSOM_GUARD_AGENT_OUTBOX` 优先，否则数据目录 `agent_outbox.db`
pub fn default_outbox_path() -> PathBuf {
    if let Ok(v) = std::env::var("RANSOM_GUARD_AGENT_OUTBOX") {
        let v = v.trim();
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    crate::config::config_dir().join("agent_outbox.db")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 生成 Agent 侧唯一标识（告警/审计）
pub fn gen_uuid(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = UUID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(count.to_be_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("{prefix}-{}", &digest[..24])
}

pub struct Outbox {
    path: PathBuf,
}

impl Outbox {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建 Agent outbox 目录失败: {e}"))?;
        }
        let _guard = OPEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let conn = Self::new_conn(path)?;
        // WAL 切换在并发打开时可能立即返回 BUSY，最佳努力；失败时回退原有日志模式
        let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
        // 多连接并发初始化时建表可能短暂遇到 SQLITE_BUSY，做有限重试
        let schema = "PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS alert_outbox (
                 alert_uuid TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 severity INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 batch_seq INTEGER NOT NULL DEFAULT 0,
                 attempts INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_alert_outbox_created ON alert_outbox(created_at);
             CREATE TABLE IF NOT EXISTS audit_outbox (
                 audit_uuid TEXT PRIMARY KEY,
                 seq INTEGER NOT NULL DEFAULT 0,
                 action TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 occurred_at INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 prev_hash TEXT NOT NULL DEFAULT '',
                 hash TEXT NOT NULL DEFAULT '',
                 attempts INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS command_outbox (
                 command_id TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS commands_seen (
                 command_id TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 executed_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );";
        let mut last_err = String::new();
        for attempt in 0..20 {
            match conn.execute_batch(schema) {
                Ok(()) => {
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(e) => {
                    let message = e.to_string();
                    let busy = message.contains("locked") || message.contains("busy");
                    last_err = message;
                    if !busy || attempt == 19 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        }
        Err(format!("初始化 Agent outbox 失败: {last_err}"))
    }

    fn new_conn(path: &Path) -> Result<Connection, String> {
        let conn = Connection::open(path).map_err(|e| format!("打开 Agent outbox 失败: {e}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("设置 outbox busy_timeout 失败: {e}"))?;
        Ok(conn)
    }

    /// 每次操作打开短连接：rusqlite Connection 非 Sync，避免跨 await 持有连接
    fn conn(&self) -> Result<Connection, String> {
        Self::new_conn(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn meta_get_inner(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn()?;
        conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("读取 outbox meta 失败: {e}"))
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>, String> {
        self.meta_get_inner(key)
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn()?;
        conn
            .execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| format!("写入 outbox meta 失败: {e}"))?;
        Ok(())
    }

    /// 入队一条告警；重复 alert_uuid 幂等忽略
    pub fn enqueue_alert(&self, item: &AlertItem) -> Result<bool, String> {
        let conn = self.conn()?;
        let payload = serde_json::to_string(item).map_err(|e| format!("序列化告警失败: {e}"))?;
        let now = now_unix();
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO alert_outbox (alert_uuid, payload, severity, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![item.alert_uuid.trim(), payload, item.severity, now],
            )
            .map_err(|e| format!("写入告警 outbox 失败: {e}"))?;
        if inserted > 0 {
            let total = self.alert_total()? + 1;
            self.meta_set("alert_total", &total.to_string())?;
        }
        self.trim_alerts()?;
        Ok(inserted > 0)
    }

    /// 历史累计告警数（含已确认清理的），用于心跳上报
    pub fn alert_total(&self) -> Result<u64, String> {
        Ok(self
            .meta_get_inner("alert_total")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0))
    }

    /// 容量超限时按严重度从低到高、时间从旧到新丢弃低价值告警
    fn trim_alerts(&self) -> Result<(), String> {
        let conn = self.conn()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM alert_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计告警 outbox 失败: {e}"))?;
        if count > MAX_ALERT_OUTBOX {
            let overflow = count - MAX_ALERT_OUTBOX;
            conn
                .execute(
                    "DELETE FROM alert_outbox WHERE alert_uuid IN (
                         SELECT alert_uuid FROM alert_outbox
                         ORDER BY severity ASC, created_at ASC LIMIT ?1
                     )",
                    params![overflow],
                )
                .map_err(|e| format!("裁剪告警 outbox 失败: {e}"))?;
        }
        Ok(())
    }

    /// 入队一条本地审计并延续本地哈希链，返回 audit_uuid
    pub fn enqueue_audit(&self, action: &str, detail: &str, occurred_at_unix: i64) -> Result<String, String> {
        let conn = self.conn()?;
        let uuid = gen_uuid("audit");
        let occurred = if occurred_at_unix > 0 {
            occurred_at_unix
        } else {
            now_unix()
        };
        let prev_hash = self
            .meta_get_inner("audit_chain_head")?
            .unwrap_or_else(|| "0".repeat(64));
        let seq = self
            .meta_get_inner("audit_chain_seq")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        let created_at = now_unix();
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(seq.to_string());
        hasher.update(b"|");
        hasher.update(action.as_bytes());
        hasher.update(b"|");
        hasher.update(detail.as_bytes());
        hasher.update(b"|");
        hasher.update(occurred.to_string());
        hasher.update(b"|");
        hasher.update(created_at.to_string());
        let hash = format!("{:x}", hasher.finalize());
        conn
            .execute(
                "INSERT OR IGNORE INTO audit_outbox (audit_uuid, seq, action, detail, occurred_at, created_at, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![uuid, seq as i64, action, detail, occurred, created_at, prev_hash, hash],
            )
            .map_err(|e| format!("写入审计 outbox 失败: {e}"))?;
        self.meta_set("audit_chain_head", &hash)?;
        self.meta_set("audit_chain_seq", &seq.to_string())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计审计 outbox 失败: {e}"))?;
        if count > MAX_AUDIT_OUTBOX {
            let overflow = count - MAX_AUDIT_OUTBOX;
            conn
                .execute(
                    "DELETE FROM audit_outbox WHERE audit_uuid IN (
                         SELECT audit_uuid FROM audit_outbox ORDER BY created_at ASC LIMIT ?1
                     )",
                    params![overflow],
                )
                .map_err(|e| format!("裁剪审计 outbox 失败: {e}"))?;
        }
        Ok(uuid)
    }

    /// 入队命令执行结果（同一 command_id 覆盖）
    pub fn enqueue_command_result(&self, result: &CommandResult) -> Result<(), String> {
        let conn = self.conn()?;
        let payload = serde_json::to_string(result).map_err(|e| format!("序列化命令结果失败: {e}"))?;
        conn
            .execute(
                "INSERT INTO command_outbox (command_id, payload, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(command_id) DO UPDATE SET payload = excluded.payload",
                params![result.command_id.trim(), payload, now_unix()],
            )
            .map_err(|e| format!("写入命令结果 outbox 失败: {e}"))?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM command_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计命令 outbox 失败: {e}"))?;
        if count > MAX_COMMAND_OUTBOX {
            let overflow = count - MAX_COMMAND_OUTBOX;
            conn
                .execute(
                    "DELETE FROM command_outbox WHERE command_id IN (
                         SELECT command_id FROM command_outbox ORDER BY created_at ASC LIMIT ?1
                     )",
                    params![overflow],
                )
                .map_err(|e| format!("裁剪命令 outbox 失败: {e}"))?;
        }
        Ok(())
    }

    /// 记录命令已执行（幂等去重），返回 true 表示首次记录
    pub fn record_command_seen(&self, command_id: &str, result: &CommandResult) -> Result<bool, String> {
        let conn = self.conn()?;
        let payload = serde_json::to_string(result).map_err(|e| format!("序列化命令结果失败: {e}"))?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO commands_seen (command_id, payload, executed_at)
                 VALUES (?1, ?2, ?3)",
                params![command_id.trim(), payload, result.executed_at_unix.max(now_unix())],
            )
            .map_err(|e| format!("写入命令去重记录失败: {e}"))?;
        Ok(changed > 0)
    }

    /// 查询已执行命令结果，用于重复下发时直接回传结果而不重复执行
    pub fn get_command_seen(&self, command_id: &str) -> Result<Option<CommandResult>, String> {
        let conn = self.conn()?;
        let payload: Option<String> = conn
            .query_row(
                "SELECT payload FROM commands_seen WHERE command_id = ?1",
                params![command_id.trim()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("查询命令去重记录失败: {e}"))?;
        match payload {
            Some(p) => serde_json::from_str::<CommandResult>(&p)
                .map(Some)
                .map_err(|e| format!("解析命令去重记录失败: {e}")),
            None => Ok(None),
        }
    }

    /// 取最早一批待上报告警并分配新的 batch_seq
    pub fn alert_batch(&self, limit: usize) -> Result<(u64, Vec<AlertItem>), String> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT alert_uuid, payload FROM alert_outbox ORDER BY created_at ASC, rowid ASC LIMIT ?1",
            )
            .map_err(|e| format!("查询告警 outbox 失败: {e}"))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| format!("读取告警 outbox 失败: {e}"))?;
        let mut uuids = Vec::new();
        let mut items = Vec::new();
        for row in rows {
            let (uuid, payload) = row.map_err(|e| format!("解析告警 outbox 行失败: {e}"))?;
            let item: AlertItem = serde_json::from_str(&payload)
                .map_err(|e| format!("解析告警 outbox 数据失败: {e}"))?;
            uuids.push(uuid);
            items.push(item);
        }
        if items.is_empty() {
            return Ok((0, items));
        }
        let seq = self.next_batch_seq()?;
        for uuid in &uuids {
            let _ = conn.execute(
                "UPDATE alert_outbox SET batch_seq = ?1, attempts = attempts + 1 WHERE alert_uuid = ?2",
                params![seq as i64, uuid],
            );
        }
        Ok((seq, items))
    }

    fn next_batch_seq(&self) -> Result<u64, String> {
        let current = self
            .meta_get_inner("alert_batch_seq")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let next = current + 1;
        self.meta_set("alert_batch_seq", &next.to_string())?;
        Ok(next)
    }

    pub fn pending_audits(&self, limit: usize) -> Result<Vec<AgentAuditItem>, String> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT audit_uuid, action, detail, occurred_at FROM audit_outbox
                 ORDER BY created_at ASC, rowid ASC LIMIT ?1",
            )
            .map_err(|e| format!("查询审计 outbox 失败: {e}"))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(AgentAuditItem {
                    audit_uuid: row.get(0)?,
                    action: row.get(1)?,
                    detail: row.get(2)?,
                    occurred_at_unix: row.get(3)?,
                })
            })
            .map_err(|e| format!("读取审计 outbox 失败: {e}"))?;
        let mut out = Vec::new();
        let mut uuids = Vec::new();
        for row in rows {
            let item = row.map_err(|e| format!("解析审计 outbox 行失败: {e}"))?;
            uuids.push(item.audit_uuid.clone());
            out.push(item);
        }
        for uuid in uuids {
            let _ = conn.execute(
                "UPDATE audit_outbox SET attempts = attempts + 1 WHERE audit_uuid = ?1",
                params![uuid],
            );
        }
        Ok(out)
    }

    pub fn pending_command_results(&self, limit: usize) -> Result<Vec<CommandResult>, String> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT command_id, payload FROM command_outbox ORDER BY created_at ASC, rowid ASC LIMIT ?1",
            )
            .map_err(|e| format!("查询命令 outbox 失败: {e}"))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| format!("读取命令 outbox 失败: {e}"))?;
        let mut out = Vec::new();
        let mut ids = Vec::new();
        for row in rows {
            let (id, payload) = row.map_err(|e| format!("解析命令 outbox 行失败: {e}"))?;
            let result: CommandResult = serde_json::from_str(&payload)
                .map_err(|e| format!("解析命令 outbox 数据失败: {e}"))?;
            ids.push(id);
            out.push(result);
        }
        for id in ids {
            let _ = conn.execute(
                "UPDATE command_outbox SET attempts = attempts + 1 WHERE command_id = ?1",
                params![id],
            );
        }
        Ok(out)
    }

    /// 本地审计链当前链头哈希（清理已确认记录后仍可继续衔接）
    pub fn audit_chain_head(&self) -> Result<String, String> {
        Ok(self
            .meta_get_inner("audit_chain_head")?
            .unwrap_or_else(|| "0".repeat(64)))
    }

    pub fn ack_alerts(&self, uuids: &[String]) -> Result<usize, String> {
        let conn = self.conn()?;
        let mut removed = 0usize;
        for uuid in uuids {
            removed += conn
                .execute(
                    "DELETE FROM alert_outbox WHERE alert_uuid = ?1",
                    params![uuid.trim()],
                )
                .map_err(|e| format!("确认告警 outbox 失败: {e}"))?;
        }
        Ok(removed)
    }

    pub fn ack_audits(&self, uuids: &[String]) -> Result<usize, String> {
        let conn = self.conn()?;
        let mut removed = 0usize;
        for uuid in uuids {
            removed += conn
                .execute(
                    "DELETE FROM audit_outbox WHERE audit_uuid = ?1",
                    params![uuid.trim()],
                )
                .map_err(|e| format!("确认审计 outbox 失败: {e}"))?;
        }
        Ok(removed)
    }

    pub fn ack_commands(&self, ids: &[String]) -> Result<usize, String> {
        let conn = self.conn()?;
        let mut removed = 0usize;
        for id in ids {
            removed += conn
                .execute(
                    "DELETE FROM command_outbox WHERE command_id = ?1",
                    params![id.trim()],
                )
                .map_err(|e| format!("确认命令 outbox 失败: {e}"))?;
        }
        Ok(removed)
    }

    /// 待处理条数：(告警, 审计, 命令结果)
    pub fn pending_counts(&self) -> Result<(u64, u64, u64), String> {
        let conn = self.conn()?;
        let alerts: i64 = conn
            .query_row("SELECT COUNT(*) FROM alert_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计告警 outbox 失败: {e}"))?;
        let audits: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计审计 outbox 失败: {e}"))?;
        let commands: i64 = conn
            .query_row("SELECT COUNT(*) FROM command_outbox", [], |row| row.get(0))
            .map_err(|e| format!("统计命令 outbox 失败: {e}"))?;
        Ok((alerts.max(0) as u64, audits.max(0) as u64, commands.max(0) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ransomguard-agent-outbox-{}-{}-{}.db",
            std::process::id(),
            tag,
            nanos
        ))
    }

    fn alert(uuid: &str, severity: Severity) -> AlertItem {
        AlertItem {
            alert_uuid: uuid.into(),
            severity: severity as i32,
            category: "文件".into(),
            title: "标题".into(),
            detail: "详情".into(),
            occurred_at_unix: 10,
            dedup_key: format!("k:{uuid}"),
            auto_action: String::new(),
            attack: vec!["T1486".into()],
        }
    }

    #[test]
    fn alert_batch_seq_ack_and_idempotent_enqueue() {
        let path = temp_path("alert");
        let outbox = Outbox::open(&path).unwrap();
        assert!(outbox.enqueue_alert(&alert("u1", Severity::Critical)).unwrap());
        assert!(!outbox.enqueue_alert(&alert("u1", Severity::Critical)).unwrap());
        let mut low = alert("u2", Severity::Info);
        low.severity = Severity::Info as i32;
        assert!(outbox.enqueue_alert(&low).unwrap());
        assert_eq!(outbox.alert_total().unwrap(), 2);
        let (seq, items) = outbox.alert_batch(10).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(items.len(), 2);
        // 未确认前重放分配新 seq，UUID 不变
        let (seq2, items2) = outbox.alert_batch(1).unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(items2.len(), 1);
        assert_eq!(outbox.ack_alerts(&["u1".to_string()]).unwrap(), 1);
        let (_, rest) = outbox.alert_batch(10).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].alert_uuid, "u2");
        drop(outbox);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_and_command_outbox_roundtrip() {
        let path = temp_path("cmd");
        let outbox = Outbox::open(&path).unwrap();
        let uuid = outbox.enqueue_audit("policy.apply", "v1", 123).unwrap();
        let uuid2 = outbox.enqueue_audit("command.execute", "cmd-1", 124).unwrap();
        let audits = outbox.pending_audits(10).unwrap();
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].audit_uuid, uuid);
        assert_eq!(audits[0].occurred_at_unix, 123);
        // 本地审计哈希链：第二条 prev_hash 必须等于第一条 hash，且链头同步推进
        {
            let raw = Connection::open(&path).unwrap();
            let mut stmt = raw
                .prepare("SELECT prev_hash, hash FROM audit_outbox ORDER BY seq ASC")
                .unwrap();
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].0, "0".repeat(64));
            assert_eq!(rows[1].0, rows[0].1);
            assert_eq!(outbox.audit_chain_head().unwrap(), rows[1].1);
        }
        outbox.ack_audits(&[uuid, uuid2]).unwrap();
        assert!(outbox.pending_audits(10).unwrap().is_empty());
        // 确认清理后本地链头保留，新审计继续衔接
        let chain_before = outbox.audit_chain_head().unwrap();
        assert_ne!(chain_before, "0".repeat(64));
        let uuid3 = outbox.enqueue_audit("agent.shutdown", "bye", 125).unwrap();
        let head_after = outbox.audit_chain_head().unwrap();
        {
            let raw = Connection::open(&path).unwrap();
            let (prev, hash): (String, String) = raw
                .query_row(
                    "SELECT prev_hash, hash FROM audit_outbox WHERE audit_uuid = ?1",
                    params![uuid3],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(prev, chain_before);
            assert_eq!(hash, head_after);
            assert_ne!(head_after, chain_before);
        }
        outbox.ack_audits(&[uuid3]).unwrap();

        let result = CommandResult {
            command_id: "cmd-1".into(),
            agent_id: "a1".into(),
            success: true,
            result: "ok".into(),
            error: String::new(),
            nonce: "n1".into(),
            executed_at_unix: 100,
        };
        assert!(outbox.record_command_seen("cmd-1", &result).unwrap());
        assert!(!outbox.record_command_seen("cmd-1", &result).unwrap());
        let seen = outbox.get_command_seen("cmd-1").unwrap().unwrap();
        assert_eq!(seen.result, "ok");
        outbox.enqueue_command_result(&result).unwrap();
        assert_eq!(outbox.pending_command_results(10).unwrap().len(), 1);
        outbox.ack_commands(&["cmd-1".to_string()]).unwrap();
        assert!(outbox.pending_command_results(10).unwrap().is_empty());
        assert_eq!(outbox.pending_counts().unwrap(), (0, 0, 0));

        outbox.meta_set("policy_version", "3").unwrap();
        assert_eq!(outbox.meta_get("policy_version").unwrap().as_deref(), Some("3"));
        drop(outbox);
        let _ = std::fs::remove_file(&path);
    }
}

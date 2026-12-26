//! SQLite 事件存储 / SQLite event store
//!
//! 告警与关键事件持久化到 `events.db`（WAL 模式），重启后恢复最近告警，
//! 支持确认状态 / 自动处置结果同步与保留天数清理

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

use crate::config::config_dir;
use crate::domain::{Alert, Severity};

/// 事件数据库路径：优先环境变量 `RANSOM_GUARD_EVENTS_DB`，默认数据目录 `events.db`
pub fn events_db_path() -> PathBuf {
    if let Ok(v) = std::env::var("RANSOM_GUARD_EVENTS_DB") {
        let v = v.trim();
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    config_dir().join("events.db")
}

/// SQLite 事件存储封装
pub struct EventStore {
    conn: Connection,
    path: PathBuf,
}

impl EventStore {
    /// 打开（或创建）事件数据库并初始化表结构
    pub fn open(path: &Path, retention_days: u64) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建事件数据库目录失败: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("打开事件数据库失败: {e}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(|e| format!("设置 SQLite busy_timeout 失败: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS alerts (
                 id INTEGER PRIMARY KEY,
                 ts INTEGER NOT NULL,
                 time TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 category TEXT NOT NULL,
                 title TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 pid INTEGER,
                 ip TEXT,
                 auto_action TEXT NOT NULL DEFAULT '',
                 acknowledged INTEGER NOT NULL DEFAULT 0,
                 attack TEXT NOT NULL DEFAULT '[]'
             );
             CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
             CREATE TABLE IF NOT EXISTS events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 time TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 message TEXT NOT NULL,
                 detail TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);",
        )
        .map_err(|e| format!("初始化事件数据库失败: {e}"))?;
        let store = Self {
            conn,
            path: path.to_path_buf(),
        };
        store
            .prune(retention_days)
            .map_err(|e| format!("清理过期事件失败: {e}"))?;
        Ok(store)
    }

    /// 数据库文件路径
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 写入或更新一条告警
    pub fn insert_alert(&self, alert: &Alert) -> Result<(), String> {
        let ts = now_ts();
        let attack = serde_json::to_string(&alert.attack).unwrap_or_else(|_| "[]".to_string());
        self.conn
            .execute(
                "INSERT OR REPLACE INTO alerts
                 (id, ts, time, severity, category, title, detail, pid, ip, auto_action, acknowledged, attack)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    alert.id as i64,
                    ts,
                    alert.time,
                    severity_key(alert.severity),
                    alert.category,
                    alert.title,
                    alert.detail,
                    alert.pid.map(|p| p as i64),
                    alert.ip,
                    alert.auto_action,
                    if alert.acknowledged { 1_i64 } else { 0_i64 },
                    attack,
                ],
            )
            .map_err(|e| format!("写入告警失败: {e}"))?;
        Ok(())
    }

    /// 读取最近告警（按 id 倒序，界面顺序与内存一致）
    pub fn load_recent(&self, limit: usize) -> Result<Vec<Alert>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, time, severity, category, title, detail, pid, ip, auto_action, acknowledged, attack
                 FROM alerts ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| format!("查询历史告警失败: {e}"))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let id: i64 = row.get(0)?;
                let time: String = row.get(1)?;
                let severity_s: String = row.get(2)?;
                let category: String = row.get(3)?;
                let title: String = row.get(4)?;
                let detail: String = row.get(5)?;
                let pid: Option<i64> = row.get(6)?;
                let ip: Option<String> = row.get(7)?;
                let auto_action: String = row.get(8)?;
                let ack: i64 = row.get(9)?;
                let attack_s: String = row.get(10)?;
                Ok(Alert {
                    id: id.max(0) as u64,
                    time,
                    severity: severity_from_key(&severity_s),
                    category,
                    title,
                    detail,
                    pid: pid.and_then(|p| u32::try_from(p).ok()),
                    ip,
                    auto_action,
                    acknowledged: ack != 0,
                    attack: serde_json::from_str(&attack_s).unwrap_or_default(),
                })
            })
            .map_err(|e| format!("读取历史告警失败: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("解析历史告警失败: {e}"))?);
        }
        Ok(out)
    }

    /// 同步告警确认状态
    pub fn set_ack(&self, id: u64, ack: bool) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE alerts SET acknowledged = ?1 WHERE id = ?2",
                params![if ack { 1_i64 } else { 0_i64 }, id as i64],
            )
            .map_err(|e| format!("更新告警状态失败: {e}"))?;
        Ok(())
    }

    /// 同步告警自动处置结果
    pub fn set_auto_action(&self, id: u64, action: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE alerts SET auto_action = ?1 WHERE id = ?2",
                params![action, id as i64],
            )
            .map_err(|e| format!("更新告警处置结果失败: {e}"))?;
        Ok(())
    }

    /// 写入通用事件摘要
    pub fn append_event(&self, time: &str, kind: &str, message: &str, detail: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO events (ts, time, kind, message, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now_ts(), time, kind, message, detail],
            )
            .map_err(|e| format!("写入事件失败: {e}"))?;
        Ok(())
    }

    /// 删除全部告警（安全事件「全部清空」）
    pub fn clear_alerts(&self) -> Result<usize, String> {
        self.conn.execute("DELETE FROM alerts", []).map_err(|e| format!("清空告警失败: {e}"))
    }

    /// 当前告警条数
    pub fn count_alerts(&self) -> Result<u64, String> {
        self.conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .map_err(|e| format!("统计事件条数失败: {e}"))
    }

    /// 按保留天数清理过期告警，并限制最多保留 20000 条
    pub fn prune(&self, retention_days: u64) -> Result<usize, String> {
        let days = retention_days.clamp(1, 365) as i64;
        let cutoff = now_ts() - days * 86400;
        let deleted = self
            .conn
            .execute("DELETE FROM alerts WHERE ts < ?1", params![cutoff])
            .map_err(|e| format!("清理过期告警失败: {e}"))?;
        let _ = self.conn.execute(
            "DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY ts DESC, id DESC LIMIT 20000)",
            [],
        );
        let _ = self.conn.execute(
            "DELETE FROM events WHERE ts < ?1 OR id NOT IN (SELECT id FROM events ORDER BY ts DESC, id DESC LIMIT 50000)",
            params![cutoff],
        );
        Ok(deleted)
    }
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn severity_key(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Info => "info",
    }
}

fn severity_from_key(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn temp_db(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ransomguard-store-{}-{}-{}.db",
            std::process::id(),
            tag,
            nanos
        ))
    }

    fn sample_alert(id: u64) -> Alert {
        Alert {
            id,
            time: "12:00:00".into(),
            severity: Severity::Critical,
            category: "文件".into(),
            title: "蜜罐诱饵被篡改".into(),
            detail: "诱饵文件被修改".into(),
            pid: Some(4321),
            ip: Some("203.0.113.7".into()),
            auto_action: "已结束进程".into(),
            acknowledged: false,
            attack: vec!["T1486".into()],
        }
    }

    #[test]
    fn insert_load_and_update_alert_roundtrip() {
        let path = temp_db("roundtrip");
        let store = EventStore::open(&path, 30).unwrap();
        assert_eq!(store.count_alerts().unwrap(), 0);
        let a1 = sample_alert(1);
        let mut a2 = sample_alert(2);
        a2.acknowledged = true;
        a2.auto_action = "已封禁 IP".into();
        store.insert_alert(&a1).unwrap();
        store.insert_alert(&a2).unwrap();
        assert_eq!(store.count_alerts().unwrap(), 2);
        let loaded = store.load_recent(10).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, 2);
        assert!(loaded[0].acknowledged);
        assert_eq!(loaded[0].severity, Severity::Critical);
        assert_eq!(loaded[0].pid, Some(4321));
        assert_eq!(loaded[0].attack, vec!["T1486".to_string()]);
        assert_eq!(loaded[1].id, 1);
        assert!(!loaded[1].acknowledged);

        store.set_ack(1, true).unwrap();
        store.set_auto_action(1, "手动结束").unwrap();
        let loaded = store.load_recent(10).unwrap();
        let a1 = loaded.iter().find(|a| a.id == 1).unwrap();
        assert!(a1.acknowledged);
        assert_eq!(a1.auto_action, "手动结束");
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn load_limit_and_event_append() {
        let path = temp_db("limit");
        let store = EventStore::open(&path, 30).unwrap();
        for id in 1..=5 {
            store.insert_alert(&sample_alert(id)).unwrap();
        }
        let recent = store.load_recent(3).unwrap();
        assert_eq!(recent.iter().map(|a| a.id).collect::<Vec<_>>(), vec![5, 4, 3]);
        store.append_event("12:00:01", "selfprotect", "自我防护已启用", "").unwrap();
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn prune_keeps_recent_rows() {
        let path = temp_db("prune");
        let store = EventStore::open(&path, 30).unwrap();
        store.insert_alert(&sample_alert(1)).unwrap();
        // 人为把 ts 改成 100 天前，验证保留策略会清理过期数据
        store
            .conn
            .execute("UPDATE alerts SET ts = ?1 WHERE id = 1", params![now_ts() - 100 * 86400])
            .unwrap();
        store.insert_alert(&sample_alert(2)).unwrap();
        let removed = store.prune(30).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(store.count_alerts().unwrap(), 1);
        assert_eq!(store.load_recent(10).unwrap()[0].id, 2);
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}

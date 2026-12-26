//! Agent Hunt 执行 / Agent-side hunt execution
//!
//! 在本地采集快照与告警中执行关键字检索，限制超时与命中条数并分块回传；
//! 快照采集在 blocking 线程执行，避免阻塞长连接收发

use std::collections::HashMap;
use std::time::Duration;

use crate::engine::detect::hunt::{hunt, HuntReport};
use crate::domain::Settings;
use crate::domain::protocol::{HuntResultChunk, HuntResultItem, HuntTask};

const HUNT_TIMEOUT_SECS: u64 = 10;
const MAX_HUNT_ITEMS: usize = 200;
const HUNT_CHUNK_SIZE: usize = 50;

const EMPTY_CHUNK: &str = "";

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn error_chunk(task: &HuntTask, agent_id: &str, error: &str) -> Vec<HuntResultChunk> {
    vec![HuntResultChunk {
        hunt_id: task.hunt_id.clone(),
        agent_id: agent_id.to_string(),
        seq: 0,
        done: true,
        total: 0,
        truncated: false,
        items: Vec::new(),
        error: error.to_string(),
        reported_at_unix: now_unix(),
    }]
}

/// 执行 Hunt：超时或采集失败返回带 error 的终块
pub async fn execute_hunt(task: &HuntTask, agent_id: &str, demo_data: bool) -> Vec<HuntResultChunk> {
    let now = now_unix();
    if task.expires_at_unix > 0 && now >= task.expires_at_unix {
        return error_chunk(task, agent_id, "Hunt 已过期");
    }
    let query = task.query.clone();
    let join = tokio::task::spawn_blocking(move || -> Result<HuntReport, String> {
        let settings = if demo_data {
            Settings {
                demo: true,
                ..Settings::default()
            }
        } else {
            crate::config::load_settings_with_warnings().0
        };
        let snap = crate::engine::sensors::collect::collect_snapshot(&settings)?;
        let alerts = Vec::new();
        Ok(hunt(&snap, &alerts, &query))
    });
    let report = match tokio::time::timeout(Duration::from_secs(HUNT_TIMEOUT_SECS), join).await {
        Ok(Ok(Ok(r))) => r,
        Ok(Ok(Err(e))) => return error_chunk(task, agent_id, &format!("本地采集失败: {e}")),
        Ok(Err(e)) => return error_chunk(task, agent_id, &format!("Hunt 任务异常: {e}")),
        Err(_) => return error_chunk(task, agent_id, "Hunt 执行超时"),
    };
    build_chunks(task, agent_id, &report)
}

fn build_chunks(task: &HuntTask, agent_id: &str, report: &HuntReport) -> Vec<HuntResultChunk> {
    let total = report.total as u32;
    let mut items = convert_items(report);
    let truncated = items.len() > MAX_HUNT_ITEMS;
    if truncated {
        items.truncate(MAX_HUNT_ITEMS);
    }
    let reported_at = now_unix();
    if items.is_empty() {
        return vec![HuntResultChunk {
            hunt_id: task.hunt_id.clone(),
            agent_id: agent_id.to_string(),
            seq: 0,
            done: true,
            total,
            truncated,
            items: Vec::new(),
            error: EMPTY_CHUNK.to_string(),
            reported_at_unix: reported_at,
        }];
    }
    let total_chunks = items.len().div_ceil(HUNT_CHUNK_SIZE);
    let mut out = Vec::with_capacity(total_chunks);
    for (idx, chunk) in items.chunks(HUNT_CHUNK_SIZE).enumerate() {
        out.push(HuntResultChunk {
            hunt_id: task.hunt_id.clone(),
            agent_id: agent_id.to_string(),
            seq: idx as u64,
            done: idx + 1 == total_chunks,
            total,
            truncated,
            items: chunk.to_vec(),
            error: EMPTY_CHUNK.to_string(),
            reported_at_unix: reported_at,
        });
    }
    out
}

fn convert_items(report: &HuntReport) -> Vec<HuntResultItem> {
    let mut items = Vec::with_capacity(report.total);
    for p in &report.processes {
        let mut fields = HashMap::new();
        fields.insert("pid".into(), p.pid.to_string());
        fields.insert("ppid".into(), p.ppid.to_string());
        fields.insert("name".into(), p.name.clone());
        fields.insert("exe".into(), p.exe.clone());
        fields.insert("cmd".into(), p.cmd.clone());
        fields.insert("matched".into(), p.matched.join(","));
        items.push(HuntResultItem {
            kind: "process".into(),
            title: format!("{} (pid {})", p.name, p.pid),
            detail: format!("exe={} cmd={}", p.exe, p.cmd),
            fields,
        });
    }
    for c in &report.connections {
        let mut fields = HashMap::new();
        fields.insert("pid".into(), c.pid.to_string());
        fields.insert("process".into(), c.process.clone());
        fields.insert("local".into(), c.local.clone());
        fields.insert("remote".into(), c.remote.clone());
        fields.insert("matched".into(), c.matched.join(","));
        items.push(HuntResultItem {
            kind: "connection".into(),
            title: format!("{} -> {}", c.process, c.remote),
            detail: format!("local={} remote={}", c.local, c.remote),
            fields,
        });
    }
    for s in &report.services {
        let mut fields = HashMap::new();
        fields.insert("name".into(), s.name.clone());
        fields.insert("display_name".into(), s.display_name.clone());
        fields.insert("state".into(), s.state.clone());
        fields.insert("path".into(), s.path.clone());
        fields.insert("matched".into(), s.matched.join(","));
        items.push(HuntResultItem {
            kind: "service".into(),
            title: format!("{} ({})", s.display_name, s.name),
            detail: format!("state={} path={}", s.state, s.path),
            fields,
        });
    }
    for e in &report.events {
        let mut fields = HashMap::new();
        fields.insert("time".into(), e.time.clone());
        fields.insert("matched".into(), e.matched.join(","));
        items.push(HuntResultItem {
            kind: "event".into(),
            title: e.time.clone(),
            detail: e.message.clone(),
            fields,
        });
    }
    for a in &report.alerts {
        let mut fields = HashMap::new();
        fields.insert("id".into(), a.id.to_string());
        fields.insert("severity".into(), a.severity.clone());
        fields.insert("category".into(), a.category.clone());
        fields.insert("attack".into(), a.attack.join(","));
        fields.insert("matched".into(), a.matched.join(","));
        items.push(HuntResultItem {
            kind: "alert".into(),
            title: a.title.clone(),
            detail: a.detail.clone(),
            fields,
        });
    }
    for ioc in &report.iocs {
        let mut fields = HashMap::new();
        fields.insert("path".into(), ioc.clone());
        items.push(HuntResultItem {
            kind: "ioc".into(),
            title: ioc.clone(),
            detail: "命中本地 IOC 残留路径".into(),
            fields,
        });
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_task(query: &str) -> HuntTask {
        HuntTask {
            hunt_id: "hunt-test".into(),
            query: query.into(),
            selector: None,
            status: 0,
            created_by: "test".into(),
            created_at_unix: 1,
            expires_at_unix: 0,
            total_targets: 1,
            completed_targets: 0,
            result_count: 0,
        }
    }

    #[tokio::test]
    async fn executes_hunt_on_demo_snapshot_and_chunks_results() {
        let task = sample_task("Chrome-Helper");
        let chunks = execute_hunt(&task, "a1", true).await;
        assert!(!chunks.is_empty());
        let last = chunks.last().unwrap();
        assert!(last.done);
        assert!(last.error.is_empty());
        assert_eq!(chunks[0].seq, 0);
        let total_items: usize = chunks.iter().map(|c| c.items.len()).sum();
        assert!(total_items >= 1);
        assert!(chunks
            .iter()
            .flat_map(|c| c.items.iter())
            .any(|i| i.kind == "process" || i.kind == "ioc"));
    }

    #[tokio::test]
    async fn expired_task_returns_error_chunk() {
        let mut task = sample_task("x");
        task.expires_at_unix = now_unix() - 1;
        let chunks = execute_hunt(&task, "a1", true).await;
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].done);
        assert!(chunks[0].error.contains("过期"));
        assert!(chunks[0].items.is_empty());
    }

    #[test]
    fn truncates_large_result_sets() {
        let mut report = HuntReport::default();
        report.total = 260;
        for i in 0..260 {
            report.iocs.push(format!("C:\\Temp\\ioc-{i}.exe"));
        }
        let task = sample_task("ioc");
        let chunks = build_chunks(&task, "a1", &report);
        assert!(chunks.last().unwrap().done);
        assert!(chunks[0].truncated);
        assert_eq!(chunks[0].total, 260);
        let count: usize = chunks.iter().map(|c| c.items.len()).sum();
        assert_eq!(count, MAX_HUNT_ITEMS);
        assert_eq!(chunks.len(), MAX_HUNT_ITEMS.div_ceil(HUNT_CHUNK_SIZE));
    }
}

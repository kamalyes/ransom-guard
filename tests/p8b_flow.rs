//! P8b 闭环集成测试：策略下发/回滚/漂移、Hunt、远程命令审批/TTL/护栏、审计哈希链、
//! 多 Control 副本共享状态、Agent outbox 离线补传

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ransom_guard::agent::outbox::Outbox;
use ransom_guard::agent::{self, AgentOptions};
use ransom_guard::controlapi::{self, ControlOptions};
use ransom_guard::master::{self, state::verify_audit_records, state::SharedState};
use ransom_guard::domain::protocol::agent_gateway_client::AgentGatewayClient;
use ransom_guard::domain::protocol::agent_hello::Payload as AgentPayload;
use ransom_guard::domain::protocol::*;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;

async fn wait_tcp(addr: std::net::SocketAddr) {
    for _ in 0..150 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("等待 {addr} 超时");
}

async fn get_json<T>(url: String, token: Option<String>) -> Result<T, String>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let auth = token.map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = ransom_guard::services::http::get(&url, &headers, 4 * 1024 * 1024)
            .map_err(|e| format!("transport: {e}"))?;
        if resp.status >= 400 {
            return Err(format!(
                "HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ));
        }
        resp.json::<T>().map_err(|e| format!("json: {e}"))
    })
    .await
    .map_err(|e| format!("task: {e}"))?
}

async fn post_json<T>(
    url: String,
    token: Option<String>,
    body: serde_json::Value,
) -> Result<T, String>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let auth = token.map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = ransom_guard::services::http::post_json(&url, &headers, &body, 4 * 1024 * 1024)
            .map_err(|e| format!("post: {e}"))?;
        if resp.status >= 400 {
            return Err(format!(
                "HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ));
        }
        resp.json::<T>().map_err(|e| format!("json: {e}"))
    })
    .await
    .map_err(|e| format!("task: {e}"))?
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "ransomguard-p8b-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

async fn start_control(master_addr: std::net::SocketAddr, token: &str) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let options = ControlOptions {
        listen: addr.to_string(),
        master_addr: format!("http://{master_addr}"),
        token: Some(token.to_string()),
        ..ControlOptions::default()
    };
    let task = tokio::spawn(async move {
        let _ = controlapi::serve_listener(listener, options).await;
    });
    wait_tcp(addr).await;
    (addr, task)
}

fn policy_yaml(pattern: &str) -> String {
    format!(
        "version: 1\ncommand_rules:\n  - pattern: \"{pattern}\"\n    title: \"P8b 测试规则\"\n    severity: high\n"
    )
}

async fn wait_until<F, Fut>(label: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..150 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("等待超时: {label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p8b_policy_rollback_hunt_command_audit_and_multi_control_flow() {
    // 1) Master + 两个 Control 副本共享同一 Master 状态
    let master_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = master_listener.local_addr().unwrap();
    let state = SharedState::new();
    let master_task = tokio::spawn(async move {
        let _ = master::serve_listener(master_listener, state).await;
    });
    wait_tcp(master_addr).await;
    let (control_a, task_a) = start_control(master_addr, "p8b-token").await;
    let (control_b, task_b) = start_control(master_addr, "p8b-token").await;
    let base_a = format!("http://{control_a}");
    let base_b = format!("http://{control_b}");
    let token = Some("p8b-token".to_string());

    // 2) Agent：隔离 outbox / 策略目录，使用演示快照
    let work_dir = temp_dir("agent");
    let outbox_path = work_dir.join("agent_outbox.db");
    let policy_dir = work_dir.join("agent_policy");
    let forensics_dir = work_dir.join("agent_forensics");
    let agent_options = AgentOptions {
        master_addr: format!("http://{master_addr}"),
        agent_id: "p8b-agent-01".to_string(),
        demo_alert: true,
        heartbeat_secs: 1,
        outbox_path: Some(outbox_path.display().to_string()),
        policy_dir: Some(policy_dir.display().to_string()),
        work_dir: Some(work_dir.display().to_string()),
        demo_data: true,
        ..AgentOptions::default()
    };
    let agent_task = tokio::spawn(async move {
        let _ = agent::run(agent_options).await;
    });

    wait_until("Agent 注册并上报演示告警", || {
        let url = format!("{base_a}/api/v1/alerts?limit=10");
        let token = token.clone();
        async move {
            if let Ok(resp) = get_json::<ListAlertsResponse>(url, token).await {
                resp.alerts.iter().any(|a| a.agent_id == "p8b-agent-01")
            } else {
                false
            }
        }
    })
    .await;

    // 多 Control 副本：A 的写入在 B 可见
    let overview_b: Overview = get_json(format!("{base_b}/api/v1/overview"), token.clone())
        .await
        .unwrap();
    assert_eq!(overview_b.total_agents, 1);
    assert_eq!(overview_b.total_alerts, 1);

    // 3) 策略发布 v1 / v2 与回滚到 v1
    let yaml_v1 = policy_yaml("p8b-pattern-v1");
    let v1: PolicyVersion = post_json(
        format!("{base_a}/api/v1/policies"),
        token.clone(),
        serde_json::json!({"content": yaml_v1, "actor": "alice"}),
    )
    .await
    .unwrap();
    assert_eq!(v1.version, 1);
    wait_until("Agent 应用策略 v1", || {
        let url = format!("{base_b}/api/v1/policies/drift");
        let token = token.clone();
        async move {
            get_json::<PolicyDrift>(url, token)
                .await
                .map(|d| d.active_version == 1 && d.in_sync == 1)
                .unwrap_or(false)
        }
    })
    .await;

    let yaml_v2 = policy_yaml("p8b-pattern-v2");
    let v2: PolicyVersion = post_json(
        format!("{base_a}/api/v1/policies"),
        token.clone(),
        serde_json::json!({"content": yaml_v2, "actor": "alice"}),
    )
    .await
    .unwrap();
    assert_eq!(v2.version, 2);
    wait_until("Agent 应用策略 v2", || {
        let url = format!("{base_a}/api/v1/policies/drift");
        let token = token.clone();
        async move {
            get_json::<PolicyDrift>(url, token)
                .await
                .map(|d| d.active_version == 2 && d.in_sync == 1)
                .unwrap_or(false)
        }
    })
    .await;
    let saved = std::fs::read_to_string(policy_dir.join("remote_policy.yaml")).unwrap();
    assert_eq!(saved, yaml_v2);

    let rolled: PolicyVersion = post_json(
        format!("{base_b}/api/v1/policies/rollback"),
        token.clone(),
        serde_json::json!({"actor": "carol"}),
    )
    .await
    .unwrap();
    assert_eq!(rolled.version, 1);
    assert!(rolled.active);
    wait_until("Agent 回滚到策略 v1", || {
        let url = format!("{base_a}/api/v1/policies/drift");
        let token = token.clone();
        async move {
            get_json::<PolicyDrift>(url, token)
                .await
                .map(|d| {
                    d.active_version == 1
                        && d.in_sync == 1
                        && d.agents.iter().all(|a| a.applied_version == 1)
                })
                .unwrap_or(false)
        }
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(policy_dir.join("remote_policy.yaml")).unwrap(),
        yaml_v1
    );

    // 4) 在 Control B 上订阅 SSE，随后通过 Control A 创建 Hunt，验证跨副本事件推送
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let stream_url = format!("{base_b}/api/v1/stream");
    let sse_task = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let resp = ureq::get(&stream_url)
            .header("Authorization", "Bearer p8b-token")
            .call()
            .map_err(|e| format!("sse connect: {e}"))?;
        let reader = BufReader::new(resp.into_body().into_reader());
        let mut ready = false;
        let mut ready_tx = Some(ready_tx);
        for line in reader.lines() {
            let line = line.map_err(|e| format!("read sse: {e}"))?;
            if let Some(name) = line.strip_prefix("event:") {
                let name = name.trim();
                if name == "overview" && !ready {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    ready = true;
                }
                if name == "hunt" {
                    return Ok(name.to_string());
                }
            }
        }
        Err("SSE 流提前结束".to_string())
    });
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("等待 SSE 就绪超时")
        .expect("SSE 任务提前失败");

    let hunt: HuntTask = post_json(
        format!("{base_a}/api/v1/hunts"),
        token.clone(),
        serde_json::json!({
            "query": "Chrome-Helper",
            "actor": "hunter",
            "selector": {"targetAll": true}
        }),
    )
    .await
    .unwrap();
    assert_eq!(hunt.status, HuntStatus::Pending as i32);
    assert_eq!(hunt.total_targets, 1);
    let sse_event = tokio::time::timeout(Duration::from_secs(5), sse_task)
        .await
        .expect("等待 SSE hunt 事件超时")
        .unwrap()
        .unwrap();
    assert_eq!(sse_event, "hunt");

    let mut hunt_detail: Option<HuntDetail> = None;
    for _ in 0..150 {
        if let Ok(d) = get_json::<HuntDetail>(
            format!("{base_a}/api/v1/hunts/{}", hunt.hunt_id),
            token.clone(),
        )
        .await
        {
            let done = d
                .hunt
                .as_ref()
                .map(|h| h.status == HuntStatus::Completed as i32)
                .unwrap_or(false);
            if done {
                hunt_detail = Some(d);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let hunt_detail = hunt_detail.expect("Hunt 未在超时内完成");
    let task = hunt_detail.hunt.as_ref().unwrap();
    assert_eq!(task.completed_targets, 1);
    assert!(task.result_count >= 1);
    assert!(!hunt_detail.results.is_empty());
    assert!(hunt_detail
        .results
        .iter()
        .flat_map(|c| c.items.iter())
        .any(|i| i.kind == "process" || i.kind == "ioc"));
    let hunts: ListHuntsResponse = get_json(format!("{base_b}/api/v1/hunts"), token.clone())
        .await
        .unwrap();
    assert!(hunts.hunts.iter().any(|h| h.hunt_id == hunt.hunt_id));

    // 5) 远程命令：审批、双人复核、本地护栏、自动放行与 TTL 过期
    let cmd: CommandTask = post_json(
        format!("{base_a}/api/v1/commands"),
        token.clone(),
        serde_json::json!({
            "agentId": "p8b-agent-01",
            "kind": "kill_process",
            "params": {"pid": "4", "expected_exe": "lsass.exe"},
            "reason": "测试受保护进程护栏",
            "actor": "alice"
        }),
    )
    .await
    .unwrap();
    assert_eq!(cmd.status, CommandStatus::PendingApproval as i32);
    assert!(!cmd.nonce.is_empty());

    // 申请人自己审批被拒绝
    let self_approve: Result<CommandTask, _> = post_json(
        format!("{base_b}/api/v1/commands/{}/approve", cmd.command_id),
        token.clone(),
        serde_json::json!({"actor": "alice", "approve": true, "reason": "自批"}),
    )
    .await;
    assert!(self_approve.unwrap_err().contains("403"));

    let approved: CommandTask = post_json(
        format!("{base_b}/api/v1/commands/{}/approve", cmd.command_id),
        token.clone(),
        serde_json::json!({"actor": "bob", "approve": true, "reason": "同意"}),
    )
    .await
    .unwrap();
    assert_eq!(approved.status, CommandStatus::Approved as i32);
    assert_eq!(approved.approved_by, "bob");

    wait_until("Agent 执行并回报护栏拒绝", || {
        let url = format!("{base_a}/api/v1/commands/{}", cmd.command_id);
        let token = token.clone();
        async move {
            get_json::<CommandTask>(url, token)
                .await
                .map(|c| c.status == CommandStatus::Failed as i32 && !c.error.is_empty())
                .unwrap_or(false)
        }
    })
    .await;
    let failed_cmd: CommandTask = get_json(
        format!("{base_b}/api/v1/commands/{}", cmd.command_id),
        token.clone(),
    )
    .await
    .unwrap();
    assert!(failed_cmd.error.contains("拒绝") || failed_cmd.error.contains("受保护"));

    // 自动放行的取证命令应成功并落地本地取证包
    let forensics_cmd: CommandTask = post_json(
        format!("{base_a}/api/v1/commands"),
        token.clone(),
        serde_json::json!({
            "agentId": "p8b-agent-01",
            "kind": "collect_forensics",
            "params": {"label": "p8b"},
            "reason": "自动取证",
            "actor": "alice",
            "autoApprove": true
        }),
    )
    .await
    .unwrap();
    assert_eq!(forensics_cmd.status, CommandStatus::Approved as i32);
    wait_until("取证命令成功", || {
        let url = format!("{base_a}/api/v1/commands/{}", forensics_cmd.command_id);
        let token = token.clone();
        async move {
            get_json::<CommandTask>(url, token)
                .await
                .map(|c| c.status == CommandStatus::Succeeded as i32)
                .unwrap_or(false)
        }
    })
    .await;
    let done_cmd: CommandTask = get_json(
        format!("{base_b}/api/v1/commands/{}", forensics_cmd.command_id),
        token.clone(),
    )
    .await
    .unwrap();
    assert!(done_cmd.result.contains("已采集本地取证"));
    assert!(forensics_dir.join(&forensics_cmd.command_id).join("snapshot.json").exists());

    // 非法封禁 127.0.0.1 被 Agent 本地护栏拒绝
    let block_cmd: CommandTask = post_json(
        format!("{base_a}/api/v1/commands"),
        token.clone(),
        serde_json::json!({
            "agentId": "p8b-agent-01",
            "kind": "block_ip",
            "params": {"ip": "127.0.0.1"},
            "reason": "特殊地址护栏",
            "actor": "alice",
            "autoApprove": true
        }),
    )
    .await
    .unwrap();
    wait_until("封禁特殊地址失败", || {
        let url = format!("{base_a}/api/v1/commands/{}", block_cmd.command_id);
        let token = token.clone();
        async move {
            get_json::<CommandTask>(url, token)
                .await
                .map(|c| {
                    c.status == CommandStatus::Failed as i32 && c.error.contains("特殊地址")
                })
                .unwrap_or(false)
        }
    })
    .await;

    // TTL 过期：待审批命令自动失效且不可补批
    let expiring: CommandTask = post_json(
        format!("{base_a}/api/v1/commands"),
        token.clone(),
        serde_json::json!({
            "agentId": "p8b-agent-01",
            "kind": "collect_forensics",
            "params": {"label": "ttl"},
            "reason": "短 TTL",
            "actor": "alice",
            "ttlSecs": 1
        }),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let expired_cmd: CommandTask = get_json(
        format!("{base_b}/api/v1/commands/{}", expiring.command_id),
        token.clone(),
    )
    .await
    .unwrap();
    assert_eq!(expired_cmd.status, CommandStatus::Expired as i32);
    let late_approve: Result<CommandTask, _> = post_json(
        format!("{base_a}/api/v1/commands/{}/approve", expiring.command_id),
        token.clone(),
        serde_json::json!({"actor": "bob", "approve": true}),
    )
    .await;
    assert!(late_approve.is_err());

    let listed: ListCommandsResponse = get_json(
        format!("{base_a}/api/v1/commands?agent_id=p8b-agent-01&limit=20"),
        token.clone(),
    )
    .await
    .unwrap();
    assert!(listed.commands.len() >= 4);

    // 6) 审计：策略/回滚/Hunt/命令/Agent 补传审计均进入哈希链，且按 Action 可过滤
    let mut audit_records = Vec::new();
    let mut chain_ok = false;
    for _ in 0..100 {
        let resp: ListAuditResponse = get_json(
            format!("{base_b}/api/v1/audit?limit=200"),
            token.clone(),
        )
        .await
        .unwrap();
        let has_agent_audit = resp.records.iter().any(|r| r.actor == "agent:p8b-agent-01");
        let has_all = [
            "policy.publish",
            "policy.rollback",
            "hunt.create",
            "command.create",
            "command.approve",
            "command.result",
            "command.expire",
        ]
        .iter()
        .all(|action| resp.records.iter().any(|r| r.action == *action));
        if has_agent_audit && has_all {
            let mut asc = resp.records.clone();
            asc.sort_by_key(|r| r.seq);
            if verify_audit_records(&asc).is_ok() {
                audit_records = resp.records;
                chain_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(chain_ok, "审计哈希链或预期动作未齐备");
    let latest_seq = audit_records.iter().map(|r| r.seq).max().unwrap();
    let oldest_seq = audit_records.iter().map(|r| r.seq).min().unwrap();
    assert!(latest_seq > oldest_seq);

    let rollback_only: ListAuditResponse = get_json(
        format!("{base_a}/api/v1/audit?action=policy.rollback&limit=50"),
        token.clone(),
    )
    .await
    .unwrap();
    assert_eq!(rollback_only.records.len(), 1);
    assert_eq!(rollback_only.records[0].actor, "carol");
    assert!(rollback_only.records[0].hash.len() == 64);

    // 告警确认也会记入审计
    let alerts: ListAlertsResponse = get_json(format!("{base_a}/api/v1/alerts"), token.clone())
        .await
        .unwrap();
    let ack_resp: AlertSummary = post_json(
        format!("{base_a}/api/v1/alerts/{}/ack", alerts.alerts[0].alert_uuid),
        token.clone(),
        serde_json::json!({}),
    )
    .await
    .unwrap();
    assert_eq!(ack_resp.status, AlertStatus::Acknowledged as i32);

    // 校验 Agent outbox 在收到确认后已清空（最终一致）
    wait_until("Agent outbox 被确认清空", || {
        let path = outbox_path.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                Outbox::open(&path)
                    .ok()
                    .and_then(|o| o.pending_counts().ok())
                    .map(|(a, au, c)| a == 0 && au == 0 && c == 0)
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false)
        }
    })
    .await;

    agent_task.abort();
    task_a.abort();
    task_b.abort();
    master_task.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_outbox_buffers_alert_while_master_down_then_retransmits() {
    // 预占一个空闲端口后释放，供稍后启动 Master
    let placeholder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = placeholder.local_addr().unwrap();
    drop(placeholder);

    let work_dir = temp_dir("offline-agent");
    let outbox_path = work_dir.join("agent_outbox.db");
    let options = AgentOptions {
        master_addr: format!("http://{master_addr}"),
        agent_id: "offline-agent-01".to_string(),
        demo_alert: true,
        heartbeat_secs: 1,
        outbox_path: Some(outbox_path.display().to_string()),
        work_dir: Some(work_dir.display().to_string()),
        demo_data: true,
        ..AgentOptions::default()
    };
    let agent_task = tokio::spawn(async move {
        let _ = agent::run(options).await;
    });

    // Master 未启动期间，告警与本地审计应写入本地 SQLite outbox
    let mut buffered = false;
    for _ in 0..50 {
        let (alerts, audits, _) = Outbox::open(&outbox_path)
            .unwrap()
            .pending_counts()
            .unwrap();
        if alerts == 1 && audits >= 1 {
            buffered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(buffered, "离线期间告警与审计未进入本地 outbox");

    // 启动 Master 与 Control，Agent 重连后应自动补传且仅入库一次
    let listener = TcpListener::bind(master_addr).await.unwrap();
    let state = SharedState::new();
    let master_task = tokio::spawn(async move {
        let _ = master::serve_listener(listener, state).await;
    });
    wait_tcp(master_addr).await;
    let (control_addr, control_task) = start_control(master_addr, "offline-token").await;
    let base = format!("http://{control_addr}");
    let token = Some("offline-token".to_string());

    wait_until("离线告警补传成功", || {
        let url = format!("{base}/api/v1/alerts?limit=10");
        let token = token.clone();
        async move {
            get_json::<ListAlertsResponse>(url, token)
                .await
                .map(|r| r.alerts.iter().any(|a| a.agent_id == "offline-agent-01"))
                .unwrap_or(false)
        }
    })
    .await;

    // 补传确认后 outbox 中告警被清理，总览中仅一条
    wait_until("Agent outbox 确认清理", || {
        let path = outbox_path.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                Outbox::open(&path)
                    .ok()
                    .and_then(|o| o.pending_counts().ok())
                    .map(|(a, _, _)| a == 0)
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false)
        }
    })
    .await;
    let overview: Overview = get_json(format!("{base}/api/v1/overview"), token.clone())
        .await
        .unwrap();
    assert_eq!(overview.total_alerts, 1);

    // 发布策略后，用原始 gRPC 流模拟一个策略应用失败的 Agent，漂移应为 FAILED
    let yaml = policy_yaml("drift-pattern");
    let policy: PolicyVersion = post_json(
        format!("{base}/api/v1/policies"),
        token.clone(),
        serde_json::json!({"content": yaml, "actor": "alice"}),
    )
    .await
    .unwrap();
    assert_eq!(policy.version, 1);

    let endpoint = format!("http://{master_addr}");
    let mut client = AgentGatewayClient::connect(endpoint).await.unwrap();
    let (tx, rx) = mpsc::channel::<AgentHello>(8);
    let mut inbound = client
        .link(Request::new(ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();
    tx.send(AgentHello {
        payload: Some(AgentPayload::Register(RegisterRequest {
            agent_id: "drift-agent".into(),
            hostname: "drift-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            version: "0.2.0".into(),
            labels: HashMap::new(),
        })),
    })
    .await
    .unwrap();
    // 读取注册响应
    let _ = tokio::time::timeout(Duration::from_secs(2), inbound.message())
        .await
        .unwrap()
        .unwrap();
    tx.send(AgentHello {
        payload: Some(AgentPayload::PolicyAck(PolicyAck {
            agent_id: "drift-agent".into(),
            policy_version: 1,
            success: false,
            error: "模拟策略哈希校验失败".into(),
        })),
    })
    .await
    .unwrap();

    wait_until("drift-agent 失败漂移可见", || {
        let url = format!("{base}/api/v1/policies/drift");
        let token = token.clone();
        async move {
            get_json::<PolicyDrift>(url, token)
                .await
                .map(|d| {
                    d.failed >= 1
                        && d.agents.iter().any(|a| {
                            a.agent_id == "drift-agent"
                                && a.state == PolicySyncState::Failed as i32
                                && a.last_error.contains("模拟策略哈希校验失败")
                        })
                })
                .unwrap_or(false)
        }
    })
    .await;

    drop(tx);
    agent_task.abort();
    control_task.abort();
    master_task.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
}

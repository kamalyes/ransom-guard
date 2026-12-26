//! P8a 集群骨架集成测试：Master + Control + Agent + Panel 只读检查 + SSE

use std::io::{BufRead, BufReader};
use std::time::Duration;

use ransom_guard::agent::{self, AgentOptions};
use ransom_guard::controlapi::{self, ControlOptions};
use ransom_guard::master::{self, state::SharedState};
use ransom_guard::domain::protocol::*;
use tokio::net::TcpListener;

async fn wait_tcp(addr: std::net::SocketAddr) {
    for _ in 0..100 {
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
        let resp = ransom_guard::services::http::get(&url, &headers, 2 * 1024 * 1024)
            .map_err(|e| format!("transport: {e}"))?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}", resp.status));
        }
        resp.json::<T>().map_err(|e| format!("json: {e}"))
    })
    .await
    .map_err(|e| format!("task: {e}"))?
}

async fn post_json<T>(url: String, token: Option<String>, body: serde_json::Value) -> Result<T, String>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let auth = token.map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = ransom_guard::services::http::post_json(&url, &headers, &body, 2 * 1024 * 1024)
            .map_err(|e| format!("post: {e}"))?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}", resp.status));
        }
        resp.json::<T>().map_err(|e| format!("json: {e}"))
    })
    .await
    .map_err(|e| format!("task: {e}"))?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_agent_control_stream_and_panel_flow() {
    // 1) Master
    let master_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = master_listener.local_addr().unwrap();
    let state = SharedState::new();
    let master_task = tokio::spawn(async move {
        let _ = master::serve_listener(master_listener, state).await;
    });
    wait_tcp(master_addr).await;

    // 2) Control（开启 Bearer 鉴权）
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control_listener.local_addr().unwrap();
    let control_options = ControlOptions {
        listen: control_addr.to_string(),
        master_addr: format!("http://{master_addr}"),
        token: Some("test-token".to_string()),
        ..ControlOptions::default()
    };
    let control_task = tokio::spawn(async move {
        let _ = controlapi::serve_listener(control_listener, control_options).await;
    });
    wait_tcp(control_addr).await;
    let base = format!("http://{control_addr}");
    let token = Some("test-token".to_string());

    // 鉴权：无 token 拒绝
    let unauthorized: Result<Overview, _> = get_json(format!("{base}/api/v1/overview"), None).await;
    assert!(unauthorized.unwrap_err().contains("401"));

    // 3) 演示 Agent：注册 + 心跳 + 演示告警（outbox 与策略目录隔离到临时目录）
    let work_dir = std::env::temp_dir().join(format!(
        "ransomguard-cluster-flow-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let agent_options = AgentOptions {
        master_addr: format!("http://{master_addr}"),
        agent_id: "it-agent-01".to_string(),
        demo_alert: true,
        heartbeat_secs: 1,
        outbox_path: Some(work_dir.join("agent_outbox.db").display().to_string()),
        work_dir: Some(work_dir.display().to_string()),
        demo_data: true,
        ..AgentOptions::default()
    };
    let agent_task = tokio::spawn(async move {
        let _ = agent::run(agent_options).await;
    });

    // 等待告警进入 Control
    let mut alerts: ListAlertsResponse = ListAlertsResponse { alerts: vec![] };
    for _ in 0..100 {
        if let Ok(resp) = get_json::<ListAlertsResponse>(
            format!("{base}/api/v1/alerts?limit=10"),
            token.clone(),
        )
        .await
        {
            if !resp.alerts.is_empty() {
                alerts = resp;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(alerts.alerts.len(), 1);
    assert_eq!(alerts.alerts[0].agent_id, "it-agent-01");

    // 4) Panel 只配置 Control 地址即可完成只读联调
    let panel_base = base.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_ransom-guard"))
            .args([
                "--mode",
                "panel",
                "--control",
                &panel_base,
                "--token",
                "test-token",
                "--check",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(output.status.success(), "panel stderr: {}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agents=1"), "panel stdout: {stdout}");
    assert!(stdout.contains("alerts=1"), "panel stdout: {stdout}");

    // 5) SSE：初始 overview 事件后，发布策略能收到增量 policy 事件
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let stream_url = format!("{base}/api/v1/stream");
    let sse_task = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let resp = ureq::get(&stream_url)
            .header("Authorization", "Bearer test-token")
            .call()
            .map_err(|e| format!("sse connect: {e}"))?;
        let reader = BufReader::new(resp.into_body().into_reader());
        let mut ready_sent = false;
        let mut ready_tx = Some(ready_tx);
        for line in reader.lines() {
            let line = line.map_err(|e| format!("read sse: {e}"))?;
            if let Some(name) = line.strip_prefix("event:") {
                let name = name.trim();
                if name == "overview" && !ready_sent {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    ready_sent = true;
                }
                if name == "policy" {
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

    let policy_yaml = "version: 1\ncommand_rules:\n  - pattern: \"it-evil\"\n    title: \"集成测试规则\"\n    severity: high\n";
    let policy: PolicyVersion = post_json(
        format!("{base}/api/v1/policies"),
        token.clone(),
        serde_json::json!({"content": policy_yaml, "actor": "integration-test"}),
    )
    .await
    .unwrap();
    assert_eq!(policy.version, 1);
    assert!(policy.active);

    let event_name = tokio::time::timeout(Duration::from_secs(5), sse_task)
        .await
        .expect("等待 SSE policy 事件超时")
        .unwrap()
        .unwrap();
    assert_eq!(event_name, "policy");

    // Agent 回执策略版本
    let mut agent_applied = false;
    for _ in 0..100 {
        if let Ok(resp) = get_json::<ListAgentsResponse>(
            format!("{base}/api/v1/agents"),
            token.clone(),
        )
        .await
        {
            if resp.agents.iter().any(|a| a.agent_id == "it-agent-01" && a.policy_version == 1) {
                agent_applied = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(agent_applied, "Agent 未回报策略版本应用结果");

    agent_task.abort();
    control_task.abort();
    master_task.abort();
}

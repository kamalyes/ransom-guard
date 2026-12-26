//! 一键集群演练：Master + Control + 演示 Agent，P8c 启用 mTLS / HTTPS / RBAC 全链路

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use ransom_guard::agent::{self, AgentOptions};
use ransom_guard::app::args::has_flag;
use ransom_guard::controlapi::{self, ControlOptions};
use ransom_guard::master::{self, state::SharedState};
use ransom_guard::domain::protocol::*;
use ransom_guard::security::pki;
use ransom_guard::security::tls::{self, TlsAcceptor, TlsClientOptions, TlsServerOptions};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    if let Err(e) = run_demo().await {
        eprintln!("demo-cluster 失败: {e}");
        std::process::exit(1);
    }
}

#[derive(Clone)]
struct DemoHttp {
    base: String,
    token: String,
    ca_pem: Vec<u8>,
}

impl DemoHttp {
    async fn get<T>(&self, path: impl Into<String>) -> Result<T, String>
    where
        T: serde::de::DeserializeOwned + Send + 'static,
    {
        let url = format!("{}{}", self.base, path.into());
        let token = self.token.clone();
        let ca = self.ca_pem.clone();
        tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {token}");
            let resp = ransom_guard::services::http::get_with_ca(
                &url,
                &[("Authorization", auth.as_str())],
                2 * 1024 * 1024,
                Some(&ca),
            )
            .map_err(|e| format!("HTTP 请求失败: {e}"))?;
            if resp.status >= 400 {
                return Err(format!("HTTP 请求失败: status {}: {}", resp.status, resp.text()));
            }
            resp.json::<T>()
                .map_err(|e| format!("解析响应失败: {e}"))
        })
        .await
        .map_err(|e| format!("HTTP 任务异常: {e}"))?
    }

    async fn post<T>(&self, path: impl Into<String>, body: serde_json::Value) -> Result<T, String>
    where
        T: serde::de::DeserializeOwned + Send + 'static,
    {
        let url = format!("{}{}", self.base, path.into());
        let token = self.token.clone();
        let ca = self.ca_pem.clone();
        tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {token}");
            let resp = ransom_guard::services::http::post_json_with_ca(
                &url,
                &[("Authorization", auth.as_str())],
                &body,
                2 * 1024 * 1024,
                Some(&ca),
            )
            .map_err(|e| format!("HTTP POST 失败: {e}"))?;
            if resp.status >= 400 {
                return Err(format!("HTTP POST 失败: status {}: {}", resp.status, resp.text()));
            }
            resp.json::<T>()
                .map_err(|e| format!("解析响应失败: {e}"))
        })
        .await
        .map_err(|e| format!("HTTP 任务异常: {e}"))?
    }

    async fn post_status(&self, path: impl Into<String>, body: serde_json::Value) -> Result<u16, String> {
        let url = format!("{}{}", self.base, path.into());
        let token = self.token.clone();
        let ca = self.ca_pem.clone();
        tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {token}");
            let resp = ransom_guard::services::http::post_json_with_ca(
                &url,
                &[("Authorization", auth.as_str())],
                &body,
                2 * 1024 * 1024,
                Some(&ca),
            )
            .map_err(|e| format!("HTTP POST 失败: {e}"))?;
            Ok(resp.status)
        })
        .await
        .map_err(|e| format!("HTTP 任务异常: {e}"))?
    }
}

fn write_file(path: &std::path::Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("写入 {} 失败: {e}", path.display()))
}

async fn run_demo() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let keep_running = has_flag(&args, "--keep-running");
    let work_dir =
        std::env::temp_dir().join(format!("ransom-guard-demo-cluster-{}", std::process::id()));
    std::fs::create_dir_all(&work_dir).map_err(|e| format!("创建工作目录失败: {e}"))?;
    let pki_dir = work_dir.join("pki");
    std::fs::create_dir_all(&pki_dir).map_err(|e| format!("创建 PKI 目录失败: {e}"))?;

    // 0) 生成演示 CA、服务端、Control 与 Agent 证书（ECDSA P-256）
    let ca = pki::generate_ca("RansomGuard Demo CA", 30)?;
    let server = pki::issue_leaf(
        &ca.cert_pem,
        &ca.key_pem,
        "ransom-guard-master",
        true,
        &["localhost".to_string()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        30,
    )?;
    let control_cert = pki::issue_leaf(&ca.cert_pem, &ca.key_pem, "control:demo", false, &[], &[], 30)?;
    let agent_cert =
        pki::issue_leaf(&ca.cert_pem, &ca.key_pem, "demo-agent-01", false, &[], &[], 30)?;
    let ca_path = pki_dir.join("ca.crt");
    let server_cert_path = pki_dir.join("server.crt");
    let server_key_path = pki_dir.join("server.key");
    let control_cert_path = pki_dir.join("control.crt");
    let control_key_path = pki_dir.join("control.key");
    let agent_cert_path = pki_dir.join("agent.crt");
    let agent_key_path = pki_dir.join("agent.key");
    let revoked_path = pki_dir.join("revoked.txt");
    let auth_path = pki_dir.join("auth.yaml");
    write_file(&ca_path, &ca.cert_pem)?;
    write_file(&server_cert_path, &server.cert_pem)?;
    write_file(&server_key_path, &server.key_pem)?;
    write_file(&control_cert_path, &control_cert.cert_pem)?;
    write_file(&control_key_path, &control_cert.key_pem)?;
    write_file(&agent_cert_path, &agent_cert.cert_pem)?;
    write_file(&agent_key_path, &agent_cert.key_pem)?;
    write_file(&revoked_path, "# revoked serials\n")?;
    write_file(
        &auth_path,
        "tokens:\n  - name: demo-viewer\n    token: demo-viewer-token\n    roles: [viewer]\n  - name: demo-operator\n    token: demo-operator-token\n    roles: [operator]\n  - name: demo-approver\n    token: demo-approver-token\n    roles: [approver]\n  - name: demo-admin\n    token: demo-admin-token\n    roles: [admin]\n",
    )?;

    // 1) Master mTLS gRPC
    let master_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("绑定 Master 失败: {e}"))?;
    let master_addr = master_listener.local_addr().map_err(|e| e.to_string())?;
    let state = SharedState::new();
    let acceptor = Arc::new(TlsAcceptor::new(
        TlsServerOptions {
            cert: Some(server_cert_path.display().to_string()),
            key: Some(server_key_path.display().to_string()),
            ca: Some(ca_path.display().to_string()),
            revoked_file: Some(revoked_path.display().to_string()),
        },
        tls::ALPN_H2,
    )?);
    let master_task = tokio::spawn(async move {
        if let Err(e) = master::serve_listener_with_tls(master_listener, state, Some(acceptor)).await {
            eprintln!("master task exited: {e}");
        }
    });
    wait_tcp(master_addr).await?;

    // 2) Control 无状态边缘：mTLS 连接 Master + HTTPS 面板入口 + RBAC
    let control_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("绑定 Control 失败: {e}"))?;
    let control_addr = control_listener.local_addr().map_err(|e| e.to_string())?;
    let control_options = ControlOptions {
        listen: control_addr.to_string(),
        master_addr: format!("http://{master_addr}"),
        token: None,
        auth_config: Some(auth_path.display().to_string()),
        master_tls: TlsClientOptions {
            ca: Some(ca_path.display().to_string()),
            cert: Some(control_cert_path.display().to_string()),
            key: Some(control_key_path.display().to_string()),
            server_name: None,
        },
        listen_tls: TlsServerOptions {
            cert: Some(server_cert_path.display().to_string()),
            key: Some(server_key_path.display().to_string()),
            ca: None,
            revoked_file: None,
        },
    };
    let control_task = tokio::spawn(async move {
        if let Err(e) = controlapi::serve_listener(control_listener, control_options).await {
            eprintln!("control task exited: {e}");
        }
    });
    wait_tcp(control_addr).await?;

    // 3) 演示 Agent：mTLS 注册、心跳、演示告警、策略回执、outbox 补传与 Hunt/命令执行
    let agent_options = AgentOptions {
        master_addr: format!("http://{master_addr}"),
        agent_id: "demo-agent-01".to_string(),
        hostname: "demo-macbook".to_string(),
        os: "macos".to_string(),
        arch: "aarch64".to_string(),
        version: "0.2.0".to_string(),
        heartbeat_secs: 1,
        demo_alert: true,
        run_secs: None,
        outbox_path: Some(work_dir.join("agent_outbox.db").display().to_string()),
        policy_dir: Some(work_dir.join("agent_policy").display().to_string()),
        work_dir: Some(work_dir.display().to_string()),
        demo_data: true,
        tls: TlsClientOptions {
            ca: Some(ca_path.display().to_string()),
            cert: Some(agent_cert_path.display().to_string()),
            key: Some(agent_key_path.display().to_string()),
            server_name: None,
        },
        tunnel: None,
    };
    let agent_task = tokio::spawn(async move {
        let _ = agent::run(agent_options).await;
    });

    let control_base = format!("https://{control_addr}");
    let ca_pem = ca.cert_pem.as_bytes().to_vec();
    let operator = DemoHttp {
        base: control_base.clone(),
        token: "demo-operator-token".to_string(),
        ca_pem: ca_pem.clone(),
    };
    let viewer = DemoHttp {
        base: control_base.clone(),
        token: "demo-viewer-token".to_string(),
        ca_pem: ca_pem.clone(),
    };
    let approver = DemoHttp {
        base: control_base.clone(),
        token: "demo-approver-token".to_string(),
        ca_pem: ca_pem.clone(),
    };
    let admin = DemoHttp {
        base: control_base.clone(),
        token: "demo-admin-token".to_string(),
        ca_pem: ca_pem.clone(),
    };
    println!("master: mtls://{master_addr}");
    println!("control: {control_base} (https + rbac)");

    // 等待告警入库
    wait_for_alert(&operator).await?;

    // 查看/操作分离验证：viewer 可读不可发布
    let viewer_status = viewer
        .post_status(
            "/api/v1/policies",
            serde_json::json!({"content": "version: 1\n", "actor": "spoof"}),
        )
        .await?;
    if viewer_status != 403 {
        return Err(format!("演练校验失败：viewer 发布策略应返回 403，实际 {viewer_status}"));
    }
    let overview: Overview = viewer.get("/api/v1/overview").await?;
    println!(
        "viewer: overview ok, publish denied=403; total_agents={} online_agents={} active_policy=v{}",
        overview.total_agents, overview.online_agents, overview.active_policy_version
    );

    // 通过 Control 发布策略，验证策略版本与下发链路
    let policy_yaml = "version: 1\ncommand_rules:\n  - pattern: \"demo-evil\"\n    title: \"演示规则\"\n    severity: critical\n";
    let publish: PolicyVersion = operator
        .post(
            "/api/v1/policies",
            serde_json::json!({ "content": policy_yaml, "actor": "spoof" }),
        )
        .await?;
    println!(
        "published policy v{} hash={} by={}",
        publish.version, publish.content_hash, publish.created_by
    );
    if publish.created_by != "demo-operator" {
        return Err(format!(
            "演练校验失败：操作者应被 RBAC 主体覆盖为 demo-operator，实际 {}",
            publish.created_by
        ));
    }

    let agents: ListAgentsResponse = operator.get("/api/v1/agents").await?;
    let alerts: ListAlertsResponse = operator.get("/api/v1/alerts?limit=10").await?;
    let policies: ListPoliciesResponse = operator.get("/api/v1/policies").await?;
    println!(
        "agents={} alerts={} policies={}",
        agents.agents.len(),
        alerts.alerts.len(),
        policies.policies.len()
    );
    for agent in &agents.agents {
        println!(
            "agent {} host={} os={}/{} alerts={} policy=v{}",
            agent.agent_id, agent.hostname, agent.os, agent.arch, agent.alert_count, agent.policy_version
        );
    }
    for alert in &alerts.alerts {
        println!(
            "alert {} [severity={}] agent={} title={}",
            alert.alert_uuid, alert.severity, alert.agent_id, alert.title
        );
    }
    if agents.agents.is_empty()
        || alerts.alerts.is_empty()
        || overview.online_agents == 0
        || publish.version == 0
    {
        return Err("演练校验失败：Control 返回数据不完整".to_string());
    }

    // 等待 Agent 策略回执（漂移同步）
    let mut drift_synced = false;
    for _ in 0..60 {
        let drift: PolicyDrift = operator.get("/api/v1/policies/drift").await?;
        if drift.active_version == publish.version && drift.in_sync >= 1 {
            println!(
                "policy drift: active=v{} in_sync={} pending={} failed={}",
                drift.active_version, drift.in_sync, drift.pending, drift.failed
            );
            drift_synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !drift_synced {
        return Err("演练校验失败：Agent 未完成策略同步".to_string());
    }

    // 发布 v2 后一键回滚到 v1，验证策略回滚链路
    let policy_v2 = "version: 1\ncommand_rules:\n  - pattern: \"demo-evil-v2\"\n    title: \"演示规则 V2\"\n    severity: critical\n";
    let publish_v2: PolicyVersion = operator
        .post(
            "/api/v1/policies",
            serde_json::json!({ "content": policy_v2, "actor": "spoof" }),
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rollback: PolicyVersion = operator
        .post(
            "/api/v1/policies/rollback",
            serde_json::json!({ "actor": "spoof" }),
        )
        .await?;
    println!(
        "policy rollback: v{} -> v{}",
        publish_v2.version, rollback.version
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Hunt：在演示快照上检索关键字，等待 Agent 分块回传结果
    let hunt: HuntTask = operator
        .post(
            "/api/v1/hunts",
            serde_json::json!({
                "query": "Chrome-Helper",
                "actor": "spoof",
                "selector": {"targetAll": true}
            }),
        )
        .await?;
    let mut hunt_detail: Option<HuntDetail> = None;
    for _ in 0..80 {
        let detail: HuntDetail = operator
            .get(format!("/api/v1/hunts/{}", hunt.hunt_id))
            .await?;
        if detail
            .hunt
            .as_ref()
            .map(|h| h.status == HuntStatus::Completed as i32)
            .unwrap_or(false)
        {
            hunt_detail = Some(detail);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Some(hunt_detail) = hunt_detail else {
        return Err("演练校验失败：Hunt 未在超时内完成".to_string());
    };
    let hunt_task = hunt_detail.hunt.as_ref().unwrap();
    println!(
        "hunt {} status={} targets={}/{} results={} chunks={}",
        hunt.hunt_id,
        hunt_task.status,
        hunt_task.completed_targets,
        hunt_task.total_targets,
        hunt_task.result_count,
        hunt_detail.results.len()
    );

    // 处置命令：operator 申请、approver 审批（操作/审批分离），Agent 执行本地取证
    let command: CommandTask = operator
        .post(
            "/api/v1/commands",
            serde_json::json!({
                "agentId": "demo-agent-01",
                "kind": "collect_forensics",
                "params": {"label": "demo-cluster"},
                "reason": "演示取证",
                "actor": "spoof",
                "autoApprove": false
            }),
        )
        .await?;
    let approve_path = format!("/api/v1/commands/{}/approve", command.command_id);
    let operator_approve = operator
        .post_status(&approve_path, serde_json::json!({"approve": true}))
        .await?;
    if operator_approve != 403 {
        return Err(format!(
            "演练校验失败：operator 审批应返回 403，实际 {operator_approve}"
        ));
    }
    let approved: CommandTask = approver
        .post(
            &approve_path,
            serde_json::json!({"approve": true, "actor": "spoof", "reason": "演示审批"}),
        )
        .await?;
    println!(
        "command {} requested_by={} approved_by={} status={}",
        approved.command_id, approved.requested_by, approved.approved_by, approved.status
    );
    let mut command_done: Option<CommandTask> = None;
    for _ in 0..80 {
        let cmd: CommandTask = operator
            .get(format!("/api/v1/commands/{}", command.command_id))
            .await?;
        if cmd.status == CommandStatus::Succeeded as i32 {
            command_done = Some(cmd);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Some(command_done) = command_done else {
        return Err("演练校验失败：处置命令未在超时内执行成功".to_string());
    };
    println!(
        "command {} status={} result={}",
        command_done.command_id, command_done.status, command_done.result
    );

    // 远程桌面：operator 申请、approver 审批，Agent 合成帧回传，转发输入后关闭
    let session: RemoteSession = operator
        .post(
            "/api/v1/remote/sessions",
            serde_json::json!({
                "agentId": "demo-agent-01",
                "reason": "演示远程桌面",
                "actor": "spoof",
                "ttlSecs": 60,
                "autoApprove": false,
                "fps": 5,
                "inputEnabled": true
            }),
        )
        .await?;
    if session.status != RemoteSessionStatus::PendingApproval as i32 {
        return Err(format!(
            "演练校验失败：远程桌面会话应待审批，实际 status={}",
            session.status
        ));
    }
    let remote_approve_path = format!("/api/v1/remote/sessions/{}/approve", session.session_id);
    let operator_remote_approve = operator
        .post_status(&remote_approve_path, serde_json::json!({"approve": true}))
        .await?;
    if operator_remote_approve != 403 {
        return Err(format!(
            "演练校验失败：operator 审批远程桌面应返回 403，实际 {operator_remote_approve}"
        ));
    }
    let remote_active: RemoteSession = approver
        .post(
            &remote_approve_path,
            serde_json::json!({"approve": true, "actor": "spoof", "reason": "演示远程审批"}),
        )
        .await?;
    if remote_active.status != RemoteSessionStatus::Active as i32 {
        return Err(format!(
            "演练校验失败：远程桌面会话审批后应活跃，实际 status={}",
            remote_active.status
        ));
    }
    let mut remote_frame: Option<RemoteFrame> = None;
    for _ in 0..80 {
        let frame: RemoteFrame = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/frame?after_seq=0",
                session.session_id
            ))
            .await?;
        if !frame.data.is_empty() && frame.seq > 0 {
            remote_frame = Some(frame);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Some(remote_frame) = remote_frame else {
        return Err("演练校验失败：远程桌面未在超时内收到画面帧".to_string());
    };
    let input_ack: RemoteInputAck = operator
        .post(
            format!("/api/v1/remote/sessions/{}/input", session.session_id),
            serde_json::json!({
                "event": {
                    "kind": "REMOTE_INPUT_KIND_MOUSE_MOVE",
                    "x": 16,
                    "y": 24
                }
            }),
        )
        .await?;
    if !input_ack.accepted {
        return Err(format!(
            "演练校验失败：远程桌面输入未被接受: {}",
            input_ack.error
        ));
    }
    // 远程文件：列目录、分块下载并校验断点续传、分块上传
    let temp_dir = std::env::temp_dir();
    let demo_file = temp_dir.join(format!("rg-demo-download-{}.bin", std::process::id()));
    let demo_upload = temp_dir.join(format!("rg-demo-upload-{}.bin", std::process::id()));
    let file_data: Vec<u8> = (0..(2 * 1024 * 1024 + 321))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&demo_file, &file_data).map_err(|e| format!("写入演示文件失败: {e}"))?;
    let file_name = demo_file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let list_url = format!(
        "/api/v1/remote/sessions/{}/files?path={}",
        session.session_id,
        url_encode_path(&temp_dir.to_string_lossy())
    );
    let listing: RemoteFileListResult = operator.get(list_url).await?;
    if !listing.error.is_empty() || !listing.entries.iter().any(|e| e.name == file_name) {
        return Err(format!("演练校验失败：远程文件列表异常 {}", listing.error));
    }
    let mut downloaded = Vec::new();
    let mut offset: u64 = 0;
    let mut chunks = 0;
    loop {
        let chunk: RemoteFileData = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/files/download?path={}&offset={}",
                session.session_id,
                url_encode_path(&demo_file.to_string_lossy()),
                offset
            ))
            .await?;
        if !chunk.error.is_empty() {
            return Err(format!("演练校验失败：远程文件下载失败 {}", chunk.error));
        }
        if chunk.offset != offset || chunk.next_offset != offset + chunk.data.len() as u64 {
            return Err(format!(
                "演练校验失败：下载偏移不连续 offset={} next={}",
                chunk.offset, chunk.next_offset
            ));
        }
        downloaded.extend_from_slice(&chunk.data);
        offset = chunk.next_offset;
        chunks += 1;
        if chunk.eof {
            break;
        }
    }
    if downloaded != file_data {
        return Err("演练校验失败：远程下载内容与源文件不一致".to_string());
    }
    // 断点续传：直接从 1 MiB 偏移拉取尾块
    let resume: RemoteFileData = operator
        .get(format!(
            "/api/v1/remote/sessions/{}/files/download?path={}&offset={}",
            session.session_id,
            url_encode_path(&demo_file.to_string_lossy()),
            1024 * 1024
        ))
        .await?;
    if resume.offset != 1024 * 1024
        || resume.data != file_data[1024 * 1024..1024 * 1024 + resume.data.len()]
    {
        return Err("演练校验失败：远程文件断点续传偏移不正确".to_string());
    }
    let split = 700 * 1024;
    let upload_ack_1: RemoteFileUploadAck = operator
        .post(
            format!("/api/v1/remote/sessions/{}/files/upload", session.session_id),
            serde_json::json!({
                "path": demo_upload.to_string_lossy(),
                "dataBase64": STANDARD.encode(&file_data[..split]),
                "overwrite": true,
                "offset": 0,
                "eof": false
            }),
        )
        .await?;
    if !upload_ack_1.success || upload_ack_1.next_offset as usize != split {
        return Err(format!(
            "演练校验失败：上传首块失败 {}",
            upload_ack_1.error
        ));
    }
    let upload_ack_2: RemoteFileUploadAck = operator
        .post(
            format!("/api/v1/remote/sessions/{}/files/upload", session.session_id),
            serde_json::json!({
                "path": demo_upload.to_string_lossy(),
                "dataBase64": STANDARD.encode(&file_data[split..]),
                "overwrite": false,
                "offset": split,
                "eof": true
            }),
        )
        .await?;
    if !upload_ack_2.success || upload_ack_2.total_size as usize != file_data.len() {
        return Err(format!(
            "演练校验失败：上传续传失败 {}",
            upload_ack_2.error
        ));
    }
    let uploaded = std::fs::read(&demo_upload).map_err(|e| format!("读取上传文件失败: {e}"))?;
    if uploaded != file_data {
        return Err("演练校验失败：远程上传内容与源文件不一致".to_string());
    }
    let _ = std::fs::remove_file(&demo_file);
    let _ = std::fs::remove_file(&demo_upload);

    // 远程终端：打开 shell、写入命令并等待回显、关闭
    let opened: RemoteShellOpened = operator
        .post(
            format!("/api/v1/remote/sessions/{}/shell", session.session_id),
            serde_json::json!({"cols": 120, "rows": 40}),
        )
        .await?;
    if !opened.success {
        return Err(format!("演练校验失败：远程终端启动失败 {}", opened.error));
    }
    let _: RemoteInputAck = operator
        .post(
            format!(
                "/api/v1/remote/sessions/{}/shell/{}/input",
                session.session_id, opened.request_id
            ),
            serde_json::json!({"dataBase64": STANDARD.encode("echo rg-shell-ok\n")}),
        )
        .await?;
    let mut shell_out = Vec::new();
    for _ in 0..80 {
        let output: RemoteShellOutput = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/shell/{}/output?after={}",
                session.session_id,
                opened.request_id,
                shell_out.len()
            ))
            .await?;
        if !output.data.is_empty() {
            shell_out.extend_from_slice(&output.data);
            if String::from_utf8_lossy(&shell_out).contains("rg-shell-ok") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !String::from_utf8_lossy(&shell_out).contains("rg-shell-ok") {
        return Err("演练校验失败：远程终端未返回命令输出".to_string());
    }
    let _: RemoteInputAck = operator
        .post(
            format!(
                "/api/v1/remote/sessions/{}/shell/{}/close",
                session.session_id, opened.request_id
            ),
            serde_json::json!({}),
        )
        .await?;

    // 摄像头与麦克风：演示模式合成帧与 PCM
    let camera_start: RemoteMediaResult = operator
        .post(
            format!("/api/v1/remote/sessions/{}/media", session.session_id),
            serde_json::json!({"kind": "camera", "fps": 2}),
        )
        .await?;
    if !camera_start.success {
        return Err(format!(
            "演练校验失败：摄像头启动失败 {}",
            camera_start.error
        ));
    }
    let mut camera_seq = 0u64;
    for _ in 0..80 {
        let chunk: RemoteMediaChunk = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/media?kind=camera&after_seq={camera_seq}",
                session.session_id
            ))
            .await?;
        if !chunk.data.is_empty() {
            camera_seq = chunk.seq;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if camera_seq == 0 {
        return Err("演练校验失败：摄像头未回传画面".to_string());
    }
    let _: RemoteInputAck = operator
        .post(
            format!("/api/v1/remote/sessions/{}/media/stop", session.session_id),
            serde_json::json!({"kind": "camera"}),
        )
        .await?;
    let mic_start: RemoteMediaResult = operator
        .post(
            format!("/api/v1/remote/sessions/{}/media", session.session_id),
            serde_json::json!({"kind": "mic"}),
        )
        .await?;
    if !mic_start.success {
        return Err(format!("演练校验失败：麦克风启动失败 {}", mic_start.error));
    }
    let mut mic_seq = 0u64;
    for _ in 0..80 {
        let chunk: RemoteMediaChunk = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/media?kind=mic&after_seq={mic_seq}",
                session.session_id
            ))
            .await?;
        if !chunk.data.is_empty() {
            mic_seq = chunk.seq;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if mic_seq == 0 {
        return Err("演练校验失败：麦克风未回传音频".to_string());
    }
    let _: RemoteInputAck = operator
        .post(
            format!("/api/v1/remote/sessions/{}/media/stop", session.session_id),
            serde_json::json!({"kind": "mic"}),
        )
        .await?;

    let closed: RemoteSession = operator
        .post(
            format!("/api/v1/remote/sessions/{}/close", session.session_id),
            serde_json::json!({"reason": "演示结束"}),
        )
        .await?;
    println!(
        "remote session {} status={} size={}x{} frame_seq={} input_accepted={} closed_status={}",
        session.session_id,
        remote_active.status,
        remote_frame.width,
        remote_frame.height,
        remote_frame.seq,
        input_ack.accepted,
        closed.status
    );
    println!(
        "remote files chunks={} resume_offset={} upload_size={} shell_bytes={} camera_seq={} mic_seq={}",
        chunks,
        resume.offset,
        upload_ack_2.total_size,
        shell_out.len(),
        camera_seq,
        mic_seq
    );

    // 访问密钥与快速连接：错误密码 403，正确密码直接激活会话
    let devices: ListRemoteDevicesResponse = operator.get("/api/v1/remote/devices").await?;
    let demo_device = devices
        .devices
        .iter()
        .find(|d| d.agent_id == "demo-agent-01")
        .cloned()
        .ok_or_else(|| "演练校验失败：设备地址簿缺少演示 Agent".to_string())?;
    let credential: RemoteAccessCredential = operator
        .post(
            "/api/v1/remote/access/demo-agent-01",
            serde_json::json!({"enabled": true, "rotate": true, "ttlSecs": 3600, "oneTime": false}),
        )
        .await?;
    if credential.plain_password.is_empty() || !credential.password_set {
        return Err("演练校验失败：访问密钥未生成".to_string());
    }
    let bad_status = operator
        .post_status(
            "/api/v1/remote/quick-connect",
            serde_json::json!({
                "deviceCode": demo_device.device_code,
                "password": "wrong-password",
                "reason": "演示错误密码"
            }),
        )
        .await?;
    if bad_status != 403 {
        return Err(format!(
            "演练校验失败：错误访问密码应返回 403，实际 {bad_status}"
        ));
    }
    let quick: RemoteSession = operator
        .post(
            "/api/v1/remote/quick-connect",
            serde_json::json!({
                "deviceCode": demo_device.device_code,
                "password": credential.plain_password,
                "reason": "演示快速连接",
                "ttlSecs": 60,
                "fps": 2,
                "inputEnabled": true
            }),
        )
        .await?;
    if quick.status != RemoteSessionStatus::Active as i32 || quick.approved_by != "access-key" {
        return Err(format!(
            "演练校验失败：快速连接应直接激活，实际 status={} approved_by={}",
            quick.status, quick.approved_by
        ));
    }
    let mut quick_frame = false;
    for _ in 0..80 {
        let frame: RemoteFrame = operator
            .get(format!(
                "/api/v1/remote/sessions/{}/frame?after_seq=0",
                quick.session_id
            ))
            .await?;
        if !frame.data.is_empty() && frame.seq > 0 {
            quick_frame = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !quick_frame {
        return Err("演练校验失败：快速连接会话未收到画面帧".to_string());
    }
    let _: RemoteSession = operator
        .post(
            format!("/api/v1/remote/sessions/{}/close", quick.session_id),
            serde_json::json!({"reason": "演示快速连接结束"}),
        )
        .await?;
    println!(
        "remote quick-connect device={} code={} status={} approved_by={} wrong_password_status={}",
        demo_device.agent_id,
        demo_device.device_code,
        quick.status,
        quick.approved_by,
        bad_status
    );

    // 保留策略：查看策略配置并手动触发清理（admin 权限）
    let retention: RetentionStatus = viewer.get("/api/v1/retention").await?;
    if let Some(cfg) = &retention.policy {
        println!(
            "retention policy: alerts={}d audit={}d commands={}d hunts={}d interval={}s",
            cfg.alerts_days, cfg.audit_days, cfg.commands_days, cfg.hunts_days, cfg.interval_secs
        );
    }
    let operator_retention = operator
        .post_status("/api/v1/retention/run", serde_json::json!({}))
        .await?;
    if operator_retention != 403 {
        return Err(format!(
            "演练校验失败：operator 手动清理应返回 403，实际 {operator_retention}"
        ));
    }
    let report: RetentionReport = admin
        .post("/api/v1/retention/run", serde_json::json!({}))
        .await?;
    println!(
        "retention run: alerts_deleted={} audits_deleted={} anchor_seq={} remaining_audits={}",
        report.alerts_deleted, report.audit_deleted, report.audit_anchor_seq, report.remaining_audits
    );

    // 审计哈希链与 outbox 确认
    let audits: ListAuditResponse = operator.get("/api/v1/audit?limit=50").await?;
    let mut asc = audits.records.clone();
    asc.sort_by_key(|r| r.seq);
    let chain_len = ransom_guard::master::state::verify_audit_records(&asc)
        .map_err(|e| format!("审计哈希链校验失败: {e}"))?;
    println!("audit records={} chain_verified={chain_len}", audits.records.len());
    if hunt_task.result_count == 0 || command_done.result.is_empty() || chain_len == 0 {
        return Err("演练校验失败：P8c 数据不完整".to_string());
    }

    if keep_running {
        println!("--keep-running 模式：Ctrl-C 退出");
        let _ = tokio::signal::ctrl_c().await;
    }

    agent_task.abort();
    control_task.abort();
    master_task.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(())
}

fn url_encode_path(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

async fn wait_tcp(addr: std::net::SocketAddr) -> Result<(), String> {
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(format!("等待 {addr} 就绪超时"))
}

async fn wait_for_alert(client: &DemoHttp) -> Result<(), String> {
    for _ in 0..80 {
        if let Ok(resp) = client.get::<ListAlertsResponse>("/api/v1/alerts?limit=10").await {
            if !resp.alerts.is_empty() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("等待演示告警入库超时".to_string())
}

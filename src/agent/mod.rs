//! Agent 端侧守护进程 / Agent outbound daemon (P8b)
//!
//! 出站长连接 + 本地 SQLite outbox：离线时告警、审计与命令结果落本地队列，
//! 断线指数退避重连，恢复后按批次补传并等待 Master OutboxAck 清理；
//! 支持策略校验应用、Hunt 本地执行与远程命令本地护栏处置

pub mod commands;
pub mod device_info;
pub mod hunt;
pub mod outbox;
pub mod policy_sync;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;

use crate::domain::protocol::agent_gateway_client::AgentGatewayClient;
use crate::domain::protocol::agent_hello::Payload as AgentPayload;
use crate::domain::protocol::master_hello::Payload as MasterPayload;
use crate::domain::protocol::*;
use crate::security::tls::{self, TlsClientOptions};

use outbox::{default_outbox_path, Outbox};
use policy_sync::PolicySync;

#[derive(Clone, Debug)]
pub struct AgentOptions {
    pub master_addr: String,
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub heartbeat_secs: u64,
    pub demo_alert: bool,
    pub run_secs: Option<u64>,
    /// SQLite outbox 路径，缺省使用环境变量或数据目录
    pub outbox_path: Option<String>,
    /// 策略落盘目录，缺省为 work_dir/agent_policy
    pub policy_dir: Option<String>,
    /// Agent 工作目录，缺省为数据目录；用于策略与本地取证
    pub work_dir: Option<String>,
    /// 使用演示快照执行 Hunt 与取证（联调 / 测试用，不接触真实主机）
    pub demo_data: bool,
    /// 连接 Master 的 TLS/mTLS 客户端配置
    pub tls: TlsClientOptions,
    /// 可选 Tunnel Edge 出站隧道配置
    pub tunnel: Option<crate::tunnel::TunnelClientOptions>,
}

impl Default for AgentOptions {
    fn default() -> Self {
        let hostname = hostname();
        let agent_id = format!("{}-{}", hostname, std::process::id());
        Self {
            master_addr: "127.0.0.1:19090".to_string(),
            agent_id,
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            heartbeat_secs: 5,
            demo_alert: false,
            run_secs: None,
            outbox_path: None,
            policy_dir: None,
            work_dir: None,
            demo_data: false,
            tls: TlsClientOptions::default(),
            tunnel: None,
        }
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// 从命令行参数与环境变量构造 Agent 配置（供主程序 --mode agent 复用）
pub fn options_from_args(args: &[String]) -> AgentOptions {
    use crate::app::args::{arg_or_env, arg_u64_or_env, flag_value, has_flag, opt_value};

    let defaults = AgentOptions::default();
    let agent_id = opt_value(args, "--agent-id", "RANSOM_GUARD_AGENT_ID")
        .unwrap_or_else(|| defaults.agent_id.clone());
    let tunnel = opt_value(args, "--tunnel-addr", "RANSOM_GUARD_TUNNEL_ADDR").map(|edge_addr| {
        let tunnel_defaults = crate::tunnel::TunnelClientOptions::default();
        crate::tunnel::TunnelClientOptions {
            edge_addr,
            agent_id: agent_id.clone(),
            tunnel_id: opt_value(args, "--tunnel-id", "RANSOM_GUARD_TUNNEL_ID")
                .unwrap_or(tunnel_defaults.tunnel_id),
            subdomain: opt_value(
                args,
                "--tunnel-subdomain",
                "RANSOM_GUARD_TUNNEL_SUBDOMAIN",
            )
            .unwrap_or(tunnel_defaults.subdomain),
            local_addr: opt_value(args, "--tunnel-local", "RANSOM_GUARD_TUNNEL_LOCAL")
                .unwrap_or(tunnel_defaults.local_addr),
            token: opt_value(args, "--tunnel-token", "RANSOM_GUARD_TUNNEL_TOKEN")
                .unwrap_or_default(),
            tls: TlsClientOptions {
                ca: opt_value(args, "--tunnel-tls-ca", "RANSOM_GUARD_TUNNEL_TLS_CA"),
                cert: opt_value(args, "--tunnel-tls-cert", "RANSOM_GUARD_TUNNEL_TLS_CERT"),
                key: opt_value(args, "--tunnel-tls-key", "RANSOM_GUARD_TUNNEL_TLS_KEY"),
                server_name: opt_value(
                    args,
                    "--tunnel-tls-server-name",
                    "RANSOM_GUARD_TUNNEL_TLS_SERVER_NAME",
                ),
            },
        }
    });
    AgentOptions {
        master_addr: arg_or_env(
            args,
            "--master",
            "RANSOM_GUARD_MASTER_ADDR",
            &defaults.master_addr,
        ),
        agent_id,
        heartbeat_secs: arg_u64_or_env(
            args,
            "--heartbeat-secs",
            "RANSOM_GUARD_HEARTBEAT_SECS",
            5,
        ),
        demo_alert: has_flag(args, "--demo-alert"),
        run_secs: flag_value(args, "--run-secs").and_then(|v| v.parse().ok()),
        outbox_path: opt_value(args, "--outbox", "RANSOM_GUARD_AGENT_OUTBOX"),
        policy_dir: opt_value(args, "--policy-dir", "RANSOM_GUARD_AGENT_POLICY_DIR"),
        work_dir: opt_value(args, "--work-dir", "RANSOM_GUARD_AGENT_WORK_DIR"),
        demo_data: has_flag(args, "--demo-data"),
        tls: TlsClientOptions {
            ca: opt_value(args, "--tls-ca", "RANSOM_GUARD_TLS_CA"),
            cert: opt_value(args, "--tls-cert", "RANSOM_GUARD_TLS_CERT"),
            key: opt_value(args, "--tls-key", "RANSOM_GUARD_TLS_KEY"),
            server_name: opt_value(args, "--tls-server-name", "RANSOM_GUARD_TLS_SERVER_NAME"),
        },
        tunnel,
        ..defaults
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn demo_alert_item(agent_id: &str) -> AlertItem {
    AlertItem {
        alert_uuid: format!("demo-{agent_id}-1"),
        severity: Severity::Critical as i32,
        category: "文件".to_string(),
        title: "演示告警：诱饵文件被篡改".to_string(),
        detail: format!("Agent {agent_id} 本地演示检测触发"),
        occurred_at_unix: now_unix(),
        dedup_key: format!("demo:{agent_id}"),
        auto_action: String::new(),
        attack: vec!["T1486".into()],
    }
}

enum ConnOutcome {
    Shutdown,
    Disconnected { registered: bool, error: String },
}

/// 运行 Agent：打开 outbox，循环连接 Master 并在断线后退避重连
pub async fn run(options: AgentOptions) -> Result<(), String> {
    let outbox_path = options
        .outbox_path
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_outbox_path);
    let work_dir = options
        .work_dir
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(crate::config::config_dir);
    let policy_dir = options
        .policy_dir
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| work_dir.join("agent_policy"));
    let forensics_dir = work_dir.join("agent_forensics");

    let mut outbox = Outbox::open(&outbox_path)?;
    let mut policy_sync = PolicySync::new(policy_dir, &outbox);
    if options.demo_alert {
        outbox.enqueue_alert(&demo_alert_item(&options.agent_id))?;
    }
    let _ = outbox.enqueue_audit(
        "agent.startup",
        &format!("agent {} 启动 host={}", options.agent_id, options.hostname),
        now_unix(),
    );

    options.tls.validate()?;
    let tunnel_task = options.tunnel.clone().map(|tunnel| {
        tokio::spawn(async move {
            if let Err(e) = crate::tunnel::client::run(tunnel).await {
                eprintln!("tunnel 客户端退出: {e}");
            }
        })
    });
    let endpoint = options.master_addr.trim().to_string();
    let shutdown_at = options
        .run_secs
        .map(|s| tokio::time::Instant::now() + Duration::from_secs(s));
    let mut backoff = Duration::from_millis(250);

    loop {
        if let Some(at) = shutdown_at {
            if tokio::time::Instant::now() >= at {
                break;
            }
        }
        match connect_and_run(
            &options,
            &endpoint,
            &mut outbox,
            &mut policy_sync,
            &forensics_dir,
            shutdown_at,
        )
        .await
        {
            ConnOutcome::Shutdown => break,
            ConnOutcome::Disconnected { registered, error } => {
                eprintln!("agent {} 连接中断: {error}", options.agent_id);
                backoff = if registered {
                    Duration::from_millis(250)
                } else {
                    (backoff * 2).min(Duration::from_secs(5))
                };
                let sleep_for = match shutdown_at {
                    Some(at) => {
                        let rem = at.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        rem.min(backoff)
                    }
                    None => backoff,
                };
                tokio::time::sleep(sleep_for).await;
            }
        }
    }

    if let Some(task) = tunnel_task {
        task.abort();
    }
    let _ = outbox.enqueue_audit(
        "agent.shutdown",
        &format!("agent {} 退出", options.agent_id),
        now_unix(),
    );
    Ok(())
}

async fn connect_and_run(
    options: &AgentOptions,
    endpoint: &str,
    outbox: &Outbox,
    policy_sync: &mut PolicySync,
    forensics_dir: &PathBuf,
    shutdown_at: Option<tokio::time::Instant>,
) -> ConnOutcome {
    let endpoint = endpoint.to_string();
    let connect = async {
        let channel = tls::connect_channel(&endpoint, Some(&options.tls)).await?;
        let max = crate::domain::protocol::GRPC_MAX_MESSAGE_BYTES;
        Ok::<_, String>(
            AgentGatewayClient::new(channel)
                .max_decoding_message_size(max)
                .max_encoding_message_size(max),
        )
    };
    let mut client = match tokio::time::timeout(Duration::from_secs(3), connect).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return ConnOutcome::Disconnected {
                registered: false,
                error: e,
            }
        }
        Err(_) => {
            return ConnOutcome::Disconnected {
                registered: false,
                error: format!("连接 Master {endpoint} 超时"),
            }
        }
    };
    let (tx, rx) = mpsc::channel::<AgentHello>(64);
    let response = match client.link(Request::new(ReceiverStream::new(rx))).await {
        Ok(r) => r,
        Err(e) => {
            return ConnOutcome::Disconnected {
                registered: false,
                error: format!("建立 Agent 流失败: {e}"),
            }
        }
    };
    let mut inbound = response.into_inner();
    println!(
        "agent {} connecting to {} ({} / {}, v{})",
        options.agent_id, endpoint, options.os, options.arch, options.version
    );
    let register = AgentHello {
        payload: Some(AgentPayload::Register(RegisterRequest {
            agent_id: options.agent_id.clone(),
            hostname: options.hostname.clone(),
            os: options.os.clone(),
            arch: options.arch.clone(),
            version: options.version.clone(),
            labels: Default::default(),
        })),
    };
    if tx.send(register).await.is_err() {
        return ConnOutcome::Disconnected {
            registered: false,
            error: "发送注册消息失败".into(),
        };
    }

    let period = Duration::from_secs(options.heartbeat_secs.max(1));
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = async {
        match shutdown_at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(shutdown);
    let mut registered = false;
    let mut remote_runtime = crate::remote::RemoteRuntime::new();
    let mut toolkit = crate::remote::toolkit::AgentToolkit::new();
    let settings = crate::config::load_settings_with_warnings().0;

    loop {
        tokio::select! {
            _ = &mut shutdown => return ConnOutcome::Shutdown,
            _ = ticker.tick() => {
                let heartbeat = AgentHello {
                    payload: Some(AgentPayload::Heartbeat(HeartbeatRequest {
                        agent_id: options.agent_id.clone(),
                        alert_count: outbox.alert_total().unwrap_or(0).min(u32::MAX as u64) as u32,
                        policy_version: policy_sync.applied_version(),
                    })),
                };
                if tx.send(heartbeat).await.is_err() {
                    return ConnOutcome::Disconnected { registered, error: "发送心跳失败".into() };
                }
                if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                    return ConnOutcome::Disconnected { registered, error: e };
                }
            }
            msg = inbound.message() => {
                match msg {
                    Ok(Some(MasterHello { payload: Some(MasterPayload::Register(resp)) })) => {
                        registered = true;
                        let policy_desc = resp
                            .policy
                            .as_ref()
                            .map(|p| format!("v{}", p.version))
                            .unwrap_or_else(|| "none".to_string());
                        println!("agent {} registered, policy={policy_desc}", resp.agent_id);
                        if let Some(policy) = resp.policy {
                            if !apply_and_ack(&tx, policy_sync, outbox, &options.agent_id, policy).await {
                                return ConnOutcome::Disconnected { registered, error: "发送策略回执失败".into() };
                            }
                        }
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::Policy(policy)) })) => {
                        if !apply_and_ack(&tx, policy_sync, outbox, &options.agent_id, policy).await {
                            return ConnOutcome::Disconnected { registered, error: "发送策略回执失败".into() };
                        }
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::Heartbeat(_)) })) => {}
                    Ok(Some(MasterHello { payload: Some(MasterPayload::OutboxAck(ack)) })) => {
                        let _ = outbox.ack_alerts(&ack.alert_uuids);
                        let _ = outbox.ack_audits(&ack.audit_uuids);
                        let _ = outbox.ack_commands(&ack.command_ids);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::Hunt(task)) })) => {
                        let chunks = hunt::execute_hunt(&task, &options.agent_id, options.demo_data).await;
                        let item_count: usize = chunks.iter().map(|c| c.items.len()).sum();
                        let err_text = chunks.last().map(|c| c.error.clone()).unwrap_or_default();
                        println!(
                            "agent {} executed hunt {} chunks={} items={} error={}",
                            options.agent_id,
                            task.hunt_id,
                            chunks.len(),
                            item_count,
                            if err_text.is_empty() { "-" } else { &err_text }
                        );
                        let _ = outbox.enqueue_audit(
                            "hunt.execute",
                            &format!("hunt_id={} items={item_count} error={err_text}", task.hunt_id),
                            now_unix(),
                        );
                        for chunk in chunks {
                            let hello = AgentHello {
                                payload: Some(AgentPayload::HuntResult(chunk)),
                            };
                            if tx.send(hello).await.is_err() {
                                return ConnOutcome::Disconnected { registered, error: "发送 Hunt 结果失败".into() };
                            }
                        }
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::Command(cmd)) })) => {
                        if let Ok(Some(cached)) = outbox.get_command_seen(&cmd.command_id) {
                            // 已执行过：仅重传结果，绝不重复执行
                            let _ = outbox.enqueue_command_result(&cached);
                            println!(
                                "agent {} dedup command {} (already executed)",
                                options.agent_id, cmd.command_id
                            );
                        } else {
                            let result = commands::execute_command(
                                &cmd,
                                &options.agent_id,
                                options.demo_data,
                                forensics_dir,
                            );
                            println!(
                                "agent {} executed command {} kind={} success={} detail={}",
                                options.agent_id,
                                cmd.command_id,
                                cmd.kind,
                                result.success,
                                if result.success { &result.result } else { &result.error }
                            );
                            let _ = outbox.record_command_seen(&cmd.command_id, &result);
                            let _ = outbox.enqueue_command_result(&result);
                            let detail = if result.success {
                                result.result.clone()
                            } else {
                                result.error.clone()
                            };
                            let _ = outbox.enqueue_audit(
                                "command.execute",
                                &format!(
                                    "command_id={} success={} {}",
                                    cmd.command_id, result.success, detail
                                ),
                                now_unix(),
                            );
                        }
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteStart(start)) })) => {
                        toolkit.stop_all();
                        match remote_runtime.start(
                            start.clone(),
                            &options.agent_id,
                            tx.clone(),
                            options.demo_data,
                            &settings,
                        ) {
                            Ok(()) => {
                                println!(
                                    "agent {} started remote desktop session {}",
                                    options.agent_id, start.session_id
                                );
                                let _ = outbox.enqueue_audit(
                                    "remote.start",
                                    &format!(
                                        "session_id={} fps={} input={}",
                                        start.session_id, start.fps, start.input_enabled
                                    ),
                                    now_unix(),
                                );
                            }
                            Err(e) => {
                                eprintln!(
                                    "agent {} rejected remote session {}: {e}",
                                    options.agent_id, start.session_id
                                );
                                let _ = outbox.enqueue_audit(
                                    "remote.denied",
                                    &format!("session_id={} error={e}", start.session_id),
                                    now_unix(),
                                );
                                let status = AgentHello {
                                    payload: Some(AgentPayload::RemoteStatus(RemoteStatusUpdate {
                                        session_id: start.session_id.clone(),
                                        agent_id: options.agent_id.clone(),
                                        success: false,
                                        width: 0,
                                        height: 0,
                                        error: e,
                                    })),
                                };
                                if tx.send(status).await.is_err() {
                                    return ConnOutcome::Disconnected {
                                        registered,
                                        error: "发送远程桌面状态失败".into(),
                                    };
                                }
                            }
                        }
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteStop(stop)) })) => {
                        remote_runtime.stop(&stop.session_id);
                        toolkit.stop_session(&stop.session_id);
                        println!(
                            "agent {} stopped remote desktop session {} reason={}",
                            options.agent_id, stop.session_id, stop.reason
                        );
                        let _ = outbox.enqueue_audit(
                            "remote.stop",
                            &format!("session_id={} reason={}", stop.session_id, stop.reason),
                            now_unix(),
                        );
                        if let Err(e) = flush_outbox(&tx, outbox, &options.agent_id).await {
                            return ConnOutcome::Disconnected { registered, error: e };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteInput(input)) })) => {
                        remote_runtime.input(input);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteFileList(req)) })) => {
                        let active = crate::remote::toolkit::session_active(&remote_runtime, &req.session_id);
                        let result = if active {
                            crate::remote::toolkit::file_list(req.clone())
                        } else {
                            RemoteFileListResult {
                                request_id: req.request_id.clone(),
                                session_id: req.session_id.clone(),
                                path: req.path.clone(),
                                entries: Vec::new(),
                                error: "远程会话未激活".to_string(),
                            }
                        };
                        let hello = AgentHello {
                            payload: Some(AgentPayload::RemoteFileListResult(result)),
                        };
                        if tx.send(hello).await.is_err() {
                            return ConnOutcome::Disconnected { registered, error: "发送文件列表失败".into() };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteFileDownload(req)) })) => {
                        let active = crate::remote::toolkit::session_active(&remote_runtime, &req.session_id);
                        let data = if active {
                            crate::remote::toolkit::file_download(req.clone())
                        } else {
                            RemoteFileData {
                                request_id: req.request_id.clone(),
                                session_id: req.session_id.clone(),
                                path: req.path.clone(),
                                data: Vec::new(),
                                size: 0,
                                eof: false,
                                error: "远程会话未激活".to_string(),
                                offset: req.offset,
                                next_offset: req.offset,
                            }
                        };
                        let hello = AgentHello {
                            payload: Some(AgentPayload::RemoteFileData(data)),
                        };
                        if tx.send(hello).await.is_err() {
                            return ConnOutcome::Disconnected { registered, error: "发送文件下载数据失败".into() };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteFileUpload(req)) })) => {
                        let active = crate::remote::toolkit::session_active(&remote_runtime, &req.session_id);
                        let ack = if active {
                            crate::remote::toolkit::file_upload(req.clone())
                        } else {
                            RemoteFileUploadAck {
                                request_id: req.request_id.clone(),
                                session_id: req.session_id.clone(),
                                path: req.path.clone(),
                                success: false,
                                bytes_written: 0,
                                error: "远程会话未激活".to_string(),
                                offset: req.offset,
                                next_offset: req.offset,
                                eof: false,
                                total_size: 0,
                            }
                        };
                        let hello = AgentHello {
                            payload: Some(AgentPayload::RemoteFileUploadAck(ack)),
                        };
                        if tx.send(hello).await.is_err() {
                            return ConnOutcome::Disconnected { registered, error: "发送文件上传确认失败".into() };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteShellOpen(req)) })) => {
                        let active = crate::remote::toolkit::session_active(&remote_runtime, &req.session_id);
                        let opened = if active {
                            toolkit.open_shell(&req, tx.clone())
                        } else {
                            RemoteShellOpened {
                                request_id: req.request_id.clone(),
                                session_id: req.session_id.clone(),
                                success: false,
                                cwd: String::new(),
                                shell: String::new(),
                                error: "远程会话未激活".to_string(),
                            }
                        };
                        let hello = AgentHello {
                            payload: Some(AgentPayload::RemoteShellOpened(opened)),
                        };
                        if tx.send(hello).await.is_err() {
                            return ConnOutcome::Disconnected { registered, error: "发送终端打开结果失败".into() };
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteShellInput(req)) })) => {
                        toolkit.shell_input(&req);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteShellClose(req)) })) => {
                        toolkit.close_shell(&req);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteShellResize(req)) })) => {
                        toolkit.resize_shell(&req);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteMediaStart(req)) })) => {
                        let active = crate::remote::toolkit::session_active(&remote_runtime, &req.session_id);
                        if active {
                            toolkit.start_media(&req, tx.clone(), options.demo_data);
                        } else {
                            let kind = RemoteMediaKind::try_from(req.kind)
                                .unwrap_or(RemoteMediaKind::Unspecified);
                            let result = RemoteMediaResult {
                                request_id: req.request_id.clone(),
                                session_id: req.session_id.clone(),
                                kind: kind as i32,
                                success: false,
                                width: 0,
                                height: 0,
                                mime: String::new(),
                                error: "远程会话未激活".to_string(),
                            };
                            let hello = AgentHello {
                                payload: Some(AgentPayload::RemoteMediaResult(result)),
                            };
                            if tx.send(hello).await.is_err() {
                                return ConnOutcome::Disconnected { registered, error: "发送媒体启动结果失败".into() };
                            }
                        }
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteMediaStop(req)) })) => {
                        toolkit.stop_media(&req);
                    }
                    Ok(Some(MasterHello { payload: Some(MasterPayload::RemoteMediaChunk(chunk)) })) => {
                        toolkit.handle_operator_media(&chunk);
                    }
                    Ok(Some(MasterHello { payload: None })) => {}
                    Ok(None) => {
                        return ConnOutcome::Disconnected { registered, error: "Master 关闭了连接".into() };
                    }
                    Err(e) => {
                        return ConnOutcome::Disconnected { registered, error: format!("Agent 流读取失败: {e}") };
                    }
                }
            }
        }
    }
}

async fn apply_and_ack(
    tx: &mpsc::Sender<AgentHello>,
    policy_sync: &mut PolicySync,
    outbox: &Outbox,
    agent_id: &str,
    update: PolicyUpdate,
) -> bool {
    let outcome = policy_sync.apply(&update, outbox);
    let (success, error) = match &outcome {
        Ok(()) => {
            println!(
                "agent {agent_id} applied policy v{} hash={}",
                update.version,
                update.content_hash.chars().take(12).collect::<String>()
            );
            let _ = outbox.enqueue_audit(
                "policy.apply",
                &format!("version={} hash={}", update.version, update.content_hash),
                now_unix(),
            );
            (true, String::new())
        }
        Err(e) => {
            eprintln!("agent {agent_id} policy v{} apply failed: {e}", update.version);
            let _ = outbox.enqueue_audit(
                "policy.failed",
                &format!("version={} error={e}", update.version),
                now_unix(),
            );
            (false, e.clone())
        }
    };
    let ack = AgentHello {
        payload: Some(AgentPayload::PolicyAck(PolicyAck {
            agent_id: agent_id.to_string(),
            policy_version: update.version,
            success,
            error,
        })),
    };
    tx.send(ack).await.is_ok()
}

async fn flush_outbox(
    tx: &mpsc::Sender<AgentHello>,
    outbox: &Outbox,
    agent_id: &str,
) -> Result<(), String> {
    let (seq, alerts) = outbox.alert_batch(50)?;
    if !alerts.is_empty() {
        let hello = AgentHello {
            payload: Some(AgentPayload::AlertBatch(AlertBatch {
                agent_id: agent_id.to_string(),
                alerts,
                batch_seq: seq,
            })),
        };
        tx.send(hello)
            .await
            .map_err(|e| format!("发送告警批次失败: {e}"))?;
    }
    let audits = outbox.pending_audits(50)?;
    if !audits.is_empty() {
        let hello = AgentHello {
            payload: Some(AgentPayload::AuditBatch(AgentAuditBatch {
                agent_id: agent_id.to_string(),
                items: audits,
            })),
        };
        tx.send(hello)
            .await
            .map_err(|e| format!("发送审计批次失败: {e}"))?;
    }
    let results = outbox.pending_command_results(50)?;
    for result in results {
        let hello = AgentHello {
            payload: Some(AgentPayload::CommandResult(result)),
        };
        tx.send(hello)
            .await
            .map_err(|e| format!("发送命令结果失败: {e}"))?;
    }
    Ok(())
}

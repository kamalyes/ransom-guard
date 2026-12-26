//! Master 状态与调度中心 / Master state and scheduling center
//!
//! P8b：内存索引 + 可选 PostgreSQL 持久化（`--db` / `DATABASE_URL`）；
//! P8c：TLS/mTLS 入站（证书身份绑定 + 吊销检查）与后台保留清理任务

pub mod agent_gateway;
pub mod control_service;
pub mod pg;
pub mod state;
pub mod store;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tonic::transport::Server;

use crate::domain::protocol::agent_gateway_server::AgentGatewayServer;
use crate::domain::protocol::control_service_server::ControlServiceServer;
use crate::security::tls::{self, TlsAcceptor, TlsServerOptions};

use state::{RetentionConfig, SharedState};

#[derive(Clone, Debug)]
pub struct MasterOptions {
    pub listen: String,
    /// PostgreSQL DSN；为空时使用内存态
    pub db: Option<String>,
    /// 内部 gRPC TLS/mTLS 配置
    pub tls: TlsServerOptions,
    /// 保留策略配置
    pub retention: RetentionConfig,
}

impl Default for MasterOptions {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:19090".to_string(),
            db: None,
            tls: TlsServerOptions::default(),
            retention: RetentionConfig::default(),
        }
    }
}

/// 启动 Master 并等待 Ctrl-C
pub async fn run(options: MasterOptions) -> Result<(), String> {
    let listen = if options.listen.trim().is_empty() {
        "127.0.0.1:19090".to_string()
    } else {
        options.listen.clone()
    };
    let addr: SocketAddr = listen
        .parse()
        .map_err(|e| format!("非法监听地址 {listen}: {e}"))?;
    let db = options
        .db
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    options.tls.validate()?;
    let acceptor = if options.tls.enabled() {
        let acceptor = TlsAcceptor::new(options.tls.clone(), tls::ALPN_H2)?;
        println!("master tls: enabled");
        if options
            .tls
            .ca
            .as_deref()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            println!("master mtls: required client certificate");
        }
        Some(Arc::new(acceptor))
    } else {
        println!("master tls: disabled (配置 --tls-cert/--tls-key/--tls-ca 启用 mTLS)");
        None
    };
    let state = match db {
        Some(dsn) => {
            let state = SharedState::open(&dsn)?;
            println!("master storage: postgresql (loaded)");
            state
        }
        None => {
            println!("master storage: memory (未配置 --db / DATABASE_URL)");
            SharedState::new()
        }
    };
    state.set_retention_config(options.retention.clone());
    let retention_task = if options.retention.interval_secs > 0 {
        let cleanup_state = state.clone();
        let interval = Duration::from_secs(options.retention.interval_secs.max(1));
        Some(tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match cleanup_state.apply_retention() {
                    Ok(report)
                        if report.alerts_deleted > 0
                            || report.commands_deleted > 0
                            || report.hunts_deleted > 0
                            || report.audit_deleted > 0 =>
                    {
                        println!(
                            "retention sweep: alerts={} commands={} hunts={} hunt_results={} audits={} anchor_seq={}",
                            report.alerts_deleted,
                            report.commands_deleted,
                            report.hunts_deleted,
                            report.hunt_results_deleted,
                            report.audit_deleted,
                            report.audit_anchor_seq
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("保留清理失败: {e}"),
                }
            }
        }))
    } else {
        println!("master retention: background sweep disabled (interval=0)");
        None
    };
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("监听 {addr} 失败: {e}"))?;
    println!(
        "master listening on {}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    let result = tokio::select! {
        res = serve_listener_with_tls(listener, state, acceptor) => res,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    if let Some(task) = retention_task {
        task.abort();
    }
    result
}

/// 在已绑定的监听器上提供明文服务（兼容现有测试与 demo-cluster）
pub async fn serve_listener(listener: TcpListener, state: SharedState) -> Result<(), String> {
    serve_listener_with_tls(listener, state, None).await
}

/// 在已绑定的监听器上提供服务，可选 TLS/mTLS 入站
pub async fn serve_listener_with_tls(
    listener: TcpListener,
    state: SharedState,
    tls: Option<Arc<TlsAcceptor>>,
) -> Result<(), String> {
    let gateway = agent_gateway::MasterAgentGateway {
        state: state.clone(),
    };
    let control = control_service::MasterControlService { state };
    let max = crate::domain::protocol::GRPC_MAX_MESSAGE_BYTES;
    let gateway_service = AgentGatewayServer::new(gateway)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let control_service = ControlServiceServer::new(control)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    if let Some(acceptor) = tls {
        let incoming = tls::tls_incoming(listener, acceptor);
        Server::builder()
            .add_service(gateway_service)
            .add_service(control_service)
            .serve_with_incoming(incoming)
            .await
            .map_err(|e| format!("master 服务异常: {e}"))
    } else {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(gateway_service)
            .add_service(control_service)
            .serve_with_incoming(incoming)
            .await
            .map_err(|e| format!("master 服务异常: {e}"))
    }
}

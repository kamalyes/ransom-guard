//! Control 无状态边缘 / Stateless Control edge
//!
//! 面向上层 Panel / CLI 提供 HTTP/JSON + SSE；只做鉴权、转发与封帧，
//! 不持有状态、不访问数据库、不做领域计算（全部由 Master RPC 完成）；
//! P8c：支持 RBAC/OIDC 边缘鉴权、Master mTLS 与 Panel HTTPS 监听

pub mod auth;
pub mod errors;
pub mod http;
pub mod oidc;
pub mod proxy;
pub mod sse;
pub mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tonic::transport::Channel;

use crate::domain::protocol::control_service_client::ControlServiceClient;
use crate::security::tls::{self, TlsAcceptor, TlsClientOptions, TlsServerOptions};

#[derive(Clone)]
pub struct AppState {
    pub client: ControlServiceClient<Channel>,
    pub auth: auth::AuthMode,
}

#[derive(Clone, Debug)]
pub struct ControlOptions {
    pub listen: String,
    pub master_addr: String,
    /// 兼容模式单一 Token；配置 auth_config 时作为 legacy-admin 管理员角色合并
    pub token: Option<String>,
    /// RBAC/OIDC 鉴权配置文件（YAML/JSON）
    pub auth_config: Option<String>,
    /// 连接 Master 的 mTLS 客户端配置
    pub master_tls: TlsClientOptions,
    /// 面向 Panel 的 HTTPS 服务端配置
    pub listen_tls: TlsServerOptions,
}

impl Default for ControlOptions {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8284".to_string(),
            master_addr: "http://127.0.0.1:19090".to_string(),
            token: None,
            auth_config: None,
            master_tls: TlsClientOptions::default(),
            listen_tls: TlsServerOptions::default(),
        }
    }
}

/// 启动 Control 边缘服务
pub async fn run(options: ControlOptions) -> Result<(), String> {
    let addr: SocketAddr = options
        .listen
        .parse()
        .map_err(|e| format!("非法监听地址 {}: {e}", options.listen))?;
    options.listen_tls.validate()?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("监听 {addr} 失败: {e}"))?;
    println!(
        "control listening on {} ({}) -> master {}",
        listener.local_addr().map_err(|e| e.to_string())?,
        if options.listen_tls.enabled() { "https" } else { "http" },
        options.master_addr
    );
    tokio::select! {
        res = serve_listener(listener, options) => res,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

/// 在已绑定的监听器上提供服务（供 demo-cluster 与测试使用）
pub async fn serve_listener(
    listener: TcpListener,
    options: ControlOptions,
) -> Result<(), String> {
    options.master_tls.validate()?;
    options.listen_tls.validate()?;
    let app = http::router(options.clone()).await?;
    if options.listen_tls.enabled() {
        let acceptor = Arc::new(TlsAcceptor::new(options.listen_tls.clone(), tls::ALPN_HTTP11)?);
        tls::serve_https(listener, acceptor, app).await
    } else {
        axum::serve(listener, app)
            .await
            .map_err(|e| format!("control 服务异常: {e}"))
    }
}

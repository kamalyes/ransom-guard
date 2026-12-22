//! Tunnel Edge 与 Agent 出站隧道 / Tunnel Edge and agent outbound tunnel
//!
//! Agent 主动出站连接 Tunnel Edge 注册子域名；Edge 收到公网 HTTP 请求后通过同一条 gRPC 双向流
//! 下发请求帧，Agent 转发到本机服务并回传响应，实现 ngrok 风格的反向代理 MVP

pub mod client;
pub mod edge;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::security::tls::{TlsClientOptions, TlsServerOptions};

/// 单条隧道请求/响应体上限（留出 gRPC 与头部开销，小于 16 MiB 消息上限）
pub const MAX_TUNNEL_BODY_BYTES: usize = 8 * 1024 * 1024;

/// 等待 Agent 返回隧道响应的超时秒数
pub const TUNNEL_REQUEST_TIMEOUT_SECS: u64 = 60;

/// Tunnel Edge 启动配置
#[derive(Clone, Debug)]
pub struct TunnelEdgeOptions {
    /// Agent 隧道注册 gRPC 监听地址（建议仅内网可达）
    pub grpc_listen: String,
    /// 公网 HTTP 反向代理监听地址
    pub http_listen: String,
    /// 公网隧道域名，例如 tunnel.example.com；为空时使用 <sub>.localhost
    pub domain: String,
    /// Agent 注册共享令牌；为空时不校验（仅建议本地开发）
    pub token: String,
    /// gRPC 监听 TLS/mTLS 配置
    pub tls: TlsServerOptions,
}

impl Default for TunnelEdgeOptions {
    fn default() -> Self {
        Self {
            grpc_listen: "127.0.0.1:19443".to_string(),
            http_listen: "127.0.0.1:18080".to_string(),
            domain: String::new(),
            token: String::new(),
            tls: TlsServerOptions::default(),
        }
    }
}

/// Agent 侧隧道客户端配置
#[derive(Clone, Debug)]
pub struct TunnelClientOptions {
    /// Tunnel Edge gRPC 地址，例如 tunnel-edge.example.com:19443
    pub edge_addr: String,
    /// Agent 标识，用于注册与推导子域名
    pub agent_id: String,
    /// 可选隧道标识，空则由 Edge 生成
    pub tunnel_id: String,
    /// 期望的公网子域名，空则由 agent_id 推导
    pub subdomain: String,
    /// 本机被转发服务地址，例如 127.0.0.1:8080
    pub local_addr: String,
    /// 注册共享令牌
    pub token: String,
    /// 连接 Tunnel Edge 的 TLS/mTLS 客户端配置
    pub tls: TlsClientOptions,
}

impl Default for TunnelClientOptions {
    fn default() -> Self {
        Self {
            edge_addr: "127.0.0.1:19443".to_string(),
            agent_id: String::new(),
            tunnel_id: String::new(),
            subdomain: String::new(),
            local_addr: "127.0.0.1:8080".to_string(),
            token: String::new(),
            tls: TlsClientOptions::default(),
        }
    }
}

/// 对外展示的隧道信息
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
    pub tunnel_id: String,
    pub agent_id: String,
    pub subdomain: String,
    pub protocol: String,
    pub local_addr: String,
    pub public_url: String,
    pub connected_at_unix: i64,
    pub last_seen_at_unix: i64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

//! Tunnel Edge：公网 HTTP 反向代理 + Agent 出站隧道注册 / Tunnel Edge: public HTTP reverse proxy and agent outbound tunnel registry
//!
//! MVP 形态：
//! 1. Agent 通过 gRPC 双向流出站连接 Edge 并发送 TunnelRegister
//! 2. Edge 按子域名登记隧道，返回 public_url
//! 3. Edge 收到公网 HTTP 请求后按 Host / X-Tunnel-Subdomain 找到隧道，把请求帧写入该流
//! 4. Agent 转发本机服务并回传 TunnelHttpResponse，Edge 原样写回公网客户端

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::Server;
use tonic::{Request as TonicRequest, Response as TonicResponse, Status, Streaming};

use super::{
    now_unix, TunnelEdgeOptions, TunnelInfo, MAX_TUNNEL_BODY_BYTES, TUNNEL_REQUEST_TIMEOUT_SECS,
};
use crate::domain::protocol::tunnel_agent_frame::Payload as AgentPayload;
use crate::domain::protocol::tunnel_edge_frame::Payload as EdgePayload;
use crate::domain::protocol::tunnel_service_server::{TunnelService, TunnelServiceServer};
use crate::domain::protocol::{
    TunnelAgentFrame, TunnelEdgeFrame, TunnelHeader, TunnelHttpRequest, TunnelHttpResponse,
    TunnelRegistered,
};
use crate::security::tls::{self, TlsAcceptor};

/// 从命令行参数与环境变量构造 Tunnel Edge 配置（供主程序 --mode tunnel-edge 复用）
pub fn options_from_args(args: &[String]) -> TunnelEdgeOptions {
    use crate::app::args::{arg_or_env, opt_value};
    use crate::security::tls::TlsServerOptions;

    let defaults = TunnelEdgeOptions::default();
    TunnelEdgeOptions {
        grpc_listen: arg_or_env(
            args,
            "--grpc-listen",
            "RANSOM_GUARD_TUNNEL_GRPC_LISTEN",
            &defaults.grpc_listen,
        ),
        http_listen: arg_or_env(
            args,
            "--http-listen",
            "RANSOM_GUARD_TUNNEL_HTTP_LISTEN",
            &defaults.http_listen,
        ),
        domain: opt_value(args, "--domain", "RANSOM_GUARD_TUNNEL_DOMAIN").unwrap_or_default(),
        token: opt_value(args, "--token", "RANSOM_GUARD_TUNNEL_TOKEN").unwrap_or_default(),
        tls: TlsServerOptions {
            cert: opt_value(args, "--tls-cert", "RANSOM_GUARD_TUNNEL_TLS_CERT"),
            key: opt_value(args, "--tls-key", "RANSOM_GUARD_TUNNEL_TLS_KEY"),
            ca: opt_value(args, "--tls-ca", "RANSOM_GUARD_TUNNEL_TLS_CA"),
            revoked_file: opt_value(
                args,
                "--tls-revoked",
                "RANSOM_GUARD_TUNNEL_TLS_REVOKED",
            ),
        },
    }
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// 启动 Tunnel Edge 并等待 Ctrl-C
pub async fn run(options: TunnelEdgeOptions) -> Result<(), String> {
    let grpc_addr: SocketAddr = options
        .grpc_listen
        .parse()
        .map_err(|e| format!("非法 Tunnel gRPC 监听地址 {}: {e}", options.grpc_listen))?;
    let http_addr: SocketAddr = options
        .http_listen
        .parse()
        .map_err(|e| format!("非法 Tunnel HTTP 监听地址 {}: {e}", options.http_listen))?;
    options.tls.validate()?;
    let grpc_listener = TcpListener::bind(grpc_addr)
        .await
        .map_err(|e| format!("绑定 Tunnel gRPC {grpc_addr} 失败: {e}"))?;
    let http_listener = TcpListener::bind(http_addr)
        .await
        .map_err(|e| format!("绑定 Tunnel HTTP {http_addr} 失败: {e}"))?;
    println!(
        "tunnel edge grpc listening on {}",
        grpc_listener.local_addr().map_err(|e| e.to_string())?
    );
    println!(
        "tunnel edge http listening on {}",
        http_listener.local_addr().map_err(|e| e.to_string())?
    );
    if options.tls.enabled() {
        println!("tunnel edge grpc tls: enabled");
    } else {
        println!("tunnel edge grpc tls: disabled (生产环境建议启用 mTLS)");
    }
    let result = tokio::select! {
        res = serve_with_listeners(grpc_listener, http_listener, options) => res,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    result
}

/// 在已绑定的监听器上启动 Edge，便于测试与 demo-cluster 复用
pub async fn serve_with_listeners(
    grpc_listener: TcpListener,
    http_listener: TcpListener,
    options: TunnelEdgeOptions,
) -> Result<(), String> {
    let options = Arc::new(options);
    let hub = Arc::new(TunnelHub::new());
    let acceptor = if options.tls.enabled() {
        Some(Arc::new(TlsAcceptor::new(
            options.tls.clone(),
            tls::ALPN_H2,
        )?))
    } else {
        None
    };
    let grpc_service = TunnelEdgeService {
        hub: hub.clone(),
        options: options.clone(),
    };
    let max = crate::domain::protocol::GRPC_MAX_MESSAGE_BYTES;
    let grpc_server = TunnelServiceServer::new(grpc_service)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let grpc_task = tokio::spawn(async move {
        if let Some(acceptor) = acceptor {
            let incoming = tls::tls_incoming(grpc_listener, acceptor);
            Server::builder()
                .add_service(grpc_server)
                .serve_with_incoming(incoming)
                .await
                .map_err(|e| format!("tunnel edge grpc 异常: {e}"))
        } else {
            let incoming = TcpListenerStream::new(grpc_listener);
            Server::builder()
                .add_service(grpc_server)
                .serve_with_incoming(incoming)
                .await
                .map_err(|e| format!("tunnel edge grpc 异常: {e}"))
        }
    });
    let app = router(hub, options);
    let http_result = axum::serve(http_listener, app)
        .await
        .map_err(|e| format!("tunnel edge http 异常: {e}"));
    grpc_task.abort();
    http_result
}

fn router(hub: Arc<TunnelHub>, options: Arc<TunnelEdgeOptions>) -> Router {
    let state = EdgeState { hub, options };
    Router::new()
        .route("/_tunnel/healthz", get(healthz))
        .route("/_tunnel/tunnels", get(list_tunnels))
        .fallback(proxy_handler)
        .with_state(state)
}

#[derive(Clone)]
struct EdgeState {
    hub: Arc<TunnelHub>,
    options: Arc<TunnelEdgeOptions>,
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "service": "tunnel-edge" }))
}

async fn list_tunnels(State(ctx): State<EdgeState>, headers: HeaderMap) -> Response {
    if !ctx.options.token.trim().is_empty() && !admin_authorized(&headers, &ctx.options.token) {
        return json_error(StatusCode::UNAUTHORIZED, "未授权访问隧道列表");
    }
    Json(serde_json::json!({ "tunnels": ctx.hub.list() })).into_response()
}

fn admin_authorized(headers: &HeaderMap, token: &str) -> bool {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let header_token = headers
        .get("x-tunnel-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    bearer == Some(token) || header_token == Some(token)
}

async fn proxy_handler(State(ctx): State<EdgeState>, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    let host = parts
        .headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let Some(subdomain) = resolve_subdomain(&host, &parts.headers, &ctx.options.domain) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "未匹配隧道：请使用 <sub>.<domain> Host 或本地调试头 X-Tunnel-Subdomain",
        );
    };
    let body = match axum::body::to_bytes(body, MAX_TUNNEL_BODY_BYTES).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("请求体超过隧道上限 {MAX_TUNNEL_BODY_BYTES} 字节"),
            )
        }
    };
    let mut headers = Vec::new();
    for (name, value) in parts.headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "accept-encoding"
            || HOP_BY_HOP.contains(&lower.as_str())
        {
            continue;
        }
        if let Ok(value) = value.to_str() {
            headers.push(TunnelHeader {
                name: name.as_str().to_string(),
                value: value.to_string(),
            });
        }
    }
    if !host.is_empty() {
        headers.push(TunnelHeader {
            name: "x-forwarded-host".to_string(),
            value: host.clone(),
        });
    }
    headers.push(TunnelHeader {
        name: "x-forwarded-proto".to_string(),
        value: "http".to_string(),
    });
    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let forwarded = TunnelHttpRequest {
        stream_id: String::new(),
        method: parts.method.as_str().to_string(),
        path,
        headers,
        body,
        remote_addr: String::new(),
    };
    match ctx.hub.forward(&subdomain, forwarded).await {
        Ok(resp) => tunnel_response(resp),
        Err(e) => json_error(StatusCode::BAD_GATEWAY, &e),
    }
}

fn tunnel_response(resp: TunnelHttpResponse) -> Response {
    if !resp.error.is_empty() {
        return json_error(StatusCode::BAD_GATEWAY, &resp.error);
    }
    let status = StatusCode::from_u16(resp.status as u16).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for header in resp.headers {
        let lower = header.name.to_ascii_lowercase();
        if lower == "content-length"
            || lower == "content-encoding"
            || HOP_BY_HOP.contains(&lower.as_str())
        {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(header.name.as_bytes()) else {
            continue;
        };
        let Ok(value) = HeaderValue::from_str(&header.value) else {
            continue;
        };
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// 解析公网 Host 对应的隧道子域名
///
/// 支持：
/// - 配置 domain 时匹配 `<sub>.<domain>`
/// - 本机调试使用 `Host: <sub>.localhost` 或 `X-Tunnel-Subdomain: <sub>`
/// - 反向代理场景按 Host 首段兜底
fn resolve_subdomain(host: &str, headers: &HeaderMap, domain: &str) -> Option<String> {
    let host_only = strip_port(host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let domain = domain
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    let is_local = matches!(
        host_only.as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1" | ""
    );
    if is_local {
        if let Some(value) = headers
            .get("x-tunnel-subdomain")
            .and_then(|v| v.to_str().ok())
        {
            let sub = value.trim().to_ascii_lowercase();
            if !sub.is_empty() {
                return Some(sub);
            }
        }
    }
    if !domain.is_empty() {
        let suffix = format!(".{domain}");
        if let Some(prefix) = host_only.strip_suffix(&suffix) {
            if !prefix.is_empty() && !prefix.contains('.') {
                return Some(prefix.to_string());
            }
            return None;
        }
        if host_only == domain {
            return None;
        }
    }
    if is_local {
        return None;
    }
    let first = host_only.split('.').next().unwrap_or("");
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn strip_port(host: &str) -> &str {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host[..end + 2];
        }
        return host;
    }
    host.split(':').next().unwrap_or(host)
}

fn normalize_subdomain(input: &str) -> Result<String, String> {
    let sub = input.trim().trim_matches('.').to_ascii_lowercase();
    if sub.is_empty() {
        return Err("子域名不能为空".to_string());
    }
    if sub.len() > 63 {
        return Err("子域名长度不能超过 63".to_string());
    }
    if !sub
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("子域名仅允许小写字母、数字与连字符".to_string());
    }
    if sub.starts_with('-') || sub.ends_with('-') {
        return Err("子域名不能以连字符开头或结尾".to_string());
    }
    Ok(sub)
}

fn derive_subdomain(agent_id: &str) -> String {
    let mut out = String::new();
    for ch in agent_id.to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "agent".to_string()
    } else {
        trimmed
    }
}

fn normalize_tunnel_id(input: &str) -> Result<String, String> {
    let id = input.trim().to_ascii_lowercase();
    if id.is_empty() || id.len() > 64 {
        return Err("tunnel_id 长度需在 1..=64".to_string());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err("tunnel_id 仅允许小写字母、数字、连字符与下划线".to_string());
    }
    Ok(id)
}

fn public_url(options: &TunnelEdgeOptions, subdomain: &str) -> String {
    let domain = options.domain.trim().trim_matches('.');
    let port = options
        .http_listen
        .parse::<SocketAddr>()
        .map(|addr| addr.port())
        .unwrap_or(80);
    let port_suffix = if port == 80 {
        String::new()
    } else {
        format!(":{port}")
    };
    if domain.is_empty() {
        format!("http://{subdomain}.localhost{port_suffix}")
    } else {
        format!("http://{subdomain}.{domain}{port_suffix}")
    }
}

struct PendingCall {
    tunnel_id: String,
    tx: oneshot::Sender<TunnelHttpResponse>,
}

struct TunnelEntry {
    info: TunnelInfo,
    tx: mpsc::Sender<Result<TunnelEdgeFrame, Status>>,
    last_seen: AtomicU64,
    requests: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl TunnelEntry {
    fn snapshot(&self) -> TunnelInfo {
        let mut info = self.info.clone();
        info.last_seen_at_unix = self.last_seen.load(Ordering::Relaxed) as i64;
        info.requests = self.requests.load(Ordering::Relaxed);
        info.bytes_in = self.bytes_in.load(Ordering::Relaxed);
        info.bytes_out = self.bytes_out.load(Ordering::Relaxed);
        info
    }
}

struct TunnelHub {
    tunnels: Mutex<HashMap<String, Arc<TunnelEntry>>>,
    pending: Mutex<HashMap<String, PendingCall>>,
    next_stream: AtomicU64,
    next_tunnel: AtomicU64,
}

impl TunnelHub {
    fn new() -> Self {
        Self {
            tunnels: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_stream: AtomicU64::new(1),
            next_tunnel: AtomicU64::new(1),
        }
    }

    fn gen_tunnel_id(&self) -> String {
        let seq = self.next_tunnel.fetch_add(1, Ordering::Relaxed);
        format!("tnl-{:x}-{:x}", now_unix(), seq)
    }

    fn register(
        &self,
        info: TunnelInfo,
        tx: mpsc::Sender<Result<TunnelEdgeFrame, Status>>,
    ) -> Result<TunnelInfo, String> {
        let subdomain = normalize_subdomain(&info.subdomain)?;
        let mut info = info;
        info.subdomain = subdomain.clone();
        let mut tunnels = self.tunnels.lock().unwrap();
        let mut stale_id = None;
        if let Some(existing) = tunnels.get(&subdomain) {
            if !existing.tx.is_closed() {
                return Err(format!("子域名 {subdomain} 已被占用"));
            }
            stale_id = Some(existing.info.tunnel_id.clone());
        }
        if let Some(old_id) = stale_id {
            let mut pending = self.pending.lock().unwrap();
            pending.retain(|_, call| call.tunnel_id != old_id);
        }
        let now = now_unix() as u64;
        let entry = Arc::new(TunnelEntry {
            info: info.clone(),
            tx,
            last_seen: AtomicU64::new(now),
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        });
        tunnels.insert(subdomain, entry);
        Ok(info)
    }

    fn unregister(&self, subdomain: &str, tunnel_id: &str) {
        let mut tunnels = self.tunnels.lock().unwrap();
        if let Some(entry) = tunnels.get(subdomain) {
            if entry.info.tunnel_id == tunnel_id {
                tunnels.remove(subdomain);
            }
        }
        drop(tunnels);
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, call| call.tunnel_id != tunnel_id);
    }

    fn touch(&self, subdomain: &str) {
        let tunnels = self.tunnels.lock().unwrap();
        if let Some(entry) = tunnels.get(subdomain) {
            entry
                .last_seen
                .store(now_unix() as u64, Ordering::Relaxed);
        }
    }

    fn list(&self) -> Vec<TunnelInfo> {
        let tunnels = self.tunnels.lock().unwrap();
        let mut list: Vec<TunnelInfo> = tunnels.values().map(|entry| entry.snapshot()).collect();
        list.sort_by(|a, b| a.subdomain.cmp(&b.subdomain));
        list
    }

    async fn forward(
        &self,
        subdomain: &str,
        mut request: TunnelHttpRequest,
    ) -> Result<TunnelHttpResponse, String> {
        let entry = {
            let tunnels = self.tunnels.lock().unwrap();
            tunnels.get(subdomain).cloned()
        };
        let Some(entry) = entry else {
            return Err(format!("未找到隧道 {subdomain}"));
        };
        if entry.tx.is_closed() {
            return Err(format!("隧道 {subdomain} 的 Agent 已离线"));
        }
        let stream_id = format!("s{}", self.next_stream.fetch_add(1, Ordering::Relaxed));
        request.stream_id = stream_id.clone();
        let body_len = request.body.len() as u64;
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            pending.insert(
                stream_id.clone(),
                PendingCall {
                    tunnel_id: entry.info.tunnel_id.clone(),
                    tx: resp_tx,
                },
            );
        }
        entry.requests.fetch_add(1, Ordering::Relaxed);
        entry.bytes_in.fetch_add(body_len, Ordering::Relaxed);
        let sent = entry
            .tx
            .send(Ok(TunnelEdgeFrame {
                payload: Some(EdgePayload::HttpRequest(request)),
            }))
            .await;
        if sent.is_err() {
            self.cancel_pending(&stream_id);
            return Err(format!("下发请求到隧道 {subdomain} 失败"));
        }
        match tokio::time::timeout(Duration::from_secs(TUNNEL_REQUEST_TIMEOUT_SECS), resp_rx).await
        {
            Ok(Ok(response)) => {
                entry
                    .bytes_out
                    .fetch_add(response.body.len() as u64, Ordering::Relaxed);
                Ok(response)
            }
            Ok(Err(_)) => Err("Agent 未返回隧道响应".to_string()),
            Err(_) => {
                self.cancel_pending(&stream_id);
                Err(format!(
                    "等待隧道 {subdomain} 响应超时（{TUNNEL_REQUEST_TIMEOUT_SECS}s）"
                ))
            }
        }
    }

    fn cancel_pending(&self, stream_id: &str) {
        let mut pending = self.pending.lock().unwrap();
        pending.remove(stream_id);
    }

    fn complete_response(&self, response: TunnelHttpResponse) {
        let call = {
            let mut pending = self.pending.lock().unwrap();
            pending.remove(&response.stream_id)
        };
        if let Some(call) = call {
            let _ = call.tx.send(response);
        }
    }
}

#[derive(Clone)]
struct TunnelEdgeService {
    hub: Arc<TunnelHub>,
    options: Arc<TunnelEdgeOptions>,
}

#[tonic::async_trait]
impl TunnelService for TunnelEdgeService {
    type OpenStream = ReceiverStream<Result<TunnelEdgeFrame, Status>>;

    async fn open(
        &self,
        request: TonicRequest<Streaming<TunnelAgentFrame>>,
    ) -> Result<TonicResponse<Self::OpenStream>, Status> {
        let mut inbound = request.into_inner();
        let first = tokio::time::timeout(Duration::from_secs(10), inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("等待隧道注册帧超时"))?
            .map_err(|e| Status::internal(format!("读取隧道注册帧失败: {e}")))?
            .ok_or_else(|| Status::invalid_argument("缺少隧道注册帧"))?;
        let register = match first.payload {
            Some(AgentPayload::Register(register)) => register,
            _ => return Err(Status::invalid_argument("首帧必须是 TunnelRegister")),
        };
        let token = self.options.token.trim();
        if !token.is_empty() && register.token != token {
            return Err(Status::unauthenticated("隧道注册令牌无效"));
        }
        let protocol = if register.protocol.trim().is_empty() {
            "http".to_string()
        } else {
            register.protocol.trim().to_ascii_lowercase()
        };
        if protocol != "http" {
            return Err(Status::invalid_argument("当前仅支持 http 隧道"));
        }
        let agent_id = register.agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(Status::invalid_argument("agent_id 不能为空"));
        }
        let local_addr = register.local_addr.trim().to_string();
        if local_addr.is_empty() {
            return Err(Status::invalid_argument("local_addr 不能为空"));
        }
        let raw_subdomain = if register.subdomain.trim().is_empty() {
            derive_subdomain(&agent_id)
        } else {
            register.subdomain.trim().to_string()
        };
        let subdomain =
            normalize_subdomain(&raw_subdomain).map_err(Status::invalid_argument)?;
        let tunnel_id = if register.tunnel_id.trim().is_empty() {
            self.hub.gen_tunnel_id()
        } else {
            normalize_tunnel_id(&register.tunnel_id).map_err(Status::invalid_argument)?
        };
        let public_url = public_url(&self.options, &subdomain);
        let now = now_unix();
        let info = TunnelInfo {
            tunnel_id: tunnel_id.clone(),
            agent_id,
            subdomain: subdomain.clone(),
            protocol,
            local_addr,
            public_url: public_url.clone(),
            connected_at_unix: now,
            last_seen_at_unix: now,
            requests: 0,
            bytes_in: 0,
            bytes_out: 0,
        };
        let (out_tx, out_rx) = mpsc::channel(64);
        self.hub
            .register(info, out_tx.clone())
            .map_err(Status::already_exists)?;
        let registered = TunnelRegistered {
            success: true,
            tunnel_id: tunnel_id.clone(),
            subdomain: subdomain.clone(),
            public_url: public_url.clone(),
            error: String::new(),
        };
        if out_tx
            .send(Ok(TunnelEdgeFrame {
                payload: Some(EdgePayload::Registered(registered)),
            }))
            .await
            .is_err()
        {
            self.hub.unregister(&subdomain, &tunnel_id);
            return Err(Status::unavailable("隧道下行流已关闭"));
        }
        println!("tunnel registered: subdomain={subdomain} url={public_url}");
        let hub = self.hub.clone();
        tokio::spawn(async move {
            loop {
                match inbound.message().await {
                    Ok(Some(frame)) => match frame.payload {
                        Some(AgentPayload::HttpResponse(response)) => {
                            hub.complete_response(response)
                        }
                        Some(AgentPayload::Pong(_)) => hub.touch(&subdomain),
                        Some(AgentPayload::Register(_)) | None => {}
                    },
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("tunnel stream {subdomain} 错误: {e}");
                        break;
                    }
                }
            }
            hub.unregister(&subdomain, &tunnel_id);
            println!("tunnel unregistered: subdomain={subdomain}");
        });
        Ok(TonicResponse::new(ReceiverStream::new(out_rx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_subdomains() {
        let empty = HeaderMap::new();
        assert_eq!(
            resolve_subdomain("demo.tunnel.example.com", &empty, "tunnel.example.com"),
            Some("demo".to_string())
        );
        assert_eq!(
            resolve_subdomain("demo.tunnel.example.com:8080", &empty, "tunnel.example.com"),
            Some("demo".to_string())
        );
        assert_eq!(
            resolve_subdomain("demo.localhost", &empty, ""),
            Some("demo".to_string())
        );
        assert_eq!(resolve_subdomain("localhost:18080", &empty, ""), None);
        let mut headers = HeaderMap::new();
        headers.insert("x-tunnel-subdomain", HeaderValue::from_static("demo"));
        assert_eq!(
            resolve_subdomain("127.0.0.1:18080", &headers, ""),
            Some("demo".to_string())
        );
    }

    #[test]
    fn validates_subdomain() {
        assert_eq!(normalize_subdomain(" Demo-01 ").unwrap(), "demo-01");
        assert!(normalize_subdomain("bad_sub").is_err());
        assert!(normalize_subdomain("-bad").is_err());
        assert_eq!(derive_subdomain("demo-agent-01"), "demo-agent-01");
    }
}

//! Agent 侧隧道客户端 / Agent-side tunnel client
//!
//! 主动出站连接 Tunnel Edge 并注册子域名；收到 Edge 下发的 HTTP 请求后转发到本机服务并回传响应

use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::{TunnelClientOptions, MAX_TUNNEL_BODY_BYTES};
use crate::domain::protocol::tunnel_agent_frame::Payload as AgentPayload;
use crate::domain::protocol::tunnel_edge_frame::Payload as EdgePayload;
use crate::domain::protocol::tunnel_service_client::TunnelServiceClient;
use crate::domain::protocol::{
    TunnelAgentFrame, TunnelHeader, TunnelHttpRequest, TunnelHttpResponse, TunnelPong,
    TunnelRegister,
};
use crate::security::tls;

/// 持续运行隧道客户端：断线后退避重连
pub async fn run(options: TunnelClientOptions) -> Result<(), String> {
    options.tls.validate()?;
    let mut backoff = Duration::from_secs(1);
    loop {
        match connect_once(&options).await {
            Ok(()) => {
                eprintln!(
                    "tunnel {} 连接已关闭，准备重连",
                    options.agent_id
                );
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                eprintln!("tunnel {} 连接失败: {e}", options.agent_id);
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn connect_once(options: &TunnelClientOptions) -> Result<(), String> {
    let channel = tls::connect_channel(&options.edge_addr, Some(&options.tls)).await?;
    let max = crate::domain::protocol::GRPC_MAX_MESSAGE_BYTES;
    let mut client = TunnelServiceClient::new(channel)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let (tx, rx) = mpsc::channel::<TunnelAgentFrame>(32);
    let register = TunnelAgentFrame {
        payload: Some(AgentPayload::Register(TunnelRegister {
            agent_id: options.agent_id.clone(),
            tunnel_id: options.tunnel_id.clone(),
            subdomain: options.subdomain.clone(),
            protocol: "http".to_string(),
            local_addr: options.local_addr.clone(),
            token: options.token.clone(),
        })),
    };
    tx.send(register)
        .await
        .map_err(|_| "发送隧道注册帧失败".to_string())?;
    let response = client
        .open(ReceiverStream::new(rx))
        .await
        .map_err(|e| format!("连接 Tunnel Edge {} 失败: {e}", options.edge_addr))?;
    let mut inbound = response.into_inner();
    let first = tokio::time::timeout(Duration::from_secs(10), inbound.message())
        .await
        .map_err(|_| "等待 Tunnel Edge 注册结果超时".to_string())?
        .map_err(|e| format!("读取 Tunnel Edge 注册结果失败: {e}"))?
        .ok_or_else(|| "Tunnel Edge 未返回注册结果".to_string())?;
    match first.payload {
        Some(EdgePayload::Registered(registered)) if registered.success => {
            println!(
                "tunnel registered: subdomain={} url={}",
                registered.subdomain, registered.public_url
            );
        }
        Some(EdgePayload::Registered(registered)) => {
            let reason = if registered.error.is_empty() {
                "Tunnel Edge 拒绝注册".to_string()
            } else {
                registered.error
            };
            return Err(reason);
        }
        _ => return Err("Tunnel Edge 首帧不是注册结果".to_string()),
    }
    loop {
        match inbound.message().await {
            Ok(Some(frame)) => match frame.payload {
                Some(EdgePayload::HttpRequest(request)) => {
                    let tx = tx.clone();
                    let local_addr = options.local_addr.clone();
                    tokio::spawn(async move {
                        let response = forward_to_local(&local_addr, request).await;
                        let _ = tx
                            .send(TunnelAgentFrame {
                                payload: Some(AgentPayload::HttpResponse(response)),
                            })
                            .await;
                    });
                }
                Some(EdgePayload::Ping(ping)) => {
                    let _ = tx
                        .send(TunnelAgentFrame {
                            payload: Some(AgentPayload::Pong(TunnelPong {
                                nonce: ping.nonce,
                            })),
                        })
                        .await;
                }
                Some(EdgePayload::Registered(_)) | None => {}
            },
            Ok(None) => return Err("Tunnel Edge 关闭了连接".to_string()),
            Err(e) => return Err(format!("隧道流错误: {e}")),
        }
    }
}

async fn forward_to_local(local_addr: &str, request: TunnelHttpRequest) -> TunnelHttpResponse {
    let stream_id = request.stream_id.clone();
    let addr = local_addr.to_string();
    match tokio::task::spawn_blocking(move || forward_blocking(&addr, request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => error_response(stream_id, e),
        Err(e) => error_response(stream_id, format!("本地转发任务失败: {e}")),
    }
}

fn local_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent()
    })
}

fn forward_blocking(
    local_addr: &str,
    request: TunnelHttpRequest,
) -> Result<TunnelHttpResponse, String> {
    let stream_id = request.stream_id.clone();
    let base = local_addr.trim().trim_end_matches('/');
    let base = if base.starts_with("http://") || base.starts_with("https://") {
        base.to_string()
    } else {
        format!("http://{base}")
    };
    let path = if request.path.starts_with('/') {
        request.path.clone()
    } else {
        format!("/{}", request.path)
    };
    let url = format!("{base}{path}");
    let mut builder = ureq::http::Request::builder()
        .method(request.method.as_str())
        .uri(url.as_str());
    for header in &request.headers {
        let lower = header.name.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "proxy-connection"
            || lower == "te"
            || lower == "trailer"
            || lower == "transfer-encoding"
            || lower == "upgrade"
        {
            continue;
        }
        builder = builder.header(header.name.as_str(), header.value.as_str());
    }
    let local_request = builder
        .body(request.body)
        .map_err(|e| format!("构造本地请求失败: {e}"))?;
    let mut response = local_agent()
        .run(local_request)
        .map_err(|e| format!("请求本地服务 {url} 失败: {e}"))?;
    let status = response.status().as_u16() as u32;
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == "content-length"
                || lower == "content-encoding"
                || lower == "connection"
                || lower == "keep-alive"
                || lower == "transfer-encoding"
                || lower == "trailer"
                || lower == "te"
                || lower == "upgrade"
            {
                return None;
            }
            Some(TunnelHeader {
                name: name.as_str().to_string(),
                value: value.to_str().unwrap_or("").to_string(),
            })
        })
        .collect();
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_TUNNEL_BODY_BYTES as u64)
        .read_to_vec()
        .map_err(|e| format!("读取本地响应失败: {e}"))?;
    Ok(TunnelHttpResponse {
        stream_id,
        status,
        headers,
        body,
        error: String::new(),
    })
}

fn error_response(stream_id: String, error: String) -> TunnelHttpResponse {
    let body = serde_json::json!({ "error": error }).to_string().into_bytes();
    TunnelHttpResponse {
        stream_id,
        status: 502,
        headers: vec![TunnelHeader {
            name: "content-type".to_string(),
            value: "application/json; charset=utf-8".to_string(),
        }],
        body,
        error,
    }
}

use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, Uri};
use axum::routing::any;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use ransom_guard::domain::protocol::tunnel_agent_frame::Payload as AgentPayload;
use ransom_guard::domain::protocol::tunnel_service_client::TunnelServiceClient;
use ransom_guard::domain::protocol::{TunnelAgentFrame, TunnelRegister};
use ransom_guard::tunnel::{client, edge, TunnelClientOptions, TunnelEdgeOptions};

async fn echo_handler(method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> String {
    let test_header = headers
        .get("x-test")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let forwarded_host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    format!(
        "{} {} test={} forwarded={} body={}",
        method,
        uri.path(),
        test_header,
        forwarded_host,
        String::from_utf8_lossy(&body)
    )
}

async fn http_request(
    method: &str,
    url: &str,
    headers: Vec<(&str, &str)>,
    body: Vec<u8>,
) -> Result<(u16, String), String> {
    let method = method.to_string();
    let url = url.to_string();
    let headers: Vec<(String, String)> = headers
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(5)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent();
        let mut request = ureq::http::Request::builder()
            .method(method.as_str())
            .uri(url.as_str());
        for (name, value) in &headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let request = request
            .body(body)
            .map_err(|e| format!("构造请求失败: {e}"))?;
        let mut response = agent.run(request).map_err(|e| format!("请求失败: {e}"))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_vec()
            .map_err(|e| format!("读取响应失败: {e}"))?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    })
    .await
    .map_err(|e| format!("阻塞任务失败: {e}"))?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_edge_forwards_http_to_agent_local_service() {
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let local_app = Router::new().route("/echo", any(echo_handler));
    let local_task = tokio::spawn(async move {
        let _ = axum::serve(local_listener, local_app).await;
    });

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let edge_options = TunnelEdgeOptions {
        grpc_listen: grpc_addr.to_string(),
        http_listen: http_addr.to_string(),
        domain: String::new(),
        token: "tunnel-secret".to_string(),
        ..Default::default()
    };
    let edge_task = tokio::spawn(async move {
        let _ = edge::serve_with_listeners(grpc_listener, http_listener, edge_options).await;
    });

    let client_options = TunnelClientOptions {
        edge_addr: grpc_addr.to_string(),
        agent_id: "demo-agent".to_string(),
        subdomain: "demo".to_string(),
        local_addr: local_addr.to_string(),
        token: "tunnel-secret".to_string(),
        ..Default::default()
    };
    let client_task = tokio::spawn(async move {
        let _ = client::run(client_options).await;
    });

    let tunnels_url = format!("http://{http_addr}/_tunnel/tunnels");
    let mut registered = false;
    for _ in 0..60 {
        let result = http_request(
            "GET",
            &tunnels_url,
            vec![("authorization", "Bearer tunnel-secret")],
            Vec::new(),
        )
        .await;
        if let Ok((200, body)) = result {
            if body.contains("\"subdomain\":\"demo\"") && body.contains("publicUrl") {
                registered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(registered, "隧道应在超时前完成注册");

    let (status, _) = http_request("GET", &tunnels_url, Vec::new(), Vec::new())
        .await
        .unwrap();
    assert_eq!(status, 401, "未携带令牌访问隧道列表应被拒绝");

    let (status, body) = http_request(
        "GET",
        &format!("http://{http_addr}/echo?from=tunnel"),
        vec![
            ("x-tunnel-subdomain", "demo"),
            ("x-test", "abc123"),
        ],
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("GET /echo"), "body={body}");
    assert!(body.contains("test=abc123"), "body={body}");
    assert!(
        body.contains(&format!("forwarded=127.0.0.1:{}", http_addr.port())),
        "body={body}"
    );

    let (status, body) = http_request(
        "POST",
        &format!("http://{http_addr}/echo"),
        vec![("x-tunnel-subdomain", "demo")],
        b"hello tunnel".to_vec(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("POST /echo"), "body={body}");
    assert!(body.contains("body=hello tunnel"), "body={body}");

    let (status, _) = http_request(
        "GET",
        &format!("http://{http_addr}/echo"),
        vec![("x-tunnel-subdomain", "missing")],
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(status, 502, "未注册子域名应返回 502");

    client_task.abort();
    edge_task.abort();
    local_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_edge_rejects_wrong_registration_token() {
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let edge_options = TunnelEdgeOptions {
        grpc_listen: grpc_addr.to_string(),
        http_listen: http_addr.to_string(),
        domain: String::new(),
        token: "tunnel-secret".to_string(),
        ..Default::default()
    };
    let edge_task = tokio::spawn(async move {
        let _ = edge::serve_with_listeners(grpc_listener, http_listener, edge_options).await;
    });

    let channel = ransom_guard::security::tls::connect_channel(&grpc_addr.to_string(), None)
        .await
        .unwrap();
    let mut client = TunnelServiceClient::new(channel);
    let (tx, rx) = mpsc::channel(1);
    tx.send(TunnelAgentFrame {
        payload: Some(AgentPayload::Register(TunnelRegister {
            agent_id: "demo-agent".to_string(),
            tunnel_id: String::new(),
            subdomain: "demo".to_string(),
            protocol: "http".to_string(),
            local_addr: "127.0.0.1:8080".to_string(),
            token: "wrong-token".to_string(),
        })),
    })
    .await
    .unwrap();
    let result = client.open(ReceiverStream::new(rx)).await;
    match result {
        Ok(_) => panic!("错误令牌不应注册成功"),
        Err(status) => assert_eq!(status.code(), tonic::Code::Unauthenticated),
    }

    edge_task.abort();
}

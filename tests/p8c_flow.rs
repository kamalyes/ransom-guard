//! P8c 集成测试：mTLS 证书身份绑定/吊销/轮换、Control HTTPS、RBAC 与 OIDC JWT、保留策略与审计锚点

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::routing::get;
use axum::{Json, Router};
use ransom_guard::agent::{self, AgentOptions};
use ransom_guard::controlapi::{self, ControlOptions};
use ransom_guard::master::state::{
    verify_audit_records, verify_audit_records_anchored, RetentionConfig, SharedState,
};
use ransom_guard::master::{self};
use ransom_guard::domain::protocol::agent_gateway_client::AgentGatewayClient;
use ransom_guard::domain::protocol::agent_hello::Payload as AgentPayload;
use ransom_guard::domain::protocol::control_service_client::ControlServiceClient;
use ransom_guard::domain::protocol::master_hello::Payload as MasterPayload;
use ransom_guard::domain::protocol::*;
use ransom_guard::security::pki;
use ransom_guard::security::tls::{self, TlsAcceptor, TlsClientOptions, TlsServerOptions};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Code, Request};

const JWK_JSON: &str = r#"{"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256", "n": "yPIkl3svSmlnsnsjnv8ckt00Do66GBLvfxrmya5nZ4MscSOGQ1mLAhxQJ6NXy_7Jd6gV0FULfXBnv7P5LBM_UUpjwyxNFwctXOFP996XXWKByXAyvRz752MveS6QyKXIfQjLYlDeRrMt_PcEh_rz5QsMnOCySMm6IlURCP1FAmcKqZRtNy2JMau_MhwLEG2YxejCYA2rHjREDqS0xRjoM5yetRtthilMoxdl8myoiRmIA1s2wlDGNnk22mLaJicoZ6GFA9h9qI5XZtkvH6BG9p0Na-v-bVOgSpMaKXFwTxOnB6MHg8NZWXe_kxyAQf04TuL6YACwV6ZVnVSWRqKOKw", "e": "AQAB"}"#;
const OIDC_APPROVER: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL29pZGMuZXhhbXBsZS50ZXN0IiwiYXVkIjoicmFuc29tLWd1YXJkIiwic3ViIjoicnNhLWFsaWNlIiwicm9sZXMiOlsicmctYXBwcm92ZXJzIl0sImV4cCI6NDEwMjQ0NDgwMH0.YsJUAMXfvpiWIQvMqaE9O1P1GD4SfCIj_utaedATYdXJqcTMhqQYlk3u9vWnqgloiP2WZNzU5qef0hNvM-mF1dCqaBbbewBHKSjMwkLy_Eo4x43mJaS6IJuw5nEqrN3iVRK-leYBnSYOePkpcG9ARiWN9Ys3tO1TGPzkglx6FZ-UtPFH-Nwu17wtMiv6nBc80XPBZwMpTdh16Ku_Y-3cvIDt3bXnRn2KjLfbdU3yOYIUQqrs0ErAyif5waXjm8FE3QHjkSwJPzsJfw_D9hYZdcvMOARQoSUc2xzPCte1qbuK0gRdzVod-i1PxnqhkyPdM5t4Gs89MZWdS9AfCpNhFA";
const OIDC_OPERATOR: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL29pZGMuZXhhbXBsZS50ZXN0IiwiYXVkIjoicmFuc29tLWd1YXJkIiwic3ViIjoicnNhLW9wIiwicm9sZXMiOlsicmctb3BlcmF0b3JzIl0sImV4cCI6NDEwMjQ0NDgwMH0.xXZ7i0AdYRRn-E6iXpiJ91Hk7B0-FcXXtqV0jkLTclKxYk8fR5TJvFtGVff5KQgeqQp1XSa6cosZTJmx4e3h66BIBQ4ghLQgdZ2YO-PYKDRqDQzwgw-jDy3-jmFfChcQBpe_Hjgeq4jagUmrpKsHY1CKJKWFPjTNkoFrOykHHumSi5rl-XbDd02o20LVEhr97Y46ig2P1cQfsMa4ZBrWx83f_nfuNJ1hdox4JM44cso-gg3c5RHOY3UKkJ8GjYdJjcoIVdGmxB_rN6iLHGfccJkf95rK8iNYsFtRAFwg9BK2bh2nBe0lHoGJXR7r_RGrNt8qtsfsedDQgAxYHRxmDw";
const OIDC_DEFAULT_VIEWER: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL29pZGMuZXhhbXBsZS50ZXN0IiwiYXVkIjoicmFuc29tLWd1YXJkIiwic3ViIjoicnNhLXZpZXdlciIsInJvbGVzIjpbIm5vYm9keSJdLCJleHAiOjQxMDI0NDQ4MDB9.hkXINfY3o8PfVmsgKdGrfn0LgvsaGyM7zC-enKoFjV-KpgtkkMhAEzPOBJCjmjkQB5GWKiBT5AUdi8qPNkRNKyiuGxHA6-noinpHRsp7w5mqNgZS4uFdSAcrixX8x9rlcOq4QxEh99s1E5i2KhIisz8JzSFxjNfMyPeknU43_zS13U3XNrSJ1DOse6kcbyP7l4B_xbLQzlCvOn4uOZTWNotq9IMX1v_o-yU27Gq9muMmFCoKBcOY4EC7VglIROZERZu0m17oFPks-mDA8MBEgAgeXeFVVjZiv2z9Cvq6c5cyj0dYsIP-pG_ZMkaMXXExsCCIykto-Ox7fJitxWCTOw";
const OIDC_BAD_AUD: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL29pZGMuZXhhbXBsZS50ZXN0IiwiYXVkIjoib3RoZXItYXVkIiwic3ViIjoicnNhLWFsaWNlIiwicm9sZXMiOlsicmctYXBwcm92ZXJzIl0sImV4cCI6NDEwMjQ0NDgwMH0.stvfNCwSmondvwJE1H3If--hiXNS-c260A3QQ5zNFNrei-syzTR0KJ5QdJ3C0WtX0gsJhYif9Otnmqvv0BYybAoQB4FZsXRUDgF6M_7FapLXjgHmPsXYtbqD70mpzrAWRMH62vl-Ri0t0VeaezUe7XNbxPBxm13qbrsM5pg_5zN20guL8ksaDJXA5Rqgx5IJeERK0jQdhK86TpdK3l3XHHlWVMJ6SgD_4djUMm-1I1GNRCLDm0i9w1krIO16Ea_qalBB1V1bXhiLU2RQMNdQryl5mY7DidcFkpQKXXfHTUZNAVUjgy4V3o6kGLuOr7idZihr7b04ahBVkf3WRi-JsA";
const OIDC_EXPIRED: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL29pZGMuZXhhbXBsZS50ZXN0IiwiYXVkIjoicmFuc29tLWd1YXJkIiwic3ViIjoicnNhLWFsaWNlIiwicm9sZXMiOlsicmctYXBwcm92ZXJzIl0sImV4cCI6MTAwMDAwMDAwMH0.rBR9tbAXPZ9K_opADtWFBQE-FAgFoM0JMm7Bwwz0YF_C19vpKBjvJNW-UAXMHNN7SYIKhuKkHCa0ukbgc-J5i55ceEEW0fZ4icuWTbDt9UPSuDEtGrO3xrd2JUckQOsJcrzyQGcUypUC5kD3l79q7vzMFQst9Q6oLBEJZkxrYPwTPBbsz2ZHm8iRXZU1Z8nFUbh4h1dD1ETz6CzEFW45ggHh61ek8P1dBq1MnqrNegWNakYG5c6cDChG7wWlj5SGjB-KZKZRDFyKsJiUG823tMnV2P5o8bnMvkszghwHOMjyAhz9P2GYRPNMC2txrlq_8InvWmZGIha9APaLsV8rWw";
const OIDC_BAD_ISS: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL2V2aWwuZXhhbXBsZS50ZXN0IiwiYXVkIjoicmFuc29tLWd1YXJkIiwic3ViIjoicnNhLWFsaWNlIiwicm9sZXMiOlsicmctYXBwcm92ZXJzIl0sImV4cCI6NDEwMjQ0NDgwMH0.O_yQcywNtYSV7-9ZSUe_-RcS5okYfabiMKE5imANWLuc_tuALEH0tl0rJgTnTFVabHe_IHiEmUggLwZ316UnYSOxIpmNBx6MiBubqiD21MFp3RbkstbPvM1f0x21_z4msuhoshOdsM8eBdtiOh1Q1YARWm9MdWzeBn6xXpd0zEFc3zqOKLYJhoFM74sg4JtbTxv0-RGberzXFfjfhPFGQct04ssCmQBxFXescRGIGb1rAThEh81IlGWY5xiyzF0aYeue17NrSVtl-_xnLbIfh-7x7HLLzmBVm2DEHANx7hF_EajDV94fbqbuu585o5Ajki5bPtISGq_xojIC29JZdA";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ransomguard-p8c-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_tcp(addr: SocketAddr) {
    for _ in 0..150 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("等待 {addr} 超时");
}

async fn wait_until<F: FnMut() -> bool>(label: &str, mut check: F, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("等待超时: {label}");
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

struct TestPki {
    dir: PathBuf,
    ca_path: PathBuf,
    ca_pem: Vec<u8>,
    ca_cert_pem: String,
    ca_key_pem: String,
    server_cert: PathBuf,
    server_key: PathBuf,
    revoked: PathBuf,
    seq: AtomicUsize,
}

impl TestPki {
    fn new(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let ca = pki::generate_ca("P8c Test CA", 365).unwrap();
        let ca_path = dir.join("ca.crt");
        std::fs::write(&ca_path, &ca.cert_pem).unwrap();
        std::fs::write(dir.join("ca.key"), &ca.key_pem).unwrap();
        let revoked = dir.join("revoked.txt");
        std::fs::write(&revoked, "# revoked serials\n").unwrap();
        let server = pki::issue_leaf(
            &ca.cert_pem,
            &ca.key_pem,
            "ransom-guard-master",
            true,
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            30,
        )
        .unwrap();
        let server_cert = dir.join("server.crt");
        let server_key = dir.join("server.key");
        std::fs::write(&server_cert, &server.cert_pem).unwrap();
        std::fs::write(&server_key, &server.key_pem).unwrap();
        Self {
            dir,
            ca_path,
            ca_pem: ca.cert_pem.as_bytes().to_vec(),
            ca_cert_pem: ca.cert_pem,
            ca_key_pem: ca.key_pem,
            server_cert,
            server_key,
            revoked,
            seq: AtomicUsize::new(1),
        }
    }

    fn issue(&self, cn: &str, server: bool) -> (PathBuf, PathBuf, String) {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let issued = pki::issue_leaf(
            &self.ca_cert_pem,
            &self.ca_key_pem,
            cn,
            server,
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            30,
        )
        .unwrap();
        let cert = self.dir.join(format!("{n}.crt"));
        let key = self.dir.join(format!("{n}.key"));
        std::fs::write(&cert, &issued.cert_pem).unwrap();
        std::fs::write(&key, &issued.key_pem).unwrap();
        (cert, key, issued.serial_hex)
    }

    fn revoke(&self, serial: &str) {
        let mut content = std::fs::read_to_string(&self.revoked).unwrap_or_default();
        if !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(serial);
        content.push('\n');
        std::fs::write(&self.revoked, content).unwrap();
    }
}

fn ureq_agent(ca_pem: Option<&[u8]>) -> ureq::Agent {
    match ca_pem {
        Some(pem) => tls::ureq_agent_with_ca(pem, 8).unwrap(),
        None => {
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let cfg = ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(Arc::new(provider))
                .build();
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(8)))
                .timeout_connect(Some(Duration::from_secs(3)))
                .http_status_as_error(false)
                .tls_config(cfg)
                .build()
                .new_agent()
        }
    }
}

async fn http_call(
    agent: ureq::Agent,
    method: &'static str,
    url: String,
    token: Option<String>,
    body: Option<Value>,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let auth = token.map(|t| format!("Bearer {t}"));
        let mut resp = if method == "GET" {
            let mut req = agent.get(&url);
            if let Some(auth) = &auth {
                req = req.header("Authorization", auth);
            }
            req.call()
        } else if let Some(body) = &body {
            let mut req = agent.post(&url);
            if let Some(auth) = &auth {
                req = req.header("Authorization", auth);
            }
            req.send_json(body)
        } else {
            let mut req = agent.post(&url);
            if let Some(auth) = &auth {
                req = req.header("Authorization", auth);
            }
            req.send_empty()
        }
        .expect("HTTP 请求失败");
        let status = resp.status().as_u16();
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .expect("读取 HTTP 响应失败");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    })
    .await
    .expect("HTTP 任务异常")
}

fn parse_body<T: DeserializeOwned>(body: &str) -> T {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("解析 JSON 失败: {e}; body={body}"))
}

fn policy_yaml(pattern: &str) -> String {
    format!(
        "version: 1\ncommand_rules:\n  - pattern: \"{pattern}\"\n    title: \"P8c 测试规则\"\n    severity: high\n"
    )
}

async fn connect_agent_client(
    master_addr: SocketAddr,
    ca_path: &Path,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<AgentGatewayClient<Channel>, String> {
    let opts = TlsClientOptions {
        ca: Some(ca_path.display().to_string()),
        cert: cert.map(|p| p.display().to_string()),
        key: key.map(|p| p.display().to_string()),
        server_name: None,
    };
    let channel = tls::connect_channel(&format!("http://{master_addr}"), Some(&opts)).await?;
    Ok(AgentGatewayClient::new(channel))
}

async fn register_via_stream(
    mut client: AgentGatewayClient<Channel>,
    agent_id: &str,
) -> Result<MasterHello, tonic::Status> {
    let (tx, rx) = mpsc::channel::<AgentHello>(8);
    tx.send(AgentHello {
        payload: Some(AgentPayload::Register(RegisterRequest {
            agent_id: agent_id.to_string(),
            hostname: "mtls-host".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
            version: "p8c-test".to_string(),
            labels: HashMap::new(),
        })),
    })
    .await
    .map_err(|_| tonic::Status::internal("发送注册消息失败"))?;
    let response = client.link(Request::new(ReceiverStream::new(rx))).await?;
    let mut inbound = response.into_inner();
    let message = inbound.message().await;
    drop(tx);
    match message {
        Ok(Some(hello)) => Ok(hello),
        Ok(None) => Err(tonic::Status::unavailable("流已结束")),
        Err(status) => Err(status),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mtls_identity_revocation_rotation_and_https_control() {
    let pki = TestPki::new("mtls");
    let master_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = master_listener.local_addr().unwrap();
    let state = SharedState::new();
    let state_handle = state.clone();
    let acceptor = Arc::new(
        TlsAcceptor::new(
            TlsServerOptions {
                cert: Some(pki.server_cert.display().to_string()),
                key: Some(pki.server_key.display().to_string()),
                ca: Some(pki.ca_path.display().to_string()),
                revoked_file: Some(pki.revoked.display().to_string()),
            },
            tls::ALPN_H2,
        )
        .unwrap(),
    );
    let master_task = tokio::spawn(async move {
        let _ = master::serve_listener_with_tls(master_listener, state, Some(acceptor)).await;
    });
    wait_tcp(master_addr).await;

    let (control_cert, control_key, _) = pki.issue("control:ops", false);
    let (agent1_cert, agent1_key, _) = pki.issue("agent-1", false);
    let (agent2_cert, agent2_key, _) = pki.issue("agent-2", false);
    let (rot_old_cert, rot_old_key, rot_old_serial) = pki.issue("agent-rot", false);

    // 1) mTLS 必需：无客户端证书无法建立可用会话
    let no_cert = async {
        let client = connect_agent_client(master_addr, &pki.ca_path, None, None).await?;
        register_via_stream(client, "agent-none")
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    .await;
    assert!(no_cert.is_err(), "未携带客户端证书应被拒绝");

    // 2) 证书 CN 与 agent_id 绑定：agent-2 证书不能注册为 agent-1
    let client = connect_agent_client(
        master_addr,
        &pki.ca_path,
        Some(&agent2_cert),
        Some(&agent2_key),
    )
    .await
    .unwrap();
    let err = register_via_stream(client, "agent-1").await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // 3) Agent 证书不能调用 ControlService
    let agent_opts = TlsClientOptions {
        ca: Some(pki.ca_path.display().to_string()),
        cert: Some(agent1_cert.display().to_string()),
        key: Some(agent1_key.display().to_string()),
        server_name: None,
    };
    let agent_channel = tls::connect_channel(&format!("http://{master_addr}"), Some(&agent_opts))
        .await
        .unwrap();
    let mut control_client = ControlServiceClient::new(agent_channel);
    let err = control_client
        .get_overview(GetOverviewRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // 4) Control 证书不能访问 AgentGateway
    let mut client = connect_agent_client(
        master_addr,
        &pki.ca_path,
        Some(&control_cert),
        Some(&control_key),
    )
    .await
    .unwrap();
    let (tx, rx) = mpsc::channel::<AgentHello>(1);
    let err = client
        .link(Request::new(ReceiverStream::new(rx)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    drop(tx);

    // 5) 合法 Agent 证书注册成功，并启动真实 Agent 上报演示告警
    let client = connect_agent_client(
        master_addr,
        &pki.ca_path,
        Some(&agent1_cert),
        Some(&agent1_key),
    )
    .await
    .unwrap();
    let hello = register_via_stream(client, "agent-1").await.unwrap();
    assert!(matches!(hello.payload, Some(MasterPayload::Register(_))));

    let agent_work = pki.dir.join("agent1-work");
    let agent_options = AgentOptions {
        master_addr: format!("http://{master_addr}"),
        agent_id: "agent-1".to_string(),
        hostname: "mtls-host".to_string(),
        os: "macos".to_string(),
        arch: "arm64".to_string(),
        version: "p8c-test".to_string(),
        heartbeat_secs: 1,
        demo_alert: true,
        run_secs: Some(60),
        outbox_path: Some(agent_work.join("outbox.db").display().to_string()),
        policy_dir: Some(agent_work.join("policy").display().to_string()),
        work_dir: Some(agent_work.display().to_string()),
        demo_data: true,
        tls: agent_opts,
        tunnel: None,
    };
    let agent_task = tokio::spawn(async move {
        let _ = agent::run(agent_options).await;
    });
    wait_until(
        "Agent 通过 mTLS 注册并上报告警",
        || {
            let overview = state_handle.overview();
            overview.total_agents >= 1 && overview.total_alerts >= 1
        },
        Duration::from_secs(8),
    )
    .await;

    // 6) 证书吊销与轮换：吊销旧证书后旧连接失败，新证书（同 CN）可继续注册
    let client = connect_agent_client(
        master_addr,
        &pki.ca_path,
        Some(&rot_old_cert),
        Some(&rot_old_key),
    )
    .await
    .unwrap();
    assert!(matches!(
        register_via_stream(client, "agent-rot").await.unwrap().payload,
        Some(MasterPayload::Register(_))
    ));
    pki.revoke(&rot_old_serial);
    let revoked_result = async {
        let client = connect_agent_client(
            master_addr,
            &pki.ca_path,
            Some(&rot_old_cert),
            Some(&rot_old_key),
        )
        .await?;
        register_via_stream(client, "agent-rot")
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    .await;
    assert!(revoked_result.is_err(), "吊销证书应被拒绝");
    let (rot_new_cert, rot_new_key, rot_new_serial) = pki.issue("agent-rot", false);
    assert_ne!(rot_new_serial, rot_old_serial);
    let client = connect_agent_client(
        master_addr,
        &pki.ca_path,
        Some(&rot_new_cert),
        Some(&rot_new_key),
    )
    .await
    .unwrap();
    assert!(matches!(
        register_via_stream(client, "agent-rot").await.unwrap().payload,
        Some(MasterPayload::Register(_))
    ));

    // 7) Control：mTLS 连接 Master + HTTPS 监听 + RBAC
    let auth_path = pki.dir.join("auth.yaml");
    std::fs::write(
        &auth_path,
        "tokens:\n  - name: viewer1\n    token: tok-view\n    roles: [viewer]\n  - name: op1\n    token: tok-op\n    roles: [operator]\n",
    )
    .unwrap();
    let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctl_addr = ctl_listener.local_addr().unwrap();
    let control_options = ControlOptions {
        listen: ctl_addr.to_string(),
        master_addr: format!("http://{master_addr}"),
        token: None,
        auth_config: Some(auth_path.display().to_string()),
        master_tls: TlsClientOptions {
            ca: Some(pki.ca_path.display().to_string()),
            cert: Some(control_cert.display().to_string()),
            key: Some(control_key.display().to_string()),
            server_name: None,
        },
        listen_tls: TlsServerOptions {
            cert: Some(pki.server_cert.display().to_string()),
            key: Some(pki.server_key.display().to_string()),
            ca: None,
            revoked_file: None,
        },
    };
    let ctl_task = tokio::spawn(async move {
        let _ = controlapi::serve_listener(ctl_listener, control_options).await;
    });
    wait_tcp(ctl_addr).await;

    let https = ureq_agent(Some(&pki.ca_pem));
    let base = format!("https://{ctl_addr}");
    let mut healthy = false;
    for _ in 0..100 {
        let (status, _) = http_call(https.clone(), "GET", format!("{base}/api/v1/healthz"), None, None).await;
        if status == 200 {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(healthy, "Control HTTPS 未就绪");

    let (status, body) = http_call(
        https.clone(),
        "GET",
        format!("{base}/api/v1/overview"),
        Some("tok-view".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = http_call(
        https.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some("tok-view".to_string()),
        Some(json!({"content": policy_yaml("https-viewer"), "actor": "spoof"})),
    )
    .await;
    assert_eq!(status, 403);

    let (status, body) = http_call(
        https.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some("tok-op".to_string()),
        Some(json!({"content": policy_yaml("https-op"), "actor": "spoof"})),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let policy: PolicyVersion = parse_body(&body);
    assert_eq!(policy.created_by, "op1");

    let alerts = state_handle.list_alerts(None, Severity::Unspecified, AlertStatus::Unspecified, 10);
    let alert_uuid = alerts.first().expect("应有演示告警").alert_uuid.clone();
    let (status, body) = http_call(
        https.clone(),
        "POST",
        format!("{base}/api/v1/alerts/{alert_uuid}/ack"),
        Some("tok-op".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let ack_audits = state_handle.list_audit(20, "op1", "alert.ack");
    assert!(ack_audits.iter().any(|a| a.target == alert_uuid));

    agent_task.abort();
    ctl_task.abort();
    master_task.abort();
    let _ = std::fs::remove_dir_all(&pki.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rbac_static_tokens_and_oidc_jwt() {
    let dir = temp_dir("rbac");
    // Master 明文 + 共享状态
    let master_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = master_listener.local_addr().unwrap();
    let state = SharedState::new();
    let state_handle = state.clone();
    state.set_retention_config(RetentionConfig {
        alerts_days: 7,
        audit_days: 30,
        commands_days: 14,
        hunts_days: 3,
        interval_secs: 0,
    });
    let master_task = tokio::spawn(async move {
        let _ = master::serve_listener(master_listener, state).await;
    });
    wait_tcp(master_addr).await;

    state_handle
        .register(RegisterRequest {
            agent_id: "agent-rbac".to_string(),
            hostname: "rbac-host".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
            version: "p8c-test".to_string(),
            labels: HashMap::new(),
        })
        .unwrap();

    // 模拟 OIDC JWKS 服务
    let jwk: Value = serde_json::from_str(JWK_JSON).unwrap();
    let mock = Router::new().route(
        "/jwks.json",
        get(move || {
            let jwk = jwk.clone();
            async move { Json(json!({"keys": [jwk]})) }
        }),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock).await;
    });
    wait_tcp(mock_addr).await;

    let auth_path = dir.join("auth.yaml");
    std::fs::write(
        &auth_path,
        format!(
            r#"tokens:
  - name: viewer1
    token: tok-view
    roles: [viewer]
  - name: op1
    token: tok-op
    roles: [operator]
  - name: appr1
    token: tok-app
    roles: [approver]
  - name: admin1
    token: tok-admin
    roles: [admin]
oidc:
  issuer: "https://oidc.example.test"
  audience: "ransom-guard"
  jwks_url: "http://{mock_addr}/jwks.json"
  roles_claim: "roles"
  role_mapping:
    approver: ["rg-approvers"]
    operator: ["rg-operators"]
    viewer: ["rg-viewers"]
    admin: ["rg-admins"]
  default_roles: ["viewer"]
"#
        ),
    )
    .unwrap();

    let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctl_addr = ctl_listener.local_addr().unwrap();
    let ctl_task = tokio::spawn(async move {
        let _ = controlapi::serve_listener(
            ctl_listener,
            ControlOptions {
                listen: ctl_addr.to_string(),
                master_addr: format!("http://{master_addr}"),
                token: None,
                auth_config: Some(auth_path.display().to_string()),
                ..ControlOptions::default()
            },
        )
        .await;
    });
    wait_tcp(ctl_addr).await;
    let base = format!("http://{ctl_addr}");
    let http = ureq_agent(None);
    // 等待路由可用
    for _ in 0..100 {
        let (status, _) = http_call(http.clone(), "GET", format!("{base}/api/v1/healthz"), None, None).await;
        if status == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 无令牌 401
    let (status, _) = http_call(http.clone(), "GET", format!("{base}/api/v1/overview"), None, None).await;
    assert_eq!(status, 401);

    // viewer 只读
    let (status, _) = http_call(
        http.clone(),
        "GET",
        format!("{base}/api/v1/overview"),
        Some("tok-view".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some("tok-view".to_string()),
        Some(json!({"content": policy_yaml("viewer-denied"), "actor": "viewer1"})),
    )
    .await;
    assert_eq!(status, 403);

    // operator 可发布策略，actor 由认证主体覆盖
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some("tok-op".to_string()),
        Some(json!({"content": policy_yaml("op-publish"), "actor": "spoof"})),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let policy: PolicyVersion = parse_body(&body);
    assert_eq!(policy.created_by, "op1");

    // 保留策略状态与手动清理权限
    let (status, body) = http_call(
        http.clone(),
        "GET",
        format!("{base}/api/v1/retention"),
        Some("tok-view".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let retention: RetentionStatus = parse_body(&body);
    let policy_cfg = retention.policy.expect("应返回保留策略配置");
    assert_eq!(policy_cfg.alerts_days, 7);
    assert_eq!(policy_cfg.audit_days, 30);
    assert_eq!(policy_cfg.commands_days, 14);
    assert_eq!(policy_cfg.hunts_days, 3);
    assert_eq!(policy_cfg.interval_secs, 0);
    let (status, _) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/retention/run"),
        Some("tok-op".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/retention/run"),
        Some("tok-admin".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let report: RetentionReport = parse_body(&body);
    assert!(report.ran_at_unix > 0);

    // 告警确认写入真实操作者
    let alert_uuid = "p8c-rbac-alert-1";
    state_handle
        .ingest_alerts(
            "agent-rbac",
            vec![AlertItem {
                alert_uuid: alert_uuid.to_string(),
                severity: Severity::High as i32,
                category: "文件".to_string(),
                title: "RBAC 告警".to_string(),
                detail: "测试".to_string(),
                occurred_at_unix: now_unix(),
                dedup_key: "rbac-test".to_string(),
                auto_action: String::new(),
                attack: Vec::new(),
            }],
        )
        .unwrap();
    let (status, _) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/alerts/{alert_uuid}/ack"),
        Some("tok-view".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/alerts/{alert_uuid}/ack"),
        Some("tok-op".to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!state_handle.list_audit(20, "op1", "alert.ack").is_empty());

    // 命令申请与双人审批：operator 申请，OIDC approver 审批，body actor 被忽略
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/commands"),
        Some("tok-op".to_string()),
        Some(json!({
            "agentId": "agent-rbac",
            "kind": "collect_forensics",
            "params": {"label": "p8c"},
            "reason": "取证",
            "actor": "spoof",
            "autoApprove": false
        })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let command: CommandTask = parse_body(&body);
    assert_eq!(command.requested_by, "op1");
    assert_eq!(command.status, CommandStatus::PendingApproval as i32);

    let approve_url = format!("{base}/api/v1/commands/{}/approve", command.command_id);
    let (status, _) = http_call(
        http.clone(),
        "POST",
        approve_url.clone(),
        Some("tok-op".to_string()),
        Some(json!({"approve": true, "actor": "spoof"})),
    )
    .await;
    assert_eq!(status, 403);
    let (status, body) = http_call(
        http.clone(),
        "POST",
        approve_url,
        Some(OIDC_APPROVER.to_string()),
        Some(json!({"approve": true, "actor": "spoof", "reason": "同意"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let approved: CommandTask = parse_body(&body);
    assert_eq!(approved.status, CommandStatus::Approved as i32);
    assert_eq!(approved.approved_by, "rsa-alice");

    // 静态 approver 无操作权限，但可拒绝另一条命令
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/commands"),
        Some(OIDC_OPERATOR.to_string()),
        Some(json!({
            "agentId": "agent-rbac",
            "kind": "collect_forensics",
            "params": {"label": "p8c-2"},
            "reason": "二次取证",
            "autoApprove": false
        })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let command2: CommandTask = parse_body(&body);
    assert_eq!(command2.requested_by, "rsa-op");
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/commands/{}/approve", command2.command_id),
        Some("tok-app".to_string()),
        Some(json!({"approve": false, "reason": "证据不足"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let rejected: CommandTask = parse_body(&body);
    assert_eq!(rejected.status, CommandStatus::Rejected as i32);
    assert_eq!(rejected.approved_by, "appr1");

    // OIDC operator 可发布策略但不可审批
    let (status, body) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some(OIDC_OPERATOR.to_string()),
        Some(json!({"content": policy_yaml("oidc-op"), "actor": "spoof"})),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let policy: PolicyVersion = parse_body(&body);
    assert_eq!(policy.created_by, "rsa-op");
    let (status, _) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/commands/{}/approve", command.command_id),
        Some(OIDC_OPERATOR.to_string()),
        Some(json!({"approve": true})),
    )
    .await;
    assert_eq!(status, 403);

    // OIDC 未匹配角色回落到 default_roles=viewer
    let (status, _) = http_call(
        http.clone(),
        "GET",
        format!("{base}/api/v1/overview"),
        Some(OIDC_DEFAULT_VIEWER.to_string()),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = http_call(
        http.clone(),
        "POST",
        format!("{base}/api/v1/policies"),
        Some(OIDC_DEFAULT_VIEWER.to_string()),
        Some(json!({"content": policy_yaml("default-viewer"), "actor": "x"})),
    )
    .await;
    assert_eq!(status, 403);

    // 非法 OIDC JWT 均返回 401
    for bad in [OIDC_BAD_AUD, OIDC_EXPIRED, OIDC_BAD_ISS] {
        let (status, _) = http_call(
            http.clone(),
            "GET",
            format!("{base}/api/v1/overview"),
            Some(bad.to_string()),
            None,
        )
        .await;
        assert_eq!(status, 401);
    }

    ctl_task.abort();
    mock_task.abort();
    master_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retention_cleans_memory_chain_and_audit_anchor() {
    let state = SharedState::new();
    state.set_retention_config(RetentionConfig {
        alerts_days: 1,
        audit_days: 1,
        commands_days: 1,
        hunts_days: 1,
        interval_secs: 0,
    });
    state
        .register(RegisterRequest {
            agent_id: "agent-ret".to_string(),
            hostname: "ret-host".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
            version: "p8c-test".to_string(),
            labels: HashMap::new(),
        })
        .unwrap();
    let now = now_unix();
    let alerts: Vec<AlertItem> = (0..2)
        .map(|i| AlertItem {
            alert_uuid: format!("ret-alert-{i}"),
            severity: Severity::High as i32,
            category: "文件".to_string(),
            title: format!("保留测试告警 {i}"),
            detail: String::new(),
            occurred_at_unix: now,
            dedup_key: format!("ret-{i}"),
            auto_action: String::new(),
            attack: Vec::new(),
        })
        .collect();
    state.ingest_alerts("agent-ret", alerts).unwrap();
    state.publish_policy(&policy_yaml("ret-policy"), "op").unwrap();
    state.publish_policy(&policy_yaml("ret-policy-2"), "op").unwrap();
    let cmd = state
        .create_command(
            "agent-ret",
            CommandKind::CollectForensics,
            HashMap::from([("label".to_string(), "ret".to_string())]),
            "保留测试",
            "op",
            3600,
            true,
        )
        .unwrap();
    assert!(state.mark_command_sent(&cmd.command_id, "agent-ret").unwrap());
    state
        .record_command_result(CommandResult {
            command_id: cmd.command_id.clone(),
            agent_id: "agent-ret".to_string(),
            success: true,
            result: "done".to_string(),
            error: String::new(),
            nonce: cmd.nonce.clone(),
            executed_at_unix: now,
        })
        .unwrap();
    let pending = state
        .create_command(
            "agent-ret",
            CommandKind::CollectForensics,
            HashMap::from([("label".to_string(), "pending".to_string())]),
            "待审批",
            "op",
            3600,
            false,
        )
        .unwrap();
    let hunt = state
        .create_hunt(
            "Chrome-Helper",
            Some(HuntSelector {
                target_all: true,
                labels: HashMap::new(),
                agent_ids: Vec::new(),
            }),
            "op",
            0,
        )
        .unwrap();
    state
        .record_hunt_result(HuntResultChunk {
            hunt_id: hunt.hunt_id.clone(),
            agent_id: "agent-ret".to_string(),
            seq: 0,
            done: true,
            total: 0,
            truncated: false,
            items: Vec::new(),
            error: String::new(),
            reported_at_unix: now,
        })
        .unwrap();

    let before = state.audit_records_ascending();
    assert!(before.len() >= 5, "清理前应有审计记录");
    assert_eq!(verify_audit_records(&before).unwrap(), before.len());
    let last_before = before.last().unwrap().clone();

    let future = now + 10 * 86_400;
    let report = state.apply_retention_at(future).unwrap();
    assert_eq!(report.alerts_deleted, 2);
    assert_eq!(report.commands_deleted, 1);
    assert_eq!(report.hunts_deleted, 1);
    assert_eq!(report.hunt_results_deleted, 1);
    assert_eq!(report.audit_deleted as usize, before.len());
    assert_eq!(report.audit_anchor_seq, last_before.seq);
    assert_eq!(report.audit_anchor_hash, last_before.hash);
    assert_eq!(report.remaining_alerts, 0);
    assert_eq!(report.remaining_commands, 1);
    assert_eq!(report.remaining_hunts, 0);
    assert_eq!(report.remaining_audits, 0);
    assert!(state.audit_records_ascending().is_empty());
    assert_eq!(state.verify_audit_chain().unwrap(), 0);
    let pending_list = state
        .list_commands(Some("agent-ret"), CommandStatus::Unspecified, 10)
        .unwrap();
    assert_eq!(pending_list.len(), 1);
    assert_eq!(pending_list[0].command_id, pending.command_id);

    // 清理后新审计记录应承接锚点序号与哈希，锚点校验通过
    state.publish_policy(&policy_yaml("after-retention"), "op").unwrap();
    let after = state.audit_records_ascending();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].seq, last_before.seq + 1);
    assert_eq!(after[0].prev_hash, last_before.hash);
    assert_eq!(state.verify_audit_chain().unwrap(), 1);
    let anchor = state.audit_anchor();
    assert_eq!(
        verify_audit_records_anchored(&after, anchor.0, &anchor.1).unwrap(),
        1
    );

    // 0 天表示永久保留
    state.set_retention_config(RetentionConfig {
        alerts_days: 0,
        audit_days: 0,
        commands_days: 0,
        hunts_days: 0,
        interval_secs: 0,
    });
    state
        .ingest_alerts(
            "agent-ret",
            vec![AlertItem {
                alert_uuid: "keep-alert".to_string(),
                severity: Severity::High as i32,
                category: "文件".to_string(),
                title: "永久保留".to_string(),
                detail: String::new(),
                occurred_at_unix: now,
                dedup_key: "keep".to_string(),
                auto_action: String::new(),
                attack: Vec::new(),
            }],
        )
        .unwrap();
    let report = state.apply_retention_at(future + 100 * 86_400).unwrap();
    assert_eq!(report.alerts_deleted, 0);
    assert_eq!(report.audit_deleted, 0);
    assert_eq!(report.remaining_alerts, 1);
    assert_eq!(state.audit_records_ascending().len(), 1);
    assert_eq!(state.verify_audit_chain().unwrap(), 1);
}

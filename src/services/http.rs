//! 统一 HTTP 客户端 / Shared HTTP client
//!
//! 显式使用 rustls + ring 与内置根证书，保证情报订阅、在线信誉查询与机器人通知的 HTTPS 可用

use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::de::DeserializeOwned;

/// 单个响应默认最大读取字节数（16 MiB），避免异常大响应拖垮内存
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// HTTP 响应
#[derive(Clone, Debug)]
pub struct HttpResp {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("解析响应失败: {e}"))
    }
}

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .timeout_connect(Some(Duration::from_secs(6)))
            .user_agent("RansomGuard/0.2 (+https://github.com/kamalyes/ransom-guard)")
            .max_redirects(5)
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .new_agent()
    })
}

fn read_resp(resp: ureq::http::Response<ureq::Body>, max_bytes: usize) -> Result<HttpResp, String> {
    let status = resp.status().as_u16();
    let mut resp = resp;
    let body = resp
        .body_mut()
        .with_config()
        .limit(max_bytes as u64)
        .read_to_vec()
        .map_err(|e| format!("读取响应失败: {e}"))?;
    Ok(HttpResp { status, body })
}

fn agent_for_ca(ca_pem: Option<&[u8]>) -> Result<ureq::Agent, String> {
    match ca_pem {
        None => Ok(agent().clone()),
        Some(pem) => crate::security::tls::ureq_agent_with_ca(pem, 15),
    }
}

/// 发起 GET 请求（HTTP 状态码不视为错误，由调用方判断）
pub fn get(url: &str, headers: &[(&str, &str)], max_bytes: usize) -> Result<HttpResp, String> {
    get_with_ca(url, headers, max_bytes, None)
}

/// 发起 GET 请求，可附带额外 CA 证书 PEM（用于自签 HTTPS Control）
pub fn get_with_ca(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: usize,
    ca_pem: Option<&[u8]>,
) -> Result<HttpResp, String> {
    let agent = agent_for_ca(ca_pem)?;
    let mut req = agent.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.call().map_err(|e| format!("请求失败: {e}"))?;
    read_resp(resp, max_bytes)
}

/// 发起 JSON POST 请求
pub fn post_json(
    url: &str,
    headers: &[(&str, &str)],
    body: &serde_json::Value,
    max_bytes: usize,
) -> Result<HttpResp, String> {
    post_json_with_ca(url, headers, body, max_bytes, None)
}

/// 发起 JSON POST 请求，可附带额外 CA 证书 PEM
pub fn post_json_with_ca(
    url: &str,
    headers: &[(&str, &str)],
    body: &serde_json::Value,
    max_bytes: usize,
    ca_pem: Option<&[u8]>,
) -> Result<HttpResp, String> {
    let agent = agent_for_ca(ca_pem)?;
    let mut req = agent.post(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req
        .send_json(body)
        .map_err(|e| format!("请求失败: {e}"))?;
    read_resp(resp, max_bytes)
}

/// 流式 GET：先回调响应状态与 content-length，再按 64 KiB 分块回调，支持 Range 断点续传
///
/// 208/416 等非 200/206 状态不视为错误，由调用方判断；`on_chunk` 返回 false 时提前中止
pub fn get_stream(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: u64,
    on_start: impl FnOnce(u16, Option<u64>),
    mut on_chunk: impl FnMut(&[u8]) -> bool,
) -> Result<(), String> {
    let agent = agent();
    let mut req = agent.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.call().map_err(|e| format!("请求失败: {e}"))?;
    let status = resp.status().as_u16();
    let declared = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    on_start(status, declared);
    if status != 200 && status != 206 {
        return Ok(());
    }
    let mut reader = resp
        .body_mut()
        .with_config()
        .limit(max_bytes)
        .reader();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !on_chunk(&buf[..n]) {
                    break;
                }
            }
            Err(e) => return Err(format!("下载中断: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resp_text_and_json_helpers() {
        let r = HttpResp {
            status: 200,
            body: br#"{"ok":true}"#.to_vec(),
        };
        assert_eq!(r.text(), r#"{"ok":true}"#);
        let v: serde_json::Value = r.json().unwrap();
        assert_eq!(v["ok"], true);
        let bad = HttpResp {
            status: 200,
            body: b"not-json".to_vec(),
        };
        assert!(bad.json::<serde_json::Value>().is_err());
    }
}

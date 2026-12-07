//! OIDC JWT 校验 / OIDC JWT verification (P8c)
//!
//! 支持 RS256 / ES256 / EdDSA 签名、JWKS 缓存与强制刷新、OIDC Discovery 拉取，
//! 仅依赖 ring + serde_json + ureq，角色由 claims 经 role_mapping 映射

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

use super::auth::{Principal, Role};

fn default_roles_claim() -> String {
    "roles".to_string()
}

fn default_principal_claim() -> String {
    "sub".to_string()
}

fn default_oidc_roles() -> Vec<String> {
    vec!["viewer".to_string()]
}

fn default_jwks_ttl() -> u64 {
    300
}

fn default_clock_skew() -> i64 {
    30
}

/// OIDC 校验配置
#[derive(Clone, Debug, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    #[serde(default, alias = "jwksUrl")]
    pub jwks_url: Option<String>,
    #[serde(default = "default_roles_claim", alias = "rolesClaim")]
    pub roles_claim: String,
    #[serde(default = "default_principal_claim", alias = "principalClaim")]
    pub principal_claim: String,
    #[serde(default, alias = "roleMapping")]
    pub role_mapping: HashMap<String, Vec<String>>,
    #[serde(default = "default_oidc_roles", alias = "defaultRoles")]
    pub default_roles: Vec<String>,
    #[serde(default, alias = "caFile")]
    pub ca_file: Option<String>,
    #[serde(default = "default_jwks_ttl", alias = "jwksTtlSecs")]
    pub jwks_ttl_secs: u64,
    #[serde(default = "default_clock_skew", alias = "clockSkewSecs")]
    pub clock_skew_secs: i64,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            audience: String::new(),
            jwks_url: None,
            roles_claim: default_roles_claim(),
            principal_claim: default_principal_claim(),
            role_mapping: HashMap::new(),
            default_roles: default_oidc_roles(),
            ca_file: None,
            jwks_ttl_secs: default_jwks_ttl(),
            clock_skew_secs: default_clock_skew(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

struct JwksCache {
    keys: Vec<Jwk>,
    fetched_at: Option<Instant>,
}

/// OIDC 校验器（含 JWKS 缓存）
pub struct OidcVerifier {
    config: OidcConfig,
    cache: Mutex<JwksCache>,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Result<Arc<Self>, String> {
        if config.issuer.trim().is_empty() {
            return Err("oidc.issuer 不能为空".to_string());
        }
        if config.audience.trim().is_empty() {
            return Err("oidc.audience 不能为空".to_string());
        }
        if config.roles_claim.trim().is_empty() {
            return Err("oidc.roles_claim 不能为空".to_string());
        }
        if config.principal_claim.trim().is_empty() {
            return Err("oidc.principal_claim 不能为空".to_string());
        }
        for role in config.role_mapping.keys() {
            if Role::parse(role).is_none() {
                return Err(format!("oidc.role_mapping 含未知角色: {role}"));
            }
        }
        for role in &config.default_roles {
            if Role::parse(role).is_none() {
                return Err(format!("oidc.default_roles 含未知角色: {role}"));
            }
        }
        Ok(Arc::new(Self {
            config,
            cache: Mutex::new(JwksCache {
                keys: Vec::new(),
                fetched_at: None,
            }),
        }))
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// 校验 JWT 并映射主体与角色
    pub async fn verify(&self, token: &str) -> Result<Principal, String> {
        let parsed = parse_jwt(token)?;
        let alg = parsed
            .header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| "JWT header 缺少 alg".to_string())?
            .to_string();
        if !matches!(alg.as_str(), "RS256" | "ES256" | "EdDSA") {
            return Err(format!("不支持的 JWT alg: {alg}"));
        }
        let kid = parsed
            .header
            .get("kid")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        let (subject, claims) = validate_claims(&parsed.payload, &self.config, now_unix())?;
        let keys = self.keys().await?;
        let jwk = match pick_jwk(&keys, &alg, kid.as_deref()) {
            Some(k) => k,
            None => {
                let fresh = self.refresh_keys().await?;
                pick_jwk(&fresh, &alg, kid.as_deref())
                    .ok_or_else(|| "JWKS 中未找到匹配的公钥".to_string())?
            }
        };
        verify_signature(&jwk, &alg, parsed.signing_input.as_bytes(), &parsed.signature)?;
        let roles = map_roles(&self.config, &claims)?;
        Ok(Principal { subject, roles })
    }

    async fn keys(&self) -> Result<Vec<Jwk>, String> {
        let ttl = Duration::from_secs(self.config.jwks_ttl_secs.max(1));
        let cached = {
            let guard = self
                .cache
                .lock()
                .map_err(|_| "JWKS 缓存锁异常".to_string())?;
            match guard.fetched_at {
                Some(at) if !guard.keys.is_empty() && at.elapsed() < ttl => Some(guard.keys.clone()),
                _ => None,
            }
        };
        match cached {
            Some(keys) => Ok(keys),
            None => self.refresh_keys().await,
        }
    }

    async fn refresh_keys(&self) -> Result<Vec<Jwk>, String> {
        let config = self.config.clone();
        let keys = tokio::task::spawn_blocking(move || fetch_jwks(&config))
            .await
            .map_err(|e| format!("OIDC JWKS 拉取任务失败: {e}"))??;
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| "JWKS 缓存锁异常".to_string())?;
        guard.keys = keys.clone();
        guard.fetched_at = Some(Instant::now());
        Ok(keys)
    }
}

struct ParsedJwt {
    header: Value,
    payload: Value,
    signing_input: String,
    signature: Vec<u8>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn b64url_decode(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|e| format!("JWT base64url 解码失败: {e}"))
}

fn parse_jwt(token: &str) -> Result<ParsedJwt, String> {
    let token = token.trim();
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or_else(|| "JWT 格式错误".to_string())?;
    let payload_b64 = parts.next().ok_or_else(|| "JWT 格式错误".to_string())?;
    let sig_b64 = parts.next().ok_or_else(|| "JWT 格式错误".to_string())?;
    if parts.next().is_some() {
        return Err("JWT 段数错误".to_string());
    }
    let header: Value = serde_json::from_slice(&b64url_decode(header_b64)?)
        .map_err(|e| format!("JWT header JSON 解析失败: {e}"))?;
    let payload: Value = serde_json::from_slice(&b64url_decode(payload_b64)?)
        .map_err(|e| format!("JWT payload JSON 解析失败: {e}"))?;
    let signature = b64url_decode(sig_b64)?;
    Ok(ParsedJwt {
        header,
        payload,
        signing_input: format!("{header_b64}.{payload_b64}"),
        signature,
    })
}

fn validate_claims(
    payload: &Value,
    config: &OidcConfig,
    now: i64,
) -> Result<(String, Vec<String>), String> {
    let skew = config.clock_skew_secs.max(0);
    let exp = payload
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| "JWT 缺少 exp".to_string())?;
    if exp + skew < now {
        return Err("JWT 已过期".to_string());
    }
    if let Some(nbf) = payload.get("nbf").and_then(Value::as_i64) {
        if nbf > now + skew {
            return Err("JWT 尚未生效".to_string());
        }
    }
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWT 缺少 iss".to_string())?;
    if iss != config.issuer {
        return Err("JWT iss 不匹配".to_string());
    }
    let aud_ok = match payload.get("aud") {
        Some(Value::String(s)) => s == &config.audience,
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().map(|s| s == config.audience).unwrap_or(false)),
        _ => false,
    };
    if !aud_ok {
        return Err("JWT aud 不匹配".to_string());
    }
    let subject = payload
        .get(config.principal_claim.as_str())
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("JWT 缺少主体声明 {}", config.principal_claim))?
        .to_string();
    let claims = claim_values(payload, config.roles_claim.as_str());
    Ok((subject, claims))
}

fn claim_values(payload: &Value, claim: &str) -> Vec<String> {
    match payload.get(claim) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        Some(Value::String(s)) => s
            .split(|c: char| c.is_whitespace() || c == ',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn map_roles(config: &OidcConfig, claims: &[String]) -> Result<Vec<Role>, String> {
    let mut roles: Vec<Role> = Vec::new();
    if config.role_mapping.is_empty() {
        for value in claims {
            if let Some(role) = Role::parse(value) {
                if !roles.contains(&role) {
                    roles.push(role);
                }
            }
        }
    } else {
        for (role_name, allowed) in &config.role_mapping {
            if allowed.iter().any(|g| claims.contains(g)) {
                if let Some(role) = Role::parse(role_name) {
                    if !roles.contains(&role) {
                        roles.push(role);
                    }
                }
            }
        }
    }
    if roles.is_empty() {
        for name in &config.default_roles {
            if let Some(role) = Role::parse(name) {
                if !roles.contains(&role) {
                    roles.push(role);
                }
            }
        }
    }
    if roles.is_empty() {
        return Err("OIDC 用户未被授予任何角色".to_string());
    }
    Ok(roles)
}

fn pick_jwk(keys: &[Jwk], alg: &str, kid: Option<&str>) -> Option<Jwk> {
    keys.iter()
        .find(|k| {
            if k.key_use.as_deref().map(|u| u != "sig").unwrap_or(false) {
                return false;
            }
            if let Some(ops) = &k.key_ops {
                if !ops.iter().any(|o| o == "verify") {
                    return false;
                }
            }
            if let Some(declared) = &k.alg {
                if declared != alg {
                    return false;
                }
            }
            let kty_ok = match alg {
                "RS256" => k.kty == "RSA",
                "ES256" => k.kty == "EC" && k.crv.as_deref() == Some("P-256"),
                "EdDSA" => k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519"),
                _ => false,
            };
            if !kty_ok {
                return false;
            }
            match kid {
                Some(id) => k.kid.as_deref() == Some(id),
                None => true,
            }
        })
        .cloned()
}

fn verify_signature(jwk: &Jwk, alg: &str, msg: &[u8], sig: &[u8]) -> Result<(), String> {
    match alg {
        "RS256" => {
            let n = b64url_decode(jwk.n.as_deref().ok_or_else(|| "JWK 缺少 n".to_string())?)?;
            let e = b64url_decode(jwk.e.as_deref().ok_or_else(|| "JWK 缺少 e".to_string())?)?;
            let components = RsaPublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            };
            components
                .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .map_err(|_| "JWT RS256 签名校验失败".to_string())
        }
        "ES256" => {
            let x = b64url_decode(jwk.x.as_deref().ok_or_else(|| "JWK 缺少 x".to_string())?)?;
            let y = b64url_decode(jwk.y.as_deref().ok_or_else(|| "JWK 缺少 y".to_string())?)?;
            if x.len() != 32 || y.len() != 32 {
                return Err("JWK P-256 坐标长度非法".to_string());
            }
            let mut public_key = Vec::with_capacity(65);
            public_key.push(0x04);
            public_key.extend_from_slice(&x);
            public_key.extend_from_slice(&y);
            UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public_key)
                .verify(msg, sig)
                .map_err(|_| "JWT ES256 签名校验失败".to_string())
        }
        "EdDSA" => {
            let x = b64url_decode(jwk.x.as_deref().ok_or_else(|| "JWK 缺少 x".to_string())?)?;
            if x.len() != 32 {
                return Err("JWK Ed25519 公钥长度非法".to_string());
            }
            UnparsedPublicKey::new(&ring::signature::ED25519, &x)
                .verify(msg, sig)
                .map_err(|_| "JWT EdDSA 签名校验失败".to_string())
        }
        other => Err(format!("不支持的 JWT alg: {other}")),
    }
}

fn fetch_jwks(config: &OidcConfig) -> Result<Vec<Jwk>, String> {
    let jwks_url = match config
        .jwks_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => url.to_string(),
        None => {
            let discovery = format!(
                "{}/.well-known/openid-configuration",
                config.issuer.trim_end_matches('/')
            );
            let doc = http_get_json(&discovery, config.ca_file.as_deref())?;
            doc.get("jwks_uri")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "OIDC discovery 缺少 jwks_uri".to_string())?
                .to_string()
        }
    };
    let doc = http_get_json(&jwks_url, config.ca_file.as_deref())?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "JWKS 缺少 keys 数组".to_string())?;
    let parsed: Vec<Jwk> = keys
        .iter()
        .filter_map(|v| serde_json::from_value::<Jwk>(v.clone()).ok())
        .collect();
    if parsed.is_empty() {
        return Err("JWKS 中没有可用公钥".to_string());
    }
    Ok(parsed)
}

fn build_http_agent(ca_file: Option<&str>) -> Result<ureq::Agent, String> {
    if let Some(path) = ca_file.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = std::fs::read(path)
            .map_err(|e| format!("读取 OIDC CA 证书 {path} 失败: {e}"))?;
        return crate::security::tls::ureq_agent_with_ca(&pem, 5);
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .timeout_connect(Some(Duration::from_secs(3)))
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .new_agent())
}

fn http_get_json(url: &str, ca_file: Option<&str>) -> Result<Value, String> {
    let agent = build_http_agent(ca_file)?;
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("OIDC 请求 {url} 失败: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .with_config()
        .limit(2 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("读取 OIDC 响应失败: {e}"))?;
    if !(200..300).contains(&status) {
        let text = String::from_utf8_lossy(&body);
        let brief: String = text.chars().take(200).collect();
        return Err(format!("OIDC 接口 {url} 返回 {status}: {brief}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("解析 OIDC JSON 失败: {e}"))
}

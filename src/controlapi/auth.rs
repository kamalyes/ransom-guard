//! Control 边缘鉴权 / Control edge authentication (P8c)
//!
//! 支持三种模式：
//! - Open：未配置 token 与 auth-config（本地开发）
//! - LegacyToken：仅配置 `--token`，兼容 P8a/P8b 的单一 Token 网关，不覆盖 body 中的 actor
//! - Rbac：配置 `--auth-config`（静态令牌 + OIDC），按 查看/操作/审批/管理 分离权限，
//!   以认证主体覆盖请求 actor，并使 Master 审计记录真实操作者

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde::Deserialize;

use super::errors::json_error;
use super::oidc::{OidcConfig, OidcVerifier};
use super::AppState;

pub const HEALTH_PATH: &str = "/api/v1/healthz";

/// 角色：查看 / 操作 / 审批 / 管理
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Viewer,
    Operator,
    Approver,
    Admin,
}

impl Role {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" | "read" | "readonly" => Some(Self::Viewer),
            "operator" | "operate" => Some(Self::Operator),
            "approver" | "approve" => Some(Self::Approver),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Approver => "approver",
            Self::Admin => "admin",
        }
    }

    pub fn grants(&self, perm: Permission) -> bool {
        match self {
            Self::Admin => true,
            Self::Viewer => matches!(perm, Permission::Read),
            Self::Operator => matches!(perm, Permission::Read | Permission::Operate),
            Self::Approver => matches!(perm, Permission::Read | Permission::Approve),
        }
    }
}

/// 权限动作
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Read,
    Operate,
    Approve,
    Admin,
}

impl Permission {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Read => "查看(viewer)",
            Self::Operate => "操作(operator)",
            Self::Approve => "审批(approver)",
            Self::Admin => "管理(admin)",
        }
    }
}

/// 已认证主体
#[derive(Clone, Debug)]
pub struct Principal {
    pub subject: String,
    pub roles: Vec<Role>,
}

impl Principal {
    pub fn has(&self, perm: Permission) -> bool {
        self.roles.iter().any(|r| r.grants(perm))
    }

    pub fn role_names(&self) -> Vec<&'static str> {
        self.roles.iter().map(|r| r.as_str()).collect()
    }
}

/// 请求级身份上下文：仅 Rbac 模式覆盖 body actor
#[derive(Clone, Debug)]
pub enum Identity {
    Authenticated(Principal),
    Passthrough,
}

impl Identity {
    /// 计算最终操作者：Rbac 模式强制使用认证主体，其余模式沿用 body actor（空则 anonymous）
    pub fn actor(&self, body_actor: &str) -> String {
        let value = self.actor_strict(body_actor);
        if value.is_empty() {
            "anonymous".to_string()
        } else {
            value
        }
    }

    /// 严格保留原值（不将空 actor 替换为 anonymous），供审批等需要显式操作者的接口使用
    pub fn actor_strict(&self, body_actor: &str) -> String {
        match self {
            Identity::Authenticated(p) => p.subject.clone(),
            Identity::Passthrough => body_actor.trim().to_string(),
        }
    }

    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Identity::Authenticated(p) => Some(p),
            Identity::Passthrough => None,
        }
    }
}

/// 静态令牌配置项
#[derive(Clone, Debug, Deserialize)]
pub struct TokenEntry {
    pub name: String,
    pub token: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// `--auth-config` 文件结构（YAML/JSON）
#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuthFileConfig {
    #[serde(default)]
    pub tokens: Vec<TokenEntry>,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
}

/// 鉴权模式
#[derive(Clone)]
pub enum AuthMode {
    Open,
    LegacyToken(String),
    Rbac(Arc<RbacState>),
}

pub struct RbacState {
    tokens: HashMap<String, Principal>,
    oidc: Option<Arc<OidcVerifier>>,
}

impl RbacState {
    pub fn from_config(
        config: AuthFileConfig,
        legacy_token: Option<String>,
    ) -> Result<AuthMode, String> {
        let mut entries = config.tokens;
        if let Some(token) = legacy_token {
            entries.push(TokenEntry {
                name: "legacy-admin".to_string(),
                token,
                roles: vec!["admin".to_string()],
            });
        }
        let mut tokens = HashMap::new();
        let mut names = HashSet::new();
        for entry in entries {
            let name = entry.name.trim().to_string();
            if name.is_empty() {
                return Err("auth tokens 条目 name 不能为空".to_string());
            }
            let token = entry.token.trim().to_string();
            if token.is_empty() {
                return Err(format!("auth tokens 条目 {name} token 不能为空"));
            }
            if !names.insert(name.clone()) {
                return Err(format!("auth tokens 条目 name 重复: {name}"));
            }
            if tokens.contains_key(&token) {
                return Err(format!("auth tokens 条目 {name} token 重复"));
            }
            let mut roles = Vec::new();
            for raw in &entry.roles {
                let role = Role::parse(raw)
                    .ok_or_else(|| format!("auth tokens 条目 {name} 含未知角色: {raw}"))?;
                if !roles.contains(&role) {
                    roles.push(role);
                }
            }
            if roles.is_empty() {
                return Err(format!("auth tokens 条目 {name} 至少需要一个角色"));
            }
            tokens.insert(token, Principal { subject: name, roles });
        }
        let oidc = match config.oidc {
            Some(cfg) => Some(OidcVerifier::new(cfg)?),
            None => None,
        };
        if tokens.is_empty() && oidc.is_none() {
            return Err("鉴权配置至少需要 tokens 或 oidc".to_string());
        }
        Ok(AuthMode::Rbac(Arc::new(Self { tokens, oidc })))
    }

    pub async fn authenticate(&self, token: &str) -> Result<Principal, String> {
        for (expected, principal) in &self.tokens {
            if ct_eq(expected.as_bytes(), token.as_bytes()) {
                return Ok(principal.clone());
            }
        }
        if let Some(oidc) = &self.oidc {
            return oidc.verify(token).await;
        }
        Err("无效的 Bearer Token".to_string())
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn oidc_enabled(&self) -> bool {
        self.oidc.is_some()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 从 `--token` 与 `--auth-config` 构造鉴权模式
pub fn load_auth_mode(
    legacy_token: Option<String>,
    auth_config_path: Option<&str>,
) -> Result<AuthMode, String> {
    let legacy = legacy_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let Some(path) = auth_config_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(match legacy {
            Some(token) => AuthMode::LegacyToken(token),
            None => AuthMode::Open,
        });
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("读取鉴权配置 {path} 失败: {e}"))?;
    let config: AuthFileConfig = if path.ends_with(".json") {
        serde_json::from_str(&raw).map_err(|e| format!("解析鉴权配置 {path} 失败: {e}"))?
    } else {
        serde_yaml_ng::from_str(&raw).map_err(|e| format!("解析鉴权配置 {path} 失败: {e}"))?
    };
    RbacState::from_config(config, legacy)
}

/// 按 HTTP 方法与路径映射所需权限
pub fn permission_for(method: &Method, path: &str) -> Permission {
    if method == Method::GET || method == Method::HEAD {
        return Permission::Read;
    }
    if path.ends_with("/approve") {
        return Permission::Approve;
    }
    if path == "/api/v1/commands/debug" {
        // 调试运行会跳过双人复核直接执行脚本，要求审批权限
        // [EN] Debug runs bypass dual approval and execute scripts directly, so require approve permission
        return Permission::Approve;
    }
    if path.starts_with("/api/v1/retention") || path.starts_with("/api/v1/admin") {
        return Permission::Admin;
    }
    Permission::Operate
}

/// 校验 Authorization: Bearer <token>
pub fn bearer_matches(header: Option<&str>, expected: &str) -> bool {
    match bearer_token(header) {
        Some(token) => token == expected,
        None => false,
    }
}

fn bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?;
    let token = value.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// 鉴权与 RBAC 中间件：配置了 token / auth-config 时强制校验，未配置时透传
pub async fn require_token(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path == HEALTH_PATH
        || path == "/"
        || path == "/console"
        || path == "/favicon.ico"
        || path.starts_with("/assets/")
        || matches!(path, "/devices" | "/sessions" | "/alerts" | "/commands" | "/audit")
    {
        return next.run(request).await;
    }
    let header = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let auth = state.auth.clone();
    match auth {
        AuthMode::Open => {
            request.extensions_mut().insert(Identity::Passthrough);
            next.run(request).await
        }
        AuthMode::LegacyToken(expected) => {
            if bearer_matches(header.as_deref(), &expected) {
                request.extensions_mut().insert(Identity::Passthrough);
                next.run(request).await
            } else {
                json_error(StatusCode::UNAUTHORIZED, "未授权：缺少或无效的 Bearer Token")
            }
        }
        AuthMode::Rbac(rbac) => {
            let Some(token) = bearer_token(header.as_deref()) else {
                return json_error(StatusCode::UNAUTHORIZED, "未授权：缺少 Bearer Token");
            };
            let token = token.to_string();
            let principal = match rbac.authenticate(&token).await {
                Ok(p) => p,
                Err(e) => return json_error(StatusCode::UNAUTHORIZED, &format!("未授权：{e}")),
            };
            let perm = permission_for(request.method(), request.uri().path());
            if !principal.has(perm) {
                return json_error(
                    StatusCode::FORBIDDEN,
                    &format!("权限不足：需要 {} 权限", perm.label()),
                );
            }
            request
                .extensions_mut()
                .insert(Identity::Authenticated(principal));
            next.run(request).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_matching() {
        assert!(bearer_matches(Some("Bearer abc"), "abc"));
        assert!(!bearer_matches(Some("Bearer abcd"), "abc"));
        assert!(!bearer_matches(Some("Basic abc"), "abc"));
        assert!(!bearer_matches(None, "abc"));
    }

    #[test]
    fn role_permission_matrix() {
        assert!(Role::Viewer.grants(Permission::Read));
        assert!(!Role::Viewer.grants(Permission::Operate));
        assert!(Role::Operator.grants(Permission::Operate));
        assert!(!Role::Operator.grants(Permission::Approve));
        assert!(Role::Approver.grants(Permission::Approve));
        assert!(!Role::Approver.grants(Permission::Operate));
        assert!(Role::Admin.grants(Permission::Admin));
        assert_eq!(Role::parse("APPROVER"), Some(Role::Approver));
        assert_eq!(Role::parse("nope"), None);
    }

    #[test]
    fn permission_mapping_by_method_and_path() {
        assert_eq!(permission_for(&Method::GET, "/api/v1/agents"), Permission::Read);
        assert_eq!(permission_for(&Method::GET, "/api/v1/stream"), Permission::Read);
        assert_eq!(
            permission_for(&Method::POST, "/api/v1/commands/abc/approve"),
            Permission::Approve
        );
        assert_eq!(
            permission_for(&Method::POST, "/api/v1/commands"),
            Permission::Operate
        );
        assert_eq!(
            permission_for(&Method::POST, "/api/v1/commands/debug"),
            Permission::Approve
        );
        assert_eq!(
            permission_for(&Method::POST, "/api/v1/retention/run"),
            Permission::Admin
        );
    }

    #[test]
    fn identity_overrides_actor_only_in_rbac() {
        let passthrough = Identity::Passthrough;
        assert_eq!(passthrough.actor(" alice "), "alice");
        assert_eq!(passthrough.actor(""), "anonymous");
        let authed = Identity::Authenticated(Principal {
            subject: "bob".to_string(),
            roles: vec![Role::Operator],
        });
        assert_eq!(authed.actor("alice"), "bob");
        assert!(authed.principal().unwrap().has(Permission::Operate));
    }

    #[tokio::test]
    async fn static_tokens_and_config_validation() {
        let yaml = r#"
tokens:
  - name: viewer1
    token: tok-view
    roles: [viewer]
  - name: approver1
    token: tok-app
    roles: [approver, viewer]
"#;
        let cfg: AuthFileConfig = serde_yaml_ng::from_str(yaml).unwrap();
        let mode = RbacState::from_config(cfg, None).unwrap();
        let AuthMode::Rbac(rbac) = mode else { panic!("expect rbac") };
        assert_eq!(rbac.token_count(), 2);
        let viewer = rbac.authenticate("tok-view").await.unwrap();
        assert_eq!(viewer.subject, "viewer1");
        assert!(!viewer.has(Permission::Operate));
        let approver = rbac.authenticate("tok-app").await.unwrap();
        assert!(approver.has(Permission::Approve));
        assert!(rbac.authenticate("bad").await.is_err());

        let bad_cfg: AuthFileConfig =
            serde_yaml_ng::from_str("tokens:\n  - name: x\n    token: y\n    roles: [boss]\n").unwrap();
        assert!(RbacState::from_config(bad_cfg, None).is_err());
        assert!(RbacState::from_config(AuthFileConfig::default(), None).is_err());
    }
}

//! 远程面板 · Control 接口客户端与面板数据

#[allow(unused_imports)]
use super::*;

#[derive(Clone, Debug)]
pub struct RemoteOptions {
    pub control_url: String,
    pub token: Option<String>,
    /// Control HTTPS 自签 CA 证书路径
    pub control_ca: Option<String>,
    pub check: bool,
}

impl Default for RemoteOptions {
    fn default() -> Self {
        Self {
            control_url: "http://127.0.0.1:8284".to_string(),
            token: None,
            control_ca: None,
            check: false,
        }
    }
}

#[derive(Clone)]
pub(super) struct RemoteClient {
    pub(super) base: String,
    pub(super) token: Option<String>,
    pub(super) ca_pem: Option<Vec<u8>>,
}

impl RemoteClient {
    pub(super) fn new(options: &RemoteOptions) -> Result<Self, String> {
        let ca_pem = match options
            .control_ca
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(path) => Some(
                std::fs::read(path)
                    .map_err(|e| format!("读取 Control CA 证书 {path} 失败: {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            base: options.control_url.trim_end_matches('/').to_string(),
            token: options.token.clone().filter(|t| !t.trim().is_empty()),
            ca_pem,
        })
    }

    pub(super) fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        self.get_limit(path, 2 * 1024 * 1024)
    }

    pub(super) fn get_limit<T: DeserializeOwned>(&self, path: &str, max_bytes: usize) -> Result<T, String> {
        let url = format!("{}{}", self.base, path);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = crate::services::http::get_with_ca(
            &url,
            &headers,
            max_bytes,
            self.ca_pem.as_deref(),
        )?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}: {}", resp.status, resp.text()));
        }
        resp.json::<T>()
    }

    pub(super) fn post<T: DeserializeOwned>(&self, path: &str, body: &serde_json::Value) -> Result<T, String> {
        let url = format!("{}{}", self.base, path);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(a) = &auth {
            headers.push(("Authorization", a.as_str()));
        }
        let resp = crate::services::http::post_json_with_ca(
            &url,
            &headers,
            body,
            2 * 1024 * 1024,
            self.ca_pem.as_deref(),
        )?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}: {}", resp.status, resp.text()));
        }
        resp.json::<T>()
    }

    pub(super) fn overview(&self) -> Result<Overview, String> {
        self.get("/api/v1/overview")
    }

    pub(super) fn agents(&self) -> Result<Vec<AgentSummary>, String> {
        let resp: ListAgentsResponse = self.get("/api/v1/agents")?;
        Ok(resp.agents)
    }

    pub(super) fn alerts(&self) -> Result<Vec<AlertSummary>, String> {
        let resp: ListAlertsResponse = self.get("/api/v1/alerts?limit=100")?;
        Ok(resp.alerts)
    }

    pub(super) fn policies(&self) -> Result<Vec<PolicyVersion>, String> {
        let resp: ListPoliciesResponse = self.get("/api/v1/policies")?;
        Ok(resp.policies)
    }

    pub(super) fn drift(&self) -> Result<PolicyDrift, String> {
        self.get("/api/v1/policies/drift")
    }

    pub(super) fn hunts(&self) -> Result<Vec<HuntTask>, String> {
        let resp: ListHuntsResponse = self.get("/api/v1/hunts")?;
        Ok(resp.hunts)
    }

    pub(super) fn commands(&self) -> Result<Vec<CommandTask>, String> {
        let resp: ListCommandsResponse = self.get("/api/v1/commands?limit=100")?;
        Ok(resp.commands)
    }

    pub(super) fn audits(&self) -> Result<Vec<AuditRecord>, String> {
        let resp: ListAuditResponse = self.get("/api/v1/audit?limit=100")?;
        Ok(resp.records)
    }

    pub(super) fn remote_sessions(&self) -> Result<Vec<RemoteSession>, String> {
        let resp: ListRemoteSessionsResponse = self.get("/api/v1/remote/sessions?limit=50")?;
        Ok(resp.sessions)
    }

    pub(super) fn create_remote_session(
        &self,
        agent_id: &str,
        reason: &str,
        ttl_secs: u32,
        auto_approve: bool,
        fps: u32,
        input_enabled: bool,
    ) -> Result<RemoteSession, String> {
        self.post(
            "/api/v1/remote/sessions",
            &serde_json::json!({
                "agentId": agent_id,
                "reason": reason,
                "ttlSecs": ttl_secs,
                "autoApprove": auto_approve,
                "fps": fps,
                "inputEnabled": input_enabled,
            }),
        )
    }

    pub(super) fn approve_remote_session(
        &self,
        session_id: &str,
        approve: bool,
        reason: &str,
    ) -> Result<RemoteSession, String> {
        self.post(
            &format!("/api/v1/remote/sessions/{session_id}/approve"),
            &serde_json::json!({
                "approve": approve,
                "reason": reason,
            }),
        )
    }

    pub(super) fn close_remote_session(&self, session_id: &str, reason: &str) -> Result<RemoteSession, String> {
        self.post(
            &format!("/api/v1/remote/sessions/{session_id}/close"),
            &serde_json::json!({ "reason": reason }),
        )
    }

    pub(super) fn remote_frame(&self, session_id: &str, after_seq: u64) -> Result<RemoteFrame, String> {
        self.get_limit(
            &format!("/api/v1/remote/sessions/{session_id}/frame?after_seq={after_seq}"),
            16 * 1024 * 1024,
        )
    }

    pub(super) fn send_remote_input(
        &self,
        session_id: &str,
        event: &RemoteInputEvent,
    ) -> Result<RemoteInputAck, String> {
        let event_value = serde_json::to_value(event)
            .map_err(|e| format!("序列化远程输入事件失败: {e}"))?;
        self.post(
            &format!("/api/v1/remote/sessions/{session_id}/input"),
            &serde_json::json!({ "event": event_value }),
        )
    }
}

pub(super) struct PanelData {
    pub(super) overview: Option<Overview>,
    pub(super) agents: Vec<AgentSummary>,
    pub(super) alerts: Vec<AlertSummary>,
    pub(super) policies: Vec<PolicyVersion>,
    pub(super) drift: Option<PolicyDrift>,
    pub(super) hunts: Vec<HuntTask>,
    pub(super) commands: Vec<CommandTask>,
    pub(super) audits: Vec<AuditRecord>,
    pub(super) remote_sessions: Vec<RemoteSession>,
    pub(super) error: Option<String>,
}

impl Default for PanelData {
    fn default() -> Self {
        Self {
            overview: None,
            agents: Vec::new(),
            alerts: Vec::new(),
            policies: Vec::new(),
            drift: None,
            hunts: Vec::new(),
            commands: Vec::new(),
            audits: Vec::new(),
            remote_sessions: Vec::new(),
            error: None,
        }
    }
}

pub(super) fn fetch_all(client: &RemoteClient) -> Result<PanelData, String> {
    Ok(PanelData {
        overview: Some(client.overview()?),
        agents: client.agents()?,
        alerts: client.alerts()?,
        policies: client.policies()?,
        drift: Some(client.drift()?),
        hunts: client.hunts()?,
        commands: client.commands()?,
        audits: client.audits()?,
        remote_sessions: client.remote_sessions()?,
        error: None,
    })
}

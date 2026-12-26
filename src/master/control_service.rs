//! Control 内部 RPC 服务 / Internal RPC service for Control edge

use std::pin::Pin;

use futures_util::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::domain::protocol::control_service_server::ControlService;
use crate::domain::protocol::*;

use super::state::{SharedState, StateError};

pub struct MasterControlService {
    pub state: SharedState,
}

fn map_err(e: StateError) -> Status {
    e.to_status()
}

/// 轮询等待 Agent 回传结果，超时返回 DEADLINE_EXCEEDED
async fn wait_agent_result<T>(
    mut take: impl FnMut() -> Option<T>,
    what: &str,
) -> Result<T, Status> {
    for _ in 0..250 {
        if let Some(value) = take() {
            return Ok(value);
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    Err(Status::deadline_exceeded(format!(
        "Agent 未在超时内响应{what}"
    )))
}

/// mTLS 下仅允许 CN=control / control:<name> 的客户端证书调用 ControlService
fn authorize_control<T>(request: &Request<T>) -> Result<(), Status> {
    if let Some(info) = request
        .extensions()
        .get::<crate::security::tls::TlsConnectInfo>()
    {
        if info.identity().is_some() && !info.is_control() {
            return Err(Status::permission_denied(
                "仅 Control 客户端证书可调用 ControlService",
            ));
        }
    }
    Ok(())
}

#[tonic::async_trait]
impl ControlService for MasterControlService {
    async fn get_overview(
        &self,
        request: Request<GetOverviewRequest>,
    ) -> Result<Response<Overview>, Status> {
        authorize_control(&request)?;
        Ok(Response::new(self.state.overview()))
    }

    async fn list_agents(
        &self,
        request: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let status = AgentStatus::try_from(req.status).unwrap_or(AgentStatus::Unspecified);
        let agents = self.state.list_agents(status);
        Ok(Response::new(ListAgentsResponse { agents }))
    }

    async fn get_agent(
        &self,
        request: Request<GetAgentRequest>,
    ) -> Result<Response<AgentDetail>, Status> {
        authorize_control(&request)?;
        let id = request.into_inner().agent_id;
        if id.trim().is_empty() {
            return Err(Status::invalid_argument("agent_id 不能为空"));
        }
        match self.state.get_agent(id.trim()) {
            Some(detail) => Ok(Response::new(detail)),
            None => Err(Status::not_found(format!("Agent 不存在: {id}"))),
        }
    }

    async fn list_alerts(
        &self,
        request: Request<ListAlertsRequest>,
    ) -> Result<Response<ListAlertsResponse>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let min_severity = Severity::try_from(req.min_severity).unwrap_or(Severity::Unspecified);
        let status = AlertStatus::try_from(req.status).unwrap_or(AlertStatus::Unspecified);
        let agent = req.agent_id.trim();
        let alerts = self.state.list_alerts(
            if agent.is_empty() { None } else { Some(agent) },
            min_severity,
            status,
            req.limit,
        );
        Ok(Response::new(ListAlertsResponse { alerts }))
    }

    async fn ack_alert(
        &self,
        request: Request<AckAlertRequest>,
    ) -> Result<Response<AlertSummary>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.ack_alert_by(&req.alert_uuid, &req.actor) {
            Ok(alert) => Ok(Response::new(alert)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_policies(
        &self,
        request: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        authorize_control(&request)?;
        Ok(Response::new(ListPoliciesResponse {
            policies: self.state.list_policies(),
        }))
    }

    async fn publish_policy(
        &self,
        request: Request<PublishPolicyRequest>,
    ) -> Result<Response<PolicyVersion>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.publish_policy(&req.content, &req.actor) {
            Ok(policy) => Ok(Response::new(policy)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn rollback_policy(
        &self,
        request: Request<RollbackPolicyRequest>,
    ) -> Result<Response<PolicyVersion>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.rollback_policy(req.target_version, &req.actor) {
            Ok(policy) => Ok(Response::new(policy)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_policy_drift(
        &self,
        request: Request<GetPolicyDriftRequest>,
    ) -> Result<Response<PolicyDrift>, Status> {
        authorize_control(&request)?;
        Ok(Response::new(self.state.get_policy_drift()))
    }

    async fn create_hunt(
        &self,
        request: Request<CreateHuntRequest>,
    ) -> Result<Response<HuntTask>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .create_hunt(&req.query, req.selector, &req.actor, req.expires_at_unix)
        {
            Ok(hunt) => Ok(Response::new(hunt)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_hunts(
        &self,
        request: Request<ListHuntsRequest>,
    ) -> Result<Response<ListHuntsResponse>, Status> {
        authorize_control(&request)?;
        match self.state.list_hunts() {
            Ok(hunts) => Ok(Response::new(ListHuntsResponse { hunts })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_hunt(
        &self,
        request: Request<GetHuntRequest>,
    ) -> Result<Response<HuntDetail>, Status> {
        authorize_control(&request)?;
        let hunt_id = request.into_inner().hunt_id;
        match self.state.get_hunt(&hunt_id) {
            Ok(detail) => Ok(Response::new(detail)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn create_command(
        &self,
        request: Request<CreateCommandRequest>,
    ) -> Result<Response<CommandTask>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let kind = CommandKind::try_from(req.kind).unwrap_or(CommandKind::Unspecified);
        match self.state.create_command(
            &req.agent_id,
            kind,
            req.params,
            &req.reason,
            &req.actor,
            req.ttl_secs,
            req.auto_approve,
        ) {
            Ok(cmd) => Ok(Response::new(cmd)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn approve_command(
        &self,
        request: Request<ApproveCommandRequest>,
    ) -> Result<Response<CommandTask>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .approve_command(&req.command_id, &req.actor, req.approve, &req.reason)
        {
            Ok(cmd) => Ok(Response::new(cmd)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_commands(
        &self,
        request: Request<ListCommandsRequest>,
    ) -> Result<Response<ListCommandsResponse>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let status = CommandStatus::try_from(req.status).unwrap_or(CommandStatus::Unspecified);
        let agent = req.agent_id.trim();
        match self.state.list_commands(
            if agent.is_empty() { None } else { Some(agent) },
            status,
            req.limit,
        ) {
            Ok(commands) => Ok(Response::new(ListCommandsResponse { commands })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_command(
        &self,
        request: Request<GetCommandRequest>,
    ) -> Result<Response<CommandTask>, Status> {
        authorize_control(&request)?;
        let command_id = request.into_inner().command_id;
        match self.state.get_command(&command_id) {
            Ok(cmd) => Ok(Response::new(cmd)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn create_remote_session(
        &self,
        request: Request<CreateRemoteSessionRequest>,
    ) -> Result<Response<RemoteSession>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.create_remote_session(
            &req.agent_id,
            &req.reason,
            &req.actor,
            req.ttl_secs,
            req.auto_approve,
            req.fps,
            req.input_enabled,
        ) {
            Ok(session) => Ok(Response::new(session)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn approve_remote_session(
        &self,
        request: Request<ApproveRemoteSessionRequest>,
    ) -> Result<Response<RemoteSession>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .approve_remote_session(&req.session_id, &req.actor, req.approve, &req.reason)
        {
            Ok(session) => Ok(Response::new(session)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_remote_sessions(
        &self,
        request: Request<ListRemoteSessionsRequest>,
    ) -> Result<Response<ListRemoteSessionsResponse>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let agent = req.agent_id.trim();
        match self.state.list_remote_sessions(
            if agent.is_empty() { None } else { Some(agent) },
            req.limit,
        ) {
            Ok(sessions) => Ok(Response::new(ListRemoteSessionsResponse { sessions })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_remote_session(
        &self,
        request: Request<GetRemoteSessionRequest>,
    ) -> Result<Response<RemoteSession>, Status> {
        authorize_control(&request)?;
        let session_id = request.into_inner().session_id;
        match self.state.get_remote_session(&session_id) {
            Ok(session) => Ok(Response::new(session)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn close_remote_session(
        &self,
        request: Request<CloseRemoteSessionRequest>,
    ) -> Result<Response<RemoteSession>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .close_remote_session(&req.session_id, &req.actor, &req.reason)
        {
            Ok(session) => Ok(Response::new(session)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_remote_frame(
        &self,
        request: Request<GetRemoteFrameRequest>,
    ) -> Result<Response<RemoteFrame>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.get_remote_frame(&req.session_id, req.after_seq) {
            Ok(frame) => Ok(Response::new(frame)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn send_remote_input(
        &self,
        request: Request<SendRemoteInputRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let event = req.event.unwrap_or_default();
        match self
            .state
            .send_remote_input(&req.session_id, &req.actor, event)
        {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_remote_access(
        &self,
        request: Request<GetRemoteAccessRequest>,
    ) -> Result<Response<RemoteAccessCredential>, Status> {
        authorize_control(&request)?;
        let agent_id = request.into_inner().agent_id;
        match self.state.get_remote_access(&agent_id) {
            Ok(view) => Ok(Response::new(view)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn set_remote_access(
        &self,
        request: Request<SetRemoteAccessRequest>,
    ) -> Result<Response<RemoteAccessCredential>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.set_remote_access(
            &req.agent_id,
            &req.actor,
            req.enabled,
            &req.password,
            req.rotate,
            req.ttl_secs,
            req.one_time,
        ) {
            Ok(view) => Ok(Response::new(view)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_remote_devices(
        &self,
        request: Request<ListRemoteDevicesRequest>,
    ) -> Result<Response<ListRemoteDevicesResponse>, Status> {
        authorize_control(&request)?;
        Ok(Response::new(ListRemoteDevicesResponse {
            devices: self.state.list_remote_devices(),
        }))
    }

    async fn quick_connect_remote(
        &self,
        request: Request<QuickConnectRemoteRequest>,
    ) -> Result<Response<RemoteSession>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self.state.quick_connect_remote(
            &req.device_code,
            &req.password,
            &req.reason,
            &req.actor,
            req.ttl_secs,
            req.fps,
            req.input_enabled,
        ) {
            Ok(session) => Ok(Response::new(session)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_remote_files(
        &self,
        request: Request<ListRemoteFilesRequest>,
    ) -> Result<Response<RemoteFileListResult>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let request_id = self
            .state
            .request_remote_file_list(&req.session_id, &req.actor, &req.path)
            .map_err(map_err)?;
        let state = self.state.clone();
        let result = wait_agent_result(
            || state.take_remote_file_list(&request_id),
            "文件列表请求",
        )
        .await?;
        Ok(Response::new(result))
    }

    async fn download_remote_file(
        &self,
        request: Request<DownloadRemoteFileRequest>,
    ) -> Result<Response<RemoteFileData>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let request_id = self
            .state
            .request_remote_file_download(&req.session_id, &req.actor, &req.path, req.offset)
            .map_err(map_err)?;
        let state = self.state.clone();
        let result = wait_agent_result(
            || state.take_remote_file_data(&request_id),
            "文件下载请求",
        )
        .await?;
        Ok(Response::new(result))
    }

    async fn upload_remote_file(
        &self,
        request: Request<UploadRemoteFileRequest>,
    ) -> Result<Response<RemoteFileUploadAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let request_id = self
            .state
            .request_remote_file_upload(
                &req.session_id,
                &req.actor,
                &req.path,
                req.data,
                req.overwrite,
                req.offset,
                req.eof,
            )
            .map_err(map_err)?;
        let state = self.state.clone();
        let result = wait_agent_result(
            || state.take_remote_file_upload_ack(&request_id),
            "文件上传请求",
        )
        .await?;
        Ok(Response::new(result))
    }

    async fn open_remote_shell(
        &self,
        request: Request<OpenRemoteShellRequest>,
    ) -> Result<Response<RemoteShellOpened>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let shell_id = self
            .state
            .open_remote_shell(&req.session_id, &req.actor, req.cols, req.rows)
            .map_err(map_err)?;
        let state = self.state.clone();
        let result = wait_agent_result(
            || state.take_remote_shell_opened(&shell_id),
            "远程终端打开请求",
        )
        .await?;
        Ok(Response::new(result))
    }

    async fn send_remote_shell_input(
        &self,
        request: Request<SendRemoteShellInputRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .send_remote_shell_input(&req.session_id, &req.shell_id, &req.actor, req.data)
        {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn read_remote_shell_output(
        &self,
        request: Request<ReadRemoteShellOutputRequest>,
    ) -> Result<Response<RemoteShellOutput>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .read_remote_shell_output(&req.session_id, &req.shell_id, req.after)
        {
            Ok(output) => Ok(Response::new(output)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn close_remote_shell(
        &self,
        request: Request<CloseRemoteShellRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .close_remote_shell(&req.session_id, &req.shell_id, &req.actor)
        {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn resize_remote_shell(
        &self,
        request: Request<ResizeRemoteShellRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        match self
            .state
            .resize_remote_shell(&req.session_id, &req.shell_id, req.cols, req.rows)
        {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn start_remote_media(
        &self,
        request: Request<StartRemoteMediaRequest>,
    ) -> Result<Response<RemoteMediaResult>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        let request_id = self
            .state
            .start_remote_media(&req.session_id, &req.actor, kind, req.fps)
            .map_err(map_err)?;
        let state = self.state.clone();
        let result = wait_agent_result(
            || state.take_remote_media_result(&request_id),
            "媒体采集启动请求",
        )
        .await?;
        Ok(Response::new(result))
    }

    async fn stop_remote_media(
        &self,
        request: Request<StopRemoteMediaRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        match self
            .state
            .stop_remote_media(&req.session_id, &req.actor, kind)
        {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_remote_media(
        &self,
        request: Request<GetRemoteMediaRequest>,
    ) -> Result<Response<RemoteMediaChunk>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        match self
            .state
            .get_remote_media(&req.session_id, kind, req.after_seq)
        {
            Ok(chunk) => Ok(Response::new(chunk)),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn send_remote_media(
        &self,
        request: Request<SendRemoteMediaRequest>,
    ) -> Result<Response<RemoteInputAck>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let kind = RemoteMediaKind::try_from(req.kind).unwrap_or(RemoteMediaKind::Unspecified);
        match self.state.send_remote_media(
            &req.session_id,
            &req.actor,
            kind,
            req.data,
            req.width,
            req.height,
            req.mime,
        ) {
            Ok(()) => Ok(Response::new(RemoteInputAck {
                accepted: true,
                error: String::new(),
            })),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn list_audit(
        &self,
        request: Request<ListAuditRequest>,
    ) -> Result<Response<ListAuditResponse>, Status> {
        authorize_control(&request)?;
        let req = request.into_inner();
        let records = self.state.list_audit(req.limit, &req.actor, &req.action);
        Ok(Response::new(ListAuditResponse { records }))
    }

    async fn get_retention(
        &self,
        request: Request<GetRetentionRequest>,
    ) -> Result<Response<RetentionStatus>, Status> {
        authorize_control(&request)?;
        Ok(Response::new(self.state.retention_status()))
    }

    async fn run_retention(
        &self,
        request: Request<RunRetentionRequest>,
    ) -> Result<Response<RetentionReport>, Status> {
        authorize_control(&request)?;
        match self.state.apply_retention() {
            Ok(report) => Ok(Response::new(report)),
            Err(e) => Err(map_err(e)),
        }
    }

    type WatchEventsStream =
        Pin<Box<dyn Stream<Item = Result<ControlEvent, Status>> + Send + 'static>>;

    async fn watch_events(
        &self,
        request: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        authorize_control(&request)?;
        let initial = ControlEvent {
            kind: EventKind::Overview as i32,
            agent: None,
            alert: None,
            policy: None,
            overview: Some(self.state.overview()),
            hunt: None,
            command: None,
            audit: None,
            hunt_result: None,
            remote_session: None,
            remote_input: None,
            remote_shell_dispatch: None,
            remote_media_dispatch: None,
            remote_file_dispatch: None,
        };
        let rx = self.state.subscribe();
        let live = BroadcastStream::new(rx).filter_map(|item| async move {
            match item {
                Ok(event) => Some(Ok(event)),
                Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(_)) => None,
            }
        });
        let stream = tokio_stream::iter(vec![Ok(initial)]).chain(live).boxed();
        Ok(Response::new(stream))
    }
}

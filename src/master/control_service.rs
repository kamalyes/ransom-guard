//! Control 内部 RPC 服务 / Internal RPC service for Control edge

use std::pin::Pin;

use futures_util::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::protocol::control_service_server::ControlService;
use crate::protocol::*;

use super::state::{SharedState, StateError};

pub struct MasterControlService {
    pub state: SharedState,
}

fn map_err(e: StateError) -> Status {
    e.to_status()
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

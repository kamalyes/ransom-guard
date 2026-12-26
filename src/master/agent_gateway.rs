//! Agent 出站双向流网关 / Agent outbound bidirectional stream gateway
//!
//! 负责注册、心跳、告警/审计/命令结果入库并回 OutboxAck，
//! 以及按事件向对应 Agent 下发策略、Hunt 与已批准的处置命令

use std::collections::HashSet;
use std::pin::Pin;

use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};

use crate::domain::protocol::agent_gateway_server::AgentGateway;
use crate::domain::protocol::agent_hello::Payload as AgentPayload;
use crate::domain::protocol::master_hello::Payload as MasterPayload;
use crate::domain::protocol::*;

use super::state::{now_unix, SharedState};

type Outbound = mpsc::Sender<Result<MasterHello, Status>>;

async fn send(tx: &Outbound, payload: MasterPayload) -> bool {
    tx.send(Ok(MasterHello {
        payload: Some(payload),
    }))
    .await
    .is_ok()
}

async fn send_outbox_ack(
    tx: &Outbound,
    agent_id: &str,
    alert_uuids: Vec<String>,
    audit_uuids: Vec<String>,
    command_ids: Vec<String>,
) -> bool {
    send(
        tx,
        MasterPayload::OutboxAck(OutboxAck {
            agent_id: agent_id.to_string(),
            alert_uuids,
            audit_uuids,
            command_ids,
            server_time_unix: now_unix(),
        }),
    )
    .await
}

pub struct MasterAgentGateway {
    pub state: SharedState,
}

fn ensure_identity(bound: Option<&str>, agent_id: &str) -> Result<(), Status> {
    match bound {
        Some(cn) if cn != agent_id.trim() => Err(Status::permission_denied(format!(
            "客户端证书 CN={cn} 与消息 agent_id={} 不一致",
            agent_id.trim()
        ))),
        Some(_) if agent_id.trim().is_empty() => Err(Status::permission_denied(
            "mTLS 连接的消息缺少 agent_id",
        )),
        _ => Ok(()),
    }
}

#[tonic::async_trait]
impl AgentGateway for MasterAgentGateway {
    type LinkStream = Pin<Box<dyn Stream<Item = Result<MasterHello, Status>> + Send + 'static>>;

    async fn link(
        &self,
        request: Request<Streaming<AgentHello>>,
    ) -> Result<Response<Self::LinkStream>, Status> {
        let bound_identity = request
            .extensions()
            .get::<crate::security::tls::TlsConnectInfo>()
            .and_then(|info| info.common_name.clone());
        if let Some(cn) = &bound_identity {
            if cn == "control" || cn.starts_with("control:") {
                return Err(Status::permission_denied(
                    "Control 客户端证书不能访问 AgentGateway",
                ));
            }
        }
        let mut inbound = request.into_inner();
        let state = self.state.clone();
        let (tx, rx) = mpsc::channel::<Result<MasterHello, Status>>(64);
        let mut events = state.subscribe();

        tokio::spawn(async move {
            let mut agent_id: Option<String> = None;
            let mut delivered_hunts: HashSet<String> = HashSet::new();
            let mut delivered_commands: HashSet<String> = HashSet::new();
            let mut delivered_remotes: HashSet<String> = HashSet::new();
            let mut media_tick = tokio::time::interval(std::time::Duration::from_millis(30));
            media_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            'conn: loop {
                tokio::select! {
                    _ = media_tick.tick() => {
                        if let Some(id) = &agent_id {
                            for chunk in state.take_remote_media_inputs(id) {
                                if !send(&tx, MasterPayload::RemoteMediaChunk(chunk)).await {
                                    break 'conn;
                                }
                            }
                        }
                    }
                    msg = inbound.message() => {
                        match msg {
                            Ok(Some(hello)) => {
                                match hello.payload {
                                    Some(AgentPayload::Register(req)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &req.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        let id = req.agent_id.trim().to_string();
                                        match state.register(req) {
                                            Ok(resp) => {
                                                agent_id = Some(id.clone());
                                                if !send(&tx, MasterPayload::Register(resp)).await {
                                                    break 'conn;
                                                }
                                                // 补发未完成的 Hunt 与已批准/已下发的命令
                                                for hunt in state.pending_hunts_for(&id) {
                                                    if delivered_hunts.insert(hunt.hunt_id.clone()) {
                                                        if !send(&tx, MasterPayload::Hunt(hunt.clone())).await {
                                                            break 'conn;
                                                        }
                                                    }
                                                }
                                                for cmd in state.pending_commands_for(&id) {
                                                    if delivered_commands.contains(&cmd.command_id) {
                                                        continue;
                                                    }
                                                    match state.mark_command_sent(&cmd.command_id, &id) {
                                                        Ok(true) => {
                                                            if send(&tx, MasterPayload::Command(cmd.clone())).await {
                                                                delivered_commands.insert(cmd.command_id.clone());
                                                            } else {
                                                                break 'conn;
                                                            }
                                                        }
                                                        Ok(false) => {}
                                                        Err(e) => {
                                                            eprintln!("标记命令已下发失败: {e}");
                                                        }
                                                    }
                                                }
                                                // 补发活跃的远程桌面会话
                                                for session in state.pending_remote_sessions_for(&id) {
                                                    if delivered_remotes.insert(session.session_id.clone()) {
                                                        let start = RemoteStart {
                                                            session_id: session.session_id.clone(),
                                                            nonce: session.nonce.clone(),
                                                            fps: session.fps,
                                                            ttl_secs: session.ttl_secs,
                                                            input_enabled: session.input_enabled,
                                                            expires_at_unix: session.expires_at_unix,
                                                        };
                                                        if !send(&tx, MasterPayload::RemoteStart(start)).await {
                                                            break 'conn;
                                                        }
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                let _ = tx.send(Err(e.to_status())).await;
                                                break 'conn;
                                            }
                                        }
                                    }
                                    Some(AgentPayload::Heartbeat(req)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &req.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        if agent_id.is_none() {
                                            agent_id = Some(req.agent_id.trim().to_string());
                                        }
                                        match state.heartbeat(req) {
                                            Ok(resp) => {
                                                if !send(&tx, MasterPayload::Heartbeat(resp)).await {
                                                    break 'conn;
                                                }
                                            }
                                            Err(e) => {
                                                let _ = tx.send(Err(e.to_status())).await;
                                                break 'conn;
                                            }
                                        }
                                    }
                                    Some(AgentPayload::AlertBatch(batch)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &batch.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        let uuids: Vec<String> = batch
                                            .alerts
                                            .iter()
                                            .map(|a| a.alert_uuid.trim().to_string())
                                            .filter(|u| !u.is_empty())
                                            .collect();
                                        let agent = batch.agent_id.clone();
                                        match state.ingest_alerts(&batch.agent_id, batch.alerts) {
                                            Ok(_) => {
                                                if !send_outbox_ack(&tx, &agent, uuids, Vec::new(), Vec::new()).await {
                                                    break 'conn;
                                                }
                                            }
                                            Err(e) => {
                                                // 不确认，保留在 Agent outbox 等待重试
                                                eprintln!("告警批次入库失败: {e}");
                                            }
                                        }
                                    }
                                    Some(AgentPayload::PolicyAck(ack)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &ack.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        if let Err(e) = state.record_policy_ack(
                                            &ack.agent_id,
                                            ack.policy_version,
                                            ack.success,
                                            &ack.error,
                                        ) {
                                            eprintln!("记录策略回执失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::HuntResult(chunk)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &chunk.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        if let Err(e) = state.record_hunt_result(chunk) {
                                            eprintln!("记录 Hunt 结果失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::CommandResult(result)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &result.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        let cmd_id = result.command_id.trim().to_string();
                                        let agent = result.agent_id.clone();
                                        match state.record_command_result(result) {
                                            Ok(()) => {
                                                if !send_outbox_ack(&tx, &agent, Vec::new(), Vec::new(), vec![cmd_id]).await {
                                                    break 'conn;
                                                }
                                            }
                                            Err(e) => {
                                                eprintln!("记录命令结果失败: {e}");
                                            }
                                        }
                                    }
                                    Some(AgentPayload::RemoteFrame(frame)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &frame.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        if let Err(e) = state.record_remote_frame(frame) {
                                            eprintln!("记录远程桌面帧失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteStatus(update)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &update.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        if let Err(e) = state.record_remote_status(update) {
                                            eprintln!("记录远程桌面状态失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteFileListResult(result)) => {
                                        if let Err(e) = state.record_remote_file_list(result) {
                                            eprintln!("记录远程文件列表失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteFileData(data)) => {
                                        if let Err(e) = state.record_remote_file_data(data) {
                                            eprintln!("记录远程文件数据失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteFileUploadAck(ack)) => {
                                        if let Err(e) = state.record_remote_file_upload_ack(ack) {
                                            eprintln!("记录远程文件上传确认失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteShellOpened(opened)) => {
                                        if let Err(e) = state.record_remote_shell_opened(opened) {
                                            eprintln!("记录远程终端打开结果失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteShellOutput(output)) => {
                                        if let Err(e) = state.record_remote_shell_output(output) {
                                            eprintln!("记录远程终端输出失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteMediaResult(result)) => {
                                        if let Err(e) = state.record_remote_media_result(result) {
                                            eprintln!("记录媒体采集结果失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::RemoteMediaChunk(chunk)) => {
                                        if let Err(e) = state.record_remote_media_chunk(chunk) {
                                            eprintln!("记录媒体数据块失败: {e}");
                                        }
                                    }
                                    Some(AgentPayload::AuditBatch(batch)) => {
                                        if let Err(status) = ensure_identity(bound_identity.as_deref(), &batch.agent_id) {
                                            let _ = tx.send(Err(status)).await;
                                            break 'conn;
                                        }
                                        let uuids: Vec<String> = batch
                                            .items
                                            .iter()
                                            .map(|i| i.audit_uuid.trim().to_string())
                                            .filter(|u| !u.is_empty())
                                            .collect();
                                        let agent = batch.agent_id.clone();
                                        match state.ingest_agent_audits(&batch.agent_id, batch.items) {
                                            Ok(_) => {
                                                if !send_outbox_ack(&tx, &agent, Vec::new(), uuids, Vec::new()).await {
                                                    break 'conn;
                                                }
                                            }
                                            Err(e) => {
                                                eprintln!("Agent 审计归并失败: {e}");
                                            }
                                        }
                                    }
                                    None => {}
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = tx.send(Err(Status::from_error(Box::new(e)))).await;
                                break 'conn;
                            }
                        }
                    }
                    ev = events.recv() => {
                        match ev {
                            Ok(event) => {
                                match EventKind::try_from(event.kind).unwrap_or(EventKind::Unspecified) {
                                    EventKind::Policy => {
                                        if let (Some(_), Some(policy)) = (&agent_id, event.policy) {
                                            let update = PolicyUpdate {
                                                version: policy.version,
                                                content_hash: policy.content_hash,
                                                content: policy.content,
                                            };
                                            if !send(&tx, MasterPayload::Policy(update)).await {
                                                break 'conn;
                                            }
                                        }
                                    }
                                    EventKind::Hunt => {
                                        if let (Some(id), Some(hunt)) = (&agent_id, event.hunt) {
                                            if !delivered_hunts.contains(&hunt.hunt_id)
                                                && state.hunt_targets_agent(&hunt.hunt_id, id)
                                            {
                                                if send(&tx, MasterPayload::Hunt(hunt.clone())).await {
                                                    delivered_hunts.insert(hunt.hunt_id);
                                                } else {
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                    EventKind::Command => {
                                        if let (Some(id), Some(cmd)) = (&agent_id, event.command) {
                                            let status = CommandStatus::try_from(cmd.status)
                                                .unwrap_or(CommandStatus::Unspecified);
                                            let now = now_unix();
                                            let not_expired = cmd.expires_at_unix == 0 || now < cmd.expires_at_unix;
                                            if &cmd.agent_id == id
                                                && status == CommandStatus::Approved
                                                && not_expired
                                                && !delivered_commands.contains(&cmd.command_id)
                                            {
                                                match state.mark_command_sent(&cmd.command_id, id) {
                                                    Ok(true) => {
                                                        if send(&tx, MasterPayload::Command(cmd.clone())).await {
                                                            delivered_commands.insert(cmd.command_id);
                                                        } else {
                                                            break 'conn;
                                                        }
                                                    }
                                                    Ok(false) => {}
                                                    Err(e) => eprintln!("标记命令已下发失败: {e}"),
                                                }
                                            }
                                        }
                                    }
                                    EventKind::Remote => {
                                        if let (Some(id), Some(session)) = (&agent_id, event.remote_session) {
                                            if &session.agent_id == id {
                                                let status = RemoteSessionStatus::try_from(session.status)
                                                    .unwrap_or(RemoteSessionStatus::Unspecified);
                                                if status == RemoteSessionStatus::Active {
                                                    if !delivered_remotes.contains(&session.session_id) {
                                                        let start = RemoteStart {
                                                            session_id: session.session_id.clone(),
                                                            nonce: session.nonce.clone(),
                                                            fps: session.fps,
                                                            ttl_secs: session.ttl_secs,
                                                            input_enabled: session.input_enabled,
                                                            expires_at_unix: session.expires_at_unix,
                                                        };
                                                        if send(&tx, MasterPayload::RemoteStart(start)).await {
                                                            delivered_remotes.insert(session.session_id);
                                                        } else {
                                                            break 'conn;
                                                        }
                                                    }
                                                } else if delivered_remotes.remove(&session.session_id) {
                                                    let stop = RemoteStop {
                                                        session_id: session.session_id.clone(),
                                                        reason: session.error.clone(),
                                                    };
                                                    if !send(&tx, MasterPayload::RemoteStop(stop)).await {
                                                        break 'conn;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    EventKind::RemoteInput => {
                                        if let (Some(id), Some(input)) = (&agent_id, event.remote_input) {
                                            if &input.agent_id == id {
                                                if !send(&tx, MasterPayload::RemoteInput(input)).await {
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                    EventKind::RemoteFile => {
                                        if let (Some(id), Some(dispatch)) = (&agent_id, event.remote_file_dispatch) {
                                            let payload = match dispatch.payload {
                                                Some(remote_file_dispatch::Payload::List(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteFileList(req))
                                                }
                                                Some(remote_file_dispatch::Payload::Download(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteFileDownload(req))
                                                }
                                                Some(remote_file_dispatch::Payload::Upload(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteFileUpload(req))
                                                }
                                                _ => None,
                                            };
                                            if let Some(payload) = payload {
                                                if !send(&tx, payload).await {
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                    EventKind::RemoteShell => {
                                        if let (Some(id), Some(dispatch)) = (&agent_id, event.remote_shell_dispatch) {
                                            let payload = match dispatch.payload {
                                                Some(remote_shell_dispatch::Payload::Open(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteShellOpen(req))
                                                }
                                                Some(remote_shell_dispatch::Payload::Input(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteShellInput(req))
                                                }
                                                Some(remote_shell_dispatch::Payload::Close(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteShellClose(req))
                                                }
                                                Some(remote_shell_dispatch::Payload::Resize(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteShellResize(req))
                                                }
                                                _ => None,
                                            };
                                            if let Some(payload) = payload {
                                                if !send(&tx, payload).await {
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                    EventKind::RemoteMedia => {
                                        if let (Some(id), Some(dispatch)) = (&agent_id, event.remote_media_dispatch) {
                                            let payload = match dispatch.payload {
                                                Some(remote_media_dispatch::Payload::Start(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteMediaStart(req))
                                                }
                                                Some(remote_media_dispatch::Payload::Stop(req)) if &req.agent_id == id => {
                                                    Some(MasterPayload::RemoteMediaStop(req))
                                                }
                                                _ => None,
                                            };
                                            if let Some(payload) = payload {
                                                if !send(&tx, payload).await {
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

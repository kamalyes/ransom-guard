//! SSE 封帧 / Server-Sent Events framing

use std::convert::Infallible;

use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use tonic::transport::Channel;

use crate::domain::protocol::control_service_client::ControlServiceClient;
use crate::domain::protocol::{EventKind, WatchEventsRequest};

use super::errors;

/// 将 Master 的 WatchEvents 服务端流转换为 SSE
pub async fn watch_stream(client: &mut ControlServiceClient<Channel>) -> Response {
    match client.watch_events(WatchEventsRequest {}).await {
        Ok(response) => {
            let stream = response.into_inner().map(|item| match item {
                Ok(event) => {
                    let name = EventKind::try_from(event.kind)
                        .map(event_name)
                        .unwrap_or("message");
                    let data = serde_json::to_string(&event).unwrap_or_else(|e| {
                        format!(r#"{{"error":"序列化事件失败: {e}"}}"#)
                    });
                    Ok::<Event, Infallible>(Event::default().event(name).data(data))
                }
                Err(status) => Ok(Event::default()
                    .event("error")
                    .data(format!(r#"{{"error":"{}"}}"#, status.message().replace('"', "'")))),
            });
            Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
        }
        Err(status) => errors::grpc_error(status),
    }
}

fn event_name(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Agent => "agent",
        EventKind::Alert => "alert",
        EventKind::Policy => "policy",
        EventKind::Overview => "overview",
        EventKind::Hunt => "hunt",
        EventKind::Command => "command",
        EventKind::Audit => "audit",
        EventKind::Remote => "remote",
        EventKind::RemoteInput => "remote_input",
        EventKind::RemoteShell => "remote_shell",
        EventKind::RemoteMedia => "remote_media",
        EventKind::RemoteFile => "remote_file",
        EventKind::Unspecified => "message",
    }
}

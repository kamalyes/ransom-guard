//! Master gRPC 客户端连接 / Master gRPC client connection

use tonic::transport::Channel;

use crate::domain::protocol::control_service_client::ControlServiceClient;
use crate::domain::protocol::ensure_http_url;
use crate::security::tls::{self, TlsClientOptions};

/// 规范化 Master 地址：允许只写 host:port
pub fn normalize_master_url(master_addr: &str) -> String {
    ensure_http_url(master_addr)
}

/// 连接 Master：配置 TLS 时走 mTLS（ALPN h2），否则明文 HTTP/2
pub async fn connect(
    master_addr: &str,
    master_tls: Option<&TlsClientOptions>,
) -> Result<ControlServiceClient<Channel>, String> {
    let channel = tls::connect_channel(master_addr, master_tls).await?;
    let max = crate::domain::protocol::GRPC_MAX_MESSAGE_BYTES;
    Ok(ControlServiceClient::new(channel)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_master_url() {
        assert_eq!(normalize_master_url("127.0.0.1:19090"), "http://127.0.0.1:19090");
        assert_eq!(normalize_master_url("http://m:19090"), "http://m:19090");
        assert_eq!(normalize_master_url(" https://m:19090 "), "https://m:19090");
    }
}

//! 跨进程协议契约 / Cross-process protocol contracts
//!
//! 由 `proto/*.proto` 通过 `tonic-build`（prost）与 `pbjson-build` 生成；
//! 网络消息与枚举统一复用这里生成的类型，不在业务模块重复定义

tonic::include_proto!("ransomguard.api");
include!(concat!(env!("OUT_DIR"), "/ransomguard.api.serde.rs"));

/// gRPC 单条消息上限：远程桌面 PNG 帧可能超过 tonic 默认 4 MiB
pub const GRPC_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// 规范化服务地址：允许只写 host:port
pub fn ensure_http_url(addr: &str) -> String {
    let addr = addr.trim();
    if addr.starts_with("http://") || addr.starts_with("https://") {
        addr.to_string()
    } else {
        format!("http://{addr}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_url_normalization() {
        assert_eq!(ensure_http_url("127.0.0.1:19090"), "http://127.0.0.1:19090");
        assert_eq!(ensure_http_url("http://m:19090"), "http://m:19090");
        assert_eq!(ensure_http_url(" https://m:19090 "), "https://m:19090");
    }

    #[test]
    fn proto_json_roundtrip() {
        let overview = Overview {
            total_agents: 1,
            online_agents: 1,
            total_alerts: 2,
            open_alerts: 1,
            alerts_by_severity: std::collections::HashMap::from([("critical".to_string(), 2)]),
            active_policy_version: 3,
            updated_at_unix: 123,
        };
        let json = serde_json::to_string(&overview).unwrap();
        assert!(json.contains("totalAgents"));
        let back: Overview = serde_json::from_str(&json).unwrap();
        assert_eq!(back, overview);

        let alert = AlertSummary {
            alert_uuid: "u1".into(),
            agent_id: "a1".into(),
            severity: Severity::Critical as i32,
            category: "文件".into(),
            title: "标题".into(),
            detail: "详情".into(),
            occurred_at_unix: 10,
            received_at_unix: 11,
            status: AlertStatus::Open as i32,
            dedup_key: "k".into(),
            auto_action: String::new(),
            attack: vec!["T1486".into()],
        };
        let json = serde_json::to_string(&alert).unwrap();
        let back: AlertSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(back, alert);
    }
}

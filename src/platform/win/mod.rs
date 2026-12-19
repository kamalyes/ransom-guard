//! Windows 平台实现 / Windows platform implementation

pub mod collect;
pub mod patches;
pub mod persist;
pub mod posture;
pub mod process;
pub mod response;

pub fn platform_name() -> &'static str {
    "windows"
}

pub fn supported() -> bool {
    true
}

pub use collect::collect_snapshot;
pub use persist::persistence_watch_dirs;
pub use patches::{install_patches, scan_patches};
pub use posture::collect_posture;
pub use process::{
    kill_process, process_alive, process_identity, process_suspended, resume_process,
    suspend_process,
};
pub use response::{block_ip, reveal_path, unblock_ip, unshare_path};

/// 读取代码签名（仅 macOS 支持，Windows 返回 None）
pub fn inspect_code_signature(_path: &str) -> Option<crate::model::CodeSignature> {
    None
}

/// 可执行文件 SHA-256（仅 macOS 支持，Windows 返回 None）
pub fn binary_sha256(_path: &str) -> Option<String> {
    None
}

/// 叶子签名证书 SHA-256（仅 macOS 支持，Windows 返回 None）
pub fn leaf_cert_sha256(_path: &str) -> Option<String> {
    None
}

/// 当前平台是否支持代码签名读取
pub fn signature_supported() -> bool {
    false
}

/// EndpointSecurity 状态描述
pub fn esf_status() -> String {
    "当前平台不支持 EndpointSecurity".into()
}

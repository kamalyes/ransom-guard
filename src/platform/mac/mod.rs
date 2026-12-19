//! macOS 平台实现 / macOS platform implementation
//!
//! 采集全部使用被 SIP 保护的绝对路径系统工具，避免 PATH 劫持：
//! - `proc.rs`：`/bin/ps` 进程采集、`libproc` / `libc` FFI 进程镜像校验与存活探测
//! - `net.rs`：`/usr/sbin/lsof` TCP Established 连接与归属进程
//! - `plist.rs`：用户/系统 LaunchAgents、LaunchDaemons 持久化项解析
//! - `fs.rs`：持久化监听目录
//! - `response.rs`：结束进程身份校验与 `/sbin/route` 黑洞封禁

pub mod activity;
pub mod collect;
pub mod esf;
pub mod fs;
pub mod net;
pub mod patches;
pub mod plist;
pub mod posture;
pub mod proc;
pub mod response;
pub mod signature;

pub fn platform_name() -> &'static str {
    "macos"
}

pub fn supported() -> bool {
    true
}

pub use collect::collect_snapshot;
pub use fs::persistence_watch_dirs;
pub use patches::{install_patches, scan_patches};
pub use posture::collect_posture;
pub use proc::{process_alive, process_identity, process_suspended};
pub use response::{
    block_ip, kill_process, resume_process, reveal_path, suspend_process, unblock_ip, unshare_path,
};

/// 读取代码签名（macOS 实现）
pub fn inspect_code_signature(path: &str) -> Option<crate::model::CodeSignature> {
    signature::inspect(std::path::Path::new(path))
}

/// 可执行文件 SHA-256（macOS 实现，带缓存）
pub fn binary_sha256(path: &str) -> Option<String> {
    signature::binary_sha256(std::path::Path::new(path))
}

/// 叶子签名证书 SHA-256（macOS 实现，带缓存）
pub fn leaf_cert_sha256(path: &str) -> Option<String> {
    signature::leaf_cert_sha256(std::path::Path::new(path))
}

/// 是否支持代码签名读取
pub fn signature_supported() -> bool {
    true
}

/// ESF 状态
pub fn esf_status() -> String {
    esf::status()
}

/// macOS 使用 EndpointSecurity，不涉及 minifilter
pub fn minifilter_status() -> String {
    "macOS 使用 EndpointSecurity（RansomGuardESF），不需要 minifilter".into()
}

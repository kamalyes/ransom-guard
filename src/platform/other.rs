//! 其它平台降级实现 / Fallback implementation for other platforms

use crate::engine::respond::guard;
use crate::domain::{Snapshot, SystemPosture};

pub fn platform_name() -> &'static str {
    "other"
}

pub fn supported() -> bool {
    false
}

pub fn collect_snapshot() -> Result<Snapshot, String> {
    Ok(Snapshot::default())
}

pub fn collect_posture() -> Result<SystemPosture, String> {
    Ok(SystemPosture::default())
}

pub fn kill_process(pid: u32, _expected_exe: Option<&str>) -> Result<String, String> {
    guard::ensure_killable(pid, _expected_exe)?;
    Err(format!("当前平台不支持结束进程 PID {pid}"))
}

pub fn suspend_process(pid: u32, _expected_exe: Option<&str>) -> Result<String, String> {
    guard::ensure_killable(pid, _expected_exe)?;
    Err(format!("当前平台不支持挂起进程 PID {pid}"))
}

pub fn resume_process(pid: u32, _expected_exe: Option<&str>) -> Result<String, String> {
    Err(format!("当前平台不支持恢复进程 PID {pid}"))
}

pub fn process_suspended(_pid: u32) -> Option<bool> {
    None
}

pub fn block_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    Err(format!("当前平台不支持封禁出站 IP {ip}"))
}

pub fn unblock_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    Err(format!("当前平台不支持解除封禁 IP {ip}"))
}

pub fn unshare_path(_path: &str) -> Result<String, String> {
    Err("当前平台不支持取消共享".into())
}

pub fn reveal_path(_path: &str) -> Result<String, String> {
    Err("当前平台不支持打开位置".into())
}

pub fn scan_patches() -> Result<crate::domain::PatchScan, String> {
    Err("当前平台不支持自动打补丁".into())
}

pub fn install_patches() -> Result<crate::domain::PatchInstall, String> {
    Err("当前平台不支持自动打补丁".into())
}

pub fn persistence_watch_dirs() -> Vec<String> {
    Vec::new()
}

pub fn process_alive(_pid: u32) -> bool {
    false
}

pub fn process_identity(_pid: u32) -> Option<(String, String)> {
    None
}

/// 读取代码签名（仅 macOS 支持，其他平台返回 None）
pub fn inspect_code_signature(_path: &str) -> Option<crate::domain::CodeSignature> {
    None
}

/// 可执行文件 SHA-256（仅 macOS 支持，其他平台返回 None）
pub fn binary_sha256(_path: &str) -> Option<String> {
    None
}

/// 叶子签名证书 SHA-256（仅 macOS 支持，其他平台返回 None）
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

pub fn minifilter_status() -> String {
    "当前平台不支持内核级文件拦截".into()
}

pub fn minifilter_reload() -> Result<String, String> {
    Err("当前平台不支持 minifilter".into())
}

pub fn start_minifilter_events(
    _shared: std::sync::Arc<std::sync::Mutex<crate::engine::state::Shared>>,
) {
}

pub fn disable_persistence(_service: &crate::domain::ServiceInfo) -> Result<String, String> {
    Err("当前平台不支持持久化项处置".into())
}

pub fn watch_targets(dirs: &[String]) -> Vec<(String, bool)> {
    dirs.iter().map(|d| (d.clone(), true)).collect()
}

pub fn canary_dirs(dirs: &[String]) -> Vec<String> {
    dirs.to_vec()
}

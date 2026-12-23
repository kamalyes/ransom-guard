//! 平台抽象层 / Platform abstraction layer
//!
//! 统一封装各操作系统的采集与响应能力，保证检测引擎与 UI 与平台解耦：
//! - `win/`：PowerShell/CIM 采集 + Win32 进程身份校验 + taskkill/netsh
//! - `mac/`：ps/lsof 采集 + libproc 身份校验 + kill/route 黑洞封禁
//! - `other.rs`：其它平台降级实现（仅演示与 UI 预览）

use crate::model::{CodeSignature, Snapshot, SystemPosture};

pub mod autostart;

#[cfg(target_os = "windows")]
mod win;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod other;

#[cfg(target_os = "windows")]
use win as imp;
#[cfg(target_os = "macos")]
use mac as imp;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use other as imp;

/// 当前运行平台标识，用于 UI 展示与日志
pub fn platform_name() -> &'static str {
    match imp::platform_name() {
        "windows" => "Windows",
        "macos" => "macOS",
        other => other,
    }
}

/// 当前平台是否支持真实采集与处置（Windows / macOS）
pub fn supported() -> bool {
    imp::supported()
}

/// 采集一次系统快照（进程 / 连接 / 服务与持久化项）
pub fn collect_snapshot() -> Result<Snapshot, String> {
    imp::collect_snapshot()
}

/// 采集主机安全基线（补丁 / 暴露面 / 防护状态），由采集服务低频缓存
pub fn collect_posture() -> Result<SystemPosture, String> {
    imp::collect_posture()
}

/// 安全结束进程：先校验受保护进程、再校验 PID 当前镜像路径，避免误杀与 PID 复用
pub fn kill_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    imp::kill_process(pid, expected_exe)
}

/// 挂起进程（SIGSTOP）：冻结其全部行为但不销毁现场，可随时恢复
pub fn suspend_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    imp::suspend_process(pid, expected_exe)
}

/// 恢复被挂起的进程（SIGCONT）
pub fn resume_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    imp::resume_process(pid, expected_exe)
}

/// 查询进程是否处于挂起状态；不支持的平台返回 None
pub fn process_suspended(pid: u32) -> Option<bool> {
    imp::process_suspended(pid)
}

/// 安全封禁出站 IP：校验 IP 合法性后执行平台防火墙/路由封禁
pub fn block_ip(ip: &str) -> Result<String, String> {
    imp::block_ip(ip)
}

/// 解除出站 IP 封禁（Decision 到期或手动撤销）
pub fn unblock_ip(ip: &str) -> Result<String, String> {
    imp::unblock_ip(ip)
}

/// 取消与路径关联的网络共享（macOS 移除共享点 / Windows 移除 SMB 共享）
pub fn unshare_path(path: &str) -> Result<String, String> {
    imp::unshare_path(path)
}

/// 在系统文件管理器中定位文件
pub fn reveal_path(path: &str) -> Result<String, String> {
    imp::reveal_path(path)
}

/// 扫描当前系统可用补丁 / 更新
pub fn scan_patches() -> Result<crate::model::PatchScan, String> {
    imp::scan_patches()
}

/// 安装当前系统全部可用补丁 / 更新（通常需要管理员 / root 权限）
pub fn install_patches() -> Result<crate::model::PatchInstall, String> {
    imp::install_patches()
}

/// 监听持久化目录（macOS LaunchAgents / LaunchDaemons，Windows 无文件级持久化目录）
pub fn persistence_watch_dirs() -> Vec<String> {
    imp::persistence_watch_dirs()
}

/// 判断 PID 对应进程是否存活（用于单实例锁的陈旧锁清理）
pub fn process_alive(pid: u32) -> bool {
    imp::process_alive(pid)
}

/// 查询 PID 的进程名与可执行文件路径（用于诱饵访问/攻击进程归因）
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    imp::process_identity(pid)
}

/// 读取可执行文件代码签名（仅 macOS 支持，其他平台返回 None）
pub fn inspect_code_signature(path: &str) -> Option<CodeSignature> {
    imp::inspect_code_signature(path)
}

/// 可执行文件 SHA-256（带缓存，仅 macOS 实现；其他平台返回 None）
pub fn binary_sha256(path: &str) -> Option<String> {
    imp::binary_sha256(path)
}

/// 叶子签名证书 SHA-256（带缓存，仅 macOS 实现；其他平台返回 None）
pub fn leaf_cert_sha256(path: &str) -> Option<String> {
    imp::leaf_cert_sha256(path)
}

/// 当前平台是否支持代码签名读取
pub fn signature_supported() -> bool {
    imp::signature_supported()
}

/// EndpointSecurity 状态描述
pub fn esf_status() -> String {
    imp::esf_status()
}

/// Windows minifilter 内核拦截状态（macOS 使用 EndpointSecurity）
pub fn minifilter_status() -> String {
    imp::minifilter_status()
}

/// 通知 Windows minifilter 重载策略
pub fn minifilter_reload() -> Result<String, String> {
    imp::minifilter_reload()
}

/// 启动 Windows minifilter 内核拦截事件接收（其它平台为空实现）
pub fn start_minifilter_events(shared: std::sync::Arc<std::sync::Mutex<crate::model::Shared>>) {
    imp::start_minifilter_events(shared)
}

/// 禁用 / 移除持久化项：Windows 服务停止并置为 disabled，macOS launchd 项 bootout 并重命名 plist
pub fn disable_persistence(service: &crate::model::ServiceInfo) -> Result<String, String> {
    imp::disable_persistence(service)
}

/// 展开监控目标：Windows 盘根拆分为各顶层目录，跳过 Windows / 回收站等系统目录
pub fn watch_targets(dirs: &[String]) -> Vec<(String, bool)> {
    imp::watch_targets(dirs)
}

/// 蜜罐部署目录：Windows 盘根追加用户目录，避免无权限写盘根导致诱饵部署失败
pub fn canary_dirs(dirs: &[String]) -> Vec<String> {
    imp::canary_dirs(dirs)
}

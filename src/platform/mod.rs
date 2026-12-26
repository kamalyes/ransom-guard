//! 平台抽象层 / Platform abstraction layer
//!
//! 统一封装各操作系统的采集与响应能力，保证检测引擎与 UI 与平台解耦：
//! - `win/`：PowerShell/CIM 采集 + Win32 进程身份校验 + taskkill/netsh
//! - `mac/`：ps/lsof 采集 + libproc 身份校验 + kill/route 黑洞封禁
//! - `other.rs`：其它平台降级实现（仅演示与 UI 预览）

use crate::domain::{CodeSignature, Snapshot, SystemPosture};

pub mod autostart;
pub mod backup;
pub mod dump;
pub mod memory;
pub mod fs;
pub mod installer;
pub mod keepalive;
pub mod logins;
pub mod arp;
pub mod clipboard;
pub mod usb_hid;
pub mod startup;
pub mod tcc;
pub mod drivers;
pub mod dns;
pub mod sensors;
pub mod machine;
pub mod notify;
pub mod paths;
pub mod origin;
pub mod procinfo;
pub mod proc_audit;
pub mod restore_points;
pub mod sign;
pub mod tamper;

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

/// 用系统默认程序打开网址（浏览器）
pub fn open_url(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let out = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let out = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let out = std::process::Command::new("xdg-open").arg(url).spawn();
    out.map(|_| ())
}

/// 当前进程是否以 root 运行（macOS / Linux；以 LaunchDaemon 安装的守护进程即是）
#[cfg(unix)]
pub fn is_root() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid 无参数、不会失败
    unsafe { geteuid() == 0 }
}

/// Windows 目录（%SystemRoot%）；环境变量缺失或被改成相对路径时回落到 C:\Windows
pub fn windows_dir() -> std::path::PathBuf {
    std::env::var_os("SystemRoot").map(std::path::PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| r"C:\Windows".into())
}

/// Windows 系统目录下的路径（%SystemRoot%\System32\…）
pub fn system32(rel: &str) -> std::path::PathBuf {
    windows_dir().join("System32").join(rel)
}

/// 系统自带工具：按 [`system32`] 绝对路径启动（不走 PATH，防同名程序劫持），不弹控制台窗口
pub fn system_tool(rel: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(system32(rel));
    no_console_window(&mut cmd);
    cmd
}

/// 运行一段 PowerShell：系统自带 5.1（绝对路径，不走 PATH）、不弹窗口、跳过配置文件与执行策略、不读标准输入。
/// 返回原始输出，由调用方决定退出码非 0 算不算失败（如 Get-WinEvent 查不到事件也会以 1 退出）；非 Windows 返回错误
pub fn powershell(script: &str) -> Result<std::process::Output, String> {
    #[cfg(target_os = "windows")]
    {
        system_tool(r"WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("启动 PowerShell 失败: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = script;
        Err("PowerShell 仅在 Windows 上可用".into())
    }
}

/// 子进程不弹控制台窗口（Windows 设置 CREATE_NO_WINDOW，其它平台无操作）
pub fn no_console_window(cmd: &mut std::process::Command) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = cmd;
}

/// 拉起一个约 30 秒后自行退出的无害子进程，用于自检挂起 / 恢复 / 结束链路
pub fn spawn_idle_child() -> std::io::Result<std::process::Child> {
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "ping -n 30 127.0.0.1 > NUL"]);
        c
    };
    #[cfg(not(target_os = "windows"))]
    let mut cmd = {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", "sleep 30"]);
        c
    };
    cmd.spawn()
}

/// 是否支持原生 EndpointSecurity 客户端（仅 macOS）
pub const HAS_NATIVE_ESF: bool = cfg!(target_os = "macos");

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
    imp::collect_posture().map(|mut p| {
        p.hosts_entries = read_hosts();
        p.browser_extensions = browser_extensions();
        p.browser_start_pages = browser_start_pages();
        p.wifi_security = wifi_security();
        p
    })
}

/// 各用户主目录（以 root / SYSTEM 运行时也能覆盖登录用户）
fn user_homes() -> Vec<std::path::PathBuf> {
    let base = if cfg!(windows) {
        std::path::PathBuf::from(std::env::var_os("SystemDrive").map(|d| format!("{}\\Users", d.to_string_lossy())).unwrap_or_else(|| r"C:\Users".into()))
    } else if cfg!(target_os = "macos") {
        "/Users".into()
    } else {
        "/home".into()
    };
    let mut homes: Vec<std::path::PathBuf> = crate::util::file::list_dir(&base).into_iter().filter(|p| p.is_dir()).collect();
    let me = paths::home_dir();
    if !homes.contains(&me) {
        homes.push(me);
    }
    homes
}

/// 当前连接的 Wi-Fi 加密方式
fn wifi_security() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/system_profiler").args(["SPAirPortDataType", "-json"]).output().ok()?;
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        j.get("SPAirPortDataType")?.as_array()?.iter().flat_map(|x| x.get("spairport_airport_interfaces").and_then(|v| v.as_array()).cloned().unwrap_or_default()).find_map(|i| {
            let mode = i.pointer("/spairport_current_network_information/spairport_security_mode")?.as_str()?;
            crate::engine::detect::wifi::normalize_macos(mode).map(String::from)
        })
    }
    #[cfg(target_os = "windows")]
    {
        let out = system_tool("netsh.exe")
            .args(["wlan", "show", "interfaces"])
            .output()
            .ok()?;
        crate::engine::detect::wifi::parse_netsh(&String::from_utf8_lossy(&out.stdout)).map(String::from)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Chromium 系浏览器的用户数据目录（相对用户主目录）
fn chromium_roots() -> &'static [(&'static str, &'static str)] {
    if cfg!(windows) {
        &[("Chrome", r"AppData\Local\Google\Chrome\User Data"), ("Edge", r"AppData\Local\Microsoft\Edge\User Data"), ("Brave", r"AppData\Local\BraveSoftware\Brave-Browser\User Data")]
    } else if cfg!(target_os = "macos") {
        &[("Chrome", "Library/Application Support/Google/Chrome"), ("Edge", "Library/Application Support/Microsoft Edge"), ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"), ("Chromium", "Library/Application Support/Chromium")]
    } else {
        &[("Chrome", ".config/google-chrome"), ("Edge", ".config/microsoft-edge"), ("Brave", ".config/BraveSoftware/Brave-Browser"), ("Chromium", ".config/chromium")]
    }
}

/// 各浏览器配置（Default / Profile N）的主页、启动页与默认搜索
fn browser_start_pages() -> Vec<crate::domain::BrowserStartPage> {
    let mut out: Vec<crate::domain::BrowserStartPage> = Vec::new();
    for home in user_homes() {
        for (browser, rel) in chromium_roots() {
            let Ok(profiles) = std::fs::read_dir(home.join(rel)) else { continue };
            for profile in profiles.flatten().map(|e| e.path()) {
                let Ok(raw) = std::fs::read(profile.join("Preferences")) else { continue };
                let Ok(json) = serde_json::from_slice::<serde_json::Value>(&raw) else { continue };
                for p in crate::engine::detect::browser_hijack::parse_preferences(browser, &json) {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

/// 扫描 Chromium 系浏览器各配置下已安装的扩展（每个扩展取一个版本目录）
fn browser_extensions() -> Vec<crate::domain::BrowserExtension> {
    let mut out = Vec::new();
    for home in user_homes() {
        for (browser, rel) in chromium_roots() {
            let Ok(profiles) = std::fs::read_dir(home.join(rel)) else { continue };
            for profile in profiles.flatten().map(|e| e.path()) {
                let Ok(exts) = std::fs::read_dir(profile.join("Extensions")) else { continue };
                for ext in exts.flatten() {
                    let id = ext.file_name().to_string_lossy().into_owned();
                    let Some(ver) = std::fs::read_dir(ext.path()).ok().and_then(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).max()) else { continue };
                    if let Some(e) = crate::engine::detect::browser_ext::read_manifest(browser, &id, &ver) {
                        if !out.iter().any(|o: &crate::domain::BrowserExtension| o.browser == e.browser && o.id == e.id) {
                            out.push(e);
                        }
                    }
                    if out.len() >= 500 {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// hosts 文件路径
pub fn hosts_path() -> std::path::PathBuf {
    if cfg!(windows) {
        system32(r"drivers\etc\hosts")
    } else {
        std::path::PathBuf::from("/etc/hosts")
    }
}

fn read_hosts() -> Vec<crate::domain::HostsEntry> {
    let bytes = std::fs::read(hosts_path()).unwrap_or_default();
    crate::engine::detect::hosts::parse(&String::from_utf8_lossy(&bytes[..bytes.len().min(2 * 1024 * 1024)]))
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
pub fn scan_patches() -> Result<crate::domain::PatchScan, String> {
    imp::scan_patches()
}

/// 安装当前系统全部可用补丁 / 更新（通常需要管理员 / root 权限）
pub fn install_patches() -> Result<crate::domain::PatchInstall, String> {
    imp::install_patches()
}

/// 监听持久化目录（macOS LaunchAgents / LaunchDaemons，Windows 无文件级持久化目录）
pub fn persistence_watch_dirs() -> Vec<String> {
    imp::persistence_watch_dirs()
}

/// macOS：所有进程的标准输入输出上的 TCP 套接字（`lsof -F` 字段输出，解析见 detect::reverse_shell）
#[cfg(target_os = "macos")]
pub fn stdio_sockets() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", "+c", "0", "-a", "-d", "0,1,2", "-i", "TCP", "-F", "pcfnT"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    // 没有任何匹配时 lsof 退出码为 1，输出为空，属正常
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// macOS：本机全部进程号
#[cfg(target_os = "macos")]
pub fn all_pids() -> Vec<u32> {
    mac::proc::all_pids()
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
pub fn start_minifilter_events(shared: std::sync::Arc<std::sync::Mutex<crate::engine::state::Shared>>) {
    imp::start_minifilter_events(shared)
}

/// 禁用 / 移除持久化项：Windows 服务停止并置为 disabled，macOS launchd 项 bootout 并重命名 plist
pub fn disable_persistence(service: &crate::domain::ServiceInfo) -> Result<String, String> {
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

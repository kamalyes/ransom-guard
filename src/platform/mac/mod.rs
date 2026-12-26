//! macOS 平台实现 / macOS platform implementation
//!
//! 采集全部使用被 SIP 保护的绝对路径系统工具，避免 PATH 劫持：
//! - `proc.rs`：`/bin/ps` 进程采集、`libproc` / `libc` FFI 进程镜像校验与存活探测
//! - `net.rs`：`/usr/sbin/lsof` TCP Established 连接与归属进程
//! - `plist.rs`：用户/系统 LaunchAgents、LaunchDaemons 持久化项解析
//! - `fs.rs`：持久化监听目录
//! - `keytap.rs`：键盘事件监听（CGEventTap）枚举，发现键盘记录器
//! - `response.rs`：结束进程身份校验与 `/sbin/route` 黑洞封禁

pub mod activity;
pub mod collect;
pub mod esf;
pub mod fs;
pub mod keytap;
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
pub fn inspect_code_signature(path: &str) -> Option<crate::domain::CodeSignature> {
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

/// macOS 不涉及 minifilter 策略重载
pub fn minifilter_reload() -> Result<String, String> {
    Err("macOS 使用 EndpointSecurity，不涉及 minifilter".into())
}

/// macOS 不涉及 minifilter 事件接收
pub fn start_minifilter_events(
    _shared: std::sync::Arc<std::sync::Mutex<crate::engine::state::Shared>>,
) {
}

/// 停用 launchd 持久化项：bootout 并重命名 plist，避免下次登录继续启动
pub fn disable_persistence(service: &crate::domain::ServiceInfo) -> Result<String, String> {
    use std::path::PathBuf;
    use std::process::Command;

    if service.start_mode != "launchd" {
        return Err(format!("{} 不是 launchd 持久化项", service.name));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut dirs = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(ref h) = home {
        dirs.push(h.join("Library/LaunchAgents"));
    }

    let mut found: Option<(PathBuf, bool)> = None;
    'outer: for dir in &dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let label = plist_label(&text).unwrap_or_default();
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if label == service.name || stem == service.name {
                let user = home
                    .as_ref()
                    .map(|h| path.starts_with(h))
                    .unwrap_or(false);
                found = Some((path, user));
                break 'outer;
            }
        }
    }
    let Some((plist, user)) = found else {
        return Err(format!("未找到 {} 对应的 launchd plist", service.name));
    };

    let domain = if user {
        let uid = Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "0".into());
        format!("gui/{uid}")
    } else {
        "system".into()
    };
    let target = if user {
        plist.to_string_lossy().to_string()
    } else {
        format!("system/{}", service.name)
    };
    let output = Command::new("launchctl")
        .args(["bootout", &domain, &target])
        .output()
        .map_err(|e| format!("执行 launchctl 失败: {e}"))?;

    let disabled = plist.with_extension("plist.disabled");
    if let Err(e) = std::fs::rename(&plist, &disabled) {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "bootout 已执行{}，但重命名 plist 失败（需管理员权限）: {e}",
            if stderr.is_empty() {
                String::new()
            } else {
                format!("（{stderr}）")
            }
        ));
    }
    Ok(format!(
        "已停用 launchd 项 {}（plist → {}）",
        service.name,
        disabled.display()
    ))
}

/// 读取 plist 中的 Label
fn plist_label(text: &str) -> Option<String> {
    let key = "<key>Label</key>";
    let idx = text.find(key)?;
    let after = &text[idx + key.len()..];
    let start = after.find("<string>")? + "<string>".len();
    let rest = &after[start..];
    let end = rest.find("</string>")?;
    let value = rest[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

pub fn watch_targets(dirs: &[String]) -> Vec<(String, bool)> {
    dirs.iter().map(|d| (d.clone(), true)).collect()
}

pub fn canary_dirs(dirs: &[String]) -> Vec<String> {
    dirs.to_vec()
}

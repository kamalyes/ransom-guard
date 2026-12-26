//! Windows 平台实现 / Windows platform implementation

pub mod collect;
pub mod minifilter;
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
pub fn inspect_code_signature(_path: &str) -> Option<crate::domain::CodeSignature> {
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

/// Windows minifilter 驱动状态：服务是否安装 / 运行，以及 fltmc 是否已加载
pub fn minifilter_status() -> String {
    use std::process::Command;

    let service = Command::new("sc")
        .args(["query", "RansomGuardMinifilter"])
        .output();
    let Ok(out) = service else {
        return "无法查询 minifilter 服务（sc 执行失败）".into();
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if text.contains("1060") || text.contains("不存在") || text.contains("does not exist") {
        return "未安装：运行 scripts/install-minifilter.ps1（需已签名的 RansomGuardMinifilter.sys）"
            .into();
    }
    let running = text.contains("RUNNING") || text.contains("正在运行");
    if !running {
        return "已安装但未运行：以管理员执行 fltmc load RansomGuardMinifilter".into();
    }
    match Command::new("fltmc").arg("filters").output() {
        Ok(f) => {
            let filters = format!(
                "{}{}",
                String::from_utf8_lossy(&f.stdout),
                String::from_utf8_lossy(&f.stderr)
            );
            if filters.contains("RansomGuardMinifilter") {
                "已加载并运行：内核级文件拦截生效".into()
            } else {
                "服务已启动，但 fltmc 未看到过滤器（可能签名 / altitude 导致加载失败）".into()
            }
        }
        Err(_) => "服务已启动；fltmc 不可用，无法确认过滤器是否挂载".into(),
    }
}

/// 通知 minifilter 驱动重载注册表策略
pub fn minifilter_reload() -> Result<String, String> {
    minifilter::reload_policy().map(|_| "已通知 minifilter 重载策略".to_string())
}

/// 启动 minifilter 内核拦截事件接收线程（驱动未加载时后台等待）
pub fn start_minifilter_events(shared: std::sync::Arc<std::sync::Mutex<crate::engine::state::Shared>>) {
    minifilter::start_event_receiver(shared);
}

/// 停止并禁用 Windows 服务，阻断中毒后的开机自启动
pub fn disable_persistence(service: &crate::domain::ServiceInfo) -> Result<String, String> {
    use std::process::Command;

    if service.name.trim().is_empty() {
        return Err("服务名为空，拒绝处置".into());
    }
    let _ = Command::new("sc").args(["stop", &service.name]).output();
    let output = Command::new("sc")
        .args(["config", &service.name, "start=", "disabled"])
        .output()
        .map_err(|e| format!("执行 sc 失败: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "禁用服务 {} 失败（需管理员权限）{}",
            service.name,
            if stderr.is_empty() {
                String::new()
            } else {
                format!("：{stderr}")
            }
        ));
    }
    Ok(format!("已停止并禁用服务 {}", service.name))
}

fn is_drive_root(path: &str) -> bool {
    let t = path.trim().replace('/', "\\");
    let b = t.as_bytes();
    b.len() == 3 && b[1] == b':' && b[2] == b'\\'
}

/// 盘根拆分为顶层目录，跳过 Windows / 回收站 / 恢复分区等系统目录，降低全盘监控开销
pub fn watch_targets(dirs: &[String]) -> Vec<(String, bool)> {
    use std::path::Path;

    const SKIP: &[&str] = &[
        "windows",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "$winreagent",
        "config.msi",
        "perflogs",
        "documents and settings",
    ];
    let mut out = Vec::new();
    for d in dirs {
        if !is_drive_root(d) {
            out.push((d.clone(), true));
            continue;
        }
        // 盘根文件（少量）非递归监听，数据目录逐个递归监听
        out.push((d.clone(), false));
        if let Ok(entries) = std::fs::read_dir(Path::new(d.trim())) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if SKIP.contains(&name.as_str()) {
                    continue;
                }
                out.push((path.to_string_lossy().to_string(), true));
            }
        }
    }
    out
}

/// 盘根无法写诱饵时补充用户目录；这些目录位于已监控的盘根之下，事件仍会被捕获
pub fn canary_dirs(dirs: &[String]) -> Vec<String> {
    use std::path::PathBuf;

    let mut out = dirs.to_vec();
    if !dirs.iter().any(|d| is_drive_root(d)) {
        return out;
    }
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return out;
    };
    for name in ["Desktop", "Documents", "Downloads", "Pictures"] {
        let path = PathBuf::from(&profile).join(name);
        if path.is_dir() {
            let text = path.to_string_lossy().to_string();
            if !out.iter().any(|x| x.eq_ignore_ascii_case(&text)) {
                out.push(text);
            }
        }
    }
    out
}

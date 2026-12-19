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

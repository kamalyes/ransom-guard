//! 守护进程保活注册状态 / Daemon keep-alive registration
//!
//! macOS 看 LaunchDaemon plist 是否带 `--watchdog` 与 `KeepAlive`，Windows 看计划任务 `RansomGuard`。
#![allow(unused_imports)]

use std::path::Path;

/// 检查安装脚本是否注册了「被杀后自动拉起」的保活服务
pub fn status() -> (Option<bool>, String) {
    #[cfg(target_os = "macos")]
    {
        let plist = Path::new("/Library/LaunchDaemons/com.kamalyes.ransom-guard.plist");
        if !plist.exists() {
            return (
                None,
                "未检测到 LaunchDaemon（开发运行或未安装）：被杀后不会自动拉起".to_string(),
            );
        }
        let text = std::fs::read_to_string(plist).unwrap_or_default();
        let watchdog = text.contains("--watchdog");
        let keepalive = text.contains("<key>KeepAlive</key>");
        (
            Some(watchdog && keepalive),
            format!(
                "LaunchDaemon 已注册 · watchdog={} · KeepAlive={}：进程被杀后由 launchd 3 秒内重新拉起",
                if watchdog { "是" } else { "否" },
                if keepalive { "是" } else { "否" }
            ),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", "RansomGuard"])
            .output();
        match out {
            Ok(o) if o.status.success() => (
                Some(true),
                "计划任务 RansomGuard 已注册（watchdog 保活）：进程被杀后自动重启".to_string(),
            ),
            _ => (
                None,
                "未检测到计划任务 RansomGuard（开发运行或未安装）：被杀后不会自动拉起".to_string(),
            ),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        (
            None,
            "当前平台未提供保活服务集成，建议配合 systemd 等外部守护".to_string(),
        )
    }
}

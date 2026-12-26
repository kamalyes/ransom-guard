//! 自我防护 / Self-protection
//!
//! 防止其它应用删除、卸载或篡改 RansomGuard 程序与自启配置。文件锁的系统实现见
//! [`crate::platform::tamper`]；本模块负责状态说明与运行期守护线程（周期检查并恢复文件锁），
//! 关闭自我防护或卸载需验证授权码。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::state::Shared;
pub use crate::platform::tamper::{apply_protection, is_installed_location, protect_targets, remove_protection};

/// 当前自我防护状态说明（供界面展示）
pub fn status_text(enabled: bool, demo: bool) -> String {
    if !enabled {
        return "已关闭".to_string();
    }
    if demo {
        return "演示模式不启用文件锁".to_string();
    }
    if is_installed_location() {
        "已启用（程序与自启项不可被其它应用删除）".to_string()
    } else {
        "已启用（当前为开发路径，跳过文件锁，安装后生效）".to_string()
    }
}

/// 启动后台自我防护守护线程：按配置周期施加/恢复保护
pub fn start_guard(shared: Arc<Mutex<Shared>>) {
    std::thread::spawn(move || {
        let mut last_state = String::new();
        loop {
            let (enabled, demo) = {
                let s = shared.lock().unwrap();
                (s.settings.self_protect, s.settings.demo)
            };
            if enabled && !demo && is_installed_location() {
                let msg = match apply_protection() {
                    Ok(detail) => format!("自我防护已生效：{detail}"),
                    Err(e) => format!("自我防护施加失败：{e}"),
                };
                if msg != last_state {
                    if let Ok(mut s) = shared.lock() {
                        s.log(msg.clone());
                    }
                    last_state = msg;
                }
            } else if !enabled {
                last_state.clear();
            }
            std::thread::sleep(Duration::from_secs(crate::platform::tamper::RECHECK_SECS));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_binary_is_not_treated_as_installed_location() {
        std::env::remove_var("RANSOM_GUARD_SELF_PROTECT_FORCE");
        let exe = std::env::current_exe().unwrap();
        let s = exe.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if s.contains("/applications/") {
            return;
        }
        assert!(!is_installed_location());
    }

    #[test]
    fn status_text_reflects_modes() {
        assert_eq!(status_text(false, false), "已关闭");
        assert!(status_text(true, true).contains("演示模式"));
        assert!(status_text(true, false).contains("自我") || status_text(true, false).contains("文件锁"));
    }
}

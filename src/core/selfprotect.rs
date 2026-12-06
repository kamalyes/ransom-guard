//! 自我防护 / Self-protection
//!
//! 防止其它应用删除、卸载或篡改 RansomGuard 程序与自启配置：
//! - macOS：对 `.app` 程序包与 LaunchDaemon plist 施加 `chflags schg`（root）或 `uchg` 不可变标记
//! - Windows：对安装目录递归添加拒绝删除 / 删除子项 / 修改 ACL 的 deny ACE（`icacls`）
//! - 运行期守护线程周期检查并恢复不可变标记；关闭自我防护或卸载需验证授权码

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::model::Shared;

/// 是否运行在正式安装位置（开发构建位于 target/ 时不做文件锁，避免阻塞重新编译）
pub fn is_installed_location() -> bool {
    if std::env::var("RANSOM_GUARD_SELF_PROTECT_FORCE").ok().as_deref() == Some("1") {
        return true;
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let s = exe.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    #[cfg(target_os = "macos")]
    {
        s.contains("/applications/") && s.contains(".app/")
    }
    #[cfg(target_os = "windows")]
    {
        (s.contains("/program files/ransomguard/") || s.contains("/program files (x86)/ransomguard/"))
            && s.ends_with("ransom-guard.exe")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = s;
        false
    }
}

/// 当前程序对应的受保护路径列表
pub fn protect_targets() -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = Vec::new();
    let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) else {
        return targets;
    };
    #[cfg(target_os = "macos")]
    {
        // 向上找到 .app 程序包根目录
        let mut cur = Some(exe.as_path());
        while let Some(p) = cur {
            if p.extension().and_then(|e| e.to_str()) == Some("app") {
                targets.push(p.to_path_buf());
                break;
            }
            cur = p.parent();
        }
        if targets.is_empty() {
            targets.push(exe.clone());
        }
        for plist in [
            "/Library/LaunchDaemons/com.kamalyes.ransom-guard.plist",
            "/Library/LaunchAgents/com.kamalyes.ransom-guard.plist",
        ] {
            let p = PathBuf::from(plist);
            if p.exists() {
                targets.push(p);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(parent) = exe.parent() {
            targets.push(parent.to_path_buf());
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = exe;
    }
    targets
}

#[cfg(target_os = "macos")]
fn is_root() -> bool {
    std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn chflags(flag: &str, path: &std::path::Path) -> Result<(), String> {
    let out = std::process::Command::new("/usr/bin/chflags")
        .arg("-R")
        .arg(flag)
        .arg(path)
        .output()
        .map_err(|e| format!("执行 chflags 失败: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "chflags {flag} {} 失败: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// 对目标施加自我防护，返回生效说明
pub fn apply_protection() -> Result<String, String> {
    let targets = protect_targets();
    if targets.is_empty() {
        return Err("未找到需要保护的安装路径".into());
    }
    #[cfg(target_os = "macos")]
    {
        let preferred = if is_root() { "schg" } else { "uchg" };
        let mut applied = Vec::new();
        for t in &targets {
            match chflags(preferred, t) {
                Ok(_) => applied.push(format!("{} ({preferred})", t.display())),
                Err(e) if preferred == "schg" => {
                    chflags("uchg", t).map_err(|e2| format!("{e}；{e2}"))?;
                    applied.push(format!("{} (uchg)", t.display()));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(applied.join("、"))
    }
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let mut applied = Vec::new();
        for t in &targets {
            let out = Command::new("icacls")
                .arg(t)
                .args([
                    "/deny",
                    "*S-1-1-0:(OI)(CI)(DE,DC,WDAC,WO)",
                    "/T",
                    "/C",
                    "/Q",
                ])
                .output()
                .map_err(|e| format!("执行 icacls 失败: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "设置目录保护失败 {}: {}",
                    t.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            applied.push(t.display().to_string());
        }
        Ok(applied.join("、"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = targets;
        Err("当前平台不支持自我防护".into())
    }
}

/// 解除自我防护（关闭功能或授权卸载时调用）
pub fn remove_protection() -> Result<(), String> {
    let targets = protect_targets();
    #[cfg(target_os = "macos")]
    {
        let mut last_err = None;
        for t in &targets {
            // 先清 uchg 再清 schg，兼容不同编辑器/拷贝来源
            let _ = chflags("nouchg", t);
            if let Err(e) = chflags("noschg", t) {
                if t.exists() {
                    last_err = Some(e);
                }
            }
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        for t in &targets {
            if !t.exists() {
                continue;
            }
            let out = Command::new("icacls")
                .arg(t)
                .args(["/remove:d", "*S-1-1-0", "/T", "/C", "/Q"])
                .output()
                .map_err(|e| format!("执行 icacls 失败: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "解除目录保护失败 {}: {}",
                    t.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = targets;
        Ok(())
    }
}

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
            let interval = if cfg!(target_os = "windows") { 30 } else { 15 };
            std::thread::sleep(Duration::from_secs(interval));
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

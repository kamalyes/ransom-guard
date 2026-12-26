//! 登录自启界面 / Launch GUI at login
//!
//! 只负责「用户登录后打开界面」，后台守护由安装脚本注册的 LaunchDaemon（macOS）
//! 或 SYSTEM 计划任务（Windows）负责，两者互不影响

use std::path::PathBuf;

#[cfg(target_os = "macos")]
const MAC_LABEL: &str = "com.kamalyes.ransom-guard.gui";
#[cfg(target_os = "windows")]
const WIN_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WIN_RUN_NAME: &str = "RansomGuard";

/// 安装目录中的界面程序（升级后路径固定，优先使用）
pub fn installed_gui() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let app = PathBuf::from("/Applications/Ransom Guard.app");
        let exe = app.join("Contents/MacOS/ransom-guard");
        if exe.is_file() {
            return Some(app);
        }
    }
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let exe = PathBuf::from(base).join("RansomGuard").join("ransom-guard.exe");
        if exe.is_file() {
            return Some(exe);
        }
    }
    std::env::current_exe().ok()
}

#[cfg(target_os = "macos")]
fn agent_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{MAC_LABEL}.plist"))
    })
}

#[cfg(target_os = "macos")]
fn plist(exe: &std::path::Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{MAC_LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>--background</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
"#,
        exe.display()
    )
}

/// 应用「登录时打开界面」设置：写入或移除自启项，失败只返回错误由调用方提示
pub fn apply(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let path = agent_path().ok_or("未找到用户目录，无法写入登录自启项")?;
        if !enabled {
            // 先尝试卸载已加载项，再删文件；两者都可能不存在，忽略失败
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &format!("gui/{}/{MAC_LABEL}", uid())])
                .output();
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| format!("移除登录自启项失败: {e}"))?;
            }
            return Ok(());
        }
        let app = installed_gui().ok_or("无法定位界面程序路径")?;
        let launcher = if app.extension().and_then(|e| e.to_str()) == Some("app") {
            app.join("Contents/MacOS/ransom-guard")
        } else {
            app
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
        }
        std::fs::write(&path, plist(&launcher))
            .map_err(|e| format!("写入登录自启项失败: {e}"))?;
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        if enabled {
            let app = installed_gui().ok_or("无法定位界面程序路径")?;
            let value = format!("\"{}\" --background", app.display());
            let out = std::process::Command::new("reg")
                .args([
                    "add",
                    WIN_RUN_KEY,
                    "/v",
                    WIN_RUN_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ])
                .output()
                .map_err(|e| format!("写入登录启动项失败: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "写入登录启动项失败：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            return Ok(());
        }
        // 删除不存在的值会报错，直接忽略
        let _ = std::process::Command::new("reg")
            .args(["delete", WIN_RUN_KEY, "/v", WIN_RUN_NAME, "/f"])
            .output();
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = enabled;
        Err("当前平台不支持登录自启界面".into())
    }
}

#[cfg(target_os = "macos")]
fn uid() -> u32 {
    // 通过 id -u 取当前用户 UID，避免引入 libc 依赖
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(501)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_gui_prefers_install_dir_then_current_exe() {
        let gui = installed_gui();
        assert!(gui.is_some(), "至少应回退到当前可执行文件");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plist_contains_label_run_at_load_and_absolute_path() {
        let text = plist(std::path::Path::new(
            "/Applications/Ransom Guard.app/Contents/MacOS/ransom-guard",
        ));
        assert!(text.contains(MAC_LABEL));
        assert!(text.contains("<key>RunAtLoad</key><true/>"));
        assert!(text.contains("<key>KeepAlive</key><false/>"));
        assert!(text.contains("Aqua"));
        assert!(text.contains("/Applications/Ransom Guard.app/Contents/MacOS/ransom-guard"));
    }
}

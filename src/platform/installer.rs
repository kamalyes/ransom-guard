//! 安装包落地 / Installing a release package
//!
//! - macOS：`ditto` 解压，`osascript ... with administrator privileges` 执行 `install-macos.sh`
//! - Windows：`Expand-Archive` 解压，`Start-Process -Verb RunAs` 执行 `install-windows.ps1`
//!
//! 下载、校验、进度与 hook 编排在 [`crate::services::update`]；这里只做与系统相关的部分。
#![allow(unused_imports)]

use crate::util::text::tail_trimmed as tail;

/// 当前平台对应的发布包关键字（与 scripts/package-release.sh 的命名保持一致）
pub fn platform_key() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Windows-x64"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macOS-arm64"
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        "macOS-x64"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "Linux-x64"
    }
}

/// 当前平台是否支持应用内覆盖安装
pub fn install_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

pub fn hook_command(path: &std::path::Path) -> std::process::Command {
    use std::process::Command;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    #[cfg(target_os = "windows")]
    {
        if ext == "ps1" {
            let mut c = Command::new("powershell");
            c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(path);
            return c;
        }
        if ext == "cmd" || ext == "bat" {
            let mut c = Command::new("cmd");
            c.arg("/C").arg(path);
            return c;
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if ext == "sh" || ext == "bash" || ext == "zsh" {
            let shell = if ext == "zsh" { "zsh" } else { "bash" };
            let mut c = Command::new(shell);
            c.arg(path);
            return c;
        }
    }
    let _ = ext;
    Command::new(path)
}

pub fn find_file(dir: &std::path::Path, name: &str, depth: usize) -> Option<std::path::PathBuf> {
    if depth == 0 {
        return None;
    }
    let mut subdirs = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
        if path.is_dir() {
            subdirs.push(path);
        }
    }
    subdirs
        .into_iter()
        .find_map(|d| find_file(&d, name, depth - 1))
}

#[cfg(target_os = "macos")]
fn shell_quote(path: &std::path::Path) -> String {
    let s = path.display().to_string();
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn apple_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// 安装脚本会结束当前进程，界面交给独立子进程延时拉起，避免升级后桌面空窗
pub fn spawn_delayed_launcher(delay_secs: u64) {
    let Some(target) = crate::platform::autostart::installed_gui() else {
        return;
    };
    #[cfg(target_os = "macos")]
    {
        let app = if target.extension().and_then(|e| e.to_str()) == Some("app") {
            target
        } else {
            target.parent().map(|p| p.to_path_buf()).unwrap_or(target)
        };
        let cmd = format!("sleep {delay_secs}; open {}", shell_quote(&app));
        let _ = std::process::Command::new("sh")
            .args(["-c", &cmd])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let ps = format!(
            "Start-Sleep -Seconds {delay_secs}; Start-Process -FilePath '{}'",
            target.display().to_string().replace('\'', "''")
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = delay_secs;
        let _ = target;
    }
}

/// 提权 shell 里执行 hook 的命令行（.sh/.bash/.zsh 用解释器，其他直接执行）
#[cfg(target_os = "macos")]
fn hook_shell_invocation(path: &std::path::Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let quoted = shell_quote(path);
    match ext.as_str() {
        "sh" | "bash" => format!("bash {quoted}"),
        "zsh" => format!("zsh {quoted}"),
        _ => quoted,
    }
}

/// 提权 shell 的环境变量前缀：RG_STAGE 与升级上下文
#[cfg(target_os = "macos")]
fn hook_env_prefix(stage: &str, env: &[(&str, String)]) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let mut out = format!("RG_STAGE={}", quote(stage));
    for (k, v) in env {
        out.push_str(&format!(" {k}={}", quote(v)));
    }
    out
}

/// 解压安装包并请求管理员权限覆盖安装；升级后 hook 内嵌在同一次提权命令里执行
/// （安装脚本会结束旧进程，必须由提权 shell 继续接棒）
pub fn install(
    zip: &std::path::Path,
    post_hook: &str,
    env: &[(&str, String)],
) -> Result<String, String> {
    use std::process::Command;
    #[cfg(target_os = "macos")]
    {
        let dir = std::env::temp_dir().join(format!("ransom-guard-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败: {e}"))?;
        let st = Command::new("ditto")
            .arg("-x")
            .arg("-k")
            .arg(zip)
            .arg(&dir)
            .status()
            .map_err(|e| format!("解压安装包失败: {e}"))?;
        if !st.success() {
            return Err("解压安装包失败（ditto 退出异常）".into());
        }
        let script = find_file(&dir, "install-macos.sh", 3)
            .ok_or("安装包内未找到 install-macos.sh，请打开下载页手动安装")?;
        let mut cmdline = format!("bash {}", shell_quote(&script));
        let hook = post_hook.trim();
        if !hook.is_empty() {
            let hook_cmd = hook_shell_invocation(std::path::Path::new(hook));
            // hook 失败只留标记并保留 0 退出码：安装已生效，不应让用户误以为整体失败
            cmdline = format!(
                "{} && ( {} {} || echo 'RG_POST_HOOK_FAILED' 1>&2 )",
                cmdline,
                hook_env_prefix("post", env),
                hook_cmd
            );
        }
        let script_src = format!(
            "do shell script \"{}\" with administrator privileges",
            apple_escape(&cmdline)
        );
        let out = Command::new("osascript")
            .args(["-e", &script_src])
            .output()
            .map_err(|e| format!("请求管理员权限失败: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        if stderr.contains("RG_POST_HOOK_FAILED") {
            return Ok("已覆盖安装到 /Applications，但升级后 hook 执行失败".into());
        }
        if !out.status.success() {
            return Err(format!("安装失败：{}", tail(&stderr, 300)));
        }
        Ok("已覆盖安装到 /Applications，后台守护将自动拉起".into())
    }
    #[cfg(target_os = "windows")]
    {
        let dir = std::env::temp_dir().join(format!("ransom-guard-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败: {e}"))?;
        let ps_quote = |p: &std::path::Path| p.display().to_string().replace('\'', "''");
        let expand = format!(
            "$ErrorActionPreference='Stop'; Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            ps_quote(zip),
            ps_quote(&dir)
        );
        let st = Command::new("powershell")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &expand,
            ])
            .status()
            .map_err(|e| format!("解压安装包失败: {e}"))?;
        if !st.success() {
            return Err("解压安装包失败（Expand-Archive 退出异常）".into());
        }
        let script = find_file(&dir, "install-windows.ps1", 3)
            .ok_or("安装包内未找到 install-windows.ps1，请打开下载页手动安装")?;
        let mut run = format!(
            "$p = Start-Process -FilePath powershell -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','{}'); if ($p.ExitCode -ne 0) {{ exit $p.ExitCode }}",
            ps_quote(&script)
        );
        let hook = post_hook.trim();
        if !hook.is_empty() {
            let mut env_set = String::new();
            for (k, v) in env
                .iter()
                .chain(std::iter::once(&("RG_STAGE", "post".to_string())))
            {
                env_set.push_str(&format!("$env:{k}='{}'; ", v.replace('\'', "''")));
            }
            run.push_str(&format!(
                "; {env_set} & '{}'; if ($LASTEXITCODE -ne 0) {{ Write-Error 'RG_POST_HOOK_FAILED'; exit 0 }}",
                hook.replace('\'', "''")
            ));
        }
        let out = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &run])
            .output()
            .map_err(|e| format!("请求管理员权限失败: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if text.contains("RG_POST_HOOK_FAILED") {
            return Ok("已覆盖安装到 Program Files\\RansomGuard，但升级后 hook 执行失败".into());
        }
        if !out.status.success() {
            return Err(format!("安装失败：{}", tail(&text, 300)));
        }
        Ok("已覆盖安装到 Program Files\\RansomGuard".into())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = zip;
        let _ = post_hook;
        let _ = env;
        Err("当前平台暂不支持应用内自动安装，请打开下载页手动安装".into())
    }
}

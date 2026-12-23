//! Agent 设备信息采集 / Agent device info collection
//!
//! 汇总主机、系统、用户、网络与可用脚本运行时，供自定义脚本环境变量、
//! 调试输出与 Control 设备信息接口复用
//!
//! [EN] Collects host, OS, user, network and available script runtimes for custom script env vars,
//! debug payloads and the Control device-info API

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeInfo {
    pub language: String,
    pub name: String,
    pub path: String,
    pub version: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceInfo {
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub username: String,
    pub home_dir: String,
    pub current_dir: String,
    pub local_ips: Vec<String>,
    pub cpu_count: usize,
    pub total_memory_mb: u64,
    pub uptime_secs: u64,
    pub runtimes: Vec<RuntimeInfo>,
    pub collected_at_unix: i64,
}

/// 自定义脚本运行时描述 / Resolved script runtime descriptor
#[derive(Clone, Debug)]
pub struct ScriptRuntime {
    pub language: &'static str,
    pub program: PathBuf,
    pub prefix_args: Vec<String>,
    pub extension: &'static str,
    pub version: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 在 PATH 中查找可执行文件，兼容 Windows 的 .exe 后缀
/// [EN] Locate an executable in PATH, handling the Windows .exe suffix
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    if name.contains(std::path::MAIN_SEPARATOR) || name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if cfg!(windows) {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// 带超时执行只读探测命令，返回标准输出文本
/// [EN] Run a read-only probe command with a timeout and return stdout text
fn probe_output(program: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
    let output = child.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(|line| line.trim())
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .to_string()
}

/// 规范化语言别名 / Normalize language aliases
pub fn normalize_language(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "js" | "javascript" | "node" | "nodejs" => Some("javascript"),
        "py" | "python" | "python3" => Some("python"),
        "go" | "golang" => Some("go"),
        "sh" | "bash" | "shell" | "zsh" | "powershell" | "ps1" => Some("shell"),
        _ => None,
    }
}

fn runtime_candidates(language: &str) -> &'static [(&'static str, &'static [&'static str])] {
    match language {
        "javascript" => &[("node", &["--version"]), ("bun", &["--version"])],
        "python" => &[("python3", &["--version"]), ("python", &["--version"])],
        "go" => &[("go", &["version"])],
        "shell" => {
            if cfg!(windows) {
                &[("powershell", &["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])]
            } else {
                &[("sh", &[])]
            }
        }
        _ => &[],
    }
}

/// 解析语言对应的可用运行时，优先使用 PATH 中第一个命中的解释器
/// [EN] Resolve an available runtime for a language, preferring the first interpreter found in PATH
pub fn resolve_script_runtime(language: &str) -> Result<ScriptRuntime, String> {
    let Some(key) = normalize_language(language) else {
        return Err(format!(
            "不支持的脚本语言: {language}，可选 javascript / python / go / shell"
        ));
    };
    let candidates = runtime_candidates(key);
    for (name, probe_args) in candidates {
        let Some(program) = find_in_path(name) else {
            continue;
        };
        let version = if probe_args.is_empty() {
            if key == "shell" {
                "POSIX shell".to_string()
            } else {
                String::new()
            }
        } else {
            probe_output(&program, probe_args, Duration::from_millis(1200))
                .map(|out| first_line(&out))
                .unwrap_or_default()
        };
        let (prefix_args, extension): (Vec<String>, &'static str) = match key {
            "javascript" => (Vec::new(), "js"),
            "python" => (Vec::new(), "py"),
            "go" => (vec!["run".to_string()], "go"),
            "shell" => {
                if cfg!(windows) {
                    (
                        vec![
                            "-NoProfile".to_string(),
                            "-ExecutionPolicy".to_string(),
                            "Bypass".to_string(),
                            "-File".to_string(),
                        ],
                        "ps1",
                    )
                } else {
                    (Vec::new(), "sh")
                }
            }
            _ => (Vec::new(), "txt"),
        };
        return Ok(ScriptRuntime {
            language: key,
            program,
            prefix_args,
            extension,
            version,
        });
    }
    let hint = match key {
        "javascript" => "请先在设备安装 Node.js 或 Bun",
        "python" => "请先在设备安装 Python 3",
        "go" => "请先在设备安装 Go 工具链",
        "shell" => "当前系统缺少可用 Shell",
        _ => "",
    };
    Err(format!("未找到 {} 运行时，{hint}", key))
}

fn os_version() -> String {
    if cfg!(target_os = "macos") {
        if let Some(out) = probe_output(
            Path::new("/usr/bin/sw_vers"),
            &["-productVersion"],
            Duration::from_millis(800),
        ) {
            if !out.is_empty() {
                return out;
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(raw) = std::fs::read_to_string("/etc/os-release") {
            if let Some(line) = raw.lines().find(|l| l.starts_with("PRETTY_NAME=")) {
                return line
                    .trim_start_matches("PRETTY_NAME=")
                    .trim_matches('"')
                    .to_string();
            }
        }
    } else if cfg!(windows) {
        if let Some(out) = probe_output(
            Path::new("cmd"),
            &["/C", "ver"],
            Duration::from_millis(800),
        ) {
            if !out.is_empty() {
                return out;
            }
        }
    }
    String::new()
}

fn hostname() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return value;
            }
        }
    }
    if let Some(out) = probe_output(Path::new("hostname"), &[], Duration::from_millis(500)) {
        if !out.is_empty() {
            return out;
        }
    }
    "localhost".to_string()
}

fn local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
        // UDP connect 不发送数据包，只用于让系统选择默认出网网卡
        // [EN] UDP connect sends no packets; it only lets the OS pick the default egress interface
        if socket.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = socket.local_addr() {
                ips.push(addr.ip().to_string());
            }
        }
    }
    ips
}

fn total_memory_mb() -> u64 {
    if cfg!(target_os = "macos") {
        if let Some(out) = probe_output(
            Path::new("/usr/sbin/sysctl"),
            &["-n", "hw.memsize"],
            Duration::from_millis(600),
        ) {
            if let Ok(bytes) = out.trim().parse::<u64>() {
                return bytes / 1024 / 1024;
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            if let Some(line) = raw.lines().find(|l| l.starts_with("MemTotal:")) {
                if let Some(kb) = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    return kb / 1024;
                }
            }
        }
    }
    0
}

fn uptime_secs() -> u64 {
    if cfg!(target_os = "macos") {
        if let Some(out) = probe_output(
            Path::new("/usr/sbin/sysctl"),
            &["-n", "kern.boottime"],
            Duration::from_millis(600),
        ) {
            if let Some(sec) = out
                .split("sec =")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .and_then(|v| v.trim().parse::<i64>().ok())
            {
                let diff = now_unix() - sec;
                if diff > 0 {
                    return diff as u64;
                }
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(raw) = std::fs::read_to_string("/proc/uptime") {
            if let Some(secs) = raw
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
            {
                return secs.max(0.0) as u64;
            }
        }
    }
    0
}

/// 探测当前设备可用的脚本运行时列表
/// [EN] Probe script runtimes available on this device
pub fn detect_runtimes() -> Vec<RuntimeInfo> {
    let mut runtimes = Vec::new();
    for language in ["javascript", "python", "go", "shell"] {
        if let Ok(runtime) = resolve_script_runtime(language) {
            let name = runtime
                .program
                .file_name()
                .map(|v| v.to_string_lossy().to_string())
                .unwrap_or_else(|| language.to_string());
            runtimes.push(RuntimeInfo {
                language: language.to_string(),
                name,
                path: runtime.program.display().to_string(),
                version: runtime.version,
            });
        }
    }
    runtimes
}

/// 采集当前设备信息 / Collect current device info
pub fn collect_device_info(agent_id: &str) -> DeviceInfo {
    let username = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let home_dir = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default();
    let current_dir = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    DeviceInfo {
        agent_id: agent_id.to_string(),
        hostname: hostname(),
        os: std::env::consts::OS.to_string(),
        os_version: os_version(),
        arch: std::env::consts::ARCH.to_string(),
        username,
        home_dir,
        current_dir,
        local_ips: local_ips(),
        cpu_count: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        total_memory_mb: total_memory_mb(),
        uptime_secs: uptime_secs(),
        runtimes: detect_runtimes(),
        collected_at_unix: now_unix(),
    }
}

/// 把设备信息序列化为 JSON 文本 / Serialize device info to JSON text
pub fn device_info_json(agent_id: &str) -> Result<String, String> {
    serde_json::to_string_pretty(&collect_device_info(agent_id))
        .map_err(|e| format!("序列化设备信息失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_language_aliases() {
        assert_eq!(normalize_language("JS"), Some("javascript"));
        assert_eq!(normalize_language("py"), Some("python"));
        assert_eq!(normalize_language("golang"), Some("go"));
        assert_eq!(normalize_language("bash"), Some("shell"));
        assert_eq!(normalize_language("ruby"), None);
    }

    #[test]
    fn collects_device_info_with_core_fields() {
        let info = collect_device_info("agent-test");
        assert_eq!(info.agent_id, "agent-test");
        assert!(!info.hostname.is_empty());
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        assert!(info.cpu_count >= 1);
        let json = device_info_json("agent-test").unwrap();
        assert!(json.contains("\"agent_id\": \"agent-test\""));
        assert!(json.contains("\"runtimes\""));
    }

    #[test]
    fn resolves_shell_runtime_on_host() {
        let runtime = resolve_script_runtime("shell").unwrap();
        assert_eq!(runtime.language, "shell");
        assert!(runtime.program.is_file());
    }
}

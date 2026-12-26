//! Agent 远程处置命令执行 / Agent-side remote command execution
//!
//! 执行前强制校验 TTL、nonce 与本地护栏（受保护进程、特殊 IP 拒绝等），
//! 成功或失败都封装为 CommandResult 回传，由 Master 写入审计与状态机

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::agent::device_info;
use crate::engine::respond::guard;
use crate::domain::protocol::{CommandKind, CommandResult, CommandTask};

const MAX_SCRIPT_BYTES: usize = 64 * 1024;
const MAX_SCRIPT_ARGS_BYTES: usize = 2048;
const MAX_SCRIPT_OUTPUT_BYTES: usize = 32 * 1024;
const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 30;
const MAX_SCRIPT_TIMEOUT_SECS: u64 = 300;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fail(command: &CommandTask, agent_id: &str, error: &str, reported_at: i64) -> CommandResult {
    CommandResult {
        command_id: command.command_id.clone(),
        agent_id: agent_id.to_string(),
        success: false,
        result: String::new(),
        error: error.to_string(),
        nonce: command.nonce.clone(),
        executed_at_unix: reported_at,
    }
}

fn ok(command: &CommandTask, agent_id: &str, result: &str, reported_at: i64) -> CommandResult {
    CommandResult {
        command_id: command.command_id.clone(),
        agent_id: agent_id.to_string(),
        success: true,
        result: result.to_string(),
        error: String::new(),
        nonce: command.nonce.clone(),
        executed_at_unix: reported_at,
    }
}

/// 执行命令：任何失败都返回 success=false 的结果，不 panic
pub fn execute_command(
    command: &CommandTask,
    agent_id: &str,
    demo_data: bool,
    forensics_dir: &Path,
) -> CommandResult {
    let now = now_unix();
    if command.command_id.trim().is_empty() {
        return fail(command, agent_id, "command_id 为空", now);
    }
    if command.agent_id != agent_id {
        return fail(command, agent_id, "命令目标与当前 Agent 不一致", now);
    }
    if command.nonce.trim().is_empty() {
        return fail(command, agent_id, "命令缺少一次性 nonce", now);
    }
    if command.expires_at_unix > 0 && now > command.expires_at_unix {
        return fail(command, agent_id, "命令已过期（TTL）", now);
    }
    let kind = CommandKind::try_from(command.kind).unwrap_or(CommandKind::Unspecified);
    if kind == CommandKind::RunScript {
        // 自定义脚本需要同时保留结构化结果与失败摘要，单独构造结果
        // [EN] Custom scripts keep both a structured payload and a failure summary, so build the result directly
        return execute_run_script(command, agent_id, now, forensics_dir);
    }
    let outcome: Result<String, String> = match kind {
        CommandKind::Unspecified => Err("未指定命令类型".into()),
        CommandKind::KillProcess => run_kill_process(command),
        CommandKind::BlockIp => run_block_ip(command),
        CommandKind::CollectForensics => run_collect_forensics(command, demo_data, forensics_dir),
        CommandKind::CollectDeviceInfo => device_info::device_info_json(agent_id),
        CommandKind::RunScript => unreachable!("run_script 已在上面单独处理"),
    };
    match outcome {
        Ok(msg) => ok(command, agent_id, &msg, now),
        Err(e) => fail(command, agent_id, &e, now),
    }
}

fn run_kill_process(command: &CommandTask) -> Result<String, String> {
    let pid_raw = command
        .params
        .get("pid")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .ok_or("缺少参数 pid")?;
    let pid = pid_raw.parse::<u32>().map_err(|_| "pid 必须为正整数")?;
    let expected_exe = command
        .params
        .get("expected_exe")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty());
    guard::ensure_killable(pid, expected_exe)?;
    if !crate::platform::supported() {
        return Err(format!(
            "当前平台 {} 不支持结束进程",
            crate::platform::platform_name()
        ));
    }
    crate::platform::kill_process(pid, expected_exe)
}

fn run_block_ip(command: &CommandTask) -> Result<String, String> {
    let raw = command
        .params
        .get("ip")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .ok_or("缺少参数 ip")?;
    let ip = guard::validate_ip(raw)?;
    if !crate::platform::supported() {
        return Err(format!(
            "当前平台 {} 不支持封禁 IP",
            crate::platform::platform_name()
        ));
    }
    crate::platform::block_ip(&ip)
}

fn run_collect_forensics(
    command: &CommandTask,
    demo_data: bool,
    forensics_dir: &Path,
) -> Result<String, String> {
    let label = command
        .params
        .get("label")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or("remote-command");
    let dir = forensics_dir.join(&command.command_id);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("创建本机取证目录失败 {}: {e}", dir.display()))?;
    let snap = if demo_data {
        let settings = crate::domain::Settings {
            demo: true,
            ..Default::default()
        };
        crate::engine::sensors::collect::collect_snapshot(&settings)?
    } else {
        let settings = crate::config::load_settings_with_warnings().0;
        crate::engine::sensors::collect::collect_snapshot(&settings)?
    };
    let json = serde_json::to_string_pretty(&snap)
        .map_err(|e| format!("序列化本机快照失败: {e}"))?;
    let snapshot_path = dir.join("snapshot.json");
    std::fs::write(&snapshot_path, json).map_err(|e| format!("写入本机快照失败: {e}"))?;
    let summary = format!(
        "command_id={}\nlabel={}\nagent={}\ncollected_at_unix={}\nprocs={}\nconnections={}\nservices={}\nevents={}\n",
        command.command_id,
        label,
        command.agent_id,
        now_unix(),
        snap.procs.len(),
        snap.con.len(),
        snap.svc.len(),
        snap.evt.len()
    );
    let summary_path = dir.join("summary.txt");
    let _ = std::fs::write(&summary_path, summary);
    Ok(format!(
        "已采集本地取证: {} (进程 {} / 连接 {} / 服务 {} / 事件 {})",
        snapshot_path.display(),
        snap.procs.len(),
        snap.con.len(),
        snap.svc.len(),
        snap.evt.len()
    ))
}

fn script_result(
    command: &CommandTask,
    agent_id: &str,
    reported_at: i64,
    success: bool,
    result: String,
    error: String,
) -> CommandResult {
    CommandResult {
        command_id: command.command_id.clone(),
        agent_id: agent_id.to_string(),
        success,
        result,
        error,
        nonce: command.nonce.clone(),
        executed_at_unix: reported_at,
    }
}

fn truncate_text(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[已截断 {} 字节]", &text[..end], text.len() - end)
}

fn sanitize_dir_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if cleaned.is_empty() {
        "script".to_string()
    } else {
        cleaned
    }
}

fn parse_script_args(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    if raw.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<serde_json::Value>>(raw) {
            return list
                .into_iter()
                .map(|item| match item {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                })
                .collect();
        }
    }
    raw.split_whitespace().map(|item| item.to_string()).collect()
}

fn read_limited<R: Read>(reader: &mut Option<R>) -> String {
    let Some(mut pipe) = reader.take() else {
        return String::new();
    };
    let mut collected: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if collected.len() < MAX_SCRIPT_OUTPUT_BYTES {
                    let remain = MAX_SCRIPT_OUTPUT_BYTES - collected.len();
                    let take = n.min(remain);
                    collected.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&collected).to_string();
    if truncated {
        format!("{text}\n…[输出已截断，仅保留前 {} KB]", MAX_SCRIPT_OUTPUT_BYTES / 1024)
    } else {
        text
    }
}

/// 执行自定义脚本：支持 JS / Python / Go / Shell，注入设备信息环境变量，返回结构化调试输出
/// [EN] Run a custom script in JS / Python / Go / Shell, inject device info env vars and return a structured payload
fn execute_run_script(
    command: &CommandTask,
    agent_id: &str,
    reported_at: i64,
    forensics_dir: &Path,
) -> CommandResult {
    let invalid = |message: String| {
        script_result(command, agent_id, reported_at, false, String::new(), message)
    };
    let language_raw = command
        .params
        .get("language")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or("");
    if language_raw.is_empty() {
        return invalid("缺少参数 language，可选 javascript / python / go / shell".into());
    }
    let code = command.params.get("code").map(|v| v.as_str()).unwrap_or("");
    if code.trim().is_empty() {
        return invalid("缺少参数 code，脚本内容不能为空".into());
    }
    if code.len() > MAX_SCRIPT_BYTES {
        return invalid(format!(
            "脚本代码超过 {} KB 限制",
            MAX_SCRIPT_BYTES / 1024
        ));
    }
    let args = parse_script_args(command.params.get("args").map(|v| v.as_str()).unwrap_or(""));
    if args.join(" ").len() > MAX_SCRIPT_ARGS_BYTES {
        return invalid(format!("脚本参数超过 {MAX_SCRIPT_ARGS_BYTES} 字节限制"));
    }
    let debug = command
        .params
        .get("debug")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    let timeout_secs = command
        .params
        .get("timeout_secs")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS)
        .clamp(1, MAX_SCRIPT_TIMEOUT_SECS);
    let runtime = match device_info::resolve_script_runtime(language_raw) {
        Ok(runtime) => runtime,
        Err(e) => return invalid(e),
    };
    let device = device_info::collect_device_info(agent_id);
    let device_json = serde_json::to_string_pretty(&device).unwrap_or_else(|_| "{}".to_string());
    let dir: PathBuf = forensics_dir
        .join("scripts")
        .join(sanitize_dir_name(&command.command_id));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return invalid(format!("创建脚本目录失败 {}: {e}", dir.display()));
    }
    let script_path = dir.join(if runtime.language == "go" {
        "main.go".to_string()
    } else {
        format!("script.{}", runtime.extension)
    });
    if let Err(e) = std::fs::write(&script_path, code) {
        return invalid(format!("写入脚本文件失败 {}: {e}", script_path.display()));
    }
    let info_path = dir.join("device-info.json");
    if let Err(e) = std::fs::write(&info_path, &device_json) {
        return invalid(format!("写入设备信息失败 {}: {e}", info_path.display()));
    }

    let started = Instant::now();
    // 以相对文件名执行，避免 go run 同时收到相对包与绝对路径文件
    // [EN] Execute by relative file name so go run does not receive both a pattern and an absolute path
    let script_arg = script_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| script_path.display().to_string());
    let mut process = Command::new(&runtime.program);
    process
        .args(&runtime.prefix_args)
        .arg(&script_arg)
        .args(&args)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("RG_AGENT_ID", agent_id)
        .env("RG_DEVICE_INFO", &info_path)
        .env("RG_DEVICE_HOSTNAME", &device.hostname)
        .env("RG_DEVICE_OS", &device.os)
        .env("RG_DEVICE_OS_VERSION", &device.os_version)
        .env("RG_DEVICE_ARCH", &device.arch)
        .env("RG_DEVICE_USER", &device.username)
        .env(
            "RG_DEVICE_IP",
            device.local_ips.first().cloned().unwrap_or_default(),
        )
        .env("RG_DEBUG", if debug { "1" } else { "0" })
        .env("RG_COMMAND_ID", &command.command_id)
        .env("RG_SCRIPT_LANGUAGE", runtime.language);
    if runtime.language == "go" {
        // 单文件脚本免模块运行，避免要求设备预先存在 go.mod
        // [EN] Run single-file scripts without a module so devices do not need a pre-existing go.mod
        process.env("GO111MODULE", "off").env("GOTOOLCHAIN", "local");
    }
    let mut child = match process.spawn() {
        Ok(child) => child,
        Err(e) => {
            return invalid(format!(
                "启动 {} 运行时失败: {e}",
                runtime.program.display()
            ))
        }
    };
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || read_limited(&mut stdout_pipe));
    let stderr_handle = std::thread::spawn(move || read_limited(&mut stderr_pipe));

    let deadline = started + Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code = exit_status.and_then(|status| status.code());
    let success = !timed_out && exit_code == Some(0);

    let payload = serde_json::json!({
        "kind": "run_script",
        "debug": debug,
        "language": runtime.language,
        "runtime": runtime.program.display().to_string(),
        "runtime_version": runtime.version,
        "script_path": script_path.display().to_string(),
        "args": args,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": stdout,
        "stderr": stderr,
        "device": device,
    });
    let result = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    let error = if success {
        String::new()
    } else if timed_out {
        format!("脚本执行超时（{timeout_secs} 秒）已终止")
    } else {
        let tail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        format!(
            "脚本退出码 {:?}: {}",
            exit_code,
            truncate_text(tail, 400)
        )
    };
    script_result(command, agent_id, reported_at, success, result, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::domain::protocol::CommandStatus;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ransomguard-agent-cmd-{}-{}-{}",
            std::process::id(),
            tag,
            nanos
        ))
    }

    fn task(kind: CommandKind, params: HashMap<String, String>) -> CommandTask {
        CommandTask {
            command_id: "cmd-test".into(),
            agent_id: "a1".into(),
            kind: kind as i32,
            params,
            status: CommandStatus::Sent as i32,
            requested_by: "alice".into(),
            approved_by: "bob".into(),
            reason: "test".into(),
            nonce: "nonce-1".into(),
            created_at_unix: now_unix(),
            approved_at_unix: now_unix(),
            expires_at_unix: now_unix() + 300,
            sent_at_unix: now_unix(),
            completed_at_unix: 0,
            result: String::new(),
            error: String::new(),
        }
    }

    #[test]
    fn rejects_expired_and_bad_nonce_commands() {
        let dir = temp_dir("expired");
        let mut cmd = task(CommandKind::CollectForensics, HashMap::new());
        cmd.expires_at_unix = now_unix() - 1;
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("过期"));
        assert_eq!(res.nonce, "nonce-1");

        let mut cmd2 = task(CommandKind::CollectForensics, HashMap::new());
        cmd2.nonce.clear();
        let res = execute_command(&cmd2, "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("nonce"));
    }

    #[test]
    fn local_guardrails_block_protected_pid_and_special_ip() {
        let dir = temp_dir("guard");
        let mut params = HashMap::new();
        params.insert("pid".to_string(), "4".to_string());
        params.insert("expected_exe".to_string(), r"C:\Windows\System32\lsass.exe".into());
        let res = execute_command(&task(CommandKind::KillProcess, params), "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("拒绝") || res.error.contains("受保护"));

        let mut ip_params = HashMap::new();
        ip_params.insert("ip".to_string(), "127.0.0.1".to_string());
        let res = execute_command(&task(CommandKind::BlockIp, ip_params), "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("特殊地址"));
    }

    #[test]
    fn collect_forensics_writes_local_bundle() {
        let dir = temp_dir("forensics");
        let mut params = HashMap::new();
        params.insert("label".to_string(), "it-test".to_string());
        let cmd = task(CommandKind::CollectForensics, params);
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(res.success, "error: {}", res.error);
        assert!(res.result.contains("已采集本地取证"));
        assert!(dir.join("cmd-test").join("snapshot.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_device_info_returns_json() {
        let dir = temp_dir("device-info");
        let cmd = task(CommandKind::CollectDeviceInfo, HashMap::new());
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(res.success, "error: {}", res.error);
        let parsed: serde_json::Value = serde_json::from_str(&res.result).unwrap();
        assert_eq!(parsed["agent_id"], "a1");
        assert!(parsed["hostname"].as_str().unwrap_or("").len() > 0);
        assert!(parsed["runtimes"].is_array());
    }

    #[test]
    fn run_script_rejects_invalid_inputs() {
        let dir = temp_dir("script-invalid");
        let mut params = HashMap::new();
        params.insert("language".to_string(), "ruby".to_string());
        params.insert("code".to_string(), "puts 1".to_string());
        let res = execute_command(&task(CommandKind::RunScript, params), "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("不支持"));

        let mut params = HashMap::new();
        params.insert("language".to_string(), "shell".to_string());
        let res = execute_command(&task(CommandKind::RunScript, params), "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("code"));
    }

    #[test]
    fn run_script_shell_returns_payload_and_device_info() {
        let dir = temp_dir("script-shell");
        let mut params = HashMap::new();
        params.insert("language".to_string(), "sh".to_string());
        // Windows 上 shell 脚本由 PowerShell 执行，变量与 stderr 语法不同
        let code = if cfg!(windows) {
            "Write-Output \"hello:${env:RG_AGENT_ID}:${env:RG_DEBUG}\"; [Console]::Error.WriteLine(\"warn-line\")"
        } else {
            "echo \"hello:$RG_AGENT_ID:$RG_DEBUG\"; echo \"warn-line\" >&2"
        };
        params.insert("code".to_string(), code.to_string());
        params.insert("debug".to_string(), "1".to_string());
        let mut cmd = task(CommandKind::RunScript, params);
        cmd.command_id = "cmd-shell".into();
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(res.success, "error: {}", res.error);
        let payload: serde_json::Value = serde_json::from_str(&res.result).unwrap();
        assert_eq!(payload["kind"], "run_script");
        assert_eq!(payload["language"], "shell");
        assert_eq!(payload["debug"], true);
        assert_eq!(payload["exit_code"], 0);
        assert!(payload["stdout"].as_str().unwrap().contains("hello:a1:1"));
        assert!(payload["stderr"].as_str().unwrap().contains("warn-line"));
        assert_eq!(payload["device"]["agent_id"], "a1");
        assert!(payload["device"]["hostname"].as_str().unwrap().len() > 0);
        assert!(payload["device"]["runtimes"].is_array());
        let script = if cfg!(windows) { "script.ps1" } else { "script.sh" };
        assert!(dir.join("scripts").join("cmd-shell").join(script).exists());
        assert!(dir.join("scripts").join("cmd-shell").join("device-info.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_script_python_reports_runtime_and_args() {
        if device_info::resolve_script_runtime("python").is_err() {
            return;
        }
        let dir = temp_dir("script-python");
        let mut params = HashMap::new();
        params.insert("language".to_string(), "py".to_string());
        params.insert(
            "code".to_string(),
            "import os, sys\nprint('py', os.environ['RG_DEVICE_OS'], sys.argv[1])".to_string(),
        );
        params.insert("args".to_string(), "[\"arg-one\"]".to_string());
        let mut cmd = task(CommandKind::RunScript, params);
        cmd.command_id = "cmd-python".into();
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(res.success, "error: {}", res.error);
        let payload: serde_json::Value = serde_json::from_str(&res.result).unwrap();
        assert_eq!(payload["language"], "python");
        assert!(payload["stdout"].as_str().unwrap().contains("py "));
        assert!(payload["stdout"].as_str().unwrap().contains("arg-one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_script_go_uses_main_file_and_compiles() {
        if device_info::resolve_script_runtime("go").is_err() {
            return;
        }
        let dir = temp_dir("script-go");
        let mut params = HashMap::new();
        params.insert("language".to_string(), "go".to_string());
        params.insert(
            "code".to_string(),
            "package main\nimport (\"fmt\"; \"os\")\nfunc main(){ fmt.Println(\"go\", os.Getenv(\"RG_DEVICE_OS\")) }".to_string(),
        );
        params.insert("timeout_secs".to_string(), "60".to_string());
        let mut cmd = task(CommandKind::RunScript, params);
        cmd.command_id = "cmd-go".into();
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(res.success, "error: {}", res.error);
        let payload: serde_json::Value = serde_json::from_str(&res.result).unwrap();
        assert_eq!(payload["language"], "go");
        assert!(payload["stdout"].as_str().unwrap().contains("go "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_script_timeout_marks_failed_payload() {
        if device_info::resolve_script_runtime("shell").is_err() {
            return;
        }
        let dir = temp_dir("script-timeout");
        let mut params = HashMap::new();
        params.insert("language".to_string(), "shell".to_string());
        params.insert("code".to_string(), "sleep 5".to_string());
        params.insert("timeout_secs".to_string(), "1".to_string());
        let mut cmd = task(CommandKind::RunScript, params);
        cmd.command_id = "cmd-timeout".into();
        let res = execute_command(&cmd, "a1", true, &dir);
        assert!(!res.success);
        assert!(res.error.contains("超时"));
        let payload: serde_json::Value = serde_json::from_str(&res.result).unwrap();
        assert_eq!(payload["timed_out"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

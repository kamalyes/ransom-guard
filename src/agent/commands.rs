//! Agent 远程处置命令执行 / Agent-side remote command execution
//!
//! 执行前强制校验 TTL、nonce 与本地护栏（受保护进程、特殊 IP 拒绝等），
//! 成功或失败都封装为 CommandResult 回传，由 Master 写入审计与状态机

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::respond::guard;
use crate::protocol::{CommandKind, CommandResult, CommandTask};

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
    let outcome: Result<String, String> = match kind {
        CommandKind::Unspecified => Err("未指定命令类型".into()),
        CommandKind::KillProcess => run_kill_process(command),
        CommandKind::BlockIp => run_block_ip(command),
        CommandKind::CollectForensics => run_collect_forensics(command, demo_data, forensics_dir),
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
        let settings = crate::model::Settings {
            demo: true,
            ..Default::default()
        };
        crate::core::collect::collect_snapshot(&settings)?
    } else {
        let settings = crate::config::load_settings_with_warnings().0;
        crate::core::collect::collect_snapshot(&settings)?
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::protocol::CommandStatus;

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
}

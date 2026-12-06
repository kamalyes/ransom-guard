//! macOS 响应执行 / macOS response execution

use std::process::{Command, Stdio};

use crate::core::respond::guard;
use crate::core::util::text::truncate;

use super::proc::{kill_pid, pid_path};

pub fn kill_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    guard::ensure_killable(pid, expected_exe)?;
    let expected = expected_exe
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| "缺少进程路径信息，无法校验进程身份".to_string())?;
    let actual = pid_path(pid)
        .ok_or_else(|| "无法获取进程镜像（进程可能已退出或权限不足）".to_string())?;
    if actual.to_ascii_lowercase() != expected.to_ascii_lowercase() {
        return Err(format!(
            "进程镜像已变化（当前 {}），疑似 PID 复用，已跳过",
            truncate(&actual, 160)
        ));
    }
    kill_pid(pid)?;
    Ok(format!("已结束进程 PID {pid}"))
}

/// macOS 通过 `/sbin/route` 添加黑洞路由实现单 IP 出站封禁（需要 root）
pub fn block_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    let is_v6 = ip.contains(':');
    let mut args: Vec<&str> = vec!["-n", "add"];
    if is_v6 {
        args.push("-inet6");
    }
    args.push("-host");
    args.push(&ip);
    args.push(if is_v6 { "::1" } else { "127.0.0.1" });
    args.push("-blackhole");
    let out = Command::new("/sbin/route")
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行 route 失败: {e}"))?;
    if out.status.success() {
        return Ok(format!("已通过黑洞路由封禁出站 IP {ip}"));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let low = err.to_ascii_lowercase();
    if low.contains("file exists") || low.contains("already in table") {
        return Ok(format!("出站 IP {ip} 已处于封禁状态"));
    }
    Err(format!(
        "封禁出站 IP {ip} 失败: {}",
        truncate(err.trim(), 160)
    ))
}

/// macOS 解除黑洞路由封禁（需要 root）
pub fn unblock_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    let is_v6 = ip.contains(':');
    let mut args: Vec<&str> = vec!["-n", "delete"];
    if is_v6 {
        args.push("-inet6");
    }
    args.push("-host");
    args.push(&ip);
    let out = Command::new("/sbin/route")
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行 route 失败: {e}"))?;
    if out.status.success() {
        return Ok(format!("已解除出站 IP {ip} 的黑洞路由"));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let low = err.to_ascii_lowercase();
    if low.contains("not in table")
        || low.contains("no such process")
        || low.contains("not found")
    {
        return Ok(format!("出站 IP {ip} 已无封禁路由"));
    }
    Err(format!(
        "解除封禁出站 IP {ip} 失败: {}",
        truncate(err.trim(), 160)
    ))
}

//! macOS 响应执行 / macOS response execution

use std::path::Path;
use std::process::{Command, Stdio};

use crate::core::respond::guard;
use crate::core::util::text::truncate;

use super::proc::{kill_pid, pid_path, resume_pid, suspend_pid};

/// 处置前统一校验：拒绝受保护进程、校验 PID 当前镜像与预期一致（防 PID 复用）
fn verify_identity(pid: u32, expected_exe: Option<&str>) -> Result<(), String> {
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
    Ok(())
}

pub fn kill_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    verify_identity(pid, expected_exe)?;
    kill_pid(pid)?;
    Ok(format!("已结束进程 PID {pid}"))
}

/// 挂起进程（SIGSTOP）：保留内存现场，立即冻结其加密与外联行为，可随时恢复
///
/// 发送信号后确认内核 SSTOP 状态，并逐线程检查是否存在 D 不可中断线程；
/// 存在 D 或内核状态未确认时明确警示，不把「信号已发送」说成「加密已停止」
pub fn suspend_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    verify_identity(pid, expected_exe)?;
    suspend_pid(pid)?;
    let sst = super::proc::process_suspended(pid);
    match (sst, super::proc::thread_stop_summary(pid)) {
        (Some(true), Ok(s)) if s.uninterruptible > 0 => Ok(format!(
            "已向 PID {pid} 发送 SIGSTOP（内核状态 SSTOP），但检测到 {} 个 D 不可中断线程：{}——请人工确认加密是否已停止",
            s.uninterruptible,
            s.describe()
        )),
        (Some(true), Ok(s)) => Ok(format!(
            "已挂起进程 PID {pid}（内核状态 SSTOP · {}，可随时恢复）",
            s.describe()
        )),
        (Some(true), Err(e)) => Ok(format!(
            "已挂起进程 PID {pid}（内核状态 SSTOP；线程状态读取失败: {e}，请人工确认加密是否已停止）"
        )),
        (other, Ok(s)) => Ok(format!(
            "已向 PID {pid} 发送 SIGSTOP，但内核状态未确认停止（{other:?} · {}）——请人工确认加密是否已停止",
            s.describe()
        )),
        (other, Err(e)) => Ok(format!(
            "已向 PID {pid} 发送 SIGSTOP，但内核状态未确认停止（{other:?}；线程状态读取失败: {e}）——请人工确认加密是否已停止"
        )),
    }
}

/// 恢复被挂起的进程（SIGCONT）
pub fn resume_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    verify_identity(pid, expected_exe)?;
    resume_pid(pid)?;
    Ok(format!("已恢复进程 PID {pid}"))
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

/// 解析 `/usr/sbin/sharing -l` 输出中的共享目录路径
fn parse_share_paths(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            t.strip_prefix("path:")
                .map(str::trim)
                .filter(|p| p.starts_with('/'))
                .map(|p| p.to_string())
        })
        .collect()
}

/// 找出与目标路径存在父子目录关系的共享点
fn matching_share_paths(share_paths: &[String], target: &str) -> Vec<String> {
    let target = target.trim().trim_end_matches('/');
    if target.is_empty() {
        return Vec::new();
    }
    share_paths
        .iter()
        .filter(|sp| {
            let sp = sp.trim().trim_end_matches('/');
            !sp.is_empty()
                && (target == sp
                    || target.starts_with(&format!("{sp}/"))
                    || sp.starts_with(&format!("{target}/")))
        })
        .cloned()
        .collect()
}

/// 取消与路径关联的文件共享：移除匹配的共享点；无匹配时停止 SMB 文件共享服务
pub fn unshare_path(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("缺少路径信息，无法取消共享".into());
    }
    let out = Command::new("/usr/sbin/sharing")
        .arg("-l")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行 sharing -l 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "读取共享列表失败: {}",
            truncate(err.trim(), 160)
        ));
    }
    let listed = parse_share_paths(&String::from_utf8_lossy(&out.stdout));
    let matched = matching_share_paths(&listed, path);
    if !matched.is_empty() {
        let mut done: Vec<String> = Vec::new();
        let mut errs: Vec<String> = Vec::new();
        for sp in &matched {
            let out = Command::new("/usr/sbin/sharing")
                .args(["-r", sp.as_str()])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("执行 sharing -r 失败: {e}"))?;
            if out.status.success() {
                done.push(sp.clone());
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                errs.push(format!("{sp}: {}", truncate(err.trim(), 120)));
            }
        }
        if done.is_empty() {
            return Err(format!(
                "取消共享失败（需管理员 / root 权限）: {}",
                errs.join("；")
            ));
        }
        return Ok(format!(
            "已取消共享 {} 个：{}",
            done.len(),
            done.join(", ")
        ));
    }
    let svc = Command::new("/bin/launchctl")
        .args(["print", "system/com.apple.smbd"])
        .stdin(Stdio::null())
        .output();
    let running = svc
        .as_ref()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("state = running")
        })
        .unwrap_or(false);
    if running {
        let _ = Command::new("/bin/launchctl")
            .args(["disable", "system/com.apple.smbd"])
            .stdin(Stdio::null())
            .output();
        let out = Command::new("/bin/launchctl")
            .args(["bootout", "system/com.apple.smbd"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("停止文件共享服务失败: {e}"))?;
        if out.status.success() {
            return Ok("已停止文件共享服务 smbd".into());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "停止文件共享服务失败（需 root 权限）: {}",
            truncate(err.trim(), 160)
        ));
    }
    Ok(format!(
        "未发现与 {} 匹配的网络共享点，文件共享服务未运行",
        truncate(path, 120)
    ))
}

/// 在 Finder 中定位文件；路径已不存在时打开其父目录
pub fn reveal_path(path: &str) -> Result<String, String> {
    let raw = path.trim();
    if raw.is_empty() {
        return Err("缺少路径信息".into());
    }
    let p = Path::new(raw);
    let (flag, target) = if p.exists() {
        ("-R", p.to_path_buf())
    } else if let Some(parent) = p.parent().filter(|d| d.exists()) {
        ("", parent.to_path_buf())
    } else {
        return Err(format!("路径不存在: {}", truncate(raw, 160)));
    };
    let target_s = target.to_string_lossy().into_owned();
    let out = Command::new("/usr/bin/open")
        .args(if flag.is_empty() {
            vec![target_s.as_str()]
        } else {
            vec![flag, target_s.as_str()]
        })
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("打开位置失败: {e}"))?;
    if out.status.success() {
        Ok(format!("已在 Finder 中定位 {}", truncate(raw, 120)))
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!("打开位置失败: {}", truncate(err.trim(), 160)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_match_share_points() {
        let sample = "List of Share Points\nname:\tPublic\npath:\t/Users/a/Public\n\tname:\tShared\n\tpath:\t/Users/Shared\n";
        let paths = parse_share_paths(sample);
        assert_eq!(paths, vec!["/Users/a/Public", "/Users/Shared"]);
        let m = matching_share_paths(&paths, "/Users/Shared/evil/payload.bin");
        assert_eq!(m, vec!["/Users/Shared"]);
        assert!(matching_share_paths(&paths, "/tmp/payload").is_empty());
        assert_eq!(
            matching_share_paths(&paths, "/Users/a/Public/sub/file.txt"),
            vec!["/Users/a/Public"]
        );
    }
}

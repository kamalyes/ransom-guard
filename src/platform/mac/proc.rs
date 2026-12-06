//! macOS 进程采集与原生身份接口 / macOS process collection and native identity

use std::process::{Command, Stdio};

use crate::core::util::text::truncate;
use crate::model::ProcInfo;

/// 通过 `/bin/ps` 采集进程与命令行
pub fn collect_processes() -> Result<Vec<ProcInfo>, String> {
    let out = run_abs("/bin/ps", &["-axww", "-o", "pid=,ppid=,command="])
        .map_err(|e| format!("进程采集失败: {e}"))?;
    Ok(parse_ps(&out))
}

fn run_abs(path: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{path}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{path} 退出码 {:?}: {}",
            out.status.code(),
            truncate(err.trim(), 160)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn take_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], &s[end..]))
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// 解析 `ps -axww -o pid=,ppid=,command=` 输出
fn parse_ps(output: &str) -> Vec<ProcInfo> {
    let mut out = Vec::new();
    for line in output.lines() {
        let (pid_tok, rest) = match take_token(line) {
            Some(v) => v,
            None => continue,
        };
        let pid: u32 = match pid_tok.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let (ppid_tok, rest) = match take_token(rest) {
            Some(v) => v,
            None => continue,
        };
        let ppid: u32 = ppid_tok.parse().unwrap_or(0);
        let command = rest.trim();
        if command.is_empty() {
            continue;
        }
        let (exe, name) = split_command(command);
        out.push(ProcInfo {
            process_id: pid,
            parent_process_id: ppid,
            name,
            executable_path: Some(exe),
            command_line: Some(command.to_string()),
        });
    }
    out
}

/// 从 `ps` 的命令行中提取可执行文件路径与进程名
fn split_command(command: &str) -> (String, String) {
    let exe = if let Some(rest) = command.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else {
        command
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string()
    };
    let name = basename(&exe).to_string();
    (exe, if name.is_empty() { "?".into() } else { name })
}

/// 查询 PID 当前镜像路径（用于 kill 前防 PID 复用校验）
pub(super) fn pid_path(pid: u32) -> Option<String> {
    native::pid_path(pid)
}

/// 向 PID 发送 SIGKILL
pub(super) fn kill_pid(pid: u32) -> Result<(), String> {
    native::kill_pid(pid)
}

/// 判断 PID 对应进程是否存活
pub fn process_alive(pid: u32) -> bool {
    native::process_exists(pid)
}

/// 通过 libproc 查询 PID 的进程名与可执行文件路径
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    let path = native::pid_path(pid)?;
    let name = path.rsplit('/').next().unwrap_or(&path);
    let name = if name.is_empty() {
        format!("PID {pid}")
    } else {
        name.to_string()
    };
    Some((name, path))
}

mod native {
    use std::os::raw::{c_int, c_void};

    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;
    const SIGKILL: c_int = 9;

    #[link(name = "proc")]
    extern "C" {
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }

    pub fn pid_path(pid: u32) -> Option<String> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe {
            proc_pidpath(
                pid as c_int,
                buf.as_mut_ptr() as *mut c_void,
                PROC_PIDPATHINFO_MAXSIZE,
            )
        };
        if len <= 0 {
            return None;
        }
        String::from_utf8(buf[..len as usize].to_vec()).ok()
    }

    pub fn kill_pid(pid: u32) -> Result<(), String> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err("非法 PID".into());
        }
        let rc = unsafe { kill(pid as c_int, SIGKILL) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("kill 失败: {}", std::io::Error::last_os_error()))
        }
    }

    /// 信号 0 探测进程是否存在；EPERM(1) 表示存在但无权操作
    pub fn process_exists(pid: u32) -> bool {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        let rc = unsafe { kill(pid as c_int, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ps_lines() {
        let sample = "    1     0 /sbin/launchd\n  932   640 /usr/sbin/httpd -k start\n 1200   932 \"/Applications/My App.app/Contents/MacOS/App\" --flag value\n";
        let procs = parse_ps(sample);
        assert_eq!(procs.len(), 3);
        assert_eq!(procs[0].process_id, 1);
        assert_eq!(procs[0].name, "launchd");
        assert_eq!(procs[1].parent_process_id, 640);
        assert_eq!(procs[2].executable_path.as_deref(), Some("/Applications/My App.app/Contents/MacOS/App"));
        assert_eq!(procs[2].name, "App");
    }
}

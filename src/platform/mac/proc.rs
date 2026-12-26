//! macOS 进程采集与原生身份接口 / macOS process collection and native identity

use std::os::raw::c_int;
use std::process::{Command, Stdio};

use crate::util::text::truncate;
use crate::domain::ProcInfo;

/// SIGSTOP（挂起） / SIGCONT（恢复），macOS 与 BSD 一致
const SIGSTOP: c_int = 17;
const SIGCONT: c_int = 19;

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

/// 向 PID 发送 SIGSTOP 挂起进程（保留现场、立即阻断加密与外联）
pub(super) fn suspend_pid(pid: u32) -> Result<(), String> {
    native::signal_pid(pid, SIGSTOP, "SIGSTOP")
}

/// 向 PID 发送 SIGCONT 恢复被挂起的进程
pub(super) fn resume_pid(pid: u32) -> Result<(), String> {
    native::signal_pid(pid, SIGCONT, "SIGCONT")
}

/// 查询进程是否处于挂起（SSTOP）状态；进程不存在或无权限时返回 None
pub fn process_suspended(pid: u32) -> Option<bool> {
    native::suspended(pid)
}

/// SIGSTOP 后逐线程状态校验 / Per-thread state verification after SIGSTOP
///
/// macOS 上 SIGSTOP 以进程级 SSTOP 为准（`PROC_PIDTBSDINFO`），线程级
/// `PROC_PIDTHREADINFO` 对已挂起线程仍可能报告 WAITING；这里重点识别 `D`
/// （TH_STATE_UNINTERRUPTIBLE，不可中断 I/O 等待）并显式警示，不把 D 当作已停止
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadStopSummary {
    pub total: usize,
    pub stopped: usize,
    pub uninterruptible: usize,
    pub other: usize,
}

impl ThreadStopSummary {
    pub fn describe(&self) -> String {
        format!(
            "T {} / D {} / 其他 {}（共 {} 个线程）",
            self.stopped, self.uninterruptible, self.other, self.total
        )
    }
}

/// 读取进程全部线程的运行状态并汇总
pub fn thread_stop_summary(pid: u32) -> Result<ThreadStopSummary, String> {
    native::thread_stop_summary(pid)
}

/// 本机全部进程号（libproc，不起子进程）
pub fn all_pids() -> Vec<u32> {
    native::all_pids()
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
        fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
    }

    extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }

    pub fn all_pids() -> Vec<u32> {
        let mut buf: Vec<c_int> = vec![0; 8192];
        let n = unsafe { proc_listallpids(buf.as_mut_ptr().cast::<c_void>(), (buf.len() * std::mem::size_of::<c_int>()) as c_int) };
        if n <= 0 {
            return Vec::new();
        }
        buf.truncate((n as usize).min(buf.len()));
        buf.into_iter().filter(|p| *p > 0).map(|p| p as u32).collect()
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

    /// 向进程发送指定信号（SIGSTOP / SIGCONT）
    pub fn signal_pid(pid: u32, sig: c_int, name: &str) -> Result<(), String> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err("非法 PID".into());
        }
        let rc = unsafe { kill(pid as c_int, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("{name} 失败: {}", std::io::Error::last_os_error()))
        }
    }

    /// 通过 PROC_PIDTBSDINFO 读取进程状态，判断是否处于 SSTOP（挂起）
    pub fn suspended(pid: u32) -> Option<bool> {
        const PROC_PIDTBSDINFO: c_int = 3;
        /// pbi_status 取值为 SSTOP 时表示进程已被挂起
        const SSTOP: u32 = 4;
        /// struct proc_bsdinfo 在 64 位 macOS 上为 136 字节
        const BSDINFO_SIZE: usize = 136;
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut buf = [0u8; BSDINFO_SIZE];
        let n = unsafe {
            proc_pidinfo(
                pid as c_int,
                PROC_PIDTBSDINFO,
                0,
                buf.as_mut_ptr() as *mut c_void,
                BSDINFO_SIZE as c_int,
            )
        };
        if n != BSDINFO_SIZE as c_int {
            return None;
        }
        // pbi_status 位于结构体偏移 4，为小端 u32
        let status = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some(status == SSTOP)
    }

    /// 逐线程读取 `pth_run_state`：2=T 停止 / 4=D 不可中断等待 / 其他=未停止
    pub fn thread_stop_summary(pid: u32) -> Result<super::ThreadStopSummary, String> {
        const PROC_PIDLISTTHREADS: c_int = 6;
        const PROC_PIDTHREADINFO: c_int = 5;
        /// struct proc_threadinfo 在 64 位 macOS 上为 112 字节
        const THREADINFO_SIZE: usize = 112;
        /// pth_run_state 位于结构体偏移 24
        const RUN_STATE_OFFSET: usize = 24;
        const TH_STATE_STOPPED: i32 = 2;
        const TH_STATE_UNINTERRUPTIBLE: i32 = 4;
        if pid == 0 || pid > i32::MAX as u32 {
            return Err("非法 PID".into());
        }
        // 先取线程列表：每个线程 ID 为 u64
        let mut tids = vec![0u8; 8 * 4096];
        let n = unsafe {
            proc_pidinfo(
                pid as c_int,
                PROC_PIDLISTTHREADS,
                0,
                tids.as_mut_ptr() as *mut c_void,
                tids.len() as c_int,
            )
        };
        if n <= 0 {
            return Err(format!(
                "读取线程列表失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let count = n as usize / 8;
        let mut summary = super::ThreadStopSummary::default();
        for i in 0..count {
            let tid = u64::from_ne_bytes([
                tids[i * 8],
                tids[i * 8 + 1],
                tids[i * 8 + 2],
                tids[i * 8 + 3],
                tids[i * 8 + 4],
                tids[i * 8 + 5],
                tids[i * 8 + 6],
                tids[i * 8 + 7],
            ]);
            if tid == 0 {
                continue;
            }
            let mut buf = [0u8; THREADINFO_SIZE];
            let got = unsafe {
                proc_pidinfo(
                    pid as c_int,
                    PROC_PIDTHREADINFO,
                    tid,
                    buf.as_mut_ptr() as *mut c_void,
                    THREADINFO_SIZE as c_int,
                )
            };
            if got <= 0 {
                // 线程可能在读取期间退出，跳过而不伪造状态
                continue;
            }
            let state = i32::from_ne_bytes([
                buf[RUN_STATE_OFFSET],
                buf[RUN_STATE_OFFSET + 1],
                buf[RUN_STATE_OFFSET + 2],
                buf[RUN_STATE_OFFSET + 3],
            ]);
            summary.total += 1;
            match state {
                TH_STATE_STOPPED => summary.stopped += 1,
                TH_STATE_UNINTERRUPTIBLE => summary.uninterruptible += 1,
                _ => summary.other += 1,
            }
        }
        if summary.total == 0 {
            return Err("未读取到任何线程状态".into());
        }
        Ok(summary)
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

    #[test]
    fn suspend_and_resume_child() {
        use std::time::Duration;
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("10")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(process_suspended(pid), Some(false));
        suspend_pid(pid).expect("suspend");
        std::thread::sleep(Duration::from_millis(150));
        let summary = thread_stop_summary(pid).expect("thread summary");
        // 先恢复并回收子进程，避免断言失败时被挂起子进程占住测试管道
        resume_pid(pid).expect("resume");
        std::thread::sleep(Duration::from_millis(150));
        let suspended_after = process_suspended(pid);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(process_suspended(pid), None);
        assert_eq!(suspended_after, Some(false));
        // 线程级只用于发现 D 状态，macOS 以进程级 SSTOP 为停止依据
        assert!(summary.total >= 1, "应读取到线程: {summary:?}");
        assert_eq!(summary.uninterruptible, 0);
    }
}

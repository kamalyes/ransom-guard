//! 反弹 Shell 监控（仅 macOS）/ Reverse shell monitor
//!
//! 每 10 秒用 lsof 看一次哪些进程的标准输入输出接在 TCP 连接上，交给 [`reverse_shell::judge`]。
//! 守护进程以 root 运行时能看到所有用户的进程。

use std::sync::{Arc, Mutex};

use crate::engine::detect::reverse_shell::{self, StdioSocket};
use crate::engine::state::Shared;

#[cfg(target_os = "macos")]
const INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// 上报一个反弹 Shell，返回是否告警
pub fn report(shared: &Arc<Mutex<Shared>>, e: &StdioSocket) -> bool {
    let mut s = shared.lock().unwrap();
    let dedup = format!("revshell:{}:{}", e.pid, e.remote);
    s.raise_scored(
            reverse_shell::SEVERITY,
            "进程",
            "反弹 Shell：命令行被远程控制",
            &reverse_shell::detail(e),
            Some(e.pid),
            Some(reverse_shell::remote_ip(&e.remote)),
            dedup,
            reverse_shell::attack(),
        ).is_some()
}

/// 启动后台线程（仅 macOS）
pub fn start(shared: Arc<Mutex<Shared>>) {
    #[cfg(target_os = "macos")]
    super::periodic::every(shared, "revshell-guard", INTERVAL, |shared| {
        if let Some(out) = crate::platform::stdio_sockets() {
            let entries = reverse_shell::parse_lsof(&out);
            for e in reverse_shell::judge(&entries) {
                report(shared, e);
            }
        }
    });
    #[cfg(not(target_os = "macos"))]
    let _ = shared;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_once_with_remote_ip() {
        let shared = Shared::armed_for_test();
        let e = StdioSocket { pid: 77, command: "bash".into(), fd: 0, local: "10.0.0.2:5000".into(), remote: "45.137.21.9:4444".into() };
        assert!(report(&shared, &e));
        assert!(!report(&shared, &e));
        let s = shared.lock().unwrap();
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].ip.as_deref(), Some("45.137.21.9"));
        assert_eq!(s.alerts[0].severity, crate::domain::Severity::Critical);
    }

    /// 真实环境：起一个标准输入接在 TCP 连接上的 sh，确认 lsof 采集与解析能找到它
    #[cfg(target_os = "macos")]
    #[test]
    fn finds_real_shell_with_socket_stdin() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let fd = unsafe { OwnedFd::from_raw_fd(libc_dup(client.as_raw_fd())) };
        let mut child = std::process::Command::new("/bin/sh").arg("-c").arg("read x").stdin(std::process::Stdio::from(fd)).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let out = crate::platform::stdio_sockets().unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        let entries = reverse_shell::parse_lsof(&out);
        let mine = entries.iter().find(|e| e.pid == child.id()).unwrap_or_else(|| panic!("lsof 里没找到子进程 {}", child.id()));
        // macOS 的 /bin/sh 实际由 bash / zsh 等兼容实现执行
        assert!(["sh", "bash", "zsh", "dash"].contains(&mine.command.as_str()), "{}", mine.command);
        assert_eq!(mine.fd, 0);
        // 回环连接不算反弹 Shell
        assert!(reverse_shell::judge(&entries).iter().all(|e| e.pid != child.id()));
    }

    #[cfg(target_os = "macos")]
    fn libc_dup(fd: i32) -> i32 {
        extern "C" {
            fn dup(fd: i32) -> i32;
        }
        unsafe { dup(fd) }
    }
}

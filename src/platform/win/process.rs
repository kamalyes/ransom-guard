//! Windows 进程身份与存活 / Windows process identity and liveness

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::core::respond::guard;
use crate::core::util::text::truncate;

/// CREATE_NO_WINDOW：避免弹窗闪烁，也防止恶意程序抢焦点
pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows 系统目录：优先取 %SystemRoot%，避免依赖 PATH
pub(super) fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// 使用绝对路径创建系统工具命令并隐藏控制台窗口
pub(super) fn quiet_command(tool: &str) -> Command {
    let exe = system_root().join("System32").join(tool);
    let mut cmd = Command::new(exe);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// 校验 PID 当前镜像路径是否与检测时一致，避免 PID 复用导致误杀
fn verify_process_image(pid: u32, expected: Option<&str>) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let expected = match expected {
        Some(p) if !p.is_empty() => p,
        _ => return Err("缺少进程路径信息，无法校验进程身份".into()),
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err("无法打开进程（可能已退出或权限不足）".into());
        }
        let mut buf = vec![0u16; 4096];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 {
            return Err("查询进程镜像路径失败".into());
        }
        let actual = String::from_utf16_lossy(&buf[..size as usize]);
        if actual.to_ascii_lowercase() != expected.to_ascii_lowercase() {
            return Err(format!(
                "进程镜像已变化（当前 {}），疑似 PID 复用，已跳过",
                truncate(&actual, 160)
            ));
        }
    }
    Ok(())
}

pub fn kill_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    guard::ensure_killable(pid, expected_exe)?;
    verify_process_image(pid, expected_exe)?;
    let pid_s = pid.to_string();
    let output = quiet_command("taskkill.exe")
        .args(["/F", "/T", "/PID", pid_s.as_str()])
        .output()
        .map_err(|e| format!("执行 taskkill 失败: {e}"))?;
    if output.status.success() {
        Ok(format!("已结束进程树 PID {pid}"))
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "结束进程失败 PID {pid}: {}",
            truncate(err.trim(), 160)
        ))
    }
}

/// Windows 通过挂起主线程实现冻结的能力暂未实现，明确返回不支持
pub fn suspend_process(pid: u32, expected_exe: Option<&str>) -> Result<String, String> {
    guard::ensure_killable(pid, expected_exe)?;
    Err(format!(
        "Windows 暂不支持挂起进程 PID {pid}，请使用结束进程"
    ))
}

/// Windows 暂无挂起能力，因此也不存在恢复
pub fn resume_process(pid: u32, _expected_exe: Option<&str>) -> Result<String, String> {
    Err(format!("Windows 暂不支持恢复进程 PID {pid}"))
}

/// Windows 暂不支持挂起状态查询
pub fn process_suspended(_pid: u32) -> Option<bool> {
    None
}

/// 查询 PID 的进程名与可执行文件路径（用于蜜罐事件进程归因）
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 4096];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..size as usize]);
        let name = path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&path)
            .to_string();
        Some((name, path))
    }
}

pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            // 拒绝访问说明进程存在但权限不足，仍视为存活
            GetLastError() == ERROR_ACCESS_DENIED
        } else {
            CloseHandle(h);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_root_is_absolute() {
        assert!(system_root().is_absolute());
    }
}

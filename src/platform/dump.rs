//! 进程内存转储 / Process memory dump
//!
//! Windows 用 `MiniDumpWriteDump` 写完整转储，macOS 用 `/usr/bin/sample` 采样调用栈；
//! 其它平台返回不支持。返回 (输出文件, 字节数)。
#![allow(unused_imports)]

use std::path::{Path, PathBuf};

#[cfg(windows)]
pub fn capture_process(pid: u32, exe: &str, dir: &Path) -> Result<(PathBuf, u64), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        MiniDumpWithFullMemory, MiniDumpWriteDump,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let safe_name: String = exe
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    let fname = if safe_name.is_empty() {
        format!("pid_{pid}.dmp")
    } else {
        format!("pid_{pid}_{safe_name}.dmp")
    };
    let path = dir.join(fname);

    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "OpenProcess({pid}) 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let file = std::fs::File::create(&path)
        .map_err(|e| format!("创建转储文件失败 {}: {e}", path.display()))?;
    let hfile: HANDLE = file.as_raw_handle() as HANDLE;
    let ok = unsafe {
        MiniDumpWriteDump(
            handle,
            pid,
            hfile,
            MiniDumpWithFullMemory,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        let _ = std::fs::remove_file(&path);
        return Err(format!(
            "MiniDumpWriteDump({pid}) 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((path, size))
}

#[cfg(target_os = "macos")]
pub fn capture_process(pid: u32, exe: &str, dir: &Path) -> Result<(PathBuf, u64), String> {
    let path = dir.join(format!("pid_{pid}_sample.txt"));
    let status = std::process::Command::new("/usr/bin/sample")
        .args([
            pid.to_string(),
            "1".to_string(),
            "-file".to_string(),
            path.to_string_lossy().into_owned(),
        ])
        .status()
        .map_err(|e| format!("启动 sample 失败: {e}"))?;
    if !status.success() || !path.exists() {
        return Err(format!("sample({pid}) 采集失败（exe={exe}）"));
    }
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok((path, size))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn capture_process(pid: u32, _exe: &str, _dir: &Path) -> Result<(PathBuf, u64), String> {
    Err(format!("当前平台不支持进程内存转储（pid={pid}）"))
}

//! Windows minifilter 用户态客户端 / User-mode client for RansomGuardMinifilter
//!
//! 与 `drivers/windows/RansomGuardMinifilter` 配套，补齐内核拦截的闭环：
//! - 连接通信端口 `\RansomGuardMinifilterPort`，通过 `FilterSendMessage` 下发 `{Command=1}` 重载注册表策略
//! - 通过 `FilterGetMessage` 阻塞接收驱动上报的 `RG_EVENT`（动作 / 原因 / PID / 路径），
//!   转成告警写入共享状态并记录审计日志，复用现有告警降噪与风险分逻辑
//! - 驱动未加载时后台每 30 秒重试连接；连接期间每 60 秒自动重载一次策略，配置保存后内核策略自动同步

use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::domain::{Severity};
use crate::engine::state::Shared;

/// 驱动通信端口名（与 minifilter.c 中 RtlInitUnicodeString 保持一致）
const RG_PORT_NAME: &str = "\\RansomGuardMinifilterPort";
/// 策略重载命令（与 minifilter.c 中 RG_MSG_RELOAD 保持一致）
const RG_MSG_RELOAD: u32 = 1;
/// FILTER_MESSAGE_HEADER 长度：ReplyLength(8) + MessageId(8)
const RG_MSG_HEADER: usize = 16;
/// RG_EVENT 固定头长度：Size + Pid + Action + Reason 各 4 字节
const RG_EVENT_HEAD: usize = 16;
/// RG_EVENT 路径字段容量：WCHAR Path[520]
const RG_EVENT_PATH_CHARS: usize = 520;
/// 单个 RG_EVENT 结构体总长度（字节）
const RG_EVENT_SIZE: usize = RG_EVENT_HEAD + RG_EVENT_PATH_CHARS * 2;
/// 接收缓冲区：消息头 + 事件 + 8 字节对齐余量
const RG_RECV_SIZE: usize = RG_MSG_HEADER + RG_EVENT_SIZE + 8;

#[link(name = "fltlib")]
extern "system" {
    fn FilterConnectCommunicationPort(
        port_name: *const u16,
        options: u32,
        context: *const c_void,
        context_size: u16,
        security_attributes: *const c_void,
        port: *mut isize,
    ) -> i32;
    fn FilterSendMessage(
        port: isize,
        in_buffer: *mut c_void,
        in_size: u32,
        out_buffer: *mut c_void,
        out_size: u32,
        bytes_returned: *mut u32,
    ) -> i32;
    fn FilterGetMessage(
        port: isize,
        message_buffer: *mut c_void,
        message_size: u32,
        overlapped: *mut c_void,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(handle: isize) -> i32;
}

/// 内核上报的拦截事件
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEvent {
    pub pid: u32,
    pub action: u32,
    pub reason: u32,
    pub path: String,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 连接驱动通信端口；驱动未加载或权限不足时返回 None
fn connect() -> Option<isize> {
    let name = wide(RG_PORT_NAME);
    let mut port: isize = 0;
    let hr = unsafe {
        FilterConnectCommunicationPort(
            name.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut port,
        )
    };
    if hr < 0 || port == 0 {
        None
    } else {
        Some(port)
    }
}

/// 向驱动下发策略重载命令
pub fn reload_policy() -> Result<(), String> {
    let Some(port) = connect() else {
        return Err("minifilter 通信端口不可用（驱动未加载）".into());
    };
    let mut command: u32 = RG_MSG_RELOAD;
    let mut returned: u32 = 0;
    let hr = unsafe {
        FilterSendMessage(
            port,
            &mut command as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
        )
    };
    unsafe {
        CloseHandle(port);
    }
    if hr < 0 {
        Err(format!("发送策略重载失败: 0x{:08X}", hr as u32))
    } else {
        Ok(())
    }
}

/// 解析 FilterGetMessage 缓冲区中的 RG_EVENT
pub fn parse_event(buffer: &[u8]) -> Option<BlockEvent> {
    if buffer.len() < RG_MSG_HEADER + RG_EVENT_SIZE {
        return None;
    }
    let msg = &buffer[RG_MSG_HEADER..RG_MSG_HEADER + RG_EVENT_SIZE];
    let size = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
    if size < RG_EVENT_HEAD {
        return None;
    }
    let pid = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let action = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    let reason = u32::from_le_bytes([msg[12], msg[13], msg[14], msg[15]]);

    let raw = &msg[RG_EVENT_HEAD..];
    let mut units: Vec<u16> = Vec::new();
    for chunk in raw.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    Some(BlockEvent {
        pid,
        action,
        reason,
        path: String::from_utf16_lossy(&units),
    })
}

fn action_label(action: u32) -> &'static str {
    match action {
        1 => "写入",
        2 => "创建",
        3 => "改名",
        4 => "删除",
        5 => "截断",
        _ => "文件操作",
    }
}

fn reason_label(reason: u32) -> &'static str {
    match reason {
        1 => "保险箱目录未授权写入",
        2 => "诱饵文件",
        3 => "勒索后缀",
        _ => "策略命中",
    }
}

/// 将内核拦截事件转成告警并写入审计日志
fn on_block(shared: &Arc<Mutex<Shared>>, event: &BlockEvent) {
    let process = crate::platform::process_identity(event.pid)
        .map(|(name, _)| name)
        .unwrap_or_else(|| "未知进程".to_string());
    let detail = format!(
        "内核拦截: {} | 原因: {} | 进程: {} (PID {}) | 路径: {}",
        action_label(event.action),
        reason_label(event.reason),
        process,
        event.pid,
        crate::util::text::truncate(&event.path, 200)
    );
    let bucket = crate::engine::sensors::watch::filters::ten_min_bucket();
    let dedup = format!(
        "minifilter:{}:{}:{}:{}",
        event.reason, event.action, event.path, bucket
    );
    let severity = if event.reason == 3 {
        Severity::High
    } else {
        Severity::Critical
    };

    let mut s = shared.lock().unwrap();
    s.log(format!("minifilter 拦截: {detail}"));
    s.last_file_hit = event.path.clone();
    let _ = s.raise_tagged(
        severity,
        "文件",
        "内核拦截：阻止可疑文件操作（RansomGuardMinifilter）",
        &detail,
        Some(event.pid),
        None,
        dedup,
        vec!["T1486".to_string()],
    );
}

/// 启动内核拦截事件接收线程与策略周期重载线程
pub fn start_event_receiver(shared: Arc<Mutex<Shared>>) {
    thread::spawn(move || {
        let mut waiting_logged = false;
        loop {
            let Some(port) = connect() else {
                if !waiting_logged {
                    waiting_logged = true;
                    if let Ok(mut s) = shared.lock() {
                        s.log("minifilter 通信端口未就绪，等待驱动加载后自动接入".to_string());
                    }
                }
                thread::sleep(Duration::from_secs(30));
                continue;
            };
            waiting_logged = false;

            let mut command: u32 = RG_MSG_RELOAD;
            let mut returned: u32 = 0;
            unsafe {
                FilterSendMessage(
                    port,
                    &mut command as *mut u32 as *mut c_void,
                    std::mem::size_of::<u32>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                );
            }
            if let Ok(mut s) = shared.lock() {
                s.log("minifilter 事件通道已连接，内核拦截事件将实时接入".to_string());
            }

            let mut buffer = vec![0u8; RG_RECV_SIZE];
            loop {
                let hr = unsafe {
                    FilterGetMessage(
                        port,
                        buffer.as_mut_ptr() as *mut c_void,
                        buffer.len() as u32,
                        std::ptr::null_mut(),
                    )
                };
                if hr < 0 {
                    break;
                }
                if let Some(event) = parse_event(&buffer) {
                    on_block(&shared, &event);
                }
            }
            unsafe {
                CloseHandle(port);
            }
            thread::sleep(Duration::from_secs(5));
        }
    });

    // 配置保存后内核策略自动同步：驱动在线时每 60 秒重载一次注册表策略
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(60));
        let _ = reload_policy();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(pid: u32, action: u32, reason: u32, path: &str) -> Vec<u8> {
        let mut buffer = vec![0u8; RG_MSG_HEADER + RG_EVENT_SIZE];
        let msg = &mut buffer[RG_MSG_HEADER..];
        msg[0..4].copy_from_slice(&(RG_EVENT_SIZE as u32).to_le_bytes());
        msg[4..8].copy_from_slice(&pid.to_le_bytes());
        msg[8..12].copy_from_slice(&action.to_le_bytes());
        msg[12..16].copy_from_slice(&reason.to_le_bytes());
        let units: Vec<u16> = path.encode_utf16().collect();
        for (i, unit) in units.iter().enumerate() {
            let off = RG_EVENT_HEAD + i * 2;
            msg[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        buffer
    }

    #[test]
    fn parse_event_reads_fields() {
        let buf = sample_event(4452, 3, 2, "C:\\ProgramData\\DeviceHealth\\.ransomguard_canary");
        let ev = parse_event(&buf).expect("应解析成功");
        assert_eq!(ev.pid, 4452);
        assert_eq!(ev.action, 3);
        assert_eq!(ev.reason, 2);
        assert_eq!(ev.path, "C:\\ProgramData\\DeviceHealth\\.ransomguard_canary");
    }

    #[test]
    fn parse_event_rejects_short_buffer() {
        assert!(parse_event(&[0u8; 8]).is_none());
    }

    #[test]
    fn parse_event_rejects_empty_path() {
        let buf = sample_event(1, 1, 1, "");
        assert!(parse_event(&buf).is_none());
    }

    #[test]
    fn labels_cover_known_codes() {
        assert_eq!(action_label(1), "写入");
        assert_eq!(action_label(3), "改名");
        assert_eq!(action_label(4), "删除");
        assert_eq!(reason_label(1), "保险箱目录未授权写入");
        assert_eq!(reason_label(2), "诱饵文件");
        assert_eq!(reason_label(3), "勒索后缀");
    }
}

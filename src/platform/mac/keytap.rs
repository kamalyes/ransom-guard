//! 键盘监听程序枚举（对标 Objective-See ReiKey）/ Keyboard event tap enumeration
//!
//! 键盘记录器在 macOS 上几乎都通过 Quartz 事件监听（CGEventTap）拿到按键。
//! `CGGetEventTapList` 能列出系统里所有事件监听及其所属进程，这里筛出关注按键事件的，
//! 再取进程路径与代码签名，交给安全体检判断是否可疑。

use crate::domain::KeyboardTap;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGEventTapInformation {
    event_tap_id: u32,
    tap_point: u32,
    options: u32,
    events_of_interest: u64,
    tapping_process: i32,
    process_being_tapped: i32,
    enabled: bool,
    min_usec_latency: f32,
    avg_usec_latency: f32,
    max_usec_latency: f32,
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGGetEventTapList(max: u32, list: *mut CGEventTapInformation, count: *mut u32) -> i32;
}

/// kCGEventKeyDown / kCGEventKeyUp
const KEY_EVENTS: u64 = (1 << 10) | (1 << 11);
/// kCGEventTapOptionListenOnly：只旁听不拦截，键盘记录器的典型用法
const LISTEN_ONLY: u32 = 1;

fn raw_taps() -> Vec<CGEventTapInformation> {
    let mut count = 0u32;
    // 第一次调用只取数量
    if unsafe { CGGetEventTapList(0, std::ptr::null_mut(), &mut count) } != 0 || count == 0 {
        return Vec::new();
    }
    let mut list = vec![CGEventTapInformation::default(); count.min(512) as usize];
    let mut got = 0u32;
    if unsafe { CGGetEventTapList(list.len() as u32, list.as_mut_ptr(), &mut got) } != 0 {
        return Vec::new();
    }
    list.truncate(got as usize);
    list
}

/// 正在监听按键的进程（按 PID 去重；本程序自身除外）
pub fn keyboard_taps() -> Vec<KeyboardTap> {
    let me = std::process::id() as i32;
    let mut out: Vec<KeyboardTap> = Vec::new();
    for t in raw_taps() {
        if t.events_of_interest & KEY_EVENTS == 0 || t.tapping_process <= 0 || t.tapping_process == me {
            continue;
        }
        let pid = t.tapping_process as u32;
        if out.iter().any(|k| k.pid == pid) {
            continue;
        }
        let path = super::proc::process_identity(pid).map(|(_, p)| p).unwrap_or_default();
        let sig = (!path.is_empty()).then(|| super::inspect_code_signature(&path)).flatten();
        let (signer, trusted) = match &sig {
            Some(s) if s.team_id.is_none() && (s.identifier.starts_with("com.apple") || s.signing_id.starts_with("platform:")) => {
                ("Apple".to_string(), true)
            }
            Some(s) => match &s.team_id {
                Some(team) => (format!("开发者 {team}"), true),
                None => ("临时签名（无开发者身份）".to_string(), false),
            },
            None => ("未签名".to_string(), false),
        };
        out.push(KeyboardTap { pid, path, signer, trusted, listen_only: t.options == LISTEN_ONLY, enabled: t.enabled });
    }
    out
}

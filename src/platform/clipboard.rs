//! 用户剪贴板读写 / User clipboard access
//!
//! 只在登录用户会话里的进程可用（界面进程）；以 root / SYSTEM 运行的后台服务访问不到用户剪贴板。
//! 只读取不超过 200 字符的纯文本。

const MAX_CHARS: usize = 200;

#[cfg(target_os = "macos")]
mod imp {
    use objc::runtime::{Object, BOOL, YES};
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    unsafe fn with_pool<T>(f: impl FnOnce(*mut Object) -> T) -> T {
        let pool: *mut Object = msg_send![class!(NSAutoreleasePool), new];
        let pb: *mut Object = msg_send![class!(NSPasteboard), generalPasteboard];
        let r = f(pb);
        let _: () = msg_send![pool, drain];
        r
    }

    unsafe fn ns_string(s: &str) -> *mut Object {
        let c = CString::new(s).unwrap_or_default();
        msg_send![class!(NSString), stringWithUTF8String: c.as_ptr()]
    }

    pub fn change_count() -> Option<i64> {
        Some(unsafe { with_pool(|pb| { let n: isize = msg_send![pb, changeCount]; n as i64 }) })
    }

    pub fn read_text() -> Option<String> {
        unsafe {
            with_pool(|pb| {
                let ty = ns_string("public.utf8-plain-text");
                let s: *mut Object = msg_send![pb, stringForType: ty];
                if s.is_null() {
                    return None;
                }
                let len: usize = msg_send![s, length];
                if len > super::MAX_CHARS {
                    return None;
                }
                let p: *const c_char = msg_send![s, UTF8String];
                (!p.is_null()).then(|| CStr::from_ptr(p).to_string_lossy().into_owned())
            })
        }
    }

    pub fn write_text(text: &str) -> bool {
        unsafe {
            with_pool(|pb| {
                let _: isize = msg_send![pb, clearContents];
                let ok: BOOL = msg_send![pb, setString: ns_string(text) forType: ns_string("public.utf8-plain-text")];
                ok == YES
            })
        }
    }

    pub fn owner_pid() -> Option<u32> {
        None
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use winapi::um::winbase::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use winapi::um::winuser::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber, GetWindowThreadProcessId,
        OpenClipboard, SetClipboardData, CF_UNICODETEXT,
    };

    /// 剪贴板被其他程序占用时重试几次
    fn open() -> bool {
        for _ in 0..5 {
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    pub fn change_count() -> Option<i64> {
        Some(unsafe { GetClipboardSequenceNumber() } as i64)
    }

    pub fn read_text() -> Option<String> {
        if !open() {
            return None;
        }
        let out = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                None
            } else {
                let p = GlobalLock(h) as *const u16;
                if p.is_null() {
                    None
                } else {
                    let mut n = 0;
                    while n <= super::MAX_CHARS * 2 && *p.add(n) != 0 {
                        n += 1;
                    }
                    let s = (n <= super::MAX_CHARS).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                    GlobalUnlock(h);
                    s
                }
            }
        };
        unsafe { CloseClipboard() };
        out
    }

    pub fn write_text(text: &str) -> bool {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        if !open() {
            return false;
        }
        let ok = unsafe {
            EmptyClipboard();
            let h = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2);
            if h.is_null() {
                false
            } else {
                let p = GlobalLock(h) as *mut u16;
                std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
                GlobalUnlock(h);
                // 成功后内存归剪贴板所有，不再释放
                !SetClipboardData(CF_UNICODETEXT, h).is_null()
            }
        };
        unsafe { CloseClipboard() };
        ok
    }

    /// 最近写入剪贴板的窗口所属进程
    pub fn owner_pid() -> Option<u32> {
        let hwnd = unsafe { GetClipboardOwner() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        (pid != 0).then_some(pid)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod imp {
    pub fn change_count() -> Option<i64> {
        None
    }
    pub fn read_text() -> Option<String> {
        None
    }
    pub fn write_text(_: &str) -> bool {
        false
    }
    pub fn owner_pid() -> Option<u32> {
        None
    }
}

pub use imp::{change_count, owner_pid, read_text, write_text};

#[cfg(test)]
mod tests {
    /// 真实读写系统剪贴板；会覆盖剪贴板内容，只在 CI 上运行
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn real_clipboard_round_trip_and_swap_detection() {
        if std::env::var_os("CI").is_none() {
            return;
        }
        use crate::engine::detect::clipboard::Watcher;
        use std::time::Instant;
        let original = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        let attacker = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let mut w = Watcher::default();
        let before = super::change_count();
        assert!(super::write_text(original), "写入剪贴板失败");
        assert_ne!(super::change_count(), before, "变化计数应递增");
        assert_eq!(super::read_text().as_deref(), Some(original));
        assert!(w.changed(&super::read_text().unwrap(), Instant::now()).is_none());
        // 模拟木马调包
        assert!(super::write_text(attacker));
        let swap = w.changed(&super::read_text().unwrap(), Instant::now()).expect("应识别为调包");
        assert_eq!(swap.original, original);
        assert!(super::write_text(&swap.original));
        assert_eq!(super::read_text().as_deref(), Some(original), "应恢复为原地址");
    }
}

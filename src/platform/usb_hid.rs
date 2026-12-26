//! 当前接入的 USB 键盘 / Connected USB keyboards
//!
//! macOS：`ioreg -r -c IOHIDDevice` 读 HID 设备属性；Windows：原始输入设备表（GetRawInputDeviceList）。

use crate::engine::detect::badusb::Keyboard;

/// 当前接入的 USB 键盘
pub fn keyboards() -> Result<Vec<Keyboard>, String> {
    imp::keyboards()
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Keyboard;
    use crate::engine::detect::badusb;

    pub fn keyboards() -> Result<Vec<Keyboard>, String> {
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-r", "-c", "IOHIDDevice", "-d", "1", "-l"])
            .output()
            .map_err(|e| format!("启动 ioreg 失败: {e}"))?;
        Ok(badusb::parse_ioreg(&String::from_utf8_lossy(&out.stdout)))
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use super::Keyboard;
    use crate::engine::detect::badusb;
    use winapi::um::winuser::{GetRawInputDeviceInfoW, GetRawInputDeviceList, RAWINPUTDEVICELIST, RIDI_DEVICENAME, RIM_TYPEKEYBOARD};

    pub fn keyboards() -> Result<Vec<Keyboard>, String> {
        let size = std::mem::size_of::<RAWINPUTDEVICELIST>() as u32;
        let mut n: u32 = 0;
        // SAFETY: 传空指针只查询设备数量
        if unsafe { GetRawInputDeviceList(std::ptr::null_mut(), &mut n, size) } == u32::MAX {
            return Err("GetRawInputDeviceList 失败".into());
        }
        let mut list: Vec<RAWINPUTDEVICELIST> = Vec::with_capacity(n as usize + 8);
        let mut cap = n + 8;
        // SAFETY: 缓冲区容量为 cap 个元素
        let got = unsafe { GetRawInputDeviceList(list.as_mut_ptr(), &mut cap, size) };
        if got == u32::MAX {
            return Err("GetRawInputDeviceList 失败".into());
        }
        // SAFETY: 系统已写入 got 个元素
        unsafe { list.set_len(got as usize) };
        let mut out: Vec<Keyboard> = Vec::new();
        for d in list.iter().filter(|d| d.dwType == RIM_TYPEKEYBOARD) {
            let mut len: u32 = 0;
            // SAFETY: 先查询名称长度（字符数）
            unsafe { GetRawInputDeviceInfoW(d.hDevice, RIDI_DEVICENAME, std::ptr::null_mut(), &mut len) };
            if len == 0 || len > 1024 {
                continue;
            }
            let mut buf = vec![0u16; len as usize];
            // SAFETY: 缓冲区长度为 len 个 UTF-16 字符
            let r = unsafe { GetRawInputDeviceInfoW(d.hDevice, RIDI_DEVICENAME, buf.as_mut_ptr().cast(), &mut len) };
            if r == u32::MAX || r == 0 {
                continue;
            }
            let path = String::from_utf16_lossy(&buf[..(r as usize).min(buf.len())]);
            if let Some(kb) = badusb::parse_device_path(path.trim_end_matches('\0')) {
                if !out.iter().any(|k| k.key == kb.key) {
                    out.push(kb);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod imp {
    use super::Keyboard;

    pub fn keyboards() -> Result<Vec<Keyboard>, String> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn enumerates_real_keyboards() {
        // 真实环境读取：CI 机器可能没有 USB 键盘，只要求接口可用、结果格式正确
        let kbs = super::keyboards().expect("读取键盘列表");
        for k in &kbs {
            assert!(k.key.contains(&format!("{:04x}:{:04x}", k.vendor_id, k.product_id)), "{k:?}");
        }
        eprintln!("USB 键盘 {} 个: {:?}", kbs.len(), kbs.iter().map(|k| k.label()).collect::<Vec<_>>());
    }
}

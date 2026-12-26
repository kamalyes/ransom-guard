//! 已加载的内核驱动 / Loaded kernel drivers
//!
//! Windows：`EnumDeviceDrivers` + `GetDeviceDriverFileNameW`；其他系统返回空（macOS 内核扩展已被系统扩展取代）。

/// 已加载驱动的文件路径（已转为普通路径）
pub fn loaded() -> Vec<String> {
    imp::loaded()
}

#[cfg(target_os = "windows")]
mod imp {
    use winapi::um::psapi::{EnumDeviceDrivers, GetDeviceDriverFileNameW};

    pub fn loaded() -> Vec<String> {
        let mut bases: Vec<*mut winapi::ctypes::c_void> = vec![std::ptr::null_mut(); 1024];
        let mut needed: u32 = 0;
        let cb = (bases.len() * std::mem::size_of::<usize>()) as u32;
        // SAFETY: 缓冲区大小为 cb 字节
        if unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), cb, &mut needed) } == 0 {
            return Vec::new();
        }
        let n = (needed as usize / std::mem::size_of::<usize>()).min(bases.len());
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let mut out = Vec::new();
        for base in &bases[..n] {
            let mut buf = vec![0u16; 1024];
            // SAFETY: buf 长度为 1024 个字符
            let len = unsafe { GetDeviceDriverFileNameW(*base, buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                continue;
            }
            let raw = String::from_utf16_lossy(&buf[..len as usize]);
            out.push(crate::engine::detect::byovd::normalize_path(&raw, &root));
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    pub fn loaded() -> Vec<String> {
        Vec::new()
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    #[test]
    fn lists_real_drivers() {
        let d = super::loaded();
        assert!(d.len() > 20, "已加载驱动只有 {} 个", d.len());
        assert!(d.iter().any(|p| p.to_ascii_lowercase().ends_with("ntoskrnl.exe")), "应包含内核 ntoskrnl.exe");
        assert!(d.iter().filter(|p| std::path::Path::new(p).exists()).count() > d.len() / 2, "路径应可直接打开：{:?}", &d[..5]);
        println!("已加载驱动 {} 个", d.len());
    }
}

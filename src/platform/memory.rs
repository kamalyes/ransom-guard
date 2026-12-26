//! 进程内存读取 / Process memory reader
//!
//! 逐个可读内存区域读出数据交给调用方回调：Windows 走 `VirtualQueryEx` +
//! `ReadProcessMemory`，macOS 走 `task_for_pid` + `mach_vm_read_overwrite`。
//! 单区域每次最多 8 MiB、总量最多 512 MiB；回调返回 `true` 表示提前结束。

#[cfg(windows)]
pub fn read_process_memory(
    pid: u32,
    visit: &mut dyn FnMut(u64, &[u8]) -> bool,
) -> Result<u64, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    const MAX_REGION_READ: usize = 8 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "OpenProcess({pid}) 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut address: usize = 0;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut stop = false;
    while !stop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQueryEx(
                handle,
                address as *const core::ffi::c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if size == 0 {
            break;
        }
        let readable = mbi.State == MEM_COMMIT
            && matches!(
                mbi.Protect,
                PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY
            );
        if readable {
            let mut offset: usize = 0;
            while offset < size && total < MAX_TOTAL_BYTES {
                let to_read = (size - offset).min(MAX_REGION_READ).min(buf.len());
                let mut got: usize = 0;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        (base + offset) as *const core::ffi::c_void,
                        buf.as_mut_ptr() as *mut core::ffi::c_void,
                        to_read,
                        &mut got,
                    )
                };
                if ok != 0 && got > 0 {
                    total += got as u64;
                    if visit((base + offset) as u64, &buf[..got]) {
                        stop = true;
                        break;
                    }
                }
                offset += to_read.max(1);
            }
        }
        let next = base.saturating_add(size);
        if next <= address {
            break;
        }
        address = next;
        if total >= MAX_TOTAL_BYTES {
            break;
        }
    }
    unsafe { CloseHandle(handle) };
    Ok(total)
}

#[cfg(target_os = "macos")]
pub fn read_process_memory(
    pid: u32,
    visit: &mut dyn FnMut(u64, &[u8]) -> bool,
) -> Result<u64, String> {
    use std::os::raw::c_int;

    #[repr(C)]
    struct VmRegionBasicInfo64 {
        protection: c_int,
        max_protection: c_int,
        inheritance: c_int,
        shared: c_int,
        reserved: c_int,
        offset: u64,
        behavior: c_int,
        user_wired_count: u16,
    }

    extern "C" {
        static mach_task_self_: u32;
        fn task_for_pid(target_task: u32, pid: c_int, task: *mut u32) -> c_int;
        fn mach_vm_region(
            target_task: u32,
            address: *mut u64,
            size: *mut u64,
            flavor: c_int,
            info: *mut c_int,
            info_cnt: *mut u32,
            object_name: *mut u32,
        ) -> c_int;
        fn mach_vm_read_overwrite(
            target_task: u32,
            address: u64,
            size: u64,
            data: u64,
            out_size: *mut u64,
        ) -> c_int;
        fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    }

    const VM_REGION_BASIC_INFO_64: c_int = 9;
    const VM_REGION_BASIC_INFO_COUNT_64: u32 = 10;
    const VM_PROT_READ: c_int = 1;
    const KERN_SUCCESS: c_int = 0;
    const MAX_REGION_READ: u64 = 8 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

    let own = pid == std::process::id();
    let mut task: u32 = 0;
    if own {
        task = unsafe { mach_task_self_ };
    } else {
        let kr = unsafe { task_for_pid(mach_task_self_, pid as c_int, &mut task) };
        if kr != KERN_SUCCESS {
            return Err(format!(
                "task_for_pid({pid}) 失败（kr=0x{kr:x}）：需要 root 权限或调试 entitlement，可改用取证转储扫描"
            ));
        }
    }

    let mut address: u64 = 0;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut stop = false;
    while !stop {
        let mut size: u64 = 0;
        let mut info: VmRegionBasicInfo64 = unsafe { std::mem::zeroed() };
        let mut count: u32 = VM_REGION_BASIC_INFO_COUNT_64;
        let mut object_name: u32 = 0;
        let kr = unsafe {
            mach_vm_region(
                task,
                &mut address,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                &mut info as *mut VmRegionBasicInfo64 as *mut c_int,
                &mut count,
                &mut object_name,
            )
        };
        if kr != KERN_SUCCESS || size == 0 {
            break;
        }
        if object_name != 0 {
            unsafe {
                mach_port_deallocate(mach_task_self_, object_name);
            }
        }
        if (info.protection & VM_PROT_READ) != 0 {
            let mut offset: u64 = 0;
            while offset < size && total < MAX_TOTAL_BYTES {
                let to_read = (size - offset).min(MAX_REGION_READ).min(buf.len() as u64);
                let mut out_size: u64 = 0;
                let kr = unsafe {
                    mach_vm_read_overwrite(
                        task,
                        address + offset,
                        to_read,
                        buf.as_mut_ptr() as u64,
                        &mut out_size,
                    )
                };
                if kr == KERN_SUCCESS && out_size > 0 {
                    total += out_size;
                    if visit(address + offset, &buf[..out_size as usize]) {
                        stop = true;
                        break;
                    }
                }
                offset += to_read.max(1);
            }
        }
        let next = address.saturating_add(size);
        if next <= address {
            break;
        }
        address = next;
    }
    if !own {
        unsafe {
            mach_port_deallocate(mach_task_self_, task);
        }
    }
    Ok(total)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn read_process_memory(
    _pid: u32,
    _visit: &mut dyn FnMut(u64, &[u8]) -> bool,
) -> Result<u64, String> {
    Err("当前平台不支持进程内存扫描".into())
}

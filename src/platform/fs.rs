//! 文件元数据与权限的跨平台封装 / Cross-platform file metadata & permission helpers
//!
//! 引擎层不再写 `#[cfg(unix)]`：需要 inode、权限位、纳秒时间戳或私有文件权限时一律调用这里。
//! 非 unix 平台的取值与历史行为保持一致（权限位为 0、硬链接数为 1、无 inode）。

use std::fs::{Metadata, OpenOptions};
use std::path::Path;

/// 路径比较是否忽略大小写（Windows 文件系统默认不区分大小写）
pub const CASE_INSENSITIVE_PATHS: bool = cfg!(target_os = "windows");

/// 当前平台的文件是否有稳定的 (设备号, inode) 身份
pub const HAS_INODE: bool = cfg!(unix);

/// 修改时间与状态变更时间（纳秒）；非 unix 平台用修改时间与创建时间代替
pub fn mtime_ctime_ns(meta: &Metadata) -> (i128, i128) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
            meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128,
        )
    }
    #[cfg(not(unix))]
    {
        let to_ns = |t: std::io::Result<std::time::SystemTime>| {
            t.ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0)
        };
        (to_ns(meta.modified()), to_ns(meta.created()))
    }
}

/// 权限位（`mode & 0o7777`）；非 unix 平台为 0
pub fn mode_bits(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// (设备号, inode, 硬链接数)；非 unix 平台为 (0, 0, 1)
pub fn node(meta: &Metadata) -> (u64, u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.nlink())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0, 1)
    }
}

/// (设备号, inode)；非 unix 平台没有稳定的 inode，返回 None
pub fn dev_ino(meta: &Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// 新建文件时使用的权限位；非 unix 平台忽略
pub fn set_create_mode(opts: &mut OpenOptions, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = (opts, mode);
    }
}

/// 设置文件 / 目录权限位；非 unix 平台不做任何事并返回 Ok
pub fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// 云盘占位文件（iCloud / OneDrive 按需下载）：读取会触发整份下载
pub fn is_cloud_placeholder(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        const SF_DATALESS: u32 = 0x4000_0000;
        meta.st_flags() & SF_DATALESS != 0
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const OFFLINE: u32 = 0x1000;
        const RECALL_ON_OPEN: u32 = 0x40000;
        const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
        meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = meta;
        false
    }
}

/// 扫描缓存用的文件身份字节：unix 为 ctime、ctime_nsec、inode、设备号；
/// Windows 为创建时间、最后写入时间与 NTFS ChangeTime（取不到时用当前时间，让文件本轮必定重扫）
pub fn change_stamp(path: &Path, meta: &Metadata) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    #[cfg(unix)]
    {
        // ctime 无法被 touch 之类的工具回拨，内容一改就变
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        out.extend_from_slice(&meta.ctime().to_le_bytes());
        out.extend_from_slice(&meta.ctime_nsec().to_le_bytes());
        out.extend_from_slice(&meta.ino().to_le_bytes());
        out.extend_from_slice(&meta.dev().to_le_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        out.extend_from_slice(&meta.creation_time().to_le_bytes());
        out.extend_from_slice(&meta.last_write_time().to_le_bytes());
        // LastWriteTime 可被 SetFileTime 回拨；NTFS 的 ChangeTime 不能由用户态设置，任何写入 / 属性改动都会刷新。
        let change = win_change_time(path).unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(-1)
        });
        out.extend_from_slice(&change.to_le_bytes());
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
    }
    out
}

/// NTFS ChangeTime（MFT 记录变更时间）：只读属性方式打开，不受文件被占用影响
#[cfg(windows)]
fn win_change_time(path: &Path) -> Option<i64> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    // SAFETY: FILE_BASIC_INFO 是纯数据结构，全零合法；缓冲区大小与类型一致，句柄在 f 存活期间有效
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle() as _,
            FileBasicInfo,
            &mut info as *mut FILE_BASIC_INFO as *mut _,
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    (ok != 0).then_some(info.ChangeTime)
}

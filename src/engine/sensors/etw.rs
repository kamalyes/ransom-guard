//! Windows 内核文件事件（ETW）/ Kernel file events via ETW, no driver required
//!
//! `ReadDirectoryChangesW`（notify）不带 PID，minifilter 需要 EV 证书与微软签名。
//! `Microsoft-Windows-Kernel-File` ETW 提供程序以管理员身份即可订阅，每个文件 I/O 都带
//! 发起进程的 PID，相当于 Windows 上的「免驱动 ESF」：
//!
//! | 事件 | ID | 用途 |
//! |---|---|---|
//! | Create | 12 | 记录 FileObject → 路径；创建处置为新建 / 覆盖时标记为已写 |
//! | Write | 16 | 标记 FileObject 已写，记录写入进程 |
//! | Cleanup | 13 | 句柄关闭，此时内容已落盘：已写文件作为写入事件提交给行为引擎 |
//! | DeletePath | 26 | 删除 |
//! | RenamePath | 27 | 改名 |
//! | CreateNewFile | 30 | 新建文件 |
//!
//! 内核事件使用 NT 设备路径（`\Device\HarddiskVolume3\...`），按 `QueryDosDeviceW`
//! 建立的映射转换为盘符路径后，仅保留监控目录内的事件。
//!
//! 一旦收到有效事件即调用 [`behavior_feed::set_precise_source`]，notify 链路不再重复向
//! 行为引擎提交匿名事件。

use std::collections::HashMap;

use crate::engine::detect::ransom_behavior::OpKind;

/// ETW 会话名
pub const SESSION_NAME: &str = "RansomGuard-KernelFile";
/// Microsoft-Windows-Kernel-File 提供程序 GUID
pub const PROVIDER_GUID: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
/// 关键字：FILEIO 0x20 | CREATE 0x80 | WRITE 0x200 | DELETE_PATH 0x400 | RENAME_PATH 0x800 | CREATE_NEW_FILE 0x1000
pub const KEYWORDS: u64 = 0x20 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;
/// 跟踪的 FileObject 上限（超出即整体清空，避免长时间运行内存增长）
pub const MAX_TRACKED: usize = 200_000;

pub const EV_CREATE: u16 = 12;
pub const EV_CLEANUP: u16 = 13;
pub const EV_CLOSE: u16 = 14;
pub const EV_WRITE: u16 = 16;
pub const EV_DELETE_PATH: u16 = 26;
pub const EV_RENAME_PATH: u16 = 27;
pub const EV_CREATE_NEW_FILE: u16 = 30;

/// NT 设备路径 → 盘符路径映射（`\device\harddiskvolume3` → `C:`），键为小写
#[derive(Clone, Debug, Default)]
pub struct DeviceMap {
    entries: Vec<(String, String)>,
}

impl DeviceMap {
    pub fn new(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut entries: Vec<(String, String)> = pairs
            .into_iter()
            .map(|(dev, drive)| (dev.trim_end_matches('\\').to_ascii_lowercase(), drive))
            .collect();
        // 长前缀优先，避免 HarddiskVolume1 误匹配 HarddiskVolume10
        entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 转换为盘符路径；无法识别的设备返回 None
    pub fn to_dos(&self, nt: &str) -> Option<String> {
        let lower = nt.to_ascii_lowercase();
        if lower.len() >= 3 && lower.as_bytes()[1] == b':' {
            return Some(nt.to_string());
        }
        for (dev, drive) in &self.entries {
            if lower.starts_with(dev.as_str()) {
                let rest = &nt[dev.len()..];
                if rest.is_empty() || rest.starts_with('\\') {
                    return Some(format!("{drive}{rest}"));
                }
            }
        }
        None
    }
}

/// `CreateOptions` 高 8 位为创建处置：SUPERSEDE 0 / CREATE 2 / OVERWRITE 4 / OVERWRITE_IF 5 会写入新内容
pub fn disposition_writes(create_options: u32) -> bool {
    matches!(create_options >> 24, 0 | 2 | 4 | 5)
}

/// 规范化后的内核文件事件（已转换为盘符路径）
#[derive(Clone, Debug, PartialEq)]
pub enum KEvent {
    Create { pid: u32, file_object: u64, path: String, create_options: u32 },
    Write { pid: u32, file_object: u64 },
    Cleanup { pid: u32, file_object: u64 },
    Close { file_object: u64 },
    Delete { pid: u32, path: String },
    Rename { pid: u32, path: String },
    CreateNew { pid: u32, path: String },
}

/// 状态机输出：提交给行为引擎的带 PID 文件操作
#[derive(Clone, Debug, PartialEq)]
pub struct PidOp {
    pub pid: u32,
    pub kind: OpKind,
    pub path: String,
}

#[derive(Clone, Debug)]
struct Tracked {
    path: String,
    writer: Option<u32>,
    created_new: bool,
}

/// FileObject 跟踪器：把 Create / Write / Cleanup 序列还原为「某进程写完了某文件」
#[derive(Default)]
pub struct Tracker {
    objects: HashMap<u64, Tracked>,
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tracked(&self) -> usize {
        self.objects.len()
    }

    /// 处理一个事件；`in_scope` 判断路径是否在监控范围内
    pub fn handle(&mut self, ev: KEvent, in_scope: &dyn Fn(&str) -> bool) -> Option<PidOp> {
        match ev {
            KEvent::Create { pid, file_object, path, create_options } => {
                if !in_scope(&path) {
                    return None;
                }
                if self.objects.len() >= MAX_TRACKED {
                    self.objects.clear();
                }
                let writes = disposition_writes(create_options);
                self.objects.insert(
                    file_object,
                    Tracked {
                        path,
                        writer: writes.then_some(pid),
                        created_new: create_options >> 24 == 2,
                    },
                );
                None
            }
            KEvent::Write { pid, file_object } => {
                if let Some(t) = self.objects.get_mut(&file_object) {
                    // 缓存管理器的延迟写入以 System（PID 4）身份发生，不覆盖真实写入者
                    if pid > 4 || t.writer.is_none() {
                        t.writer = Some(pid);
                    }
                }
                None
            }
            KEvent::Cleanup { pid, file_object } => {
                let t = self.objects.remove(&file_object)?;
                // 只有被写过的文件才提交；写入者为 System 时回退到关闭句柄的进程
                let w = t.writer?;
                let writer = if w > 4 {
                    w
                } else if pid > 4 {
                    pid
                } else {
                    return None;
                };
                Some(PidOp {
                    pid: writer,
                    kind: if t.created_new { OpKind::Create } else { OpKind::Write },
                    path: t.path,
                })
            }
            KEvent::Close { file_object } => {
                self.objects.remove(&file_object);
                None
            }
            KEvent::Delete { pid, path } => in_scope(&path).then_some(PidOp { pid, kind: OpKind::Delete, path }),
            KEvent::Rename { pid, path } => in_scope(&path).then_some(PidOp { pid, kind: OpKind::Rename, path }),
            KEvent::CreateNew { .. } => None,
        }
    }
}

/// 监控范围：路径位于任一监控目录下（大小写不敏感，统一反斜杠）
pub fn in_dirs(path: &str, dirs_lower: &[String]) -> bool {
    let p = path.replace('/', "\\").to_ascii_lowercase();
    dirs_lower.iter().any(|d| {
        let d = d.trim_end_matches('\\');
        p == d || p.starts_with(&format!("{d}\\"))
    })
}

#[cfg(target_os = "windows")]
pub use imp::{events_seen, start};

#[cfg(target_os = "windows")]
mod imp {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use ferrisetw::parser::{Parser, Pointer};
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::{stop_trace_by_name, TraceTrait, UserTrace};
    use ferrisetw::EventRecord;
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

    use super::*;
    use crate::engine::sensors::watch::behavior_feed;
    use crate::engine::state::Shared;

    static EVENTS: AtomicU64 = AtomicU64::new(0);

    fn device_map() -> DeviceMap {
        let mut pairs = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = vec![0u16; 1024];
            let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n == 0 {
                continue;
            }
            let end = buf.iter().position(|c| *c == 0).unwrap_or(n as usize);
            pairs.push((String::from_utf16_lossy(&buf[..end]), drive));
        }
        DeviceMap::new(pairs)
    }

    fn parse(record: &EventRecord, locator: &SchemaLocator, map: &DeviceMap) -> Option<KEvent> {
        let id = record.event_id();
        if !matches!(
            id,
            EV_CREATE | EV_CLEANUP | EV_CLOSE | EV_WRITE | EV_DELETE_PATH | EV_RENAME_PATH | EV_CREATE_NEW_FILE
        ) {
            return None;
        }
        let schema = locator.event_schema(record).ok()?;
        let parser = Parser::create(record, &schema);
        let pid = record.process_id();
        let fo = || -> Option<u64> {
            // FileObject 在清单中是指针类型：优先按 Pointer 解析，兼容按 u64 声明的旧系统
            parser
                .try_parse::<Pointer>("FileObject")
                .ok()
                .map(|p| *p as u64)
                .or_else(|| parser.try_parse::<u64>("FileObject").ok())
        };
        let path = |field: &str| -> Option<String> {
            let raw: String = parser.try_parse(field).ok()?;
            map.to_dos(raw.trim_end_matches('\0'))
        };
        Some(match id {
            EV_CREATE => KEvent::Create {
                pid,
                file_object: fo()?,
                path: path("FileName")?,
                create_options: parser.try_parse::<u32>("CreateOptions").unwrap_or(1 << 24),
            },
            EV_WRITE => KEvent::Write { pid, file_object: fo()? },
            EV_CLEANUP => KEvent::Cleanup { pid, file_object: fo()? },
            EV_CLOSE => KEvent::Close { file_object: fo()? },
            EV_DELETE_PATH => KEvent::Delete { pid, path: path("FilePath")? },
            EV_RENAME_PATH => KEvent::Rename { pid, path: path("FilePath")? },
            _ => KEvent::CreateNew { pid, path: path("FileName").unwrap_or_default() },
        })
    }

    /// 已接收的有效事件数（诊断用）
    pub fn events_seen() -> u64 {
        EVENTS.load(Ordering::Relaxed)
    }

    /// 启动 ETW 会话（需管理员）；成功返回状态描述
    pub fn start(shared: &Arc<Mutex<Shared>>) -> Result<String, String> {
        let dirs: Vec<String> = {
            let s = shared.lock().unwrap();
            s.settings
                .watch_dirs
                .iter()
                .map(|d| d.replace('/', "\\").to_ascii_lowercase())
                .collect()
        };
        if dirs.is_empty() {
            return Err("未配置监控目录".into());
        }
        let own_dir = crate::config::config_dir().to_string_lossy().to_ascii_lowercase();
        let own_pid = std::process::id();
        let map = device_map();
        let devices = map.len();
        let tracker = Mutex::new(Tracker::new());
        let shared_cb = shared.clone();
        let callback = move |record: &EventRecord, locator: &SchemaLocator| {
            let Some(ev) = parse(record, locator, &map) else { return };
            let scope = |p: &str| in_dirs(p, &dirs) && !p.to_ascii_lowercase().starts_with(&own_dir);
            let op = tracker.lock().unwrap().handle(ev, &scope);
            let Some(op) = op else { return };
            if op.pid == own_pid {
                // 本程序自己的写入（回滚还原、隔离）不进评分，但要记下，免得目录监控当成匿名事件补报
                behavior_feed::note_precise(&op.path, None);
                return;
            }
            // System（PID 4）是远程主机经 SMB 共享写入的代理：不按 PID 处置，交给目录监控的匿名补位评分
            if op.pid <= 4 {
                return;
            }
            if EVENTS.fetch_add(1, Ordering::Relaxed) == 0 {
                behavior_feed::set_precise_source(true);
            }
            let exists = Path::new(&op.path).exists();
            match op.kind {
                // RenamePath 报告的路径存在即为新名，按「追加后缀」规则还原源路径
                OpKind::Rename => match behavior_feed::classify_notify(Path::new(&op.path), true, false, false, exists) {
                    behavior_feed::NotifyOp::Op(kind, src, target) => behavior_feed::submit_pid_event(
                        &shared_cb,
                        op.pid,
                        kind,
                        &src.to_string_lossy(),
                        target.as_ref().map(|t| t.to_string_lossy().into_owned()).as_deref(),
                    ),
                    behavior_feed::NotifyOp::Skip => {}
                },
                kind => behavior_feed::submit_pid_event(&shared_cb, op.pid, kind, &op.path, None),
            }
        };

        // 上次异常退出残留的同名会话会导致启动失败，先尝试停止
        let _ = stop_trace_by_name(SESSION_NAME);
        let provider = Provider::by_guid(PROVIDER_GUID)
            .any(KEYWORDS)
            .add_callback(callback)
            .build();
        let (trace, handle) = UserTrace::new()
            .named(SESSION_NAME.to_string())
            .enable(provider)
            .start()
            .map_err(|e| format!("启动 ETW 会话失败（需以管理员运行）: {e:?}"))?;
        std::thread::Builder::new()
            .name("rg-etw-kernel-file".into())
            .spawn(move || {
                let _trace = trace;
                let _ = UserTrace::process_from_handle(handle);
            })
            .map_err(|e| format!("启动 ETW 处理线程失败: {e}"))?;
        Ok(format!("ETW 内核文件事件已接入（Microsoft-Windows-Kernel-File），设备映射 {devices} 项"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> DeviceMap {
        DeviceMap::new([
            (r"\Device\HarddiskVolume1".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume10".to_string(), "E:".to_string()),
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
        ])
    }

    #[test]
    fn nt_paths_convert_to_drive_paths() {
        let m = map();
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume3\Users\a\x.docx").as_deref(), Some(r"C:\Users\a\x.docx"));
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume10\data").as_deref(), Some(r"E:\data"));
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume1\f").as_deref(), Some(r"D:\f"));
        // 不能把 HarddiskVolume1 误当作 HarddiskVolume12 的前缀
        assert!(m.to_dos(r"\Device\HarddiskVolume12\f").is_none());
        assert!(m.to_dos(r"\Device\Mup\server\share\f").is_none());
        assert_eq!(m.to_dos(r"C:\already\dos").as_deref(), Some(r"C:\already\dos"));
    }

    #[test]
    fn scope_matching_is_case_insensitive_and_boundary_aware() {
        let dirs = vec![r"c:\users\a\documents".to_string()];
        assert!(in_dirs(r"C:\Users\A\Documents\x.docx", &dirs));
        assert!(in_dirs(r"C:\Users\A\Documents", &dirs));
        assert!(!in_dirs(r"C:\Users\A\DocumentsOld\x.docx", &dirs));
    }

    #[test]
    fn create_write_cleanup_becomes_pid_write() {
        let scope = |p: &str| p.starts_with(r"C:\d");
        let mut t = Tracker::new();
        // 以「打开已有」方式打开后写入
        assert!(t
            .handle(KEvent::Create { pid: 900, file_object: 1, path: r"C:\d\a.docx".into(), create_options: 1 << 24 }, &scope)
            .is_none());
        // 缓存管理器延迟写入（PID 4）不覆盖真实写入者
        t.handle(KEvent::Write { pid: 900, file_object: 1 }, &scope);
        t.handle(KEvent::Write { pid: 4, file_object: 1 }, &scope);
        let op = t.handle(KEvent::Cleanup { pid: 900, file_object: 1 }, &scope).unwrap();
        assert_eq!(op, PidOp { pid: 900, kind: OpKind::Write, path: r"C:\d\a.docx".into() });
        assert_eq!(t.tracked(), 0);
    }

    #[test]
    fn overwrite_disposition_counts_as_write_and_reads_do_not() {
        let scope = |p: &str| p.starts_with(r"C:\d");
        let mut t = Tracker::new();
        // OVERWRITE_IF（Python open('wb')）：即使未观察到 Write 事件也视为写入
        t.handle(KEvent::Create { pid: 7, file_object: 2, path: r"C:\d\b.enc".into(), create_options: 5 << 24 }, &scope);
        assert_eq!(t.handle(KEvent::Cleanup { pid: 7, file_object: 2 }, &scope).unwrap().pid, 7);
        // 新建（CREATE）记为 Create
        t.handle(KEvent::Create { pid: 7, file_object: 4, path: r"C:\d\n.txt".into(), create_options: 2 << 24 }, &scope);
        assert_eq!(t.handle(KEvent::Cleanup { pid: 7, file_object: 4 }, &scope).unwrap().kind, OpKind::Create);
        // 只读打开后关闭：无操作
        t.handle(KEvent::Create { pid: 7, file_object: 3, path: r"C:\d\c.pdf".into(), create_options: 1 << 24 }, &scope);
        assert!(t.handle(KEvent::Cleanup { pid: 7, file_object: 3 }, &scope).is_none());
        // 范围外路径不跟踪
        t.handle(KEvent::Create { pid: 7, file_object: 5, path: r"C:\Windows\x".into(), create_options: 5 << 24 }, &scope);
        assert_eq!(t.tracked(), 0);
    }

    #[test]
    fn delete_and_rename_respect_scope() {
        let scope = |p: &str| p.starts_with(r"C:\d");
        let mut t = Tracker::new();
        assert_eq!(
            t.handle(KEvent::Delete { pid: 3, path: r"C:\d\x.docx".into() }, &scope).unwrap().kind,
            OpKind::Delete
        );
        assert!(t.handle(KEvent::Rename { pid: 3, path: r"C:\other\x".into() }, &scope).is_none());
    }
}

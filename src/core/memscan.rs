//! 进程内存扫描与取证转储扫描 / Process memory & forensic dump scanning
//!
//! 检测目标：
//! - 黑名单 / 威胁情报订阅中的恶意 IP（ASCII 与 UTF-16LE 编码）
//! - 勒索软件典型内存标记字符串（卷影删除命令、勒索信文案等）
//!
//! 能力：
//! - Windows：`OpenProcess` + `VirtualQueryEx` + `ReadProcessMemory` 遍历可读内存区域
//! - macOS：`task_for_pid` + `mach_vm_region` + `mach_vm_read_overwrite` 尽力扫描
//!   （受 SIP / 权限限制，非 root 或未授权进程会返回明确错误）
//! - 取证转储：流式扫描 `forensics/` 下的 `.dmp` / `.txt` / `.raw` / `.bin` 文件
//! - 自动扫描：检测到危险进程或自动取证落盘后异步扫描并产生告警

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use crate::config::config_dir;
use crate::core::respond::guard;
use crate::core::util::text::truncate;
use crate::model::*;

use crate::core::intel::IntelStore;

const MAX_HITS: usize = 50;
const MAX_HITS_PER_PATTERN: usize = 3;
const MAX_FILE_SCAN_BYTES: u64 = 512 * 1024 * 1024;
const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const CHUNK_OVERLAP: usize = 128;
const LIVE_SCAN_COOLDOWN_SECS: i64 = 120;
const MAX_AUTO_PIDS: usize = 3;

/// 勒索软件典型内存标记（小写子串 + ATT&CK 技术编号）
pub const RANSOMWARE_MARKERS: &[(&str, &str)] = &[
    ("vssadmin delete shadows", "T1490"),
    ("wbadmin delete catalog", "T1490"),
    ("bcdedit /set {default} recoveryenabled no", "T1490"),
    ("shadow copies have been deleted", "T1490"),
    ("your files have been encrypted", "T1486"),
    ("all your files have been encrypted", "T1486"),
    ("your files are encrypted", "T1486"),
    ("how to restore your files", "T1486"),
    ("how_to_decrypt", "T1486"),
    ("decrypt instructions", "T1486"),
    ("readme_restore", "T1486"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternKind {
    BlacklistIp,
    IntelIp,
    RansomwareMarker,
}

impl PatternKind {
    pub fn label(self) -> &'static str {
        match self {
            PatternKind::BlacklistIp => "黑名单 IP",
            PatternKind::IntelIp => "威胁情报 IP",
            PatternKind::RansomwareMarker => "勒索标记",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanPattern {
    pub label: String,
    pub needle: String,
    pub kind: PatternKind,
    pub severity: Severity,
    pub attack: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ScanHit {
    pub pattern: String,
    pub kind: PatternKind,
    pub severity: Severity,
    pub attack: Vec<String>,
    pub offset: u64,
    pub encoding: &'static str,
    pub context: String,
}

#[derive(Clone, Debug, Default)]
pub struct MemoryScanReport {
    pub target: String,
    pub pid: Option<u32>,
    pub bytes_scanned: u64,
    pub hits: Vec<ScanHit>,
    pub error: Option<String>,
}

impl MemoryScanReport {
    pub fn ok(target: String, pid: Option<u32>, bytes_scanned: u64, hits: Vec<ScanHit>) -> Self {
        Self {
            target,
            pid,
            bytes_scanned,
            hits,
            error: None,
        }
    }

    pub fn failed(target: String, pid: Option<u32>, error: String) -> Self {
        Self {
            target,
            pid,
            bytes_scanned: 0,
            hits: Vec::new(),
            error: Some(error),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "target": self.target,
            "pid": self.pid,
            "bytes_scanned": self.bytes_scanned,
            "error": self.error,
            "hits": self.hits.iter().map(|h| serde_json::json!({
                "pattern": h.pattern,
                "kind": h.kind.label(),
                "severity": h.severity.label(),
                "attack": h.attack,
                "offset": h.offset,
                "encoding": h.encoding,
                "context": h.context,
            })).collect::<Vec<_>>(),
        })
    }
}

/// 根据配置与威胁情报构造扫描特征集合
pub fn patterns_from_settings(settings: &Settings, intel: &IntelStore) -> Vec<ScanPattern> {
    let mut patterns = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_ip = |ip: String, kind: PatternKind| {
        let key = format!("ip:{ip}");
        if seen.insert(key) {
            patterns.push(ScanPattern {
                label: format!("{}: {}", kind.label(), ip),
                needle: ip,
                kind,
                severity: Severity::Critical,
                attack: vec!["T1071".into()],
            });
        }
    };
    for raw in &settings.blacklist {
        if let Ok(ip) = guard::validate_ip(raw) {
            add_ip(ip, PatternKind::BlacklistIp);
        }
    }
    for ip in &intel.ips {
        add_ip(ip.clone(), PatternKind::IntelIp);
    }
    for (key, verdict) in &intel.verdicts {
        if verdict.malicious {
            if let Some(ip) = key.strip_prefix("ip:") {
                add_ip(ip.to_string(), PatternKind::IntelIp);
            }
        }
    }
    for (marker, attack) in RANSOMWARE_MARKERS {
        let key = format!("marker:{marker}");
        if seen.insert(key) {
            patterns.push(ScanPattern {
                label: format!("勒索标记: {marker}"),
                needle: (*marker).to_string(),
                kind: PatternKind::RansomwareMarker,
                severity: Severity::Critical,
                attack: vec![(*attack).to_string()],
            });
        }
    }
    patterns
}

fn find_ascii_ci(hay: &[u8], needle_lower: &[u8], start: usize) -> Option<usize> {
    let n = needle_lower.len();
    if n == 0 || hay.len() < n || start > hay.len() - n {
        return None;
    }
    let limit = hay.len() - n;
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = start;
    while i <= limit {
        let b = hay[i];
        if (b == first || b == first_upper)
            && hay[i + 1..i + n]
                .iter()
                .zip(&needle_lower[1..])
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_utf16le_ci(hay: &[u8], needle_lower: &[u8], start: usize) -> Option<usize> {
    let n = needle_lower.len();
    let wide_len = n * 2;
    if n == 0 || hay.len() < wide_len || start > hay.len() - wide_len {
        return None;
    }
    let limit = hay.len() - wide_len;
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = start;
    while i <= limit {
        let b = hay[i];
        if (b == first || b == first_upper) && hay[i + 1] == 0 {
            let mut ok = true;
            let mut j = 1;
            while j < n {
                if hay[i + j * 2 + 1] != 0
                    || hay[i + j * 2].to_ascii_lowercase() != needle_lower[j]
                {
                    ok = false;
                    break;
                }
                j += 1;
            }
            if ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn context_snippet(data: &[u8], offset: usize, len: usize) -> String {
    let start = offset.saturating_sub(24);
    let end = (offset + len + 24).min(data.len());
    let mut out = String::new();
    for &b in &data[start..end] {
        if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        } else {
            out.push('.');
        }
    }
    truncate(&out, 96)
}

#[allow(clippy::too_many_arguments)]
fn scan_into(
    data: &[u8],
    patterns: &[ScanPattern],
    base_offset: u64,
    counts: &mut [usize],
    hits: &mut Vec<ScanHit>,
    max_hits: usize,
) {
    for (idx, pat) in patterns.iter().enumerate() {
        if counts[idx] >= MAX_HITS_PER_PATTERN || hits.len() >= max_hits {
            continue;
        }
        let needle_lower: Vec<u8> = pat.needle.as_bytes().iter().map(|b| b.to_ascii_lowercase()).collect();
        // ASCII 编码
        let mut cursor = 0usize;
        while counts[idx] < MAX_HITS_PER_PATTERN && hits.len() < max_hits {
            let Some(pos) = find_ascii_ci(data, &needle_lower, cursor) else {
                break;
            };
            let abs = base_offset + pos as u64;
            if !hits.iter().rev().take(16).any(|h| h.pattern == pat.label && h.offset == abs) {
                hits.push(ScanHit {
                    pattern: pat.label.clone(),
                    kind: pat.kind,
                    severity: pat.severity,
                    attack: pat.attack.clone(),
                    offset: abs,
                    encoding: "ascii",
                    context: context_snippet(data, pos, pat.needle.len()),
                });
                counts[idx] += 1;
            }
            cursor = pos + 1;
        }
        // UTF-16LE 编码（Windows 宽字符串）
        let mut cursor = 0usize;
        while counts[idx] < MAX_HITS_PER_PATTERN && hits.len() < max_hits {
            let Some(pos) = find_utf16le_ci(data, &needle_lower, cursor) else {
                break;
            };
            let abs = base_offset + pos as u64;
            if !hits.iter().rev().take(16).any(|h| h.pattern == pat.label && h.offset == abs) {
                hits.push(ScanHit {
                    pattern: pat.label.clone(),
                    kind: pat.kind,
                    severity: pat.severity,
                    attack: pat.attack.clone(),
                    offset: abs,
                    encoding: "utf16le",
                    context: context_snippet(data, pos, pat.needle.len() * 2),
                });
                counts[idx] += 1;
            }
            cursor = pos + 1;
        }
    }
}

fn all_done(counts: &[usize]) -> bool {
    counts.iter().all(|c| *c >= MAX_HITS_PER_PATTERN)
}

/// 扫描一段内存字节
pub fn scan_bytes(data: &[u8], patterns: &[ScanPattern], base_offset: u64) -> Vec<ScanHit> {
    let mut counts = vec![0usize; patterns.len()];
    let mut hits = Vec::new();
    scan_into(data, patterns, base_offset, &mut counts, &mut hits, MAX_HITS);
    hits
}

/// 流式扫描文件（取证转储 / sample 输出），限制单文件扫描上限避免占满 IO
pub fn scan_file(path: &Path, patterns: &[ScanPattern]) -> Result<(u64, Vec<ScanHit>), String> {
    let mut file =
        File::open(path).map_err(|e| format!("打开文件失败 {}: {e}", path.display()))?;
    let mut buf = vec![0u8; CHUNK_SIZE + CHUNK_OVERLAP];
    let mut carry = 0usize;
    let mut base: u64 = 0;
    let mut total: u64 = 0;
    let mut counts = vec![0usize; patterns.len()];
    let mut hits = Vec::new();
    loop {
        if total >= MAX_FILE_SCAN_BYTES || hits.len() >= MAX_HITS || all_done(&counts) {
            break;
        }
        let want = (CHUNK_SIZE).min((MAX_FILE_SCAN_BYTES - total) as usize);
        let read = file
            .read(&mut buf[carry..carry + want])
            .map_err(|e| format!("读取文件失败 {}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        let data_len = carry + read;
        scan_into(
            &buf[..data_len],
            patterns,
            base,
            &mut counts,
            &mut hits,
            MAX_HITS,
        );
        total += read as u64;
        let keep = CHUNK_OVERLAP.min(data_len);
        let consumed = data_len - keep;
        buf.copy_within(consumed..data_len, 0);
        base += consumed as u64;
        carry = keep;
    }
    Ok((total, hits))
}

/// 扫描指定 PID 的进程内存（Windows / macOS）
pub fn scan_process(pid: u32, patterns: &[ScanPattern]) -> MemoryScanReport {
    let target = format!("pid:{pid}");
    match scan_process_impl(pid, patterns) {
        Ok((bytes, hits)) => MemoryScanReport::ok(target, Some(pid), bytes, hits),
        Err(e) => MemoryScanReport::failed(target, Some(pid), e),
    }
}

#[cfg(windows)]
fn scan_process_impl(pid: u32, patterns: &[ScanPattern]) -> Result<(u64, Vec<ScanHit>), String> {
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
    let mut counts = vec![0usize; patterns.len()];
    let mut hits = Vec::new();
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
                    scan_into(
                        &buf[..got],
                        patterns,
                        (base + offset) as u64,
                        &mut counts,
                        &mut hits,
                        MAX_HITS,
                    );
                    if all_done(&counts) || hits.len() >= MAX_HITS {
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
    Ok((total, hits))
}

#[cfg(target_os = "macos")]
fn scan_process_impl(pid: u32, patterns: &[ScanPattern]) -> Result<(u64, Vec<ScanHit>), String> {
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
    let mut counts = vec![0usize; patterns.len()];
    let mut hits = Vec::new();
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
                let to_read = (size - offset)
                    .min(MAX_REGION_READ)
                    .min(buf.len() as u64);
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
                    scan_into(
                        &buf[..out_size as usize],
                        patterns,
                        address + offset,
                        &mut counts,
                        &mut hits,
                        MAX_HITS,
                    );
                    if all_done(&counts) || hits.len() >= MAX_HITS {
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
    Ok((total, hits))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn scan_process_impl(_pid: u32, _patterns: &[ScanPattern]) -> Result<(u64, Vec<ScanHit>), String> {
    Err("当前平台不支持进程内存扫描".into())
}

fn should_scan_pid(pid: u32) -> bool {
    static SCANNED: OnceLock<Mutex<HashMap<u32, i64>>> = OnceLock::new();
    let map = SCANNED.get_or_init(|| Mutex::new(HashMap::new()));
    let now = chrono::Local::now().timestamp();
    let mut g = map.lock().unwrap();
    if g.len() > 2048 {
        g.clear();
    }
    if let Some(last) = g.get(&pid) {
        if now - *last < LIVE_SCAN_COOLDOWN_SECS {
            return false;
        }
    }
    g.insert(pid, now);
    true
}

/// 将扫描命中写入共享状态并产生告警
fn report_hits(shared: &Arc<Mutex<Shared>>, pid: Option<u32>, target: &str, hits: &[ScanHit]) {
    if hits.is_empty() {
        return;
    }
    let bucket = chrono::Local::now().timestamp() / 600;
    let mut s = shared.lock().unwrap();
    let mut changed = false;
    for h in hits.iter().take(8) {
        let dedup = format!("memscan:{}:{}:{}", target, h.pattern, bucket);
        let detail = format!(
            "目标 {} | 模式 {} | 偏移 0x{:x} | 编码 {} | 上下文 {}",
            target,
            h.pattern,
            h.offset,
            h.encoding,
            truncate(&h.context, 120)
        );
        if s.raise_tagged(
            h.severity,
            "内存",
            "进程内存命中威胁情报/勒索特征",
            &detail,
            pid,
            None,
            dedup,
            h.attack.clone(),
        )
        .is_some()
        {
            changed = true;
            if let Some(p) = pid {
                s.danger_pids.insert(p);
                s.danger_reason.insert(p, format!("内存命中: {}", h.pattern));
            }
        }
    }
    if changed {
        refresh_risk(&mut s);
        s.log(format!(
            "内存扫描命中 {} 条特征: {}",
            hits.len().min(8),
            target
        ));
    }
}

/// 检测循环中调用：对危险进程异步做实时内存扫描（同一 PID 有冷却时间）
pub fn auto_scan_danger_pids(shared: &Arc<Mutex<Shared>>) {
    let (settings, intel) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.intel.clone())
    };
    if !settings.memscan_enabled || settings.demo {
        return;
    }
    let patterns = patterns_from_settings(&settings, &intel);
    if patterns.is_empty() {
        return;
    }
    let mut pids: Vec<u32> = {
        let s = shared.lock().unwrap();
        s.danger_pids.iter().cloned().collect()
    };
    pids.sort_unstable();
    let self_pid = std::process::id();
    let selected: Vec<u32> = pids
        .into_iter()
        .filter(|p| *p != self_pid && should_scan_pid(*p))
        .take(MAX_AUTO_PIDS)
        .collect();
    if selected.is_empty() {
        return;
    }
    let shared2 = shared.clone();
    thread::spawn(move || {
        for pid in selected {
            let report = scan_process(pid, &patterns);
            if let Some(err) = &report.error {
                if let Ok(mut s) = shared2.lock() {
                    s.log(format!("内存扫描 PID {pid} 跳过: {err}"));
                }
                continue;
            }
            report_hits(&shared2, Some(pid), &report.target, &report.hits);
        }
    });
}

/// 手动触发：立即扫描当前危险进程内存（忽略冷却时间）
pub fn scan_danger_now(shared: &Arc<Mutex<Shared>>) -> Result<String, String> {
    let (settings, intel) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.intel.clone())
    };
    if settings.demo {
        return Err("演示模式不执行真实内存扫描".into());
    }
    let patterns = patterns_from_settings(&settings, &intel);
    let self_pid = std::process::id();
    let mut pids: Vec<u32> = {
        let s = shared.lock().unwrap();
        s.danger_pids
            .iter()
            .cloned()
            .filter(|p| *p != self_pid)
            .collect()
    };
    pids.sort_unstable();
    pids.truncate(8);
    if pids.is_empty() {
        return Err("当前无危险进程可扫描".into());
    }
    let count = pids.len();
    let shared2 = shared.clone();
    thread::spawn(move || {
        for pid in pids {
            let report = scan_process(pid, &patterns);
            if let Some(err) = &report.error {
                if let Ok(mut s) = shared2.lock() {
                    s.log(format!("内存扫描 PID {pid} 跳过: {err}"));
                }
                continue;
            }
            report_hits(&shared2, Some(pid), &report.target, &report.hits);
            if let Ok(mut s) = shared2.lock() {
                s.log(format!(
                    "内存扫描 PID {pid} 完成: {} 字节 / 命中 {} 条",
                    report.bytes_scanned,
                    report.hits.len()
                ));
            }
        }
    });
    Ok(format!("已启动 {} 个危险进程内存扫描", count))
}

/// 列出取证目录下的可扫描转储文件（按路径排序）
pub fn list_dump_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(list_dump_files(&path));
        } else if path.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name == "case.json" || name == "manifest.txt" || name == "snapshot.txt" {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "dmp" | "raw" | "bin" | "txt" | "sample") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// 扫描取证转储目录（默认 `forensics/` 全部文件），命中时产生告警并返回摘要
pub fn scan_forensics_dir(
    shared: &Arc<Mutex<Shared>>,
    dir: Option<&Path>,
) -> Result<String, String> {
    let (settings, intel) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.intel.clone())
    };
    if !settings.memscan_enabled {
        return Err("内存扫描未启用（memscan_enabled=false）".into());
    }
    let patterns = patterns_from_settings(&settings, &intel);
    let root = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| config_dir().join("forensics"));
    let files = list_dump_files(&root);
    if files.is_empty() {
        return Err(format!("未找到取证转储文件: {}", root.display()));
    }
    let mut scanned = 0usize;
    let mut total_bytes = 0u64;
    let mut total_hits = 0usize;
    let mut errors = 0usize;
    for file in files.iter().take(64) {
        match scan_file(file, &patterns) {
            Ok((bytes, hits)) => {
                scanned += 1;
                total_bytes += bytes;
                total_hits += hits.len();
                let target = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("dump")
                    .to_string();
                report_hits(shared, None, &target, &hits);
            }
            Err(e) => {
                errors += 1;
                if errors <= 3 {
                    if let Ok(mut s) = shared.lock() {
                        s.log(format!("转储扫描失败 {}: {e}", file.display()));
                    }
                }
            }
        }
    }
    let msg = format!(
        "内存转储扫描完成: {} 个文件 / {} 字节 / 命中 {} 条{}",
        scanned,
        total_bytes,
        total_hits,
        if errors > 0 {
            format!("（{errors} 个失败）")
        } else {
            String::new()
        }
    );
    if let Ok(mut s) = shared.lock() {
        s.log(msg.clone());
    }
    Ok(msg)
}

/// 自动取证落盘后调用：异步扫描刚生成的转储目录
pub fn scan_forensics_after_capture(shared: &Arc<Mutex<Shared>>, dir: PathBuf) {
    let enabled = {
        let s = shared.lock().unwrap();
        s.settings.memscan_enabled && !s.settings.demo
    };
    if !enabled {
        return;
    }
    let shared2 = shared.clone();
    thread::spawn(move || {
        let _ = scan_forensics_dir(&shared2, Some(&dir));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker_pattern(needle: &str) -> ScanPattern {
        ScanPattern {
            label: format!("test: {needle}"),
            needle: needle.to_string(),
            kind: PatternKind::RansomwareMarker,
            severity: Severity::Critical,
            attack: vec!["T1486".into()],
        }
    }

    #[test]
    fn scans_ascii_and_utf16le_buffers() {
        let patterns = vec![marker_pattern("vssadmin delete shadows")];
        let mut data = b"prefix ".to_vec();
        data.extend_from_slice(b"VSSAdmin DELETE Shadows /All");
        data.extend_from_slice(b" suffix");
        let hits = scan_bytes(&data, &patterns, 1000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 1007);
        assert_eq!(hits[0].encoding, "ascii");
        assert!(hits[0].context.to_lowercase().contains("vssadmin"));
        assert_eq!(hits[0].attack, vec!["T1486".to_string()]);

        let text = "xx YOUR FILES HAVE BEEN ENCRYPTED yy";
        let wide: Vec<u8> = text
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let patterns = vec![marker_pattern("your files have been encrypted")];
        let hits = scan_bytes(&wide, &patterns, 0);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].encoding, "utf16le");
        assert_eq!(hits[0].offset, 6);
    }

    #[test]
    fn scans_files_and_reports_offsets() {
        let dir = std::env::temp_dir().join(format!("rg-memscan-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dump.bin");
        let mut content = vec![0u8; 100];
        content.extend_from_slice(b"---- how_to_decrypt ----");
        content.extend_from_slice(&vec![0xAAu8; 4096]);
        std::fs::write(&path, &content).unwrap();
        let patterns = vec![marker_pattern("how_to_decrypt")];
        let (bytes, hits) = scan_file(&path, &patterns).unwrap();
        assert_eq!(bytes, content.len() as u64);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 105);
        assert_eq!(list_dump_files(&dir).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_patterns_from_settings_and_intel() {
        let mut settings = Settings::default();
        settings.blacklist = vec!["203.0.113.66".into()];
        let mut intel = IntelStore::default();
        intel.ips = std::collections::HashSet::from(["203.0.113.9".to_string()]);
        intel.cache_verdict(
            "ip:203.0.113.10".into(),
            crate::core::intel::CachedVerdict {
                target: "203.0.113.10".into(),
                malicious: true,
                score: 90,
                source: "VirusTotal".into(),
                detail: "malicious=9".into(),
                checked_at: chrono::Local::now().timestamp(),
            },
        );
        let patterns = patterns_from_settings(&settings, &intel);
        let needles: Vec<&str> = patterns.iter().map(|p| p.needle.as_str()).collect();
        assert!(needles.contains(&"203.0.113.66"));
        assert!(needles.contains(&"203.0.113.9"));
        assert!(needles.contains(&"203.0.113.10"));
        assert!(needles.contains(&"vssadmin delete shadows"));
        assert_eq!(
            patterns
                .iter()
                .filter(|p| p.kind == PatternKind::RansomwareMarker)
                .count(),
            RANSOMWARE_MARKERS.len()
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn scans_own_process_memory() {
        let marker = "RG_MEMSCAN_SELF_TEST_MARKER_7c1f";
        let patterns = vec![marker_pattern(marker)];
        let report = scan_process(std::process::id(), &patterns);
        assert!(report.error.is_none(), "扫描自身进程失败: {:?}", report.error);
        assert!(report.bytes_scanned > 0);
        assert!(
            report.hits.iter().any(|h| h.pattern.contains(marker)),
            "应在本进程内存中找到测试标记"
        );
    }
}

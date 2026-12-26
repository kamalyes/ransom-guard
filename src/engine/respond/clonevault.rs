//! 文件克隆保险库 / APFS clone vault: a rollback source that needs neither snapshots nor root
//!
//! 卷快照是回滚的首选来源，但并非总能拿到：虚拟机、部分企业管控环境里 `tmutil localsnapshot`
//! 直接失败；读取快照还需要 root。本模块用 APFS 的 `clonefile(2)` 给监控目录里的文档做
//! **写时复制克隆**：克隆瞬间完成、不复制数据，只有原文件之后被改写时才占用新空间。
//!
//! 纪律：
//! - **加密版本永远不会覆盖好的克隆**：文件变化后，只有新内容通过格式 / 熵校验才刷新克隆；
//!   看起来已被破坏的内容保留旧克隆不动
//! - 还原只使用克隆时间早于加密时间的版本，并在还原前再次校验克隆内容
//! - 源文件消失后克隆保留 [`ORPHAN_KEEP`]（勒索常把原文件加密成新名字再删除原文件）
//! - 只克隆有价值的文档类文件，单文件上限 [`MAX_FILE`]，总数上限 [`MAX_FILES`]
//! - 两条刷新路径：文件事件驱动（写完静默 [`QUIET`] 后克隆，还原点几乎实时）+ 每 [`REFRESH`] 全量核对
//!
//! 仅 macOS（APFS）生效；其它平台 [`refresh`] 直接返回，Windows 回滚由卷影副本负责。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::rollback::{canonical, clean_copy, is_decoy, restore_one, Report, SLACK};
use crate::engine::detect::ransom_behavior::Affected;
use crate::engine::state::Shared;

/// 周期刷新间隔
pub const REFRESH: Duration = Duration::from_secs(10 * 60);
/// 单文件上限：更大的文件（虚拟机镜像、视频工程）不克隆
pub const MAX_FILE: u64 = 256 * 1024 * 1024;
/// 克隆文件总数上限
pub const MAX_FILES: usize = 200_000;
/// 源文件消失后克隆保留时长
pub const ORPHAN_KEEP: Duration = Duration::from_secs(14 * 24 * 3600);
/// 还原来源的展示名
pub const LABEL: &str = "文件克隆";

/// 值得保护的文档类后缀（小写、不带点）
const VALUABLE: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pdf", "txt", "csv", "rtf", "md", "odt", "ods",
    "odp", "wps", "et", "dps", "pages", "numbers", "key", "jpg", "jpeg", "png", "heic", "gif", "tif", "tiff", "bmp",
    "psd", "ai", "sketch", "fig", "dwg", "dxf", "zip", "rar", "7z", "sql", "db", "sqlite", "mdb", "accdb", "bak", "eml",
    "msg", "pst", "ofd", "xml", "json",
];

/// 不进入的目录（依赖、缓存、版本库：体量大且可再生）
const SKIP_DIRS: &[&str] = &["node_modules", ".git", ".svn", "target", "__pycache__", ".venv", "venv", ".cache", "Library"];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
struct Entry {
    len: u64,
    mtime_ns: u64,
    /// 克隆时间（Unix 秒）
    cloned_at: u64,
    /// 保险库中的文件名
    file: String,
    /// 最近一次看到源文件存在的时间（Unix 秒）
    seen_at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Manifest {
    /// 规范化的源路径 → 克隆
    entries: HashMap<String, Entry>,
}

/// 一次刷新的统计
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    pub cloned: usize,
    pub unchanged: usize,
    /// 内容看起来已被破坏，保留了旧克隆
    pub kept_dirty: usize,
    pub removed: usize,
    pub failed: usize,
}

fn vault_dir() -> PathBuf {
    crate::config::config_dir().join("clone-vault")
}

fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("manifest.json")
}

fn load(dir: &Path) -> Manifest {
    fs::read(manifest_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, m: &Manifest) {
    let tmp = dir.join("manifest.json.tmp");
    if let Ok(b) = serde_json::to_vec(m) {
        if fs::write(&tmp, b).is_ok() {
            let _ = fs::rename(&tmp, manifest_path(dir));
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn key_of(path: &Path) -> String {
    canonical(&path.to_string_lossy())
}

fn vault_name(key: &str) -> String {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    format!("{h:016x}")
}

fn valuable(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| VALUABLE.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn clone_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn clonefile(src: *const std::ffi::c_char, dst: *const std::ffi::c_char, flags: u32) -> std::ffi::c_int;
    }
    const CLONE_NOFOLLOW: u32 = 1;
    let s = CString::new(src.as_os_str().as_bytes())?;
    let d = CString::new(dst.as_os_str().as_bytes())?;
    // SAFETY: 两个参数都是有效的以 NUL 结尾的 C 字符串，生命周期覆盖调用
    if unsafe { clonefile(s.as_ptr(), d.as_ptr(), CLONE_NOFOLLOW) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn clone_file(_src: &Path, _dst: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "仅 APFS 支持文件克隆"))
}

/// 收集目录下值得保护的文件（不跟随符号链接，跳过隐藏目录与依赖目录）
fn collect(dir: &Path, out: &mut Vec<(PathBuf, fs::Metadata)>, depth: usize) {
    if depth > 24 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if ft.is_dir() {
            if name.starts_with('.') || SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            collect(&path, out, depth + 1);
        } else if ft.is_file() && !name.starts_with(".ransomguard_canary") && valuable(&path) {
            if let Ok(meta) = e.metadata() {
                if meta.len() > 0 && meta.len() <= MAX_FILE {
                    out.push((path, meta));
                }
            }
        }
    }
}

/// 刷新保险库：新文件与改动过且内容干净的文件重新克隆；被破坏的内容不覆盖旧克隆
pub fn refresh(dirs: &[PathBuf]) -> Stats {
    refresh_in(&vault_dir(), dirs)
}

fn refresh_in(vault: &Path, dirs: &[PathBuf]) -> Stats {
    let mut stats = Stats::default();
    if !cfg!(target_os = "macos") {
        return stats;
    }
    let _guard = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let files_dir = vault.join("files");
    if fs::create_dir_all(&files_dir).is_err() {
        return stats;
    }
    let mut m = load(vault);
    let mut found = Vec::new();
    for d in dirs {
        collect(d, &mut found, 0);
    }
    let now = now_secs();
    for (path, meta) in found {
        clone_one(&files_dir, &mut m, &path, &meta, now, &mut stats);
    }
    // 源文件消失超过保留期的克隆清理掉
    let keep = ORPHAN_KEEP.as_secs();
    m.entries.retain(|_, e| {
        let alive = now.saturating_sub(e.seen_at) < keep;
        if !alive {
            let _ = fs::remove_file(files_dir.join(&e.file));
            stats.removed += 1;
        }
        alive
    });
    save(vault, &m);
    stats
}

/// 克隆单个文件：未变跳过；内容被破坏时保留旧克隆；成功后更新清单
fn clone_one(files_dir: &Path, m: &mut Manifest, path: &Path, meta: &fs::Metadata, now: u64, stats: &mut Stats) {
    let key = key_of(path);
    let (len, mt) = (meta.len(), mtime_ns(meta));
    if let Some(e) = m.entries.get_mut(&key) {
        e.seen_at = now;
        if e.len == len && e.mtime_ns == mt && files_dir.join(&e.file).is_file() {
            stats.unchanged += 1;
            return;
        }
    }
    // 只有干净的内容才能成为还原点
    if !clean_copy(path) {
        stats.kept_dirty += 1;
        return;
    }
    let file = vault_name(&key);
    let tmp = files_dir.join(format!("{file}.tmp"));
    let _ = fs::remove_file(&tmp);
    match clone_file(path, &tmp).and_then(|_| fs::rename(&tmp, files_dir.join(&file))) {
        Ok(()) => {
            m.entries.insert(key, Entry { len, mtime_ns: mt, cloned_at: now, file, seen_at: now });
            stats.cloned += 1;
        }
        Err(_) => {
            let _ = fs::remove_file(&tmp);
            stats.failed += 1;
        }
    }
}

/// 克隆指定的若干文件（文件事件驱动的增量克隆）
pub fn clone_paths(paths: &[PathBuf]) -> Stats {
    clone_paths_in(&vault_dir(), paths)
}

fn clone_paths_in(vault: &Path, paths: &[PathBuf]) -> Stats {
    let mut stats = Stats::default();
    if !cfg!(target_os = "macos") || paths.is_empty() {
        return stats;
    }
    let _guard = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let files_dir = vault.join("files");
    if fs::create_dir_all(&files_dir).is_err() {
        return stats;
    }
    let mut m = load(vault);
    let now = now_secs();
    for path in paths {
        if !valuable(path) || is_decoy(path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(path) else { continue };
        if meta.is_file() && meta.len() > 0 && meta.len() <= MAX_FILE && m.entries.len() < MAX_FILES {
            clone_one(&files_dir, &mut m, path, &meta, now, &mut stats);
        }
    }
    save(vault, &m);
    stats
}

/// 保险库清单的读写互斥（周期刷新与事件驱动克隆可能同时进行）
static VAULT_LOCK: Mutex<()> = Mutex::new(());

/// 文件最后一次写入后静默这么久才克隆（避免克隆到写了一半的文件）
pub const QUIET: Duration = Duration::from_secs(2);
/// 待克隆队列上限
const PENDING_MAX: usize = 50_000;

fn pending() -> &'static Mutex<HashMap<PathBuf, Instant>> {
    static P: OnceLock<Mutex<HashMap<PathBuf, Instant>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 文件事件：文档被写入 / 新建后登记，静默 [`QUIET`] 后由后台线程克隆
pub fn note_changed(path: &Path) {
    if !cfg!(target_os = "macos") || !valuable(path) || is_decoy(path) {
        return;
    }
    let mut p = pending().lock().unwrap_or_else(|e| e.into_inner());
    if p.len() < PENDING_MAX || p.contains_key(path) {
        p.insert(path.to_path_buf(), Instant::now());
    }
}

/// 取出已静默足够久的待克隆文件
fn take_quiet(now: Instant) -> Vec<PathBuf> {
    let mut p = pending().lock().unwrap_or_else(|e| e.into_inner());
    let ready: Vec<PathBuf> = p.iter().filter(|(_, t)| now.saturating_duration_since(**t) >= QUIET).map(|(k, _)| k.clone()).collect();
    for k in &ready {
        p.remove(k);
    }
    ready
}

/// 事件驱动克隆的后台线程（只启动一次）
fn start_worker(shared: &Arc<Mutex<Shared>>) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let shared = shared.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(700));
        let enabled = {
            let s = shared.lock().unwrap();
            !s.settings.demo && s.settings.shield_enabled && s.settings.auto_rollback && !crate::services::trial::restricted()
        };
        if !enabled {
            pending().lock().unwrap_or_else(|e| e.into_inner()).clear();
            continue;
        }
        let ready = take_quiet(Instant::now());
        if !ready.is_empty() {
            clone_paths(&ready);
        }
    });
}

/// 用克隆还原受害文件：只用克隆时间早于加密时间、且内容干净的版本
pub fn restore(items: &[Affected]) -> Report {
    restore_in(&vault_dir(), items)
}

fn restore_in(vault: &Path, items: &[Affected]) -> Report {
    let m = load(vault);
    let files_dir = vault.join("files");
    let mut report = Report::default();
    for item in items {
        if is_decoy(&item.original) {
            report.skipped += 1;
            continue;
        }
        let entry = m.entries.get(&key_of(&item.original));
        let usable = entry.filter(|e| UNIX_EPOCH + Duration::from_secs(e.cloned_at) + SLACK <= item.at);
        let Some(e) = usable else {
            report.unrecoverable.push(item.original.clone());
            continue;
        };
        let from = files_dir.join(&e.file);
        if !clean_copy(&from) {
            report.unrecoverable.push(item.original.clone());
            continue;
        }
        match restore_one(item, &from) {
            Ok((target, q)) => {
                report.restored.push((target, LABEL.to_string()));
                report.quarantined.extend(q);
            }
            Err(err) => report.failed.push((item.current.clone(), err)),
        }
    }
    report
}

fn last_refresh() -> &'static Mutex<Option<Instant>> {
    static L: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(None))
}

static RUNNING: AtomicBool = AtomicBool::new(false);

/// 周期调用：防护与自动还原开启时，每 [`REFRESH`] 在后台刷新一次（启动后首次调用立即刷新）
pub fn maybe_refresh(shared: &Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "macos") {
        return;
    }
    start_worker(shared);
    let dirs = {
        let s = shared.lock().unwrap();
        if s.settings.demo || !s.settings.shield_enabled || !s.settings.auto_rollback || crate::services::trial::restricted() {
            return;
        }
        s.settings.watch_dirs.iter().map(PathBuf::from).collect::<Vec<_>>()
    };
    {
        let mut last = last_refresh().lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < REFRESH) {
            return;
        }
        if RUNNING.swap(true, Ordering::SeqCst) {
            return;
        }
        *last = Some(Instant::now());
    }
    let shared = shared.clone();
    std::thread::spawn(move || {
        let st = refresh(&dirs);
        RUNNING.store(false, Ordering::SeqCst);
        if st.cloned + st.kept_dirty + st.failed > 0 {
            shared.lock().unwrap().log(format!(
                "文件克隆（回滚还原点）: 新克隆 {}，未变 {}，疑似已破坏未覆盖 {}，失败 {}",
                st.cloned, st.unchanged, st.kept_dirty, st.failed
            ));
        }
    });
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rg-cv-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn text(n: usize) -> String {
        (0..n).map(|i| format!("{i},2026-12-23,凭证,{}.{:02}\n", i * 7, i % 100)).collect()
    }

    fn random(n: usize) -> Vec<u8> {
        let mut x = 0x1234_5678_9abc_def0u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn restores_from_clone_and_never_overwrites_good_clone_with_encrypted_content() {
        let data = tmp("data");
        let vault = tmp("vault");
        let doc = data.join("账目.csv");
        let good = text(3000);
        fs::write(&doc, &good).unwrap();
        fs::write(data.join("skip.bin"), b"not a document").unwrap();

        let st = refresh_in(&vault, std::slice::from_ref(&data));
        assert_eq!(st.cloned, 1, "只克隆文档类文件: {st:?}");

        // 加密：内容换成随机字节（同名覆盖）
        std::thread::sleep(Duration::from_millis(2100));
        fs::write(&doc, random(good.len())).unwrap();
        let st = refresh_in(&vault, std::slice::from_ref(&data));
        assert_eq!(st.kept_dirty, 1, "已被破坏的内容不能覆盖好克隆: {st:?}");

        let at = SystemTime::now();
        let report = restore_in(&vault, &[Affected { original: doc.clone(), current: doc.clone(), at }]);
        assert_eq!(report.restored.len(), 1, "{report:?}");
        assert_eq!(fs::read_to_string(&doc).unwrap(), good, "应还原为加密前内容");
        assert_eq!(report.quarantined.len(), 1, "被加密的版本改名保留");

        // 克隆晚于加密时间时不能使用
        let early = UNIX_EPOCH + Duration::from_secs(1);
        let report = restore_in(&vault, &[Affected { original: doc.clone(), current: doc.clone(), at: early }]);
        assert_eq!(report.unrecoverable.len(), 1);
        let _ = fs::remove_dir_all(&data);
        let _ = fs::remove_dir_all(&vault);
    }

    #[test]
    fn files_created_after_the_last_refresh_are_cloned_by_events() {
        let data = tmp("events");
        let vault = tmp("events-vault");
        refresh_in(&vault, std::slice::from_ref(&data));
        let doc = data.join("新合同.docx.txt");
        let good = text(800);
        fs::write(&doc, &good).unwrap();
        let st = clone_paths_in(&vault, &[doc.clone(), data.join("missing.csv")]);
        assert_eq!(st.cloned, 1, "{st:?}");
        std::thread::sleep(Duration::from_millis(2100));
        fs::write(&doc, random(good.len())).unwrap();
        let st = clone_paths_in(&vault, std::slice::from_ref(&doc));
        assert_eq!(st.kept_dirty, 1, "加密后的事件不能覆盖克隆: {st:?}");
        let report = restore_in(&vault, &[Affected { original: doc.clone(), current: doc.clone(), at: SystemTime::now() }]);
        assert_eq!(report.restored.len(), 1, "{report:?}");
        assert_eq!(fs::read_to_string(&doc).unwrap(), good);
        let _ = fs::remove_dir_all(&data);
        let _ = fs::remove_dir_all(&vault);
    }

    #[test]
    fn quiet_period_debounces_repeated_writes() {
        let p = std::env::temp_dir().join(format!("rg-cv-quiet-{}.csv", std::process::id()));
        note_changed(&p);
        let t = Instant::now();
        assert!(!take_quiet(t).contains(&p), "刚写入的文件不能马上克隆");
        assert!(take_quiet(t + QUIET).contains(&p));
        assert!(!take_quiet(t + QUIET * 2).contains(&p), "取出后不再重复");
    }

    #[test]
    fn edited_clean_files_refresh_their_clone() {
        let data = tmp("edit");
        let vault = tmp("edit-vault");
        let doc = data.join("note.txt");
        fs::write(&doc, text(200)).unwrap();
        refresh_in(&vault, std::slice::from_ref(&data));
        let st = refresh_in(&vault, std::slice::from_ref(&data));
        assert_eq!((st.cloned, st.unchanged), (0, 1), "未改动不重复克隆");
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&doc, text(400)).unwrap();
        let st = refresh_in(&vault, std::slice::from_ref(&data));
        assert_eq!(st.cloned, 1, "正常编辑后刷新克隆: {st:?}");
        let _ = fs::remove_dir_all(&data);
        let _ = fs::remove_dir_all(&vault);
    }
}

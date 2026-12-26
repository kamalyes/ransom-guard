//! 外接磁盘防护：U 盘、移动硬盘、磁盘映像（macOS .dmg）接入时自动查杀，
//! 并检查根目录两类经典 U 盘蠕虫：autorun.inf 自动运行，以及「文件夹变快捷方式」
//! （把原文件夹隐藏，放一个同名的 .exe / .lnk 诱骗双击）；隔离诱饵后自动把文件夹恢复显示

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{Detection, Engine, Progress, ScanMode};
use crate::domain::Severity;
use crate::engine::state::Shared;

/// 轮询间隔
const POLL: Duration = Duration::from_secs(3);
/// 单个外接磁盘最长查杀时间：超过后停止，避免大容量移动硬盘长时间占用磁盘
const MAX_SCAN: Duration = Duration::from_secs(20 * 60);

/// 当前接入的外接磁盘挂载点
pub fn list() -> Vec<PathBuf> {
    platform_list()
}

#[cfg(target_os = "macos")]
fn platform_list() -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir("/Volumes") else { return Vec::new() };
    let root_dev = std::fs::metadata("/").map(|m| std::os::unix::fs::MetadataExt::dev(&m)).ok();
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| {
            // 「Macintosh HD」是指向 / 的符号链接；同一设备的也是系统卷
            let Ok(meta) = std::fs::symlink_metadata(p) else { return false };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
            let dev = std::os::unix::fs::MetadataExt::dev(&meta);
            Some(dev) != root_dev && !is_backup_volume(p)
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn platform_list() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for base in ["/media", "/run/media"] {
        let Ok(users) = std::fs::read_dir(base) else { continue };
        for u in users.flatten() {
            let p = u.path();
            if let Ok(vols) = std::fs::read_dir(&p) {
                out.extend(vols.flatten().map(|v| v.path()).filter(|v| v.is_dir() && !is_backup_volume(v)));
            }
        }
    }
    out
}

#[cfg(windows)]
fn platform_list() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_REMOVABLE: u32 = 2;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u32)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
            (kind == DRIVE_REMOVABLE).then(|| PathBuf::from(root))
        })
        .filter(|p| !is_backup_volume(p))
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn platform_list() -> Vec<PathBuf> {
    Vec::new()
}

/// 备份盘（时间机器等）不自动查杀：体积大、内容是历史快照
fn is_backup_volume(p: &Path) -> bool {
    p.join("Backups.backupdb").exists() || p.join(".com.apple.timemachine.donotpresent").exists() || {
        let n = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        n.contains("time machine") || n.contains("timemachine")
    }
}

/// 解析 autorun.inf：返回会被自动运行的命令（open / shellexecute / shell\…\command）
pub fn autorun_command(text: &str) -> Option<String> {
    let mut in_autorun = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_autorun = line.eq_ignore_ascii_case("[autorun]");
            continue;
        }
        if !in_autorun || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim();
        if val.is_empty() {
            continue;
        }
        let runs = key == "open" || key == "shellexecute" || (key.starts_with("shell\\") && key.ends_with("\\command"));
        if runs {
            return Some(val.to_string());
        }
    }
    None
}

/// 检查外接磁盘根目录的 autorun.inf
pub fn check_autorun(root: &Path) -> Option<Detection> {
    let rd = std::fs::read_dir(root).ok()?;
    let path = rd.flatten().map(|e| e.path()).find(|p| {
        p.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("autorun.inf")) && p.is_file()
    })?;
    let data = std::fs::read(&path).ok()?;
    if data.len() > 64 * 1024 {
        return None;
    }
    let cmd = autorun_command(&String::from_utf8_lossy(&data))?;
    Some(Detection {
        path,
        name: "Worm.Autorun".into(),
        family: "U 盘蠕虫".into(),
        severity: Severity::High,
        engine: Engine::Heuristic,
        detail: format!("磁盘根目录的 autorun.inf 会在接入时自动运行「{cmd}」，这是 U 盘蠕虫常见的传播方式"),
        sha256: super::sha256_hex(&data),
    })
}

/// 快捷方式里出现这些程序，说明双击它会执行命令而不是打开文件
const LNK_RUNNERS: [&str; 7] = ["cmd.exe", "powershell", "wscript", "cscript", "rundll32", "mshta", "regsvr32"];
/// 伪装成文件夹的可执行扩展名
const DECOY_EXTS: [&str; 4] = ["exe", "scr", "pif", "com"];

/// 快捷方式文件里引用的命令行程序（同时看 ASCII 与 UTF-16 字符串）
pub fn lnk_runner(data: &[u8]) -> Option<&'static str> {
    let ascii: String = data.iter().map(|&b| if b.is_ascii() { (b as char).to_ascii_lowercase() } else { ' ' }).collect();
    let wide: String = data
        .chunks(2)
        .map(|c| if c.len() == 2 && c[1] == 0 && c[0].is_ascii() { (c[0] as char).to_ascii_lowercase() } else { ' ' })
        .collect();
    LNK_RUNNERS.iter().copied().find(|r| ascii.contains(r) || wide.contains(r))
}

/// 检查外接磁盘根目录的「文件夹变快捷方式」蠕虫：
/// 与文件夹同名的可执行文件，或会执行命令的快捷方式；返回检出项与被它冒充的文件夹
pub fn check_shortcut_worm(root: &Path) -> Vec<(Detection, Option<PathBuf>)> {
    let Ok(rd) = std::fs::read_dir(root) else { return Vec::new() };
    let entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    let dirs: Vec<&PathBuf> = entries.iter().filter(|p| p.is_dir()).collect();
    let mut out = Vec::new();
    for p in entries.iter().filter(|p| p.is_file()) {
        let ext = p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let twin = dirs.iter().find(|d| d.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(&stem))).map(|d| d.to_path_buf());
        let Ok(meta) = std::fs::metadata(p) else { continue };
        let (name, detail) = if DECOY_EXTS.contains(&ext.as_str()) && twin.is_some() {
            ("Worm.FolderDecoy", format!("「{stem}.{ext}」与文件夹「{stem}」同名，是把文件夹藏起来、用程序冒充文件夹诱骗双击的 U 盘蠕虫"))
        } else if ext == "lnk" && meta.len() <= 64 * 1024 {
            let Some(runner) = std::fs::read(p).ok().as_deref().and_then(lnk_runner) else { continue };
            ("Worm.Lnk", format!("快捷方式「{stem}」双击后会通过 {runner} 执行命令，是 U 盘快捷方式蠕虫的常见手法"))
        } else {
            continue;
        };
        let Ok(data) = std::fs::read(p) else { continue };
        let d = Detection {
            path: p.clone(),
            name: name.into(),
            family: "U 盘蠕虫".into(),
            severity: Severity::High,
            engine: Engine::Heuristic,
            detail,
            sha256: super::sha256_hex(&data),
        };
        out.push((d, twin));
    }
    out
}

/// 恢复被蠕虫隐藏的文件夹（Windows 去掉隐藏 + 系统属性；macOS 去掉隐藏标记）
pub fn unhide(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES};
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: wide 以 0 结尾
        let attr = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attr == INVALID_FILE_ATTRIBUTES {
            return false;
        }
        // SAFETY: 同上
        unsafe { SetFileAttributesW(wide.as_ptr(), attr & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0 }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/chflags").arg("nohidden").arg(dir).status().is_ok_and(|s| s.success())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        dir.exists()
    }
}

/// 后台循环：发现新接入的外接磁盘后在独立线程中查杀
pub fn run_loop(shared: Arc<Mutex<Shared>>) {
    // 启动时已接入的磁盘不查杀，只记住；之后新接入的才处理
    let mut known: HashSet<PathBuf> = list().into_iter().collect();
    loop {
        std::thread::sleep(POLL);
        let now: HashSet<PathBuf> = list().into_iter().collect();
        let enabled = {
            let s = shared.lock().unwrap();
            s.settings.removable_scan && s.settings.shield_enabled && !s.settings.demo
        };
        for p in now.difference(&known) {
            if enabled {
                let (shared, p) = (shared.clone(), p.clone());
                std::thread::Builder::new().name("rg-removable-scan".into()).spawn(move || scan_volume(&shared, &p)).ok();
            }
        }
        known = now;
    }
}

/// 文件查杀 + autorun 检查（不处置、不写记录）
fn scan_report(root: &Path, db: &crate::domain::VirusDb, trusted: &HashSet<String>, progress: &Progress) -> super::Report {
    let mut report = super::scan(&ScanMode::Custom(vec![root.to_path_buf()]), db, trusted, progress);
    let worms = check_autorun(root).into_iter().chain(check_shortcut_worm(root).into_iter().map(|(d, _)| d));
    for d in worms {
        if !trusted.contains(&d.sha256) && !report.detections.iter().any(|x| x.path == d.path) {
            report.detections.push(d);
        }
    }
    report
}

fn scan_volume(shared: &Arc<Mutex<Shared>>, root: &Path) {
    let name = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| root.display().to_string());
    shared.lock().unwrap().log(format!("检测到外接磁盘「{name}」，开始自动查杀"));
    let db = shared.lock().unwrap().virus.clone();
    let progress = Progress::new();
    {
        // 超时自动停止
        let p = progress.clone();
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while !p.done.load(std::sync::atomic::Ordering::Relaxed) {
                if start.elapsed() >= MAX_SCAN {
                    p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
    let report = scan_report(root, &db, &super::load_trusted(), &progress);
    let mut entry = super::history::Entry::new("外接磁盘查杀", "自动", &report);
    let twins: Vec<(PathBuf, PathBuf)> = check_shortcut_worm(root).into_iter().filter_map(|(d, t)| Some((d.path, t?))).collect();
    for d in &report.detections {
        if super::handle(shared, d, super::Source::Removable).starts_with("已隔离") {
            entry.handled += 1;
            // 诱饵已隔离：把被它冒充、藏起来的原文件夹恢复显示
            if let Some((_, dir)) = twins.iter().find(|(p, _)| p == &d.path) {
                if unhide(dir) {
                    shared.lock().unwrap().log(format!("U 盘防护: 已恢复被蠕虫隐藏的文件夹「{}」", dir.display()));
                }
            }
        }
    }
    let found = report.detections.len();
    super::history::record(entry);
    let tail = if report.cancelled { "（超时已停止）" } else { "" };
    shared.lock().unwrap().log(if found == 0 {
        format!("外接磁盘「{name}」查杀完成，检查 {} 个文件，未发现威胁{tail}", report.scanned)
    } else {
        format!("外接磁盘「{name}」查杀完成，检查 {} 个文件，发现 {found} 个威胁{tail}", report.scanned)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autorun_open_and_shellexecute() {
        assert_eq!(autorun_command("[AutoRun]\r\nopen=setup.exe\r\nicon=a.ico\r\n").as_deref(), Some("setup.exe"));
        assert_eq!(
            autorun_command("[autorun]\nshellexecute = \"RECYCLER\\x.exe\"\n").as_deref(),
            Some("RECYCLER\\x.exe")
        );
        assert_eq!(
            autorun_command("[autorun]\nshell\\open\\command=wscript.exe a.vbs\n").as_deref(),
            Some("wscript.exe a.vbs")
        );
    }

    #[test]
    fn autorun_icon_only_or_other_section_is_clean() {
        assert_eq!(autorun_command("[autorun]\nicon=drive.ico\nlabel=备份盘\n"), None);
        assert_eq!(autorun_command("[other]\nopen=x.exe\n"), None);
        assert_eq!(autorun_command("[autorun]\n;open=x.exe\n"), None);
        assert_eq!(autorun_command("[autorun]\nopen=\n"), None);
    }

    #[test]
    fn check_autorun_finds_case_insensitive_file() {
        let dir = crate::util::testdir::TestDir::new("autorun");
        std::fs::write(dir.join("AUTORUN.INF"), "[autorun]\nopen=go.exe\n").unwrap();
        let d = check_autorun(&dir).expect("应检出");
        assert_eq!(d.name, "Worm.Autorun");
        assert!(d.detail.contains("go.exe"));
        std::fs::write(dir.join("AUTORUN.INF"), "[autorun]\nicon=a.ico\n").unwrap();
        assert!(check_autorun(&dir).is_none());
    }

    #[test]
    fn volume_scan_finds_eicar_and_autorun() {
        let dir = crate::util::testdir::TestDir::new("usb");
        let _ = std::fs::create_dir_all(dir.join("docs"));
        std::fs::write(dir.join("autorun.inf"), "[autorun]\nopen=docs\\setup.exe\n").unwrap();
        std::fs::write(dir.join("docs").join("eicar.com"), super::super::eicar()).unwrap();
        std::fs::write(dir.join("docs").join("readme.txt"), "hello").unwrap();
        let r = scan_report(&dir, &Default::default(), &Default::default(), &Progress::new());
        let names: Vec<&str> = r.detections.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"EICAR-Test-File"), "{names:?}");
        assert!(names.contains(&"Worm.Autorun"), "{names:?}");
        assert_eq!(r.detections.len(), 2);
        // 用户信任后不再报告
        let trusted: HashSet<String> = r.detections.iter().map(|d| d.sha256.clone()).collect();
        assert!(scan_report(&dir, &Default::default(), &trusted, &Progress::new()).detections.is_empty());
    }

    #[test]
    fn shortcut_worm_decoy_and_lnk() {
        let dir = crate::util::testdir::TestDir::new("lnkworm");
        std::fs::create_dir_all(dir.join("照片")).unwrap();
        std::fs::create_dir_all(dir.join("工作")).unwrap();
        std::fs::write(dir.join("照片.exe"), b"MZ decoy").unwrap();
        // 快捷方式字符串以 UTF-16 存储
        let wide: Vec<u8> = "C:\\Windows\\System32\\cmd.exe /c start .\\RECYCLER\\x.vbs".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        std::fs::write(dir.join("工作.lnk"), [b"L\0\0\0".as_slice(), &wide].concat()).unwrap();
        // 正常文件：与文件夹不同名的程序、指向普通文件的快捷方式
        std::fs::write(dir.join("setup.exe"), b"MZ ok").unwrap();
        std::fs::write(dir.join("报告.lnk"), b"L\0\0\0D:\\docs\\report.docx").unwrap();
        let mut found = check_shortcut_worm(&dir);
        found.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let names: Vec<&str> = found.iter().map(|(d, _)| d.name.as_str()).collect();
        assert_eq!(names, ["Worm.FolderDecoy", "Worm.Lnk"]);
        assert_eq!(found[0].1.as_deref(), Some(dir.join("照片").as_path()));
        assert!(found[1].0.detail.contains("cmd.exe"));
        assert!(unhide(&dir.join("照片")));
        let r = scan_report(&dir, &Default::default(), &Default::default(), &Progress::new());
        assert!(r.detections.iter().any(|d| d.name == "Worm.Lnk"), "接入查杀包含快捷方式蠕虫");
    }

    /// 本机手动验证：`cargo test --lib removable::tests::print_volumes -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_volumes() {
        for v in list() {
            let r = scan_report(&v, &Default::default(), &Default::default(), &Progress::new());
            println!("VOLUME {} → 检查 {} 个文件，检出 {:?}", v.display(), r.scanned, r.detections.iter().map(|d| &d.name).collect::<Vec<_>>());
        }
    }

    #[test]
    fn backup_volume_skipped() {
        assert!(is_backup_volume(Path::new("/Volumes/Time Machine Backups")));
        assert!(!is_backup_volume(Path::new("/Volumes/KINGSTON")));
    }
}

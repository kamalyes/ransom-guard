//! 用户目录与各平台的常用扫描目录 / User directories and per-platform scan roots

#![allow(unused_imports)]

use std::path::{Path, PathBuf};

use crate::domain::offline::CarrierKind;

/// 当前用户主目录（Windows 取 USERPROFILE，其它取 HOME）；取不到时为当前目录
pub fn home_dir() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 快速查杀在「下载 / 桌面 / 文档 / 临时目录」之外追加的系统落地点（启动项、共享目录）
pub fn quick_scan_extra_dirs(home: &std::path::Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        v.push(home.join("Library/LaunchAgents"));
        v.push(PathBuf::from("/Library/LaunchAgents"));
        v.push(PathBuf::from("/Library/LaunchDaemons"));
        v.push(PathBuf::from("/Users/Shared"));
    }
    if !cfg!(windows) {
        // shell 启动脚本与定时任务：被植入后每次开终端 / 定时都会执行
        for rc in [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile"] {
            v.push(home.join(rc));
        }
        for d in ["/usr/lib/cron/tabs", "/var/at/tabs", "/var/spool/cron", "/etc/periodic", "/etc/cron.d", "/etc/crontab"] {
            v.push(PathBuf::from(d));
        }
    }
    if cfg!(windows) {
        if let Some(app) = std::env::var_os("APPDATA").map(PathBuf::from) {
            v.push(app.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        v.push(PathBuf::from(
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        ));
        v.push(PathBuf::from(r"C:\Users\Public"));
    }
    v
}

/// 全盘查杀在用户主目录之外追加的系统目录
pub fn full_scan_extra_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        v.push(PathBuf::from("/Applications"));
        v.push(PathBuf::from("/Library"));
        v.push(PathBuf::from("/Users/Shared"));
        v.push(PathBuf::from("/private/tmp"));
    }
    if cfg!(windows) {
        v.push(PathBuf::from(r"C:\ProgramData"));
        v.push(PathBuf::from(r"C:\Users\Public"));
        v.push(PathBuf::from(r"C:\Program Files"));
        v.push(PathBuf::from(r"C:\Program Files (x86)"));
    }
    v
}

/// DLL 劫持检测的默认目录（按顺序，可能重复，由调用方去重）；只有 Windows 有
pub fn dll_hijack_dirs() -> Vec<String> {
    let mut out = Vec::new();
    if cfg!(windows) {
        for key in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"] {
            if let Ok(v) = std::env::var(key) {
                out.push(v);
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            out.push(format!("{profile}\\Downloads"));
            out.push(format!("{profile}\\Desktop"));
            out.push(format!("{profile}\\Documents"));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            out.push(format!(
                "{appdata}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
            ));
        }
    }
    out
}

/// 离线内存载体（休眠 / 页面 / 交换文件与崩溃转储）的默认探测清单，顺序即扫描优先级；
/// 目录型载体每类最多取 `max_small` 个
#[cfg(target_os = "windows")]
pub fn memory_carriers(max_small: usize) -> Vec<(PathBuf, CarrierKind)> {
    let mut out = vec![
        (PathBuf::from(r"C:\hiberfil.sys"), CarrierKind::Hibernation),
        (PathBuf::from(r"C:\pagefile.sys"), CarrierKind::PageFile),
        (PathBuf::from(r"C:\swapfile.sys"), CarrierKind::SwapFile),
        (
            PathBuf::from(r"C:\Windows\MEMORY.DMP"),
            CarrierKind::CrashDump,
        ),
    ];
    push_dir_dumps(
        Path::new(r"C:\Windows\Minidump"),
        CarrierKind::MiniDump,
        max_small,
        &mut out,
    );
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        push_dir_dumps(
            &PathBuf::from(local).join("CrashDumps"),
            CarrierKind::WerDump,
            max_small,
            &mut out,
        );
    }
    out
}

#[cfg(target_os = "macos")]
pub fn memory_carriers(max_small: usize) -> Vec<(PathBuf, CarrierKind)> {
    let mut out = vec![(PathBuf::from("/var/vm/sleepimage"), CarrierKind::SleepImage)];
    let vm = Path::new("/var/vm");
    if let Ok(entries) = std::fs::read_dir(vm) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with("swapfile"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        out.extend(
            files
                .into_iter()
                .take(max_small)
                .map(|p| (p, CarrierKind::SwapImage)),
        );
    }
    out
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn memory_carriers(_max_small: usize) -> Vec<(PathBuf, CarrierKind)> {
    Vec::new()
}

/// 目录里的转储文件（按文件名排序取前 N 个，保证结果可复现）
#[cfg(target_os = "windows")]
fn push_dir_dumps(
    dir: &Path,
    kind: CarrierKind,
    max_small: usize,
    out: &mut Vec<(PathBuf, CarrierKind)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("dmp"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    out.extend(files.into_iter().take(max_small).map(|p| (p, kind)));
}

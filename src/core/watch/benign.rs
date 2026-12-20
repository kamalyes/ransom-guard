//! 已知良性批量文件操作进程 / Benign bulk file-operation processes
//!
//! 备份、同步、压缩、开发构建与图片/视频处理会在一瞬间产生大量改名 / 删除 / 写入事件，
//! 与勒索行为相似。这里只用于「降级 + 提示」，不会直接放行检测：
//! - 诱饵被这些进程改动时降级为 Medium，并保留告警与诱饵状态
//! - 场景突发仍要求额外证据（加密后缀 / 高熵 / 诱饵 / 危险进程）才判定为 Critical

/// 进程名精确匹配（小写，不含路径）
const EXACT: &[&str] = &[
    "ditto",
    "tar",
    "zip",
    "unzip",
    "7z",
    "git",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "cargo",
    "rustc",
    "python",
    "python3",
    "pip",
    "pip3",
    "java",
    "gradle",
    "mvn",
    "make",
    "cmake",
    "ninja",
    "ffmpeg",
    "docker",
    "code",
    "idea",
    "pycharm",
    "webstorm",
    "sublime_text",
    "goland",
    "clion",
    "rider",
    "finder",
    "explorer.exe",
    "gpg",
    "gpg2",
    "openssl",
    "age",
    "restic",
    "borg",
    "duplicati",
    "rclone",
    "kopia",
];

/// 常见浏览器 / 系统更新 / 云同步进程：威胁情报 IP 命中也先跳过，避免共享 CDN 误报
const NETWORK_EXACT: &[&str] = &[
    "chrome",
    "chrome.exe",
    "google chrome",
    "microsoft edge",
    "chromium",
    "msedge",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox",
    "firefox.exe",
    "safari",
    "opera",
    "brave",
    "arc",
    "vivaldi",
    "softwareupdated",
    "mobileassetd",
    "nsurlsessiond",
    "cloudd",
    "bird",
    "backupd",
    "dropbox",
    "onedrive",
    "google drive",
    "icloud",
    "zoom.us",
    "teams",
    "ms-teams.exe",
    "slack",
    "spotify",
    "mdnsresponder",
    "apsd",
    "identityservicesd",
    "rapportd",
];

/// 命令 / 路径中包含的厂商或工具特征
const CONTAINS: &[&str] = &[
    "dropbox",
    "onedrive",
    "google drive",
    "googledrive",
    "cloudstorage",
    "backupd",
    "timemachine",
    "time machine",
    "carbon copy cloner",
    "carboncopycloner",
    "arq",
    "backblaze",
    "syncthing",
    "resilio",
    "fileproviderd",
    "cloudd",
    "bird",
    "pcloud",
    "mega.nz",
    "archive utility",
    "winrar",
    "bandizip",
    "keka",
    "betterzip",
    "xcode",
    "xcrun",
    "clang",
    "swift",
    "msbuild",
    "dotnet",
    "jetbrains",
    "adobe",
    "lightroom",
    "photos",
    "handbrake",
    "davinci",
    "final cut",
    "imovie",
    "microsoft word",
    "microsoft excel",
    "microsoft powerpoint",
    "keynote",
    "obsidian",
    "notion",
    "cryptomator",
    "veracrypt",
    "boxcryptor",
    "winzip",
];

fn base_lower(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase()
}

/// 安装 / 更新器进程名（小写）
const INSTALLERS: &[&str] = &[
    "msiexec.exe",
    "setup.exe",
    "installer",
    "install.exe",
    "update.exe",
    "updater",
    "uninstall.exe",
    "winget.exe",
    "choco.exe",
    "officeclicktorun.exe",
    "googleupdate.exe",
    "microsoft autoupdate",
    "trustedinstaller.exe",
    "dism.exe",
    "pnputil.exe",
    "softwareupdated",
    "installd",
    "packagekitd",
];

/// 是否为安装 / 更新器进程（这类进程会正常写入 Temp、创建服务与启动项）
pub fn is_installer_process(name: &str, _cmd: &str) -> bool {
    let base = base_lower(name);
    if INSTALLERS.contains(&base.as_str()) {
        return true;
    }
    if base.len() <= 40
        && (base.contains("install") || base.contains("setup") || base.contains("updat"))
    {
        return true;
    }
    false
}

/// 是否为已知的良性批量文件操作进程（备份 / 同步 / 压缩 / 构建 / 媒体处理）
pub fn is_benign_bulk_process(name: &str, detail: &str) -> bool {
    if name.trim().is_empty() {
        return false;
    }
    let base = base_lower(name);
    if EXACT.contains(&base.as_str()) {
        return true;
    }
    let hay = format!("{name} {detail}").to_ascii_lowercase();
    CONTAINS.iter().any(|token| hay.contains(token))
}

/// 是否为浏览器 / 系统更新 / 云同步等常见外联进程
pub fn is_benign_network_process(name: &str) -> bool {
    let base = base_lower(name);
    if NETWORK_EXACT.contains(&base.as_str()) {
        return true;
    }
    // 覆盖 Chrome Helper、Google Chrome Helper (Renderer) 等派生进程
    const PREFIXES: &[&str] = &[
        "chrome",
        "chromium",
        "msedge",
        "firefox",
        "safari",
        "brave",
        "opera",
        "vivaldi",
        "dropbox",
        "onedrive",
        "google drive",
        "icloud",
        "zoom",
        "teams",
        "slack",
    ];
    PREFIXES.iter().any(|p| base.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_backup_and_sync_tools() {
        assert!(is_benign_bulk_process("Dropbox", ""));
        assert!(is_benign_bulk_process("backupd", "/System/Library/CoreServices/backupd"));
        assert!(is_benign_bulk_process("Google Drive", ""));
        assert!(is_benign_bulk_process("bird", ""));
    }

    #[test]
    fn recognizes_dev_and_archive_tools() {
        assert!(is_benign_bulk_process("node", "node /Users/a/project/index.js"));
        assert!(is_benign_bulk_process("cargo", "cargo build --release"));
        assert!(is_benign_bulk_process("/usr/bin/ditto", ""));
        assert!(is_benign_bulk_process("Archive Utility", ""));
    }

    #[test]
    fn recognizes_installers() {
        assert!(is_installer_process("msiexec.exe", ""));
        assert!(is_installer_process("OfficeClickToRun.exe", ""));
        assert!(is_installer_process("MyApp-Setup.exe", ""));
        assert!(!is_installer_process("evil", "evil.exe --encrypt"));
    }

    #[test]
    fn recognizes_browsers_and_sync_clients() {
        assert!(is_benign_network_process("Google Chrome"));
        assert!(is_benign_network_process("msedge.exe"));
        assert!(is_benign_network_process("softwareupdated"));
        assert!(!is_benign_network_process("evil"));
    }

    #[test]
    fn unknown_processes_are_not_benign() {
        assert!(!is_benign_bulk_process("evil", "/tmp/evil --encrypt"));
        assert!(!is_benign_bulk_process("", ""));
        assert!(!is_benign_bulk_process("ransom", "ransom.exe"));
    }
}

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

/// 构建 / 开发工具进程名（小写，不含路径）
const BUILD_TOOLS: &[&str] = &[
    "rustc",
    "clippy-driver",
    "cargo",
    "clang",
    "clang++",
    "cc",
    "cc1",
    "ld",
    "lld",
    "link",
    "go",
    "compile",
    "gofmt",
    "gopls",
    "rust-analyzer",
    "golangci-lint",
    "swiftc",
    "swift",
    "xcodebuild",
    "make",
    "cmake",
    "ninja",
    "gradle",
    "mvn",
    "javac",
    "tsc",
    "esbuild",
    "vite",
    "webpack",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "python",
    "python3",
    "pip",
    "pip3",
    "pytest",
    "dotnet",
    "msbuild",
];

/// 终端 / IDE 等开发上下文进程名（小写，不含路径）
const DEV_CONTEXT: &[&str] = &[
    "terminal",
    "iterm",
    "iterm2",
    "code",
    "cursor",
    "windsurf",
    "trae",
    "trae cn",
    "xcode",
    "idea",
    "pycharm",
    "goland",
    "clion",
    "alacritty",
    "kitty",
    "warp",
    "tmux",
    "zed",
    "sublime_text",
    "zsh",
    "bash",
    "sh",
    "fish",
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
    "mds",
    "mds_stores",
    "mdworker",
    "mdworker_shared",
    "mediaanalysisd",
    "reportcrash",
    "reportcrashservice",
    "duetexpertd",
    "vtdecoderxpcservice",
    "syspolicyd",
    "trustd",
    "sharingd",
    "spindump",
    "com.apple.virtualization.virtualmachine",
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
    if EXACT.contains(&base.as_str()) || BUILD_TOOLS.contains(&base.as_str()) {
        return true;
    }
    let hay = format!("{name} {detail}").to_ascii_lowercase();
    CONTAINS.iter().any(|token| hay.contains(token))
}

/// 是否为平台系统二进制路径或核心系统进程 / Platform binary path or core system process
pub fn is_platform_process(name: &str, exe: &str) -> bool {
    let base = base_lower(name);
    if matches!(
        base.as_str(),
        "kernel_task" | "launchd" | "windowserver" | "loginwindow"
    ) {
        return true;
    }
    let path = exe.trim().to_ascii_lowercase().replace('\\', "/");
    if path.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "/system/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/libexec/",
        "/bin/",
        "/sbin/",
        "/library/apple/",
        "c:/windows/system32/",
        "c:/windows/syswow64/",
        "c:/windows/servicing/",
        "c:/windows/systemapps/",
        "c:/windows/explorer.exe",
    ];
    PREFIXES.iter().any(|p| path.starts_with(p))
}

/// 是否为构建 / 开发工具进程 / Build or development tool process
pub fn is_build_tool(name: &str, cmd: &str) -> bool {
    let base = base_lower(name);
    if BUILD_TOOLS.contains(&base.as_str()) {
        return true;
    }
    let first = cmd
        .split_whitespace()
        .next()
        .map(base_lower)
        .unwrap_or_default();
    !first.is_empty() && BUILD_TOOLS.contains(&first.as_str())
}

/// 是否为终端 / IDE / 构建工具父链 / Whether ancestor chain indicates development context
pub fn is_dev_context(ancestors: &[String]) -> bool {
    ancestors.iter().any(|n| {
        let base = base_lower(n);
        DEV_CONTEXT.contains(&base.as_str()) || BUILD_TOOLS.contains(&base.as_str())
    })
}

/// 是否为 Go 等编译工具缓存中的临时可执行文件 / Temporary executable inside build cache
pub fn is_build_cache_path(path: &str) -> bool {
    let p = path.trim().to_ascii_lowercase().replace('\\', "/");
    if p.is_empty() {
        return false;
    }
    p.contains("/library/caches/go-build/")
        || p.contains("/.cache/go-build/")
        || p.contains("/go-build/")
}

/// 是否为开发构建产物（构建缓存内的可执行文件）/ Development build artifact in cache
pub fn is_dev_build_artifact(path: &str, _ancestors: &[String]) -> bool {
    is_build_cache_path(path)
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

    #[test]
    fn recognizes_platform_processes() {
        assert!(is_platform_process("mediaanalysisd", "/System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd"));
        assert!(is_platform_process("Messages", "/System/Applications/Messages.app/Contents/MacOS/Messages"));
        assert!(is_platform_process("svchost.exe", r"C:\Windows\System32\svchost.exe"));
        assert!(!is_platform_process("evil", "/tmp/evil"));
        assert!(!is_platform_process("node", "/usr/local/bin/node"));
    }

    #[test]
    fn recognizes_build_tools_and_build_cache() {
        assert!(is_build_tool("rustc", ""));
        assert!(is_build_tool("link", ""));
        assert!(is_build_tool("go", ""));
        assert!(is_build_tool("clang", ""));
        assert!(!is_build_tool("evil", "evil --encrypt"));
        assert!(is_build_cache_path(
            "/Users/a/Library/Caches/go-build/f4/f4d0e7b0d1b2612d07f719928b87d44e4d0c9e0e4176e14e175b1e00cefea5bf-d/go-stress"
        ));
        assert!(is_build_cache_path("/Users/a/.cache/go-build/ab/testbin"));
        assert!(!is_build_cache_path("/tmp/go-stress-local"));
        assert!(is_dev_context(&["zsh".into(), "Trae CN".into()]));
        assert!(is_dev_context(&["cargo".into()]));
        assert!(!is_dev_context(&["launchd".into()]));
    }

    #[test]
    fn recognizes_system_daemons_as_benign_network() {
        assert!(is_benign_network_process("mediaanalysisd"));
        assert!(is_benign_network_process("duetexpertd"));
        assert!(is_benign_network_process("com.apple.Virtualization.VirtualMachine"));
    }
}

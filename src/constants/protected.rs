//! 受保护的关键系统进程 / Protected critical system processes

/// 关键系统进程（Windows / macOS），任何情况下都不允许被本工具结束
pub const PROTECTED_PROCESSES: &[&str] = &[
    // Windows
    "system",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "msmpeng.exe",
    "mssense.exe",
    "senseir.exe",
    "sensecncproxy.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    // macOS
    "launchd",
    "kernel_task",
    "loginwindow",
    "windowserver",
    "opendirectoryd",
    "securityd",
    "trustd",
    "tccd",
    "amfid",
    "fseventsd",
    "xpcproxy",
];

//! 系统进程伪装（MITRE T1036.005，对标 Sysmon / Elastic 的进程名仿冒规则）/ System process masquerading
//!
//! 木马给自己起系统进程的名字混在任务管理器里：
//! - 名字和系统进程一模一样，却不在系统目录（`C:\Users\a\AppData\svchost.exe`、`~/Library/.x/launchd`）：严重；
//! - 名字只差一个字母（scvhost.exe、lsasss.exe、expl0rer.exe）且不在系统目录：高危；
//! - macOS 上以 `com.apple.` 开头的进程不在系统或应用目录：高危（伪装苹果后台服务的常见手法）。
//!
//! macOS 的 ps 显示的是 argv[0]，可以随意伪造，调用方应传入内核给出的真实路径。

use crate::domain::Severity;

/// Windows 系统进程：只应出现在 System32 / SysWOW64（explorer 在 Windows 目录）
const WIN_SYSTEM32: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
    "taskhostw.exe", "dllhost.exe", "conhost.exe", "lsaiso.exe", "sihost.exe", "fontdrvhost.exe", "dwm.exe",
    "ctfmon.exe", "rundll32.exe", "regsvr32.exe", "taskmgr.exe", "wuauclt.exe", "searchindexer.exe", "audiodg.exe",
];
/// 只差一个字母也要报的高价值名字
const WIN_TYPO_TARGETS: &[&str] = &["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "explorer.exe", "spoolsv.exe", "smss.exe"];

/// macOS 系统进程：只应出现在系统目录
const MAC_SYSTEM: &[&str] = &[
    "launchd", "windowserver", "loginwindow", "finder", "dock", "systemuiserver", "mds", "mds_stores", "mdworker",
    "mdworker_shared", "coreaudiod", "syslogd", "securityd", "trustd", "sshd", "cron", "kextd", "opendirectoryd",
    "cfprefsd", "distnoted", "softwareupdated", "airportd", "bluetoothd", "notifyd", "configd", "powerd", "logd",
];
const MAC_SYSTEM_DIRS: &[&str] = &["/system/", "/usr/", "/sbin/", "/bin/", "/library/apple/", "/private/var/db/", "/applications/xcode"];

/// 这个名字是否要拿真实路径来核对（macOS 上 ps 的路径来自可伪造的 argv[0]）
pub fn needs_real_path(name: &str) -> bool {
    MAC_SYSTEM.contains(&name) || name.starts_with("com.apple.")
}

/// `name` 为小写进程名，`exe` 为小写真实路径；路径未知时不判（受保护进程拿不到路径很正常）
pub fn judge(name: &str, exe: &str) -> Option<(Severity, String)> {
    if exe.is_empty() || !exe.contains(['/', '\\']) {
        return None;
    }
    if name.ends_with(".exe") {
        return judge_windows(name, exe);
    }
    judge_macos(name, exe)
}

fn judge_windows(name: &str, exe: &str) -> Option<(Severity, String)> {
    let in_sys = exe.contains(":\\windows\\system32\\") || exe.contains(":\\windows\\syswow64\\") || exe.contains(":\\windows\\winsxs\\");
    if name == "explorer.exe" {
        let ok = exe.ends_with(":\\windows\\explorer.exe") || exe.ends_with(":\\windows\\syswow64\\explorer.exe");
        return (!ok).then(|| (Severity::Critical, "冒用资源管理器 explorer.exe 的名字，却不在 Windows 目录".to_string()));
    }
    if WIN_SYSTEM32.contains(&name) {
        return (!in_sys).then(|| (Severity::Critical, format!("冒用系统进程 {name} 的名字，却不在 System32 目录")));
    }
    if in_sys || exe.contains(":\\windows\\") {
        return None;
    }
    WIN_TYPO_TARGETS
        .iter()
        .find(|t| one_edit_apart(name, t))
        .map(|t| (Severity::High, format!("进程名 {name} 与系统进程 {t} 只差一个字母，常见的仿冒手法")))
}

fn judge_macos(name: &str, exe: &str) -> Option<(Severity, String)> {
    let in_sys = MAC_SYSTEM_DIRS.iter().any(|d| exe.starts_with(d));
    if MAC_SYSTEM.contains(&name) {
        return (!in_sys).then(|| (Severity::Critical, format!("冒用 macOS 系统进程 {name} 的名字，却不在系统目录")));
    }
    if name.starts_with("com.apple.") && !in_sys && !exe.starts_with("/applications/") {
        return Some((Severity::High, format!("以苹果后台服务的名字 {name} 运行，却不在系统或应用目录")));
    }
    None
}

/// 编辑距离恰好为 1（替换、插入或删除一个字符）
fn one_edit_apart(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut i = 0;
    while i < short.len() && short[i] == long[i] {
        i += 1;
    }
    if short.len() == long.len() {
        // 替换一个字符，或相邻两字符互换（scvhost）
        short[i + 1..] == long[i + 1..]
            || (i + 1 < short.len() && short[i] == long[i + 1] && short[i + 1] == long[i] && short[i + 2..] == long[i + 2..])
    } else {
        short[i..] == long[i + 1..]
    }
}

pub fn attack() -> Vec<String> {
    vec!["T1036.005".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_system_names_outside_system32() {
        assert_eq!(judge("svchost.exe", "c:\\users\\a\\appdata\\roaming\\svchost.exe").unwrap().0, Severity::Critical);
        assert!(judge("svchost.exe", "c:\\windows\\system32\\svchost.exe").is_none());
        assert!(judge("rundll32.exe", "c:\\windows\\syswow64\\rundll32.exe").is_none());
        assert_eq!(judge("explorer.exe", "c:\\programdata\\explorer.exe").unwrap().0, Severity::Critical);
        assert!(judge("explorer.exe", "c:\\windows\\explorer.exe").is_none());
        // 受保护进程拿不到路径：不判
        assert!(judge("lsass.exe", "").is_none());
    }

    #[test]
    fn windows_typosquats() {
        for n in ["scvhost.exe", "svch0st.exe", "svchosts.exe", "lsasss.exe", "expl0rer.exe", "csrs.exe"] {
            let r = judge(n, &format!("c:\\users\\a\\appdata\\local\\temp\\{n}"));
            assert_eq!(r.map(|r| r.0), Some(Severity::High), "{n}");
        }
        // 普通程序、系统目录里的同类名字不报
        assert!(judge("svchost-monitor.exe", "c:\\program files\\x\\svchost-monitor.exe").is_none());
        assert!(judge("chrome.exe", "c:\\program files\\google\\chrome\\application\\chrome.exe").is_none());
        assert!(judge("lsaiso.exe", "c:\\windows\\system32\\lsaiso.exe").is_none());
    }

    #[test]
    fn macos_system_names_and_fake_apple_services() {
        assert_eq!(judge("launchd", "/users/a/library/.x/launchd").unwrap().0, Severity::Critical);
        assert!(judge("launchd", "/sbin/launchd").is_none());
        assert!(judge("finder", "/system/library/coreservices/finder.app/contents/macos/finder").is_none());
        assert_eq!(judge("com.apple.sysupdate", "/users/a/library/application support/com.apple.sysupdate").unwrap().0, Severity::High);
        assert!(judge("com.apple.dt.instruments", "/applications/xcode.app/contents/x/com.apple.dt.instruments").is_none());
        assert!(judge("zsh", "/bin/zsh").is_none());
        // 自己编译的同名开发工具（cron 解析库的示例程序）在用户目录：照样报，名字就是 cron
        assert!(judge("cron", "/users/a/dev/cron").is_some());
    }

    #[test]
    fn edit_distance_one() {
        assert!(one_edit_apart("scvhost.exe", "svchost.exe"));
        assert!(one_edit_apart("svchst.exe", "svchost.exe"));
        assert!(!one_edit_apart("svchost.exe", "svchost.exe"));
        assert!(!one_edit_apart("notepad.exe", "svchost.exe"));
    }
}

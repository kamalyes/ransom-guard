//! Windows 启动项劫持（对标 Sysinternals Autoruns、火绒「系统修复」）/ Windows autorun hijacks
//!
//! 只看攻击者最爱、正常软件几乎不碰的几个位置：
//! - 镜像劫持（IFEO Debugger）：辅助功能程序被劫持 = 粘滞键后门；安全软件被劫持 = 让杀软起不来
//! - Winlogon 的 Shell / Userinit：登录即运行
//! - AppInit_DLLs：DLL 注入到每个图形程序
//! - SilentProcessExit 的 MonitorProcess：目标程序退出时拉起后门
//!
//! Process Explorer 替换任务管理器、调试器挂载开发进程这类合法 IFEO 用法不报高危。

/// 锁屏界面就能触发的辅助功能程序
const ACCESSIBILITY: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];

/// 安全软件进程
const SECURITY: &[&str] = &[
    "msmpeng.exe", "mpcmdrun.exe", "msseces.exe", "securityhealthservice.exe", "mbam.exe", "mbamservice.exe",
    "avp.exe", "ekrn.exe", "egui.exe", "avastsvc.exe", "avgsvc.exe", "mcshield.exe", "ccsvchst.exe", "bdagent.exe",
    "360tray.exe", "360sd.exe", "zhudongfangyu.exe", "hipsdaemon.exe", "hipstray.exe", "qqpcrtp.exe", "qqpctray.exe",
    "ransom-guard.exe",
];

/// 合法的 IFEO 调试器（Process Explorer、VS / WinDbg）
const LEGIT_DEBUGGERS: &[&str] = &["procexp", "vsjitdebugger", "windbg", "devenv", "cdb.exe", "ntsd.exe"];

/// 恶意程序常见落地目录
fn odd_place(p: &str) -> bool {
    let l = p.to_ascii_lowercase().replace('/', "\\");
    ["\\temp\\", "\\appdata\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\", "\\$recycle.bin\\"]
        .iter()
        .any(|d| l.contains(d))
}

/// 一条镜像劫持的风险：(严重度文字, 说明)；合法用法返回 None
pub fn ifeo_risk(entry: &str) -> Option<(&'static str, String)> {
    let (target, debugger) = entry.split_once("=>")?;
    let t = target.trim().to_ascii_lowercase();
    let d = debugger.trim();
    let dl = d.to_ascii_lowercase();
    if ACCESSIBILITY.contains(&t.as_str()) {
        return Some(("critical", format!("{t} 被镜像劫持到 {d}（粘滞键后门：锁屏界面即可获得系统权限）")));
    }
    if SECURITY.contains(&t.as_str()) {
        return Some(("critical", format!("安全软件 {t} 被镜像劫持到 {d}（让杀软无法启动）")));
    }
    if LEGIT_DEBUGGERS.iter().any(|l| dl.contains(l)) {
        return None;
    }
    if odd_place(d) {
        return Some(("high", format!("{t} 被镜像劫持到可疑目录中的 {d}")));
    }
    None
}

/// Winlogon Shell 是否被篡改（正常为 explorer.exe）
pub fn shell_tampered(shell: &str) -> bool {
    let s = shell.trim().trim_end_matches(',').to_ascii_lowercase();
    !s.is_empty() && !(s == "explorer.exe" || s.ends_with("\\explorer.exe"))
}

/// Winlogon Userinit 是否被追加了其它程序（正常为 C:\Windows\system32\userinit.exe,）
pub fn userinit_tampered(userinit: &str) -> bool {
    userinit
        .split(',')
        .map(|p| p.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .any(|p| !(p == "userinit.exe" || p.ends_with("\\userinit.exe")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sticky_keys_and_av_hijack_are_critical() {
        assert_eq!(ifeo_risk("sethc.exe=>C:\\Windows\\System32\\cmd.exe").unwrap().0, "critical");
        assert_eq!(ifeo_risk("MsMpEng.exe=>ntsd -d").unwrap().0, "critical");
        assert_eq!(ifeo_risk("chrome.exe=>C:\\Users\\Public\\svc.exe").unwrap().0, "high");
    }

    #[test]
    fn legit_ifeo_and_winlogon_are_clean() {
        // Process Explorer 替换任务管理器
        assert!(ifeo_risk("taskmgr.exe=>\"C:\\Tools\\procexp64.exe\"").is_none());
        assert!(ifeo_risk("myapp.exe=>vsjitdebugger.exe").is_none());
        assert!(!shell_tampered("explorer.exe"));
        assert!(!shell_tampered("C:\\Windows\\explorer.exe"));
        assert!(!userinit_tampered("C:\\Windows\\system32\\userinit.exe,"));
    }

    #[test]
    fn winlogon_tampering() {
        assert!(shell_tampered("explorer.exe, C:\\ProgramData\\svc.exe"));
        assert!(userinit_tampered("C:\\Windows\\system32\\userinit.exe,C:\\Users\\Public\\upd.exe,"));
    }
}

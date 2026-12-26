//! Windows 启动项劫持（对标 Sysinternals Autoruns、火绒「系统修复」）/ Windows autorun hijacks
//!
//! 只看攻击者最爱、正常软件几乎不碰的几个位置：
//! - 镜像劫持（IFEO Debugger）：辅助功能程序被劫持 = 粘滞键后门；安全软件被劫持 = 让杀软起不来
//! - Winlogon 的 Shell / Userinit：登录即运行
//! - AppInit_DLLs：DLL 注入到每个图形程序
//! - SilentProcessExit 的 MonitorProcess：目标程序退出时拉起后门
//! - LSA 认证 / 通知 / 安全包：登录时加载进 lsass，可截获明文密码
//! - Netsh 帮助 DLL、AppCertDlls：系统程序 / 每次创建进程时加载
//! - BootExecute：开机进系统前运行；打印监视器：随打印服务以 SYSTEM 加载；屏保程序：空闲即运行
//! - Office Test 键：每次打开 Office 加载 DLL；Outlook 文件夹主页：打开 Outlook 即加载远程页面
//!
//! Process Explorer 替换任务管理器、调试器挂载开发进程这类合法 IFEO 用法不报高危。

use crate::util::file::user_writable_dir;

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

/// 一条镜像劫持的风险：(是否严重, 说明)；合法用法返回 None
pub fn ifeo_risk(entry: &str) -> Option<(bool, String)> {
    let (target, debugger) = entry.split_once("=>")?;
    let t = target.trim().to_ascii_lowercase();
    let d = debugger.trim();
    let dl = d.to_ascii_lowercase();
    if ACCESSIBILITY.contains(&t.as_str()) {
        return Some((true, format!("{t} 被镜像劫持到 {d}（粘滞键后门：锁屏界面即可获得系统权限）")));
    }
    if SECURITY.contains(&t.as_str()) {
        return Some((true, format!("安全软件 {t} 被镜像劫持到 {d}（让杀软无法启动）")));
    }
    if LEGIT_DEBUGGERS.iter().any(|l| dl.contains(l)) {
        return None;
    }
    if user_writable_dir(d) {
        return Some((false, format!("{t} 被镜像劫持到可疑目录中的 {d}")));
    }
    None
}

/// Windows 自带的 LSA 包（含常见域控 / 云登录组件）
const LSA_DEFAULT: &[&str] = &[
    "msv1_0", "scecli", "rassfm", "kdcsvc", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "livessp", "\"\"",
];

/// 文件名或完整路径是否在 Windows 系统目录（只写文件名时由系统从 System32 加载）
fn in_system_dir(p: &str) -> bool {
    let l = p.trim().trim_matches('"').to_ascii_lowercase().replace('/', "\\");
    !l.contains('\\') || l.starts_with("c:\\windows\\") || l.starts_with("%windir%") || l.starts_with("%systemroot%")
}

/// 一条其它驻留点（「类别=>值」）的风险：(是否严重, 说明)；系统默认值返回 None
pub fn extra_risk(entry: &str) -> Option<(bool, String)> {
    let (kind, value) = entry.split_once("=>")?;
    let v = value.trim();
    let lv = v.to_ascii_lowercase();
    let file = lv.rsplit('\\').next().unwrap_or(&lv).trim_end_matches(".dll").to_string();
    match kind {
        "lsa_auth" | "lsa_security" => (!LSA_DEFAULT.contains(&file.as_str()))
            .then(|| (true, format!("LSA 加载了非系统的认证包 {v}（登录时进入 lsass，可截获明文密码）"))),
        // 密码过滤器：改密码时拿到明文；企业密码策略产品也用这里，不直接判严重
        "lsa_notify" => (!LSA_DEFAULT.contains(&file.as_str()))
            .then(|| (false, format!("LSA 加载了非系统的密码过滤器 {v}（用户改密码时能拿到明文）"))),
        "netsh" => (!in_system_dir(v)).then(|| (false, format!("Netsh 帮助 DLL 指向系统目录外的 {v}"))),
        "appcert" => Some((false, format!("AppCertDlls 注入 {v}（每次创建进程都会加载）"))),
        "bootexec" => (!lv.starts_with("autocheck autochk")).then(|| (false, format!("BootExecute 开机进系统前运行 {v}"))),
        "printmon" => (!in_system_dir(v)).then(|| (false, format!("打印监视器从系统目录外加载 {v}（随打印服务以 SYSTEM 运行）"))),
        "officetest" => Some((true, format!("Office Test 键让每次打开 Office 都加载 {v}（微软内部测试用，正常电脑不会有）"))),
        "outlook_home" => Some((false, format!("Outlook 文件夹主页被设为 {v}（打开 Outlook 即加载远程页面执行代码）"))),
        "screensaver" => (user_writable_dir(v) || !lv.ends_with(".scr")).then(|| (false, format!("屏保程序被设为 {v}（电脑空闲时自动运行）"))),
        _ => None,
    }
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
    fn extra_autoruns_flag_only_non_default() {
        for ok in [
            "lsa_auth=>msv1_0",
            "lsa_notify=>scecli",
            "lsa_security=>\"\"",
            "lsa_security=>kerberos",
            "netsh=>ifmon.dll",
            "netsh=>C:\\Windows\\System32\\nshwfp.dll",
            "bootexec=>autocheck autochk *",
            "printmon=>localspl.dll",
            "printmon=>tcpmon.dll",
            "screensaver=>C:\\Windows\\system32\\scrnsave.scr",
        ] {
            assert!(extra_risk(ok).is_none(), "{ok}");
        }
        // 密码过滤器（通知包）企业也会装：高危不升严重；认证 / 安全包多出一个即严重
        assert!(!extra_risk("lsa_notify=>evilpwd").unwrap().0);
        assert!(extra_risk("lsa_security=>C:\\Windows\\System32\\mimilib.dll").unwrap().0);
        assert!(!extra_risk("netsh=>C:\\Users\\Public\\helper.dll").unwrap().0);
        assert!(extra_risk("appcert=>C:\\ProgramData\\x.dll").is_some());
        assert!(extra_risk("bootexec=>evilnative").is_some());
        assert!(extra_risk("printmon=>C:\\Users\\a\\AppData\\Local\\Temp\\m.dll").is_some());
        assert!(extra_risk("screensaver=>C:\\Users\\a\\AppData\\Roaming\\x.exe").is_some());
        assert!(extra_risk("officetest=>C:\\Users\\a\\AppData\\Local\\p.dll").unwrap().0);
        assert!(!extra_risk("outlook_home=>Inbox http://45.9.1.2/h.html").unwrap().0);
    }

    #[test]
    fn sticky_keys_and_av_hijack_are_critical() {
        assert!(ifeo_risk("sethc.exe=>C:\\Windows\\System32\\cmd.exe").unwrap().0);
        assert!(ifeo_risk("MsMpEng.exe=>ntsd -d").unwrap().0);
        assert!(!ifeo_risk("chrome.exe=>C:\\Users\\Public\\svc.exe").unwrap().0);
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

//! 凭据窃取命令（对标 Microsoft Defender ASR「阻止从 LSASS 窃取凭据」、Elastic / Sigma 凭据访问规则、
//! macOS 窃密木马 Atomic Stealer / Poseidon 的公开 IOC）/ Credential theft command lines
//!
//! 只在多个特征同时出现时判定，避免单个词误报：
//! - Windows：转储 lsass 内存、导出 SAM / SECURITY / NTDS 密码库、mimikatz 指令
//! - macOS：伪造系统密码框骗取口令（osascript 隐藏输入框）、用 dscl 验证骗来的密码、
//!   导出钥匙串 / 读取浏览器加密钥匙
//! - 通用：非浏览器进程拷贝浏览器密码库 / Cookie 文件

use crate::domain::Severity;

use super::hit::{hit, Hit};

const BROWSERS: &[&str] = &["chrome", "msedge", "firefox", "brave", "safari", "opera", "vivaldi", "arc", "360se", "qqbrowser"];

const BROWSER_SECRETS: &[&str] = &["login data", "cookies", "local state", "key4.db", "logins.json", "web data", "cookies.sqlite"];

/// 判定命令行（已转小写）；`name` 为进程名
pub fn check(cmd_l: &str, name: &str) -> Option<Hit> {
    let has = |s: &str| cmd_l.contains(s);
    let any = |xs: &[&str]| xs.iter().any(|x| cmd_l.contains(x));

    // ---- Windows
    if has("comsvcs") && has("minidump") {
        return hit(Severity::Critical, "转储 lsass 内存盗取登录凭据（comsvcs MiniDump）", &["T1003.001"]);
    }
    if any(&["procdump", "sqldumper", "createdump", "dumpert", "nanodump"]) && has("lsass") {
        return hit(Severity::Critical, "转储 lsass 内存盗取登录凭据", &["T1003.001"]);
    }
    if any(&["sekurlsa::", "lsadump::", "kerberos::", "privilege::debug", "mimikatz"]) {
        return hit(Severity::Critical, "mimikatz 凭据窃取指令", &["T1003"]);
    }
    if has("reg") && has(" save ") && any(&["hklm\\sam", "hklm\\security", "hkey_local_machine\\sam", "hkey_local_machine\\security"]) {
        return hit(Severity::Critical, "导出本机 SAM 密码库", &["T1003.002"]);
    }
    if has("ntdsutil") && (has("ifm") || has("ac i ntds")) || has("ntds.dit") && any(&["esentutl", "copy ", "vssadmin", "\\globalroot\\"]) {
        return hit(Severity::Critical, "导出域控 NTDS 密码库", &["T1003.003"]);
    }
    if has("vaultcmd") && has("/listcreds") || has("cmdkey") && has("/list") && any(&["powershell", "&&", "|"]) {
        return hit(Severity::Medium, "枚举系统保存的凭据", &["T1555.004"]);
    }

    // ---- macOS
    if has("osascript") && has("display dialog") && has("hidden answer") {
        return hit(Severity::Critical, "伪造系统密码框骗取登录口令", &["T1056.002"]);
    }
    if has("dscl") && has("-authonly") {
        return hit(Severity::High, "用 dscl 静默验证账户密码（窃密木马常用）", &["T1110.001"]);
    }
    if has("security") && (has("dump-keychain") || has("find-generic-password") && has("safe storage")) {
        return hit(Severity::High, "导出钥匙串密码 / 浏览器加密钥匙", &["T1555.001"]);
    }

    // ---- 通用：非浏览器进程拷贝浏览器密码库 / Cookie
    let n = name.to_ascii_lowercase();
    if !BROWSERS.iter().any(|b| n.contains(b))
        && any(&["cp ", "copy ", "xcopy", "robocopy", "ditto", "sqlite3", "tar ", "zip ", "compress-archive", "copy-item"])
        && any(BROWSER_SECRETS)
        && any(&["chrome", "edge", "firefox", "brave", "opera", "safari"])
    {
        return hit(Severity::High, "非浏览器程序复制浏览器密码库 / Cookie", &["T1555.003", "T1539"]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sev(cmd: &str, name: &str) -> Option<Severity> {
        check(&cmd.to_lowercase(), name).map(|h| h.severity)
    }

    #[test]
    fn credential_theft_commands_are_caught() {
        let cases = [
            (r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Users\Public\l.dmp full", "rundll32.exe", Severity::Critical),
            (r"procdump64.exe -accepteula -ma lsass.exe C:\temp\lsass.dmp", "procdump64.exe", Severity::Critical),
            (r#"mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" exit"#, "m.exe", Severity::Critical),
            (r"reg.exe save HKLM\SAM C:\Users\Public\sam.save", "reg.exe", Severity::Critical),
            (r#"ntdsutil "ac i ntds" "ifm" "create full c:\temp\ntds" q q"#, "ntdsutil.exe", Severity::Critical),
            (r#"osascript -e 'display dialog "macOS 需要访问系统设置，请输入密码：" default answer "" with icon caution with hidden answer'"#, "osascript", Severity::Critical),
            ("dscl /Local/Default -authonly bob hunter2", "dscl", Severity::High),
            ("security find-generic-password -wa 'Chrome Safe Storage'", "security", Severity::High),
            ("cp ~/Library/Application Support/Google/Chrome/Default/Login Data /tmp/x/ld", "cp", Severity::High),
            (r#"powershell Copy-Item "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Network\Cookies" C:\Users\Public\c"#, "powershell.exe", Severity::High),
        ];
        for (cmd, name, want) in cases {
            assert_eq!(sev(cmd, name), Some(want), "{cmd}");
        }
    }

    #[test]
    fn ordinary_commands_are_fine() {
        for (cmd, name) in [
            ("reg.exe query HKLM\\SOFTWARE\\Microsoft", "reg.exe"),
            ("reg save HKCU\\Software\\MyApp C:\\backup\\myapp.hiv", "reg.exe"),
            ("procdump -ma notepad.exe", "procdump.exe"),
            (r#"osascript -e 'display dialog "备份完成"'"#, "osascript"),
            ("security find-certificate -a -p", "security"),
            (r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default"#, "chrome.exe"),
            ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --type=utility --cookies", "Google Chrome Helper"),
            ("cp report.docx ~/Desktop/", "cp"),
            ("cmdkey /list", "cmdkey.exe"),
        ] {
            assert_eq!(sev(cmd, name), None, "{cmd}");
        }
    }
}

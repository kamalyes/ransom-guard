//! 异常外联（对标 Defender「rundll32 / regsvr32 可疑网络连接」、Elastic 的脚本宿主外联与 Tor 规则）
//! / Anomalous outbound connections
//!
//! 只看连向公网的连接：
//! - 系统代理执行程序（rundll32、regsvr32、mshta、wscript…）与 macOS osascript 直接外联：高危。
//!   这些程序正常几乎不联网，一旦外联通常是被借来加载 / 回连载荷（JXA 木马也直接用 osascript 联网）
//! - 从临时 / 用户目录运行的 tor 客户端：高危（勒索团伙用 Tor 藏 C2）；其它程序连 Tor 中继端口：中危
//! - 连接 Metasploit 默认回连端口 4444：中危
//!
//! Tor 浏览器本身不报。

use crate::domain::Severity;

use super::hit::{hit, Hit};

/// 正常几乎不联网的系统代理执行程序
const PROXY_HOSTS: &[&str] = &[
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "cmstp.exe", "odbcconf.exe", "osascript",
];

/// Tor 中继 / 目录 / 本地代理端口
const TOR_PORTS: &[u32] = &[9001, 9030, 9040, 9050, 9150];

fn tor_browser(exe_l: &str) -> bool {
    exe_l.contains("tor browser") || exe_l.contains("torbrowser") || exe_l.contains("tor browser.app")
}

fn user_dir(exe_l: &str) -> bool {
    ["\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\", "/tmp/", "/private/tmp/", "/var/tmp/", "/users/shared/"]
        .iter()
        .any(|d| exe_l.contains(d))
}

/// `name`、`exe_l` 为小写进程名与路径；`remote` 为远端地址
pub fn judge(name: &str, exe_l: &str, remote: &str, remote_port: u32) -> Option<Hit> {
    if !crate::util::net::is_public_ip(remote) {
        return None;
    }
    if PROXY_HOSTS.contains(&name) {
        return hit(Severity::High, "系统代理程序直接外联（疑似加载或回连载荷）", &["T1218", "T1071"]);
    }
    if tor_browser(exe_l) {
        return None;
    }
    if matches!(name, "tor" | "tor.exe") && user_dir(exe_l) {
        return hit(Severity::High, "隐藏的 Tor 客户端外联", &["T1090.003"]);
    }
    if TOR_PORTS.contains(&remote_port) {
        return hit(Severity::Medium, "连接 Tor 网络常用端口", &["T1090.003"]);
    }
    if remote_port == 4444 {
        return hit(Severity::Medium, "连接常见远控回连端口 4444", &["T1571"]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_outbound() {
        let sev = |n: &str, e: &str, ip: &str, port: u32| judge(n, e, ip, port).map(|h| h.severity);
        assert_eq!(sev("rundll32.exe", r"c:\windows\system32\rundll32.exe", "45.61.0.10", 443), Some(Severity::High));
        assert_eq!(sev("osascript", "/usr/bin/osascript", "45.61.0.10", 80), Some(Severity::High));
        assert_eq!(sev("tor.exe", r"c:\users\bob\appdata\roaming\x\tor.exe", "51.15.0.1", 443), Some(Severity::High));
        assert_eq!(sev("updater.exe", r"c:\programdata\u\updater.exe", "51.15.0.1", 9001), Some(Severity::Medium));
        assert_eq!(sev("svc.exe", r"c:\x\svc.exe", "51.15.0.1", 4444), Some(Severity::Medium));
    }

    #[test]
    fn ignores_internal_and_tor_browser() {
        assert!(judge("rundll32.exe", "", "192.168.1.10", 445).is_none(), "内网不报");
        assert!(judge("rundll32.exe", "", "127.0.0.1", 9050).is_none());
        assert!(judge("firefox.exe", r"c:\users\bob\desktop\tor browser\browser\firefox.exe", "51.15.0.1", 9001).is_none());
        assert!(judge("tor", "/applications/tor browser.app/contents/macos/tor/tor", "51.15.0.1", 9001).is_none());
        assert!(judge("chrome.exe", "", "142.250.0.1", 443).is_none());
    }
}

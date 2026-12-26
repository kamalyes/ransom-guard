//! macOS 安全基线采集 / macOS security posture collection
//!
//! 使用 SIP 保护的绝对路径系统工具，采集系统版本、FileVault、SIP、Gatekeeper 与防火墙状态

use std::process::Command;

use crate::domain::SystemPosture;

fn run(tool: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(tool).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// 采集 macOS 主机安全基线
pub fn collect_posture() -> Result<SystemPosture, String> {
    let os_name = run("/usr/bin/sw_vers", &["-productName"]).unwrap_or_default();
    let os_version = run("/usr/bin/sw_vers", &["-productVersion"]).unwrap_or_default();
    let os_build = run("/usr/bin/sw_vers", &["-buildVersion"]).unwrap_or_default();
    if os_name.is_empty() {
        return Err("sw_vers 未返回系统信息".into());
    }

    let firewall = run(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    )
    .map(|s| s.to_ascii_lowercase().contains("enabled"));
    let filevault = run("/usr/bin/fdesetup", &["status"])
        .map(|s| s.to_ascii_lowercase().contains("filevault is on"));
    let sip = run("/usr/bin/csrutil", &["status"])
        .map(|s| s.to_ascii_lowercase().contains("status: enabled"));
    let gatekeeper = run("/usr/sbin/spctl", &["--status"])
        .map(|s| s.to_ascii_lowercase().contains("assessments enabled"));

    let (xprotect_version, xprotect_age_days) = xprotect();
    Ok(SystemPosture {
        os_name,
        os_version,
        os_build,
        firewall_enabled: firewall,
        filevault_enabled: filevault,
        sip_enabled: sip,
        gatekeeper_enabled: gatekeeper,
        keyboard_taps: super::keytap::keyboard_taps(),
        sudo_risky: sudo_risky(),
        ssh_root_keys: std::fs::read_to_string("/var/root/.ssh/authorized_keys")
            .map(|t| crate::engine::detect::unix_access::key_count(&t))
            .unwrap_or(0),
        ssh_evil_commands: ssh_evil_commands(),
        proxy_settings: run("/usr/sbin/scutil", &["--proxy"]).map(|t| crate::engine::detect::netconf::parse_scutil_proxy(&t)).unwrap_or_default(),
        dns_servers: run("/usr/sbin/scutil", &["--dns"]).map(|t| crate::engine::detect::netconf::parse_scutil_dns(&t)).unwrap_or_default(),
        trusted_roots: trusted_roots(),
        auto_login_user: run("/usr/bin/defaults", &["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"]).unwrap_or_default(),
        guest_enabled: run("/usr/bin/defaults", &["read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"]).map(|v| v == "1"),
        sharing_services: sharing_services(),
        config_profiles: run("/usr/bin/profiles", &["list", "-output", "stdout-xml"])
            .and_then(|x| super::plist::text_to_json(&x))
            .map(|v| crate::engine::detect::profiles::entries(&v))
            .unwrap_or_default(),
        xprotect_version,
        xprotect_age_days,
        security_updates_off: security_updates_off(),
        ..Default::default()
    })
}

const XPROTECT_PLIST: &str = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";

/// XProtect 版本与距上次更新的天数（以 Info.plist 修改时间为准）
fn xprotect() -> (String, Option<u32>) {
    let path = std::path::Path::new(XPROTECT_PLIST);
    let version = super::plist::file_to_json(path)
        .and_then(|v| v.get("CFBundleShortVersionString").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_default();
    let age = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| (d.as_secs() / 86_400) as u32);
    (version, age)
}

/// 「自动安装安全响应和系统数据文件」相关开关被显式关闭的项（键不存在即系统默认开启）
fn security_updates_off() -> Vec<String> {
    [("ConfigDataInstall", "安全响应与系统数据文件（含 XProtect 特征）"), ("CriticalUpdateInstall", "关键安全更新")]
        .iter()
        .filter(|(k, _)| run("/usr/bin/defaults", &["read", "/Library/Preferences/com.apple.SoftwareUpdate", *k]).as_deref() == Some("0"))
        .map(|(_, name)| name.to_string())
        .collect()
}

/// sudoers 与 sudoers.d 中的危险规则（非 root 读不到时为空）
fn sudo_risky() -> Vec<String> {
    let mut files = vec![std::path::PathBuf::from("/etc/sudoers")];
    files.extend(crate::util::file::list_dir("/etc/sudoers.d"));
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|t| crate::engine::detect::unix_access::sudo_risky_lines(&t))
        .collect()
}

/// 各用户（含 root）authorized_keys 中的可疑强制命令
fn ssh_evil_commands() -> Vec<String> {
    let mut homes = vec![("root".to_string(), std::path::PathBuf::from("/var/root"))];
    if let Ok(rd) = std::fs::read_dir("/Users") {
        homes.extend(rd.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())));
    }
    let mut out = Vec::new();
    for (user, home) in homes {
        if let Ok(t) = std::fs::read_to_string(home.join(".ssh/authorized_keys")) {
            out.extend(crate::engine::detect::unix_access::evil_forced_commands(&t).into_iter().map(|c| format!("{user}: {c}")));
        }
    }
    out
}

/// 管理员域与当前用户域里手动信任的证书（系统自带根证书不在这两个域）
fn trusted_roots() -> Vec<String> {
    let mut out = Vec::new();
    for args in [&["dump-trust-settings", "-d"][..], &["dump-trust-settings"][..]] {
        if let Some(t) = run("/usr/bin/security", args) {
            for n in crate::engine::detect::netconf::parse_trust_settings(&t) {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// 已加载（即已开启）的远程访问共享服务
fn sharing_services() -> Vec<String> {
    [
        ("com.openssh.sshd", "远程登录（SSH）"),
        ("com.apple.screensharing", "屏幕共享"),
        ("com.apple.smbd", "文件共享（SMB）"),
        ("com.apple.AEServer", "远程 Apple 事件"),
    ]
    .iter()
    .filter(|(svc, _)| {
        Command::new("/bin/launchctl").args(["print", &format!("system/{svc}")]).output().map(|o| o.status.success()).unwrap_or(false)
    })
    .map(|(_, name)| name.to_string())
    .collect()
}


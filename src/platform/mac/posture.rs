//! macOS 安全基线采集 / macOS security posture collection
//!
//! 使用 SIP 保护的绝对路径系统工具，采集系统版本、FileVault、SIP、Gatekeeper 与防火墙状态

use std::process::Command;

use crate::model::SystemPosture;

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

    Ok(SystemPosture {
        os_name,
        os_version,
        os_build,
        firewall_enabled: firewall,
        filevault_enabled: filevault,
        sip_enabled: sip,
        gatekeeper_enabled: gatekeeper,
        ..Default::default()
    })
}

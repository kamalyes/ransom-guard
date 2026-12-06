//! Windows 响应执行 / Windows response execution

use crate::core::respond::guard;
use crate::core::util::text::truncate;

use super::process::quiet_command;

pub fn block_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    let rule_name = guard::firewall_rule_name(&ip);
    let rule_arg = format!("name={rule_name}");
    let ip_arg = format!("remoteip={ip}");
    let output = quiet_command("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            rule_arg.as_str(),
            "dir=out",
            "action=block",
            ip_arg.as_str(),
        ])
        .output()
        .map_err(|e| format!("执行 netsh 失败: {e}"))?;
    if output.status.success() {
        Ok(format!("已封禁出站 IP {ip}"))
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "封禁出站 IP {ip} 失败: {}",
            truncate(err.trim(), 160)
        ))
    }
}

/// Windows 解除出站封禁规则（按统一规则名删除）
pub fn unblock_ip(ip: &str) -> Result<String, String> {
    let ip = guard::validate_ip(ip)?;
    let rule_name = guard::firewall_rule_name(&ip);
    let rule_arg = format!("name={rule_name}");
    let output = quiet_command("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            rule_arg.as_str(),
        ])
        .output()
        .map_err(|e| format!("执行 netsh 失败: {e}"))?;
    if output.status.success() {
        Ok(format!("已解除出站 IP {ip} 的封禁规则"))
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        let low = err.to_ascii_lowercase();
        if low.contains("no rules match") || low.contains("没有与指定标准相匹配的规则") {
            Ok(format!("出站 IP {ip} 已无封禁规则"))
        } else {
            Err(format!(
                "解除封禁出站 IP {ip} 失败: {}",
                truncate(err.trim(), 160)
            ))
        }
    }
}

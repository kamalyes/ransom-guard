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

/// Windows 取消与路径关联的 SMB 共享（需要管理员权限）
pub fn unshare_path(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("缺少路径信息，无法取消共享".into());
    }
    let escaped = path.replace('\'', "''");
    let script = format!(
        "$p='{escaped}'; $s=@(Get-SmbShare | Where-Object {{ $_.Path -and ($p -eq $_.Path -or $p.StartsWith($_.Path.TrimEnd('\\') + '\\')) }}); if ($s.Count -eq 0) {{ 'NO_SHARE' }} else {{ $s | ForEach-Object {{ Remove-SmbShare -Name $_.Name -Force; 'REMOVED:' + $_.Name }} }}"
    );
    let out = quiet_command("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script.as_str(),
        ])
        .output()
        .map_err(|e| format!("执行 PowerShell 取消共享失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.contains("NO_SHARE") {
        return Ok(format!(
            "未发现与 {} 匹配的 SMB 共享",
            truncate(path, 120)
        ));
    }
    if out.status.success() {
        let names: Vec<String> = stdout
            .lines()
            .filter_map(|l| l.trim().strip_prefix("REMOVED:").map(str::to_string))
            .collect();
        if !names.is_empty() {
            return Ok(format!("已取消共享 {} 个：{}", names.len(), names.join(", ")));
        }
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(format!(
        "取消共享失败（需管理员权限）: {}",
        truncate(err.trim(), 160)
    ))
}

/// 在资源管理器中定位文件
pub fn reveal_path(path: &str) -> Result<String, String> {
    let raw = path.trim();
    if raw.is_empty() {
        return Err("缺少路径信息".into());
    }
    let arg = format!("/select,{}", raw);
    quiet_command("explorer.exe")
        .arg(arg)
        .spawn()
        .map_err(|e| format!("打开位置失败: {e}"))?;
    Ok(format!("已在资源管理器中定位 {}", truncate(raw, 120)))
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

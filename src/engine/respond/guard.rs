//! 安全响应与参数校验 / Safe response helpers and input validation
//!
//! 所有处置动作执行前都必须经过这里：
//! - 拒绝结束自身与关键系统进程（防止攻击者诱导误杀）
//! - 严格校验 IP，拒绝特殊地址，避免命令/规则注入与误封
//! - 生成安全的防火墙规则名

use std::net::IpAddr;

use crate::domain::constants::network::FIREWALL_RULE_PREFIX;
use crate::domain::constants::protected::PROTECTED_PROCESSES;
use crate::util::text::truncate;

/// 结束进程前的兜底校验：拒绝自身、PID<=8、受保护的关键系统进程
pub fn ensure_killable(pid: u32, expected_exe: Option<&str>) -> Result<(), String> {
    if pid <= 8 {
        return Err(format!("拒绝结束系统保留 PID {pid}"));
    }
    if pid == std::process::id() {
        return Err("拒绝结束自身进程".into());
    }
    if let Some(exe) = expected_exe {
        let base = basename(exe).to_ascii_lowercase();
        if PROTECTED_PROCESSES.contains(&base.as_str()) {
            return Err(format!("受保护的关键系统进程 {base}，拒绝结束 PID {pid}"));
        }
    }
    Ok(())
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 校验并规范化 IP 地址，拒绝未指定 / 环回 / 组播等特殊地址
pub fn validate_ip(input: &str) -> Result<String, String> {
    let raw = input.trim().trim_matches(|c| c == '[' || c == ']');
    let addr: IpAddr = raw
        .parse()
        .map_err(|_| format!("非法 IP 地址: {}", truncate(input, 64)))?;
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
        return Err(format!("拒绝封禁特殊地址: {addr}"));
    }
    Ok(addr.to_string())
}

/// 生成安全的防火墙规则名（去掉 IP 中的 `:` 与 `.`，避免参数注入与非法字符）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn firewall_rule_name(ip: &str) -> String {
    let safe: String = ip
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("{FIREWALL_RULE_PREFIX}{safe}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_validation() {
        assert_eq!(validate_ip(" 203.0.113.66 ").unwrap(), "203.0.113.66");
        assert_eq!(validate_ip("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert!(validate_ip("127.0.0.1").is_err());
        assert!(validate_ip("0.0.0.0").is_err());
        assert!(validate_ip("224.0.0.1").is_err());
        assert!(validate_ip("1.2.3.4; rm -rf /").is_err());
        assert!(validate_ip("").is_err());
    }

    #[test]
    fn protected_processes() {
        assert!(ensure_killable(4, Some(r"C:\Windows\System32\lsass.exe")).is_err());
        assert!(ensure_killable(4, None).is_err());
        assert!(ensure_killable(std::process::id(), Some("/tmp/evil")).is_err());
        assert!(ensure_killable(932, Some("/usr/sbin/httpd")).is_ok());
    }

    #[test]
    fn rule_names_are_safe() {
        assert_eq!(firewall_rule_name("1.2.3.4"), "RansomGuard-Block-1-2-3-4");
        assert_eq!(
            firewall_rule_name("2001:db8::1"),
            "RansomGuard-Block-2001-db8--1"
        );
    }
}

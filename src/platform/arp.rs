//! ARP 表与默认网关 / ARP table and default gateway
//!
//! macOS：`arp -an` 与 `route -n get default`；Windows：`arp -a` 与 `route print -4 0.0.0.0`。
//!
//! macOS 的「本地网络」隐私限制会让未授权的普通进程读到空 ARP 表（读不到就不判定，不会误报）；
//! 以 root 运行的后台服务不受此限制。

use crate::engine::detect::arp_spoof::{self, ArpEntry};

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| format!("启动 {program} 失败: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "windows")]
fn system32(exe: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\{exe}")
}

/// 当前 ARP 表
pub fn table() -> Result<Vec<ArpEntry>, String> {
    #[cfg(target_os = "windows")]
    {
        run(&system32("arp.exe"), &["-a"]).map(|t| arp_spoof::parse_windows(&t))
    }
    #[cfg(not(target_os = "windows"))]
    {
        run("/usr/sbin/arp", &["-an"]).map(|t| arp_spoof::parse_macos(&t))
    }
}

/// 从 `route -n get default`（macOS）取网关
pub fn parse_route_get(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("gateway:")).map(|g| g.trim().to_string()).filter(|g| g.parse::<std::net::Ipv4Addr>().is_ok())
}

/// 从 `route print -4 0.0.0.0`（Windows）取跃点数最小的网关：`0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.5  25`
pub fn parse_route_print(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && f[2].parse::<std::net::Ipv4Addr>().is_ok())
                .then(|| (f[4].parse::<u32>().unwrap_or(u32::MAX), f[2].to_string()))
        })
        .min()
        .map(|x| x.1)
}

/// 默认网关 IPv4；没有联网时为 None
pub fn default_gateway() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        run(&system32("route.exe"), &["print", "-4", "0.0.0.0"]).ok().and_then(|t| parse_route_print(&t))
    }
    #[cfg(not(target_os = "windows"))]
    {
        run("/sbin/route", &["-n", "get", "default"]).ok().and_then(|t| parse_route_get(&t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_gateway() {
        assert_eq!(parse_route_get("   route to: default\ndestination: default\n    gateway: 192.168.3.1\n  interface: en0").as_deref(), Some("192.168.3.1"));
        let win = "IPv4 路由表\n活动路由:\n网络目标        网络掩码          网关       接口   跃点数\n\
                   \x20         0.0.0.0          0.0.0.0      10.0.0.1      10.0.0.8     50\n\
                   \x20         0.0.0.0          0.0.0.0   192.168.1.1   192.168.1.5     25\n";
        assert_eq!(parse_route_print(win).as_deref(), Some("192.168.1.1"));
    }

    /// 真实读取本机网关与 ARP 表（CI 的 Windows / macOS 机器上运行）
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn reads_real_gateway_and_arp_table() {
        let gw = default_gateway().expect("联网的机器应有默认网关");
        let table = table().expect("arp 命令应可用");
        eprintln!("网关 {gw}，ARP 表 {} 条，网关在表中：{}", table.len(), table.iter().any(|e| e.ip == gw));
    }
}

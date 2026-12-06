//! macOS 连接采集 / macOS connection collection

use std::process::{Command, Stdio};

use crate::core::util::text::truncate;
use crate::model::ConnInfo;

/// 使用 `lsof -Fpcn` 采集 Established TCP 连接（字段模式解析稳定）
pub fn collect_connections() -> Result<Vec<ConnInfo>, String> {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("连接采集失败: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && !err.trim().is_empty() {
            return Err(format!("连接采集失败: {}", truncate(err.trim(), 160)));
        }
        return Ok(Vec::new());
    }
    Ok(parse_lsof(&text))
}

fn parse_lsof(output: &str) -> Vec<ConnInfo> {
    let mut out = Vec::new();
    let mut pid: Option<u32> = None;
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            pid = rest.trim().parse().ok();
        } else if let Some(rest) = line.strip_prefix('n') {
            let owner = match pid {
                Some(p) => p,
                None => continue,
            };
            if let Some((local, remote)) = rest.split_once("->") {
                if let (Some((la, lp)), Some((ra, rp))) =
                    (split_host_port(local), split_host_port(remote))
                {
                    out.push(ConnInfo {
                        local_address: la,
                        local_port: lp,
                        remote_address: ra,
                        remote_port: rp,
                        owning_process: owner,
                    });
                }
            }
        }
    }
    out
}

fn split_host_port(s: &str) -> Option<(String, u32)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = s.rsplit_once(':')?;
    let port = port.parse().ok()?;
    Some((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lsof_fields() {
        let sample = "p31736\ncChrome-Helper\nn192.168.1.100:55133->203.0.113.66:443\np932\ncw3wp\nn192.168.1.100:49712->203.0.113.55:443\nn[fe80::1]:9000->[2001:db8::1]:8080\n";
        let conns = parse_lsof(sample);
        assert_eq!(conns.len(), 3);
        assert_eq!(conns[0].owning_process, 31736);
        assert_eq!(conns[0].remote_address, "203.0.113.66");
        assert_eq!(conns[0].remote_port, 443);
        assert_eq!(conns[2].remote_address, "2001:db8::1");
    }
}

//! 文件下载来源（对标 Microsoft Defender「文件来源」、macOS Gatekeeper）/ Download origin
//!
//! 浏览器与聊天软件下载文件时会写下来源标记：
//! - macOS：`com.apple.metadata:kMDItemWhereFroms`（下载网址与来源页，二进制 plist）与
//!   `com.apple.quarantine`（`标志;时间;下载程序;UUID`）
//! - Windows：备用数据流 `文件:Zone.Identifier`（`ZoneId`、`HostUrl`、`ReferrerUrl`）
//!
//! 查出恶意文件时附上来源，便于判断是从哪个网站 / 哪个程序进来的，并去封堵源头。

use std::path::Path;

/// 下载来源说明；没有来源标记时返回 None
pub fn download_origin(path: &Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let urls = xattr_hex(path, "com.apple.metadata:kMDItemWhereFroms").map(|b| urls_in(&b)).unwrap_or_default();
        let agent = xattr_hex(path, "com.apple.quarantine").and_then(|b| quarantine_agent(&String::from_utf8_lossy(&b)));
        describe(urls.first().map(String::as_str), agent.as_deref(), None)
    }
    #[cfg(windows)]
    {
        let ads = std::fs::read_to_string(format!("{}:Zone.Identifier", path.display())).ok()?;
        let (zone, host, referrer) = parse_zone_identifier(&ads);
        describe(host.or(referrer).as_deref(), None, zone)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = path;
        None
    }
}

#[cfg(target_os = "macos")]
fn xattr_hex(path: &Path, name: &str) -> Option<Vec<u8>> {
    let out = std::process::Command::new("/usr/bin/xattr").args(["-px", name]).arg(path).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let hex: String = String::from_utf8_lossy(&out.stdout).split_whitespace().collect();
    (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect()
}

#[cfg(any(target_os = "macos", test))]
/// 从二进制 plist 中取出 http(s) 网址（plist 里 ASCII 字符串原样存放）
fn urls_in(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(pos) = memchr::memmem::find(&bytes[i..], b"http") {
        let start = i + pos;
        let printable = bytes[start..].iter().position(|b| !(0x21..0x7f).contains(b)).map(|n| start + n).unwrap_or(bytes.len());
        // 二进制 plist 的 ASCII 字符串带长度头：0x5N（N<15 即长度）或 0x5F 0x10 LEN；有长度头时按长度精确截取
        let declared = match start {
            s if s >= 3 && bytes[s - 3] == 0x5F && bytes[s - 2] == 0x10 => Some(bytes[s - 1] as usize),
            s if s >= 1 && bytes[s - 1] & 0xF0 == 0x50 && bytes[s - 1] != 0x5F => Some((bytes[s - 1] & 0x0F) as usize),
            _ => None,
        };
        let end = declared.map(|n| (start + n).min(printable)).unwrap_or(printable);
        let s = String::from_utf8_lossy(&bytes[start..end]).into_owned();
        if s.starts_with("http://") || s.starts_with("https://") {
            out.push(s);
        }
        i = end.max(start + 4);
    }
    out
}

#[cfg(any(target_os = "macos", test))]
/// `0083;6b2dc962;Chrome;UUID` → Chrome
fn quarantine_agent(q: &str) -> Option<String> {
    q.trim().split(';').nth(2).map(str::trim).filter(|a| !a.is_empty()).map(String::from)
}

#[cfg(any(windows, test))]
/// Zone.Identifier → (区域说明, HostUrl, ReferrerUrl)
fn parse_zone_identifier(text: &str) -> (Option<&'static str>, Option<String>, Option<String>) {
    let mut zone = None;
    let mut host = None;
    let mut referrer = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "ZoneId" => {
                zone = match v {
                    "3" => Some("互联网"),
                    "4" => Some("受限站点"),
                    "1" => Some("本地内网"),
                    "2" => Some("受信任站点"),
                    _ => None,
                }
            }
            "HostUrl" if v != "about:internet" && !v.is_empty() => host = Some(v.to_string()),
            "ReferrerUrl" if !v.is_empty() => referrer = Some(v.to_string()),
            _ => {}
        }
    }
    (zone, host, referrer)
}

fn describe(url: Option<&str>, agent: Option<&str>, zone: Option<&str>) -> Option<String> {
    let url = url.map(|u| crate::util::text::truncate(u, 120).to_string());
    match (url, agent, zone) {
        (None, None, None) => None,
        (Some(u), Some(a), _) => Some(format!("{u}（由 {a} 下载）")),
        (Some(u), None, Some(z)) => Some(format!("{u}（来自{z}）")),
        (Some(u), None, None) => Some(u),
        (None, Some(a), _) => Some(format!("由 {a} 下载（未记录网址）")),
        (None, None, Some(z)) => Some(format!("来自{z}（未记录网址）")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_where_froms_and_quarantine() {
        // 真实 kMDItemWhereFroms 的二进制 plist 开头（两条网址）
        let mut b = b"bplist00\xa2\x01\x02_\x10\x1ahttp://192.168.3.100:8080/_\x10/https://example.com/".to_vec();
        b.extend_from_slice(b"\x08\x0b\x28\x00\x00");
        let urls = urls_in(&b);
        assert_eq!(urls[0], "http://192.168.3.100:8080/");
        assert_eq!(quarantine_agent("0083;6b2dc962;Chrome;47984C23-52D0-409B"), Some("Chrome".into()));
        assert_eq!(describe(Some(&urls[0]), Some("Chrome"), None).unwrap(), "http://192.168.3.100:8080/（由 Chrome 下载）");
    }

    /// 在真实 NTFS 上写入备用数据流再读回（Windows CI 执行）
    #[cfg(windows)]
    #[test]
    fn reads_real_zone_identifier_stream() {
        let dir = crate::util::testdir::TestDir::new("origin");
        let f = dir.join("invoice.zip");
        std::fs::write(&f, b"PK").unwrap();
        std::fs::write(
            format!("{}:Zone.Identifier", f.display()),
            "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://cdn.evil.example/invoice.zip\r\n",
        )
        .unwrap();
        let origin = download_origin(&f);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(origin.as_deref(), Some("https://cdn.evil.example/invoice.zip（来自互联网）"));
    }

    #[test]
    fn windows_zone_identifier() {
        let ads = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://mail.example.com/\r\nHostUrl=https://cdn.evil.example/invoice.zip\r\n";
        let (zone, host, referrer) = parse_zone_identifier(ads);
        assert_eq!(zone, Some("互联网"));
        assert_eq!(host.as_deref(), Some("https://cdn.evil.example/invoice.zip"));
        assert_eq!(referrer.as_deref(), Some("https://mail.example.com/"));
        // 只有区域、没有网址（部分程序只写 ZoneId）
        let (z, h, _) = parse_zone_identifier("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n");
        assert_eq!(describe(h.as_deref(), None, z).unwrap(), "来自互联网（未记录网址）");
    }
}

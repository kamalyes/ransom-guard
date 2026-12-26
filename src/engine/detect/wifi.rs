//! Wi-Fi 安全检测（对标腾讯电脑管家 / 360「WiFi 安全检测」）/ Wi-Fi security check
//!
//! 只看当前连接的无线网络加密方式：
//! - WEP：几分钟即可破解，等同明文：高危；
//! - 开放网络（无密码、非 OWE 增强开放）：同网络的人可窃听未加密流量、伪造热点：中危；
//! - 仅 WPA（TKIP）：已有成熟攻击：中危。
//! WPA2 / WPA3 / 企业认证 / OWE 不报。

use crate::domain::Severity;

/// 归一后的加密方式：open / wep / wpa / wpa2 / wpa3 / enterprise / owe
pub fn normalize_macos(mode: &str) -> Option<&'static str> {
    let m = mode.trim().to_ascii_lowercase();
    let m = m.strip_prefix("spairport_security_mode_").unwrap_or(&m);
    Some(match m {
        "none" | "open" => "open",
        _ if m.contains("owe") => "owe",
        _ if m.contains("wep") => "wep",
        _ if m.contains("enterprise") => "enterprise",
        _ if m.contains("wpa3") => "wpa3",
        _ if m.contains("wpa2") => "wpa2",
        _ if m.starts_with("wpa") => "wpa",
        _ => return None,
    })
}

/// Windows `netsh wlan show interfaces`：取已连接接口的「身份验证 / Authentication」与「密码 / Cipher」
pub fn parse_netsh(text: &str) -> Option<&'static str> {
    let mut auth = None;
    let mut cipher = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
        if auth.is_none() && (k == "authentication" || k == "身份验证") {
            auth = Some(v);
        } else if cipher.is_none() && (k == "cipher" || k == "密码") {
            cipher = Some(v);
        }
    }
    let auth = auth?;
    let cipher = cipher.unwrap_or_default();
    Some(if auth.contains("owe") {
        "owe"
    } else if cipher.contains("wep") {
        "wep"
    } else if auth.contains("open") || auth.contains("开放") {
        "open"
    } else if auth.contains("enterprise") || auth.contains("企业") {
        "enterprise"
    } else if auth.contains("wpa3") {
        "wpa3"
    } else if auth.contains("wpa2") {
        "wpa2"
    } else if auth.contains("wpa") {
        "wpa"
    } else {
        return None;
    })
}

/// 判定：返回（级别, 说明）；安全返回 None
pub fn risk(sec: &str) -> Option<(Severity, &'static str)> {
    match sec {
        "wep" => Some((Severity::High, "当前 Wi-Fi 使用 WEP 加密，几分钟即可被破解，等同于不加密")),
        "open" => Some((Severity::Medium, "当前连接的是没有密码的开放 Wi-Fi，同一网络里的人可以窃听未加密的流量或伪造同名热点")),
        "wpa" => Some((Severity::Medium, "当前 Wi-Fi 只用旧版 WPA（TKIP）加密，已有成熟的破解方法")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_macos_modes() {
        for (m, want) in [
            ("spairport_security_mode_none", Some("open")),
            ("spairport_security_mode_wep", Some("wep")),
            ("spairport_security_mode_wpa_personal", Some("wpa")),
            ("spairport_security_mode_wpa2_personal_mixed", Some("wpa2")),
            ("spairport_security_mode_wpa3_transition", Some("wpa3")),
            ("spairport_security_mode_wpa2_enterprise", Some("enterprise")),
            ("spairport_security_mode_owe", Some("owe")),
            ("spairport_security_mode_unknown", None),
        ] {
            assert_eq!(normalize_macos(m), want, "{m}");
        }
    }

    #[test]
    fn parses_netsh_in_english_and_chinese() {
        let en = "    Name                   : Wi-Fi\n    State                  : connected\n    SSID                   : Cafe\n\
                  \x20   Authentication         : Open\n    Cipher                 : None\n";
        assert_eq!(parse_netsh(en), Some("open"));
        let zh = "    名称                   : WLAN\n    状态                   : 已连接\n\
                  \x20   身份验证               : WPA2 - 个人\n    密码                   : CCMP\n";
        assert_eq!(parse_netsh(zh), Some("wpa2"));
        let wep = "    Authentication         : Open\n    Cipher                 : WEP\n";
        assert_eq!(parse_netsh(wep), Some("wep"));
        assert_eq!(parse_netsh("系统上没有无线接口。"), None);
    }

    #[test]
    fn only_weak_encryption_is_risky() {
        assert_eq!(risk("wep").map(|r| r.0), Some(Severity::High));
        assert_eq!(risk("open").map(|r| r.0), Some(Severity::Medium));
        for s in ["wpa2", "wpa3", "enterprise", "owe"] {
            assert_eq!(risk(s), None, "{s}");
        }
    }
}

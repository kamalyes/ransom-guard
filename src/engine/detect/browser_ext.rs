//! 浏览器扩展审计（对标火绒「浏览器保护」、CRXcavator / Spin.AI 扩展风险评估）/ Browser extension audit
//!
//! Chromium 系浏览器（Chrome / Edge / Brave / Chromium）每个配置下 Extensions/<id>/<版本>/manifest.json：
//! - 不是从官方商店安装（update_url 不指向 Chrome / Edge 商店）且能读写所有网站：常见于捆绑软件、
//!   ChromeLoader 一类劫持搜索、盗 Cookie 的恶意扩展
//! - 再加上 Cookie / 拦截请求 / 本地程序通信 / 调试器等敏感权限，判为高危
//!
//! 官方商店安装的扩展不报（商店有审核，且数量多、误报成本高）。

use std::path::Path;

use crate::domain::BrowserExtension;

const STORE_UPDATE: &[&str] = &["clients2.google.com/service/update2/crx", "edge.microsoft.com/extensionwebstorebase", "edge.microsoft.com/extensionwebstorecommon"];

const SENSITIVE: &[&str] = &["cookies", "webRequest", "webRequestBlocking", "declarativeNetRequest", "nativeMessaging", "debugger", "proxy", "scripting", "history", "management", "clipboardRead"];

const BROAD_HOSTS: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*"];

/// 读取一个扩展版本目录的 manifest；名称为 __MSG_x__ 时按默认语言取译名
pub fn read_manifest(browser: &str, id: &str, dir: &Path) -> Option<BrowserExtension> {
    let raw = std::fs::read(dir.join("manifest.json")).ok()?;
    let m: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let mut name = m.get("name")?.as_str()?.to_string();
    if let Some(key) = name.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) {
        let locale = m.get("default_locale").and_then(|v| v.as_str()).unwrap_or("en");
        if let Some(t) = std::fs::read(dir.join("_locales").join(locale).join("messages.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|msgs| {
                let obj = msgs.as_object()?;
                obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.get("message")?.as_str().map(str::to_string))
            })
        {
            name = t;
        }
    }
    let update_url = m.get("update_url").and_then(|v| v.as_str()).unwrap_or("");
    let mut permissions: Vec<String> = Vec::new();
    for key in ["permissions", "host_permissions", "optional_host_permissions"] {
        if let Some(arr) = m.get(key).and_then(|v| v.as_array()) {
            permissions.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_string));
        }
    }
    if let Some(cs) = m.get("content_scripts").and_then(|v| v.as_array()) {
        for c in cs {
            if let Some(arr) = c.get("matches").and_then(|v| v.as_array()) {
                permissions.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_string));
            }
        }
    }
    permissions.sort();
    permissions.dedup();
    Some(BrowserExtension {
        browser: browser.to_string(),
        id: id.to_string(),
        name: crate::util::text::truncate(&name, 60),
        from_store: STORE_UPDATE.iter().any(|s| update_url.contains(s)),
        permissions,
    })
}

/// 扩展风险：None 不报；Some((高危?, 说明))
pub fn risk(ext: &BrowserExtension) -> Option<(bool, String)> {
    if ext.from_store {
        return None;
    }
    let broad = ext.permissions.iter().any(|p| BROAD_HOSTS.contains(&p.as_str()));
    if !broad {
        return None;
    }
    let sensitive: Vec<&str> = SENSITIVE.iter().copied().filter(|s| ext.permissions.iter().any(|p| p == s)).collect();
    let text = if sensitive.is_empty() {
        format!("{} · {}（非商店安装，可读写所有网站）", ext.browser, ext.name)
    } else {
        format!("{} · {}（非商店安装，可读写所有网站，另有 {}）", ext.browser, ext.name, sensitive.join(" / "))
    };
    Some((!sensitive.is_empty(), text))
}

/// 组策略强制安装的扩展（「浏览器=>扩展ID;更新地址」）：用户在浏览器里无法卸载。
/// 官方商店来源只提醒（公司统一下发常见）；从其它地址强制安装是广告 / 窃密插件（如 ChromeLoader）的典型手法
pub fn forced_risk(entry: &str) -> Option<(bool, String)> {
    let (browser, value) = entry.split_once("=>")?;
    let (id, url) = value.split_once(';').map(|(i, u)| (i.trim(), u.trim())).unwrap_or((value.trim(), ""));
    if id.is_empty() {
        return None;
    }
    if url.is_empty() || STORE_UPDATE.iter().any(|s| url.contains(s)) {
        Some((false, format!("{browser} 被组策略强制安装扩展 {id}（用户无法卸载）")))
    } else {
        Some((true, format!("{browser} 被组策略强制从 {url} 安装扩展 {id}（非官方商店）")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_extension_from_own_server_escalates() {
        assert!(!forced_risk("Chrome=>cjpalhdlnbpafiamejdnhcphjbkeiagm;https://clients2.google.com/service/update2/crx").unwrap().0);
        assert!(!forced_risk("Edge=>odfafepnkmbhccpbejgmiehpchacaeak").unwrap().0);
        let bad = forced_risk("Chrome=>abcdefghijklmnopabcdefghijklmnop;http://45.9.1.2/update.xml").unwrap();
        assert!(bad.0 && bad.1.contains("45.9.1.2"));
        assert!(forced_risk("Chrome=>").is_none());
    }

    fn tmp(tag: &str) -> crate::util::testdir::TestDir {
        crate::util::testdir::TestDir::new(&format!("ext-{tag}"))
    }

    fn write(dir: &Path, manifest: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
    }

    #[test]
    fn store_extension_is_ignored() {
        let t = tmp("store");
        write(&t, r#"{"name":"Adblocker","manifest_version":3,"update_url":"https://clients2.google.com/service/update2/crx","permissions":["webRequest","cookies"],"host_permissions":["<all_urls>"]}"#);
        let e = read_manifest("Chrome", "abc", &t).unwrap();
        assert!(e.from_store);
        assert!(risk(&e).is_none());
    }

    #[test]
    fn sideloaded_stealer_is_high() {
        let t = tmp("side");
        write(&t, r#"{"name":"__MSG_appName__","default_locale":"zh_CN","manifest_version":3,"permissions":["cookies","nativeMessaging","storage"],"content_scripts":[{"matches":["<all_urls>"],"js":["a.js"]}]}"#);
        std::fs::create_dir_all(t.join("_locales/zh_CN")).unwrap();
        std::fs::write(t.join("_locales/zh_CN/messages.json"), r#"{"appname":{"message":"极速搜索助手"}}"#).unwrap();
        let e = read_manifest("Edge", "xyz", &t).unwrap();
        assert_eq!(e.name, "极速搜索助手");
        let (high, text) = risk(&e).unwrap();
        assert!(high, "{text}");
        assert!(text.contains("cookies / nativeMessaging"), "{text}");
    }

    #[test]
    fn sideloaded_narrow_extension_is_fine_and_broad_plain_is_medium() {
        let narrow = BrowserExtension { browser: "Chrome".into(), id: "a".into(), name: "公司内网助手".into(), from_store: false, permissions: vec!["https://oa.example.com/*".into(), "cookies".into()] };
        assert!(risk(&narrow).is_none());
        let broad = BrowserExtension { permissions: vec!["<all_urls>".into(), "storage".into()], ..narrow };
        assert_eq!(risk(&broad).map(|r| r.0), Some(false));
    }
}

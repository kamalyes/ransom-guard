//! 配置描述文件（mobileconfig）审计（对标 Malwarebytes for Mac、Objective-See 对广告软件描述文件的检查）
//! / Configuration profile audit
//!
//! 广告软件与木马会诱导用户安装描述文件：静默设置全局代理 / DNS、装根证书解密 HTTPS、
//! 接管 Chrome 策略强制安装扩展、改 Safari 主页，而且用户在浏览器里删不掉。
//! 这里只看会改这些关键设置的载荷；屏幕使用时间（家长控制）等苹果自带描述文件跳过。
//! 公司 MDM 统一下发的也会命中，所以只定高危并提示「如不是公司配置」。

/// 会改关键设置的载荷类型与说明
const RISKY: &[(&str, &str)] = &[
    ("com.apple.proxy.http.global", "设置全局网页代理"),
    ("com.apple.dnsSettings.managed", "指定加密 DNS 服务器"),
    ("com.apple.dnsProxy.managed", "安装 DNS 代理"),
    ("com.apple.security.root", "安装受信任根证书（可解密 HTTPS）"),
    ("com.apple.security.pem", "安装证书"),
    ("com.apple.vpn.managed", "配置 VPN"),
    ("com.apple.webcontent-filter", "安装网页内容过滤器（可查看全部网页流量）"),
    ("com.google.Chrome", "接管 Chrome 浏览器策略（可强制安装扩展、改主页）"),
    ("com.apple.Safari", "修改 Safari 主页 / 搜索设置"),
    ("com.apple.TCC.configuration-profile-policy", "预先授予程序隐私权限"),
    ("com.apple.systempolicy.control", "修改 Gatekeeper 安全设置"),
];

/// 解析 `profiles list -output stdout-xml`（转成 JSON 后）：顶层键是用户名或 `_computerlevel`，
/// 值为描述文件数组。每条输出「名称（组织 · 范围）=>载荷类型,载荷类型」
pub fn entries(v: &serde_json::Value) -> Vec<String> {
    let Some(map) = v.as_object() else { return Vec::new() };
    let mut out = Vec::new();
    for (scope, list) in map {
        let scope = if scope == "_computerlevel" { "全机".to_string() } else { format!("用户 {scope}") };
        for p in list.as_array().into_iter().flatten() {
            let s = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or_default();
            // 屏幕使用时间 / 家长控制
            if s("ProfileIdentifier").starts_with("com.apple.ManagedSettings") {
                continue;
            }
            let types: Vec<&str> = p
                .get("ProfileItems")
                .and_then(|x| x.as_array())
                .into_iter()
                .flatten()
                .filter_map(|i| i.get("PayloadType").and_then(|t| t.as_str()))
                .collect();
            let name = [s("ProfileDisplayName"), s("ProfileIdentifier")].into_iter().find(|n| !n.is_empty()).unwrap_or("未命名");
            let org = s("ProfileOrganization");
            let who = if org.is_empty() { scope.clone() } else { format!("{org} · {scope}") };
            out.push(format!("{name}（{who}）=>{}", types.join(",")));
        }
    }
    out
}

/// 改了关键设置的描述文件：每条「名称（组织 · 范围）：做了什么」
pub fn risky(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|e| {
            let (label, types) = e.split_once("=>")?;
            let mut what: Vec<&str> = Vec::new();
            for t in types.split(',') {
                if let Some(&(_, why)) = RISKY.iter().find(|(k, _)| *k == t) {
                    if !what.contains(&why) {
                        what.push(why);
                    }
                }
            }
            (!what.is_empty()).then(|| format!("{label}：{}", what.join("、")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_adware_profile_and_skips_screen_time() {
        let v: serde_json::Value = serde_json::json!({
            "kamalyes": [
                {"ProfileDisplayName": "ManagedSettings User Settings", "ProfileIdentifier": "com.apple.ManagedSettings.macOS.1",
                 "ProfileItems": [{"PayloadType": "com.apple.familycontrols.contentfilter"}]},
                {"ProfileDisplayName": "Search Booster", "ProfileIdentifier": "com.searchbooster.profile",
                 "ProfileItems": [{"PayloadType": "com.google.Chrome"}, {"PayloadType": "com.apple.Safari"}, {"PayloadType": "com.google.Chrome"}]}
            ],
            "_computerlevel": [
                {"ProfileDisplayName": "Wi-Fi", "ProfileOrganization": "Acme", "ProfileItems": [{"PayloadType": "com.apple.wifi.managed"}]},
                {"ProfileDisplayName": "Secure Net", "ProfileItems": [{"PayloadType": "com.apple.security.root"}, {"PayloadType": "com.apple.proxy.http.global"}]}
            ]
        });
        let e = entries(&v);
        assert_eq!(e.len(), 3, "{e:?}");
        let r = risky(&e);
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r.iter().any(|x| x.starts_with("Search Booster（用户 kamalyes）") && x.contains("Chrome") && x.contains("Safari")));
        assert!(r.iter().any(|x| x.starts_with("Secure Net（全机）") && x.contains("根证书") && x.contains("全局网页代理")));
        assert!(risky(&["Wi-Fi（Acme · 全机）=>com.apple.wifi.managed".into()]).is_empty());
    }
}

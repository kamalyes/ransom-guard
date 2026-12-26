//! 浏览器主页 / 启动页 / 默认搜索篡改（对标火绒「浏览器保护 · 主页锁定」、Malwarebytes 浏览器劫持检测）
//! / Browser start-page and search hijack
//!
//! 读取 Chromium 系浏览器每个配置的 `Preferences`：主页、启动时打开的网页、默认搜索引擎。
//! - 指向捆绑软件常用的导航站 / 推广搜索：中危（主页被劫持，常伴随流氓软件）；
//! - 默认搜索不在主流搜索引擎之列：中危（ChromeLoader 一类把搜索导到自建页面收集关键词、插广告）；
//! - 指向 IP 地址、本地文件或可执行文件：高危。
//!
//! 用户自己设的普通网站（公司门户、个人博客）作主页不报。

use crate::domain::BrowserStartPage as StartPage;

/// 捆绑软件常用来锁主页的导航站与推广搜索（可注册域名）
const HIJACK_SITES: &[&str] = &[
    "2345.com", "2345.cn", "hao123.com", "duba.com", "ludashi.com", "114la.com", "123.sogou.com", "hao.360.com",
    "hao.qq.com", "kuaizip.com", "51.la", "ijinshan.com", "uc123.com", "go2000.cn", "966.com", "7654.com",
    "dh818.com", "hao774.com", "vipdaohang", "jisudaohang", "search.yahoo.com/yhs",
    "searchmine.net", "search.anysearch", "safefinder", "searchbaron", "mybrowser-search",
    "searchmarquis", "chromesearch.win", "search-operator", "search.tapufind", "search.yhs4",
];

/// 主流搜索引擎（主机名包含即可）
const SEARCH_ENGINES: &[&str] = &[
    "google.", "bing.com", "baidu.com", "sogou.com", "so.com", "duckduckgo.com", "yahoo.", "yandex.", "ecosia.org",
    "naver.com", "search.brave.com", "startpage.com", "qwant.com", "ask.com", "sm.cn", "toutiao.com", "zhihu.com",
    "github.com", "kagi.com", "perplexity.ai", "chatgpt.com", "you.com",
];

/// 从 Preferences JSON 取起始设置（纯函数，便于测试）
pub fn parse_preferences(browser: &str, json: &serde_json::Value) -> Vec<StartPage> {
    let mut out = Vec::new();
    let mut push = |kind: &str, url: &str| {
        let url = url.trim();
        if !url.is_empty() && !url.starts_with("chrome://") && !url.starts_with("edge://") && !url.starts_with("brave://") {
            out.push(StartPage { browser: browser.into(), kind: kind.into(), url: url.into() });
        }
    };
    // 主页只有设为「打开主页按钮 / 启动打开主页」时才生效，但劫持者常两者都写：都看
    if json.get("homepage_is_newtabpage").and_then(|v| v.as_bool()) != Some(true) {
        if let Some(u) = json.get("homepage").and_then(|v| v.as_str()) {
            push("homepage", u);
        }
    }
    // restore_on_startup = 4 表示「打开特定网页」
    if json.pointer("/session/restore_on_startup").and_then(|v| v.as_i64()) == Some(4) {
        for u in json.pointer("/session/startup_urls").and_then(|v| v.as_array()).into_iter().flatten() {
            if let Some(u) = u.as_str() {
                push("startup", u);
            }
        }
    }
    if let Some(u) = json.pointer("/default_search_provider_data/template_url_data/url").and_then(|v| v.as_str()) {
        push("search", u);
    }
    out
}

fn host(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let h = rest.split(['/', '?', '#']).next().unwrap_or("");
    let h = h.rsplit('@').next().unwrap_or(h);
    let h = if h.starts_with('[') { h } else { h.split(':').next().unwrap_or(h) };
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "homepage" => "主页",
        "startup" => "启动页",
        _ => "默认搜索",
    }
}

/// 判定一条起始设置：返回（是否高危, 说明）；正常返回 None
pub fn risk(p: &StartPage) -> Option<(bool, String)> {
    let low = p.url.to_ascii_lowercase();
    // 浏览器内置搜索引擎的占位写法，如 {google:baseURL}search?q=
    if low.starts_with('{') {
        return None;
    }
    let h = host(&low);
    let what = format!("{} {}", p.browser, kind_label(&p.kind));
    let ip = h.parse::<std::net::IpAddr>().is_ok() || h.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().is_ok();
    let local = low.starts_with("file:") || low.starts_with("data:") || low.starts_with("javascript:");
    let exe = [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".scr"].iter().any(|e| low.split(['?', '#']).next().unwrap_or("").ends_with(e));
    if local || exe || (ip && h != "127.0.0.1" && h != "localhost") {
        return Some((true, format!("{what}指向 {}", p.url)));
    }
    if HIJACK_SITES.iter().any(|s| low.contains(s)) {
        return Some((false, format!("{what}被设为推广导航 / 搜索：{}", p.url)));
    }
    if p.kind == "search" && !h.is_empty() && !SEARCH_ENGINES.iter().any(|s| h.contains(s)) {
        return Some((false, format!("{what}不是常见搜索引擎：{h}")));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(kind: &str, url: &str) -> StartPage {
        StartPage { browser: "Chrome".into(), kind: kind.into(), url: url.into() }
    }

    #[test]
    fn parses_homepage_startup_and_search() {
        let j: serde_json::Value = serde_json::from_str(
            r#"{"homepage":"https://www.2345.com/?k1","homepage_is_newtabpage":false,
                "session":{"restore_on_startup":4,"startup_urls":["https://hao.360.com/","chrome://newtab/"]},
                "default_search_provider_data":{"template_url_data":{"url":"https://search.example-find.net/?q={searchTerms}"}}}"#,
        )
        .unwrap();
        let v = parse_preferences("Chrome", &j);
        assert_eq!(v.iter().map(|p| p.kind.as_str()).collect::<Vec<_>>(), ["homepage", "startup", "search"]);
        assert!(v.iter().all(|p| risk(p).is_some()), "{v:?}");
    }

    #[test]
    fn new_tab_homepage_and_restore_session_are_ignored() {
        let j: serde_json::Value = serde_json::from_str(
            r#"{"homepage":"https://www.2345.com/","homepage_is_newtabpage":true,
                "session":{"restore_on_startup":1,"startup_urls":["https://hao.360.com/"]}}"#,
        )
        .unwrap();
        assert!(parse_preferences("Chrome", &j).is_empty());
    }

    #[test]
    fn mainstream_and_personal_pages_are_clean() {
        for (k, u) in [
            ("search", "{google:baseURL}search?q={searchTerms}"),
            ("search", "https://www.baidu.com/s?wd={searchTerms}"),
            ("search", "https://www.bing.com/search?q={searchTerms}&form=QBLH"),
            ("search", "https://duckduckgo.com/?q={searchTerms}"),
            ("homepage", "https://intranet.example.com/portal"),
            ("startup", "https://github.com/"),
            ("startup", "http://localhost:3000/"),
        ] {
            assert_eq!(risk(&page(k, u)), None, "{u}");
        }
    }

    #[test]
    fn ip_file_and_executable_targets_are_high() {
        for u in ["http://45.9.20.11/start", "file:///C:/Users/Public/run.hta", "https://cdn.example.com/setup.exe"] {
            assert_eq!(risk(&page("homepage", u)).map(|r| r.0), Some(true), "{u}");
        }
        assert_eq!(risk(&page("search", "https://search.yhs4.example/?q={searchTerms}")).map(|r| r.0), Some(false));
    }
}

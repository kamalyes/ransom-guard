//! 持久化路径判定与 plist 内容分析 / Persistence path matching & plist inspection
//!
//! 对齐 BlockBlock 的核心能力：不只报「plist 变了」，而是解析启动项内容——
//! 启动目标路径、参数、RunAtLoad、代码签名，并给出可解释的可疑原因。

use std::path::Path;

/// 是否为 launchd 持久化目录下的 plist
pub fn is_persistence_path(p: &Path) -> bool {
    if p.extension().and_then(|e| e.to_str()) != Some("plist") {
        return false;
    }
    let s = p.to_string_lossy().replace('\\', "/");
    s.contains("/Library/LaunchAgents/")
        || s.contains("/Library/LaunchDaemons/")
}

/// 单个持久化项的分析结果
#[derive(Clone, Debug, Default)]
pub struct PersistenceDetail {
    pub label: Option<String>,
    pub program: Option<String>,
    pub args: Vec<String>,
    pub run_at_load: bool,
    pub signer: Option<String>,
    pub apple: bool,
    /// 可疑原因；为空表示未发现明显异常
    pub reasons: Vec<String>,
}

impl PersistenceDetail {
    pub fn suspicious(&self) -> bool {
        !self.reasons.is_empty()
    }

    /// 内容指纹：用于同一启动项重复修改时去重
    pub fn fingerprint(&self) -> String {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.label.hash(&mut h);
        self.program.hash(&mut h);
        self.args.hash(&mut h);
        self.run_at_load.hash(&mut h);
        format!("{:x}", h.finish())
    }

    /// 供告警详情展示的一行摘要
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(l) = &self.label {
            parts.push(format!("Label {l}"));
        }
        if let Some(p) = &self.program {
            parts.push(format!("启动目标 {p}"));
        }
        if !self.args.is_empty() {
            parts.push(format!("参数 {}", self.args.join(" ")));
        }
        parts.push(format!(
            "RunAtLoad {}",
            if self.run_at_load { "是" } else { "否" }
        ));
        parts.push(format!(
            "签名 {}",
            self.signer.as_deref().unwrap_or("未签名")
        ));
        if self.apple {
            parts.push("Apple 签名".into());
        }
        if !self.reasons.is_empty() {
            parts.push(format!("可疑: {}", self.reasons.join("；")));
        }
        parts.join(" | ")
    }
}

/// 读取 `<key>K</key>` 之后紧跟的 `<string>V</string>`
fn tag_value(text: &str, key: &str) -> Option<String> {
    let k = format!("<key>{key}</key>");
    let i = text.find(&k)? + k.len();
    let s = text[i..].find("<string>")? + i + "<string>".len();
    let e = text[s..].find("</string>")? + s;
    Some(text[s..e].trim().to_string())
}

/// 读取 `<key>K</key>` 之后 `<array>` 内的所有 `<string>`
fn tag_array(text: &str, key: &str) -> Vec<String> {
    let k = format!("<key>{key}</key>");
    let Some(i) = text.find(&k) else {
        return Vec::new();
    };
    let rest = &text[i + k.len()..];
    let (Some(a), Some(b)) = (rest.find("<array>"), rest.find("</array>")) else {
        return Vec::new();
    };
    if b <= a {
        return Vec::new();
    }
    let body = &rest[a + "<array>".len()..b];
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find("<string>") {
        let start = cursor + rel + "<string>".len();
        let Some(len) = body[start..].find("</string>") else {
            break;
        };
        out.push(body[start..start + len].trim().to_string());
        cursor = start + len + "</string>".len();
    }
    out
}

/// `<key>K</key>` 之后是否为 `<true/>`
fn tag_true(text: &str, key: &str) -> bool {
    let k = format!("<key>{key}</key>");
    match text.find(&k) {
        Some(i) => text[i + k.len()..].trim_start().starts_with("<true/>"),
        None => false,
    }
}

/// 解析 plist 文本中的关键字段（不依赖 plist 库）
pub fn parse_plist_text(text: &str) -> PersistenceDetail {
    PersistenceDetail {
        label: tag_value(text, "Label"),
        program: tag_value(text, "Program"),
        args: tag_array(text, "ProgramArguments"),
        run_at_load: tag_true(text, "RunAtLoad"),
        ..Default::default()
    }
}

/// 启动目标是否落在常见恶意落地位置
pub fn suspicious_target(p: &str) -> Option<&'static str> {
    let l = p.to_ascii_lowercase();
    if l.starts_with("/tmp/") || l.starts_with("/private/tmp/") || l.starts_with("/var/tmp/") {
        Some("临时目录")
    } else if l.contains("/users/shared/") {
        Some("共享目录")
    } else if l.contains("/library/caches/") {
        Some("缓存目录")
    } else if l.ends_with(".sh") || l.ends_with(".py") || l.ends_with(".command") {
        Some("脚本而非二进制")
    } else if l.starts_with("/users/") && l.contains("/downloads/") {
        Some("下载目录")
    } else {
        None
    }
}

/// 读取并分析一个持久化 plist（失败时返回带原因的结果，不 panic）
pub fn inspect(path: &Path) -> PersistenceDetail {
    let mut d = PersistenceDetail::default();
    let Ok(meta) = std::fs::metadata(path) else {
        d.reasons.push("plist 已被删除或不可读".into());
        return d;
    };
    if meta.len() > 256 * 1024 {
        d.reasons.push(format!("plist 体积异常（{} KB）", meta.len() / 1024));
        return d;
    }
    let Ok(bytes) = std::fs::read(path) else {
        d.reasons.push("plist 不可读（权限受限）".into());
        return d;
    };
    let binary = bytes.starts_with(b"bplist");
    let text = String::from_utf8_lossy(&bytes);
    d = parse_plist_text(&text);
    if binary {
        d.reasons.push("二进制 plist，建议人工核查".into());
    }

    // 启动目标：优先 Program，其次 ProgramArguments 第一项
    let target = d
        .program
        .clone()
        .or_else(|| d.args.first().cloned())
        .filter(|t| !t.is_empty());

    match target {
        Some(t) => {
            if !Path::new(&t).exists() {
                d.reasons.push("启动目标不存在".into());
            }
            // Program 与参数中的可执行路径都做落地位置检查
            let mut checked = 0;
            for candidate in std::iter::once(&t).chain(d.args.iter()) {
                if checked >= 3 {
                    break;
                }
                if let Some(where_) = suspicious_target(candidate) {
                    if !d.reasons.iter().any(|r| r.contains(where_)) {
                        d.reasons.push(format!("启动目标在{where_}"));
                    }
                }
                checked += 1;
            }
            match crate::platform::inspect_code_signature(&t) {
                Some(sig) => {
                    d.apple = sig.team_id.is_none() && sig.identifier.starts_with("com.apple");
                    d.signer = Some(match &sig.team_id {
                        Some(tid) => format!("{tid}:{}", sig.identifier),
                        None => sig.signing_id.clone(),
                    });
                    if sig.cd_hash.is_none() {
                        d.reasons.push("代码签名校验失败".into());
                    }
                }
                None => d.reasons.push("启动目标未签名".into()),
            }
        }
        None => d.reasons.push("未找到 Program / ProgramArguments".into()),
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_path_matching() {
        assert!(is_persistence_path(Path::new(
            "/Library/LaunchDaemons/com.evil.agent.plist"
        )));
        assert!(is_persistence_path(Path::new(
            "/Users/a/Library/LaunchAgents/com.evil.plist"
        )));
        assert!(!is_persistence_path(Path::new("/Users/a/foo.plist")));
        assert!(!is_persistence_path(Path::new(
            "/Library/LaunchDaemons/readme.txt"
        )));
    }

    #[test]
    fn parses_plist_fields() {
        let text = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.evil.agent</string>
  <key>Program</key><string>/tmp/evil.sh</string>
  <key>ProgramArguments</key>
  <array>
    <string>/tmp/evil.sh</string>
    <string>--silent</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>"#;
        let d = parse_plist_text(text);
        assert_eq!(d.label.as_deref(), Some("com.evil.agent"));
        assert_eq!(d.program.as_deref(), Some("/tmp/evil.sh"));
        assert_eq!(d.args, vec!["/tmp/evil.sh", "--silent"]);
        assert!(d.run_at_load);
    }

    #[test]
    fn flags_suspicious_targets() {
        assert_eq!(suspicious_target("/tmp/evil.sh"), Some("临时目录"));
        assert_eq!(
            suspicious_target("/Users/a/Library/Caches/x"),
            Some("缓存目录")
        );
        assert_eq!(suspicious_target("/usr/local/bin/legit"), None);
        assert_eq!(suspicious_target("/opt/homebrew/bin/tool"), None);
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let a = parse_plist_text("<key>Label</key><string>a</string>");
        let b = parse_plist_text("<key>Label</key><string>b</string>");
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn missing_plist_reports_reason() {
        let d = inspect(Path::new("/Library/LaunchDaemons/not-exist-rg-test.plist"));
        assert!(d.suspicious());
        assert!(d.summary().contains("可疑"));
    }
}

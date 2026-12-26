//! macOS launchd plist 解析 / macOS launchd plist parsing

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::domain::ServiceInfo;

/// 用系统 plutil 把 plist 文件（XML 或二进制）转成 JSON
pub fn file_to_json(path: &std::path::Path) -> Option<serde_json::Value> {
    let out = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-"]).arg(path).output().ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

/// 只取 plist 里一个键的值（文本形式）：含 `<data>` / `<date>` 的 plist 转不了 JSON，
/// 整文件转换会失败；关键开关和命令按键单取，攻击者塞一个二进制字段也藏不住
pub fn extract_raw(path: &std::path::Path, key: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/plutil").args(["-extract", key, "raw", "-o", "-"]).arg(path).stdin(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string())
}

/// 把 plist 文本转成 JSON（plutil 从标准输入读）
pub fn text_to_json(text: &str) -> Option<serde_json::Value> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(text.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

/// 扫描 launchd plist，提取持久化程序路径用于检测（30 秒 TTL 缓存，减少每 2 秒重复读盘）
pub fn collect_launchd_services() -> Vec<ServiceInfo> {
    static CACHE: OnceLock<Mutex<(Instant, Vec<ServiceInfo>)>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new((Instant::now() - Duration::from_secs(60), Vec::new())));
    if let Ok(g) = cache.lock() {
        if g.0.elapsed() < Duration::from_secs(30) {
            return g.1.clone();
        }
    }
    let out = scan_launchd_services();
    if let Ok(mut g) = cache.lock() {
        *g = (Instant::now(), out.clone());
    }
    out
}

fn scan_launchd_services() -> Vec<ServiceInfo> {
    let mut dirs: Vec<PathBuf> = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join("Library/LaunchAgents"));
    }
    let mut out = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut scanned = 0usize;
        for entry in entries.flatten() {
            if scanned >= 200 {
                break;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            match std::fs::metadata(&path) {
                Ok(m) if m.len() <= 256 * 1024 => {}
                _ => continue,
            }
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            scanned += 1;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            let label = extract_plist_string(&text, "Label").unwrap_or_else(|| stem.clone());
            let program = extract_plist_string(&text, "Program")
                .or_else(|| extract_plist_string(&text, "ProgramArguments"))
                .unwrap_or_default();
            out.push(ServiceInfo {
                name: label.clone(),
                display_name: label,
                state: "Loaded".into(),
                start_mode: "launchd".into(),
                path_name: if program.is_empty() {
                    None
                } else {
                    Some(program)
                },
            });
        }
    }
    out
}

/// 无正则提取 plist 中 `<key>key</key>` 后第一个 `<string>` 的值
fn extract_plist_string(text: &str, key: &str) -> Option<String> {
    let key_pat = format!("<key>{key}</key>");
    let idx = text.find(&key_pat)?;
    let after = &text[idx + key_pat.len()..];
    let start = after.find("<string>")?;
    let rest = &after[start + "<string>".len()..];
    let end = rest.find("</string>")?;
    let value = rest[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_plist_values() {
        let plist = r#"<plist><dict><key>Label</key><string>com.evil.agent</string><key>ProgramArguments</key><array><string>/tmp/evil</string><string>--run</string></array></dict></plist>"#;
        assert_eq!(extract_plist_string(plist, "Label").as_deref(), Some("com.evil.agent"));
        assert_eq!(extract_plist_string(plist, "ProgramArguments").as_deref(), Some("/tmp/evil"));
    }
}

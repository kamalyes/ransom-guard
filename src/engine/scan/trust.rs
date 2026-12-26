//! 信任区 / Trust zone
//!
//! 用户确认的误报：按文件指纹（SHA-256）信任单个文件，或信任整个文件夹（扫描与实时防护跳过）。
//! 存储在配置目录 `scan_trusted.json`；兼容旧版只存指纹数组的格式。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 被信任的单个文件
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrustedFile {
    pub sha256: String,
    /// 便于识别的名称（加入时的文件路径或检出名）
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub added: String,
}

/// 被信任的摄像头 / 麦克风 / 录屏使用者（包名或程序路径）
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrustedApp {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub added: String,
}

/// 信任区内容
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(default)]
    pub files: Vec<TrustedFile>,
    #[serde(default)]
    pub dirs: Vec<String>,
    /// 隐私防护信任的程序：使用摄像头 / 麦克风 / 录屏时只记日志
    #[serde(default)]
    pub apps: Vec<TrustedApp>,
}

fn store_path() -> PathBuf {
    crate::config::config_dir().join("scan_trusted.json")
}

/// 解析信任区文件：新格式为对象，旧格式为指纹数组（纯函数，便于测试）
pub fn parse(text: &str) -> TrustStore {
    if let Ok(s) = serde_json::from_str::<TrustStore>(text) {
        return s;
    }
    let hashes: Vec<String> = serde_json::from_str(text).unwrap_or_default();
    TrustStore {
        files: hashes
            .into_iter()
            .map(|h| TrustedFile { sha256: h.to_ascii_lowercase(), label: String::new(), added: String::new() })
            .collect(),
        dirs: Vec::new(),
        apps: Vec::new(),
    }
}

pub fn load() -> TrustStore {
    std::fs::read_to_string(store_path()).map(|t| parse(&t)).unwrap_or_default()
}

fn save(s: &TrustStore) -> Result<(), String> {
    let path = store_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let text = serde_json::to_string_pretty(s).unwrap_or_default();
    std::fs::write(&path, text).map_err(|e| format!("保存信任区失败: {e}"))?;
    invalidate();
    Ok(())
}

/// 被信任文件的指纹集合
pub fn hashes() -> HashSet<String> {
    load().files.into_iter().map(|f| f.sha256.to_ascii_lowercase()).collect()
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M").to_string()
}

/// 信任一个文件（按指纹）；已存在时只补全名称
pub fn trust_file(sha256: &str, label: &str) -> Result<(), String> {
    let sha = sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("文件指纹格式不正确".into());
    }
    let mut s = load();
    match s.files.iter_mut().find(|f| f.sha256 == sha) {
        Some(f) if f.label.is_empty() => f.label = label.to_string(),
        Some(_) => return Ok(()),
        None => s.files.push(TrustedFile { sha256: sha, label: label.to_string(), added: now() }),
    }
    save(&s)
}

pub fn untrust_file(sha256: &str) -> Result<(), String> {
    let sha = sha256.to_ascii_lowercase();
    let mut s = load();
    s.files.retain(|f| f.sha256 != sha);
    save(&s)
}

/// 信任一个文件夹：扫描与实时防护跳过其中的全部文件
pub fn trust_dir(dir: &str) -> Result<(), String> {
    let d = dir.trim().trim_end_matches(['/', '\\']).to_string();
    if d.is_empty() {
        return Err("请填写文件夹路径".into());
    }
    let p = Path::new(&d);
    if !p.is_absolute() {
        return Err("请填写完整路径（以 / 或盘符开头）".into());
    }
    if !p.is_dir() {
        return Err("文件夹不存在".into());
    }
    if is_too_broad(p) {
        return Err("不能信任整个磁盘、系统目录或用户主目录，范围太大会让病毒藏身其中".into());
    }
    let mut s = load();
    if !s.dirs.iter().any(|x| norm(x) == norm(&d)) {
        s.dirs.push(d);
    }
    save(&s)
}

pub fn untrust_dir(dir: &str) -> Result<(), String> {
    let mut s = load();
    s.dirs.retain(|x| norm(x) != norm(dir));
    save(&s)
}

/// 信任一个使用摄像头 / 麦克风 / 录屏的程序
pub fn trust_app(id: &str, label: &str) -> Result<(), String> {
    let id = id.trim();
    if id.is_empty() {
        return Err("缺少程序标识".into());
    }
    let mut s = load();
    if !s.apps.iter().any(|a| a.id == id) {
        s.apps.push(TrustedApp { id: id.to_string(), label: label.to_string(), added: now() });
    }
    save(&s)
}

pub fn untrust_app(id: &str) -> Result<(), String> {
    let mut s = load();
    s.apps.retain(|a| a.id != id);
    save(&s)
}

/// 范围过大的目录不允许整体信任：根目录、盘符、用户主目录、系统目录
pub fn is_too_broad(p: &Path) -> bool {
    let n = norm(&p.to_string_lossy());
    let depth = n.trim_matches('/').split('/').filter(|x| !x.is_empty()).count();
    if depth <= 1 {
        return true;
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if norm(&home.to_string_lossy()) == n {
            return true;
        }
    }
    const SYSTEM: [&str; 8] = [
        "/system/", "/usr/", "/bin/", "/sbin/", "/library/", "/applications/", "c:/windows/", "c:/program files/",
    ];
    SYSTEM.iter().any(|s| n == *s)
}

/// 统一为小写、正斜杠并以 `/` 结尾，便于前缀比较
fn norm(p: &str) -> String {
    let mut s = p.replace('\\', "/").to_lowercase();
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// 路径是否落在某个信任文件夹内（纯函数，便于测试）
pub fn under(path: &Path, dirs: &[String]) -> bool {
    if dirs.is_empty() {
        return false;
    }
    let p = norm(&path.to_string_lossy());
    dirs.iter().any(|d| p.starts_with(&norm(d)))
}

/// 信任文件夹缓存：扫描遍历时每个目录都会查询，不能每次读文件
fn cache() -> &'static Mutex<Option<(Instant, Vec<String>)>> {
    static C: std::sync::OnceLock<Mutex<Option<(Instant, Vec<String>)>>> = std::sync::OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

fn invalidate() {
    if let Ok(mut g) = cache().lock() {
        *g = None;
    }
}

/// 路径是否在信任文件夹内（带 10 秒缓存）
pub fn in_trusted_dir(path: &Path) -> bool {
    let Ok(mut g) = cache().lock() else { return false };
    let stale = g.as_ref().map_or(true, |(t, _)| t.elapsed() > Duration::from_secs(10));
    if stale {
        *g = Some((Instant::now(), load().dirs));
    }
    g.as_ref().is_some_and(|(_, dirs)| under(path, dirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_hash_array_still_loads() {
        let s = parse(r#"["ABCDEF"]"#);
        assert_eq!(s.files.len(), 1);
        assert_eq!(s.files[0].sha256, "abcdef");
        assert!(s.dirs.is_empty());
        let s = parse(r#"{"files":[{"sha256":"aa","label":"x.exe"}],"dirs":["/data/build"]}"#);
        assert_eq!(s.files[0].label, "x.exe");
        assert_eq!(s.dirs, vec!["/data/build".to_string()]);
        assert_eq!(parse("not json"), TrustStore::default());
    }

    #[test]
    fn trusted_dir_matches_by_prefix_only() {
        let dirs = vec!["/Users/a/Projects/build".to_string()];
        assert!(under(Path::new("/users/a/projects/build/out/tool.exe"), &dirs));
        assert!(under(Path::new("/Users/a/Projects/build"), &dirs));
        assert!(!under(Path::new("/Users/a/Projects/build2/x"), &dirs));
        assert!(!under(Path::new("/Users/a/Downloads/x"), &[]));
    }

    #[test]
    fn broad_dirs_are_refused() {
        assert!(is_too_broad(Path::new("/")));
        assert!(is_too_broad(Path::new("/Users")));
        assert!(is_too_broad(Path::new("C:\\")));
        assert!(is_too_broad(Path::new("/usr")));
        assert!(!is_too_broad(Path::new("/Users/a/Projects")));
    }
}

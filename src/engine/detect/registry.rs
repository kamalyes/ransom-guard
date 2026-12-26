//! 规则注册与加载 / Rule registry and loading
//!
//! 规则从外置 `rules/` 目录按需加载，不内嵌进二进制，便于离线更新并降低误报；
//! 支持运行期检测文件变化并热加载，解析失败时保留上一版有效规则

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use crate::domain::constants::paths::RULES_DIR_NAME;

use super::schema::{parse_rules_document, CommandRule, RuleException};

/// 规则加载状态（用于诊断与界面展示）/ Rule loading status for diagnostics and UI
#[derive(Clone, Debug)]
pub struct RulesStatus {
    pub dir: Option<PathBuf>,
    pub files_loaded: usize,
    pub rules_count: usize,
    pub exceptions_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug)]
struct LoadedRules {
    rules: Arc<[CommandRule]>,
    exceptions: Arc<[RuleException]>,
    status: RulesStatus,
    fingerprint: DirFingerprint,
}

/// 规则目录指纹：用于判断外置规则文件是否发生变化
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DirFingerprint {
    pub dir: Option<PathBuf>,
    /// (路径, 大小, 修改时间, 内容哈希)
    pub files: Vec<(PathBuf, u64, u128, u64)>,
}

/// 规则文件指纹：大小 + 修改时间 + 内容哈希
///
/// 只看大小与修改时间时，同一时间刻度内的等长修改（如把一条规则的关键字改成等长的另一个）
/// 不会触发热加载；规则文件很小，直接哈希内容
pub(crate) fn file_fingerprint(path: &Path) -> (PathBuf, u64, u128, u64) {
    use std::hash::{Hash, Hasher};
    let meta = fs::metadata(path).ok();
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if let Ok(bytes) = fs::read(path) {
        bytes.hash(&mut h);
    }
    (path.to_path_buf(), len, modified, h.finish())
}

static LOADED: RwLock<Option<Arc<LoadedRules>>> = RwLock::new(None);

/// 获取当前生效的命令行规则（热加载后返回新版本）
pub fn command_rules() -> Arc<[CommandRule]> {
    current().rules.clone()
}

/// 获取当前生效的规则例外（热加载后返回新版本）/ Active rule exceptions
pub fn rule_exceptions() -> Arc<[RuleException]> {
    current().exceptions.clone()
}

/// 获取规则加载状态
pub fn status() -> RulesStatus {
    current().status.clone()
}

/// 强制重新加载外置命令行规则；全部解析失败时保留上一版有效规则
pub fn reload() -> Result<RulesStatus, String> {
    let mut guard = LOADED.write().unwrap();
    let Some(dir) = discover_rules_dir() else {
        return Err("未找到外置 rules/ 目录，保留当前规则".into());
    };
    let loaded = reload_from_dir(&dir, guard.as_deref())?;
    let status = loaded.status.clone();
    *guard = Some(Arc::new(loaded));
    Ok(status)
}

/// 文件发生变化时重新加载规则，未变化返回 None
pub fn reload_if_changed() -> Option<Result<RulesStatus, String>> {
    let current = current();
    let fingerprint = match discover_rules_dir() {
        Some(dir) => fingerprint_rules_dir(&dir),
        None => DirFingerprint::default(),
    };
    if fingerprint == current.fingerprint {
        return None;
    }
    Some(reload())
}

fn current() -> Arc<LoadedRules> {
    if let Some(loaded) = LOADED.read().unwrap().clone() {
        return loaded;
    }
    let mut guard = LOADED.write().unwrap();
    if let Some(loaded) = guard.clone() {
        return loaded;
    }
    let loaded = Arc::new(load_current());
    *guard = Some(loaded.clone());
    loaded
}

fn load_current() -> LoadedRules {
    match discover_rules_dir() {
        Some(dir) => load_loaded_from_dir(&dir),
        None => LoadedRules {
            rules: Vec::new().into(),
            exceptions: Vec::new().into(),
            status: RulesStatus {
                dir: None,
                files_loaded: 0,
                rules_count: 0,
                exceptions_count: 0,
                errors: vec!["未找到外置 rules/ 目录（可放在程序同目录或通过 RANSOM_GUARD_RULES_DIR 指定）".into()],
            },
            fingerprint: DirFingerprint::default(),
        },
    }
}

fn load_loaded_from_dir(dir: &Path) -> LoadedRules {
    let (rules, exceptions, status) = load_rules_from_dir(dir);
    LoadedRules {
        rules: rules.into(),
        exceptions: exceptions.into(),
        status,
        fingerprint: fingerprint_rules_dir(dir),
    }
}

fn reload_from_dir(dir: &Path, existing: Option<&LoadedRules>) -> Result<LoadedRules, String> {
    let loaded = load_loaded_from_dir(dir);
    if loaded.status.files_loaded == 0
        && existing.map(|old| !old.rules.is_empty()).unwrap_or(false)
    {
        let detail = if loaded.status.errors.is_empty() {
            "没有可解析的规则文件".to_string()
        } else {
            loaded.status.errors.join("；")
        };
        return Err(format!("规则热加载失败，保留当前规则: {detail}"));
    }
    Ok(loaded)
}

pub(crate) fn discovered_rules_dir() -> Option<PathBuf> {
    discover_rules_dir()
}

fn discover_rules_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("RANSOM_GUARD_RULES_DIR") {
        return Some(PathBuf::from(dir));
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join(RULES_DIR_NAME));
            if let Some(parent) = exe_dir.parent() {
                candidates.push(parent.join(RULES_DIR_NAME));
                candidates.push(parent.join("Resources").join(RULES_DIR_NAME));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(RULES_DIR_NAME));
    }
    candidates.into_iter().find(|p| p.is_dir())
}

fn fingerprint_rules_dir(dir: &Path) -> DirFingerprint {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    collect_yaml_files(dir, &mut files, &mut errors);
    files.sort();
    DirFingerprint {
        dir: Some(dir.to_path_buf()),
        files: files.iter().map(|p| file_fingerprint(p)).collect(),
    }
}

fn load_rules_from_dir(dir: &Path) -> (Vec<CommandRule>, Vec<RuleException>, RulesStatus) {
    let mut errors = Vec::new();
    let mut files = Vec::new();
    collect_yaml_files(dir, &mut files, &mut errors);
    files.sort_by_key(|p| {
        let priority = if has_component(p, "windows") {
            0
        } else if has_component(p, "macos") {
            1
        } else {
            2
        };
        (priority, p.to_string_lossy().to_ascii_lowercase())
    });
    if files.is_empty() && errors.is_empty() {
        errors.push(format!(
            "规则目录 {} 中未找到 .yaml / .yml 文件",
            dir.display()
        ));
    }

    let mut rules = Vec::new();
    let mut exceptions = Vec::new();
    let mut files_loaded = 0usize;
    for file in files {
        match fs::read_to_string(&file) {
            Ok(text) => match parse_rules_document(&text) {
                Ok(doc) => {
                    files_loaded += 1;
                    rules.extend(doc.command_rules);
                    exceptions.extend(doc.exceptions);
                }
                Err(e) => errors.push(format!("{}: {e}", file.display())),
            },
            Err(e) => errors.push(format!("读取 {} 失败: {e}", file.display())),
        }
    }
    let status = RulesStatus {
        dir: Some(dir.to_path_buf()),
        files_loaded,
        rules_count: rules.len(),
        exceptions_count: exceptions.len(),
        errors,
    };
    (rules, exceptions, status)
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(format!("无法读取规则目录 {}: {e}", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // posture/ 为安全自检策略、signature/ 为代码签名策略，均不属于命令行规则
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case("posture") || n.eq_ignore_ascii_case("signature"))
                .unwrap_or(false)
            {
                continue;
            }
            collect_yaml_files(&path, out, errors);
        } else if is_yaml_file(&path) {
            out.push(path);
        }
    }
}

fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref(),
        Some("yaml") | Some("yml")
    )
}

fn has_component(path: &Path, name: &str) -> bool {
    path.components()
        .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_rules_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ransom-guard-rules-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rule_doc(pattern: &str) -> String {
        format!(
            r#"
version: 1
command_rules:
  - pattern: "{pattern}"
    title: "测试规则"
    severity: high
"#
        )
    }

    #[test]
    fn external_rules_dir_loads_all_rules() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(RULES_DIR_NAME);
        let (rules, exceptions, status) = load_rules_from_dir(&dir);
        assert_eq!(status.rules_count, 70);
        assert_eq!(rules.len(), 70);
        assert_eq!(status.exceptions_count, exceptions.len());
        assert_eq!(rules[0].title, "删除卷影副本");
        assert_eq!(rules[0].attack, vec!["T1490"]);
        assert!(rules.iter().any(|r| r.pattern == "csrutil disable"));
        assert!(rules.iter().any(|r| r.pattern == "chrome-helper.exe"));
        assert!(rules.iter().any(|r| r.pattern == "syshealth"));
        assert!(rules.iter().any(|r| r.pattern == "demo_encryptor"));
        assert!(rules.iter().any(|r| r.pattern == "iex(" && r.attack.contains(&"T1059.001".to_string())));
        assert!(rules.iter().any(|r| r.pattern == "diskutil erasevolume"));
        assert!(status.errors.is_empty());
        assert_eq!(status.files_loaded, 2);
    }

    #[test]
    fn missing_rules_dir_reports_error_and_no_rules() {
        let dir = temp_rules_dir("missing").join("not-exist");
        let (rules, exceptions, status) = load_rules_from_dir(&dir);
        assert!(rules.is_empty());
        assert!(exceptions.is_empty());
        assert_eq!(status.rules_count, 0);
        assert!(!status.errors.is_empty());
    }

    #[test]
    fn one_bad_file_does_not_drop_valid_rules() {
        let dir = temp_rules_dir("mixed");
        fs::write(dir.join("bad.yaml"), "not: [valid").unwrap();
        fs::write(dir.join("good.yaml"), rule_doc("evilcmd")).unwrap();
        let (rules, exceptions, status) = load_rules_from_dir(&dir);
        assert_eq!(rules.len(), 1);
        assert!(exceptions.is_empty());
        assert_eq!(rules[0].pattern, "evilcmd");
        assert_eq!(status.files_loaded, 1);
        assert_eq!(status.errors.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exceptions_only_file_loads_without_command_rules() {
        let dir = temp_rules_dir("exceptions");
        fs::write(
            dir.join("exceptions.yaml"),
            r#"
version: 1
exceptions:
  - rule: "测试规则"
    process: "my-helper"
    reason: "内部自动化脚本"
    owner: "IT"
"#,
        )
        .unwrap();
        let (rules, exceptions, status) = load_rules_from_dir(&dir);
        assert!(rules.is_empty());
        assert_eq!(exceptions.len(), 1);
        assert_eq!(exceptions[0].reason, "内部自动化脚本");
        assert_eq!(status.exceptions_count, 1);
        assert_eq!(status.files_loaded, 1);
        assert!(status.errors.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_replaces_rules_and_keeps_old_on_invalid() {
        let dir = temp_rules_dir("reload");
        fs::write(dir.join("a.yaml"), rule_doc("evilcmd1")).unwrap();
        let first = load_loaded_from_dir(&dir);
        assert_eq!(first.rules[0].pattern, "evilcmd1");

        fs::write(dir.join("a.yaml"), rule_doc("evilcmd2")).unwrap();
        let second = reload_from_dir(&dir, Some(&first)).unwrap();
        assert_eq!(second.rules[0].pattern, "evilcmd2");
        assert_ne!(first.fingerprint, second.fingerprint);

        fs::write(dir.join("a.yaml"), "not: [valid").unwrap();
        let err = reload_from_dir(&dir, Some(&second)).unwrap_err();
        assert!(err.contains("保留当前规则"));
        assert_eq!(second.rules[0].pattern, "evilcmd2");
        let _ = fs::remove_dir_all(&dir);
    }
}

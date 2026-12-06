//! 规则注册与加载 / Rule registry and loading
//!
//! 规则从外置 `rules/` 目录按需加载，不内嵌进二进制，便于离线更新并降低误报

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::constants::paths::RULES_DIR_NAME;

use super::schema::{parse_rules_document, CommandRule};

/// 规则加载状态（用于诊断与界面展示）
#[derive(Clone, Debug)]
pub struct RulesStatus {
    pub dir: Option<PathBuf>,
    pub files_loaded: usize,
    pub rules_count: usize,
    pub errors: Vec<String>,
}

struct LoadedRules {
    rules: Vec<CommandRule>,
    status: RulesStatus,
}

static LOADED: OnceLock<LoadedRules> = OnceLock::new();

/// 获取当前生效的命令行规则（首次调用时从外置 rules/ 目录解析）
pub fn command_rules() -> &'static [CommandRule] {
    &loaded().rules
}

/// 获取规则加载状态
pub fn status() -> &'static RulesStatus {
    &loaded().status
}

fn loaded() -> &'static LoadedRules {
    LOADED.get_or_init(|| match discover_rules_dir() {
        Some(dir) => {
            let (rules, status) = load_rules_from_dir(&dir);
            LoadedRules { rules, status }
        }
        None => LoadedRules {
            rules: Vec::new(),
            status: RulesStatus {
                dir: None,
                files_loaded: 0,
                rules_count: 0,
                errors: vec!["未找到外置 rules/ 目录（可放在程序同目录或通过 RANSOM_GUARD_RULES_DIR 指定）".into()],
            },
        },
    })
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

fn load_rules_from_dir(dir: &Path) -> (Vec<CommandRule>, RulesStatus) {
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
    let mut files_loaded = 0usize;
    for file in files {
        match fs::read_to_string(&file) {
            Ok(text) => match parse_rules_document(&text) {
                Ok(doc) => {
                    files_loaded += 1;
                    rules.extend(doc.command_rules);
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
        errors,
    };
    (rules, status)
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

    #[test]
    fn external_rules_dir_loads_all_rules() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(RULES_DIR_NAME);
        let (rules, status) = load_rules_from_dir(&dir);
        assert_eq!(status.rules_count, 54);
        assert_eq!(rules.len(), 54);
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
        let (rules, status) = load_rules_from_dir(&dir);
        assert!(rules.is_empty());
        assert_eq!(status.rules_count, 0);
        assert!(!status.errors.is_empty());
    }

    #[test]
    fn one_bad_file_does_not_drop_valid_rules() {
        let dir = temp_rules_dir("mixed");
        fs::write(dir.join("bad.yaml"), "not: [valid").unwrap();
        let valid = r#"
version: 1
command_rules:
  - pattern: "evilcmd"
    title: "测试规则"
    severity: high
"#;
        fs::write(dir.join("good.yaml"), valid).unwrap();
        let (rules, status) = load_rules_from_dir(&dir);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "evilcmd");
        assert_eq!(status.files_loaded, 1);
        assert_eq!(status.errors.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}

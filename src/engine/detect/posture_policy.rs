//! 安全自检策略加载 / Posture policy loader (Wazuh SCA-style)
//!
//! 策略文件位于外置 `rules/posture/*.yaml`，定义检查项 `id / condition / platform /
//! category / severity / title / advice / attack / enabled`；若未找到外置策略，
//! 使用内嵌默认策略兜底，保证 `--check` 在缺少规则目录时仍可输出基线检查

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::Deserialize;

use crate::domain::Severity;

use super::registry::{discovered_rules_dir, file_fingerprint, DirFingerprint};
use super::schema::parse_severity;

/// 一条安全自检策略
#[derive(Clone, Debug, PartialEq)]
pub struct PostureRule {
    pub id: String,
    /// 判定条件名（对应 `posture.rs` 中 eval_condition 分支）
    pub condition: String,
    /// 适用平台：any / windows / macos
    pub platform: String,
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub advice: String,
    /// MITRE ATT&CK 技术编号
    pub attack: Vec<String>,
    pub enabled: bool,
}

struct PolicyState {
    rules: Arc<[PostureRule]>,
    errors: Vec<String>,
    files_loaded: usize,
    fingerprint: DirFingerprint,
}

const DEFAULT_POLICY_YAML: &str = include_str!("../../../rules/posture/policy.yaml");

static POLICY: RwLock<Option<Arc<PolicyState>>> = RwLock::new(None);

/// 当前生效的自检策略 / Current effective posture policy
pub fn policy() -> Arc<[PostureRule]> {
    current().rules.clone()
}

/// 策略加载错误（外置文件解析失败等）
pub fn errors() -> Vec<String> {
    current().errors.clone()
}

/// 外置策略文件加载数量（0 表示使用内嵌默认策略）
pub fn files_loaded() -> usize {
    current().files_loaded
}

/// 强制重新加载自检策略，外置策略全部失效时保留上一版
pub fn reload() -> Result<usize, String> {
    let mut guard = POLICY.write().unwrap();
    let loaded = reload_from_dir(guard.as_deref())?;
    let count = loaded.rules.len();
    *guard = Some(Arc::new(loaded));
    Ok(count)
}

/// 策略文件变化时热加载，未变化返回 None
pub fn reload_if_changed() -> Option<Result<usize, String>> {
    let current = current();
    let dir = discovered_rules_dir();
    let fingerprint = fingerprint_for(dir.as_deref());
    if fingerprint == current.fingerprint {
        return None;
    }
    Some(reload())
}

fn current() -> Arc<PolicyState> {
    if let Some(loaded) = POLICY.read().unwrap().clone() {
        return loaded;
    }
    let mut guard = POLICY.write().unwrap();
    if let Some(loaded) = guard.clone() {
        return loaded;
    }
    let loaded = Arc::new(load_policy_state(discovered_rules_dir().as_deref()));
    *guard = Some(loaded.clone());
    loaded
}

fn reload_from_dir(existing: Option<&PolicyState>) -> Result<PolicyState, String> {
    let dir = discovered_rules_dir();
    let loaded = load_policy_state(dir.as_deref());
    let external_present = dir
        .as_deref()
        .map(|d| !posture_files(d).is_empty())
        .unwrap_or(false);
    if external_present
        && loaded.files_loaded == 0
        && existing.map(|old| old.files_loaded > 0).unwrap_or(false)
    {
        let detail = if loaded.errors.is_empty() {
            "没有可解析的自检策略文件".to_string()
        } else {
            loaded.errors.join("；")
        };
        return Err(format!("自检策略热加载失败，保留当前策略: {detail}"));
    }
    Ok(loaded)
}

fn posture_files(dir: &Path) -> Vec<PathBuf> {
    let pdir = dir.join("posture");
    let mut files = Vec::new();
    if pdir.is_dir() {
        if let Ok(entries) = fs::read_dir(&pdir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && is_yaml(&path) {
                    files.push(path);
                }
            }
        }
    }
    files.sort();
    files
}

fn fingerprint_for(dir: Option<&Path>) -> DirFingerprint {
    let Some(dir) = dir else {
        return DirFingerprint::default();
    };
    let files = posture_files(dir);
    if files.is_empty() {
        return DirFingerprint::default();
    }
    DirFingerprint {
        dir: Some(dir.to_path_buf()),
        files: files.iter().map(|p| file_fingerprint(p)).collect(),
    }
}

fn load_policy_state(dir: Option<&Path>) -> PolicyState {
    let fingerprint = fingerprint_for(dir);
    if let Some(dir) = dir {
        let files = posture_files(dir);
        if !files.is_empty() {
            let mut rules = Vec::new();
            let mut errors = Vec::new();
            let mut loaded = 0usize;
            for file in files {
                match fs::read_to_string(&file) {
                    Ok(text) => match parse_policy_document(&text) {
                        Ok(parsed) => {
                            loaded += 1;
                            rules.extend(parsed);
                        }
                        Err(e) => errors.push(format!("{}: {e}", file.display())),
                    },
                    Err(e) => errors.push(format!("读取 {} 失败: {e}", file.display())),
                }
            }
            if loaded > 0 {
                return PolicyState {
                    rules: rules.into(),
                    errors,
                    files_loaded: loaded,
                    fingerprint,
                };
            }
            // 外置策略全部解析失败时回退内嵌默认策略，并保留错误用于诊断
            let fallback = parse_policy_document(DEFAULT_POLICY_YAML).unwrap_or_default();
            return PolicyState {
                rules: fallback.into(),
                errors,
                files_loaded: 0,
                fingerprint,
            };
        }
    }
    match parse_policy_document(DEFAULT_POLICY_YAML) {
        Ok(rules) => PolicyState {
            rules: rules.into(),
            errors: Vec::new(),
            files_loaded: 0,
            fingerprint,
        },
        Err(e) => PolicyState {
            rules: Vec::new().into(),
            errors: vec![e],
            files_loaded: 0,
            fingerprint,
        },
    }
}

fn is_yaml(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("yaml") | Some("yml")
    )
}

#[derive(Debug, Deserialize)]
struct RawPolicy {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    checks: Vec<RawCheck>,
}

#[derive(Debug, Deserialize)]
struct RawCheck {
    id: String,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    category: String,
    severity: String,
    title: String,
    advice: String,
    #[serde(default)]
    attack: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

/// 解析策略文档
pub(crate) fn parse_policy_document(text: &str) -> Result<Vec<PostureRule>, String> {
    let raw: RawPolicy =
        serde_yaml_ng::from_str(text).map_err(|e| format!("解析安全自检策略失败: {e}"))?;
    if let Some(v) = raw.version {
        if v != 1 {
            return Err(format!("不支持的安全自检策略版本: {v}"));
        }
    }
    let mut rules = Vec::new();
    for c in raw.checks {
        let id = c.id.trim().to_string();
        if id.is_empty() {
            return Err("安全自检策略存在空 id".into());
        }
        let condition = c
            .condition
            .unwrap_or_else(|| id.clone())
            .trim()
            .to_string();
        if !is_known_condition(&condition) {
            return Err(format!("规则 {id} 的 condition 非法: {condition}"));
        }
        let platform = c
            .platform
            .unwrap_or_else(|| "any".into())
            .trim()
            .to_ascii_lowercase();
        if !matches!(platform.as_str(), "any" | "windows" | "macos") {
            return Err(format!("规则 {id} 的 platform 非法: {platform}"));
        }
        let category = c.category.trim().to_string();
        let title = c.title.trim().to_string();
        let advice = c.advice.trim().to_string();
        if category.is_empty() || title.is_empty() || advice.is_empty() {
            return Err(format!("规则 {id} 的 category / title / advice 不能为空"));
        }
        let severity = parse_severity(&c.severity)?;
        let mut attack: Vec<String> = Vec::new();
        for tag in c.attack {
            let t = tag.trim().to_ascii_uppercase();
            if !t.is_empty() && !attack.contains(&t) {
                attack.push(t);
            }
        }
        rules.push(PostureRule {
            id,
            condition,
            platform,
            category,
            severity,
            title,
            advice,
            attack,
            enabled: c.enabled,
        });
    }
    Ok(rules)
}

fn is_known_condition(condition: &str) -> bool {
    matches!(
        condition,
        "ioc_remnants"
            | "patch_stale"
            | "os_outdated"
            | "smb1_enabled"
            | "rdp_enabled"
            | "winrm_enabled"
            | "risky_ports"
            | "firewall_off"
            | "defender_off"
            | "remote_tools"
            | "mac_sip_off"
            | "mac_filevault_off"
            | "mac_gatekeeper_off"
            | "mac_keylogger"
            | "hosts_security_tampered"
            | "win_wdigest_plaintext"
            | "win_autorun_hijack"
            | "unix_sudo_nopasswd"
            | "proxy_hijack"
            | "defender_excluded"
            | "win_autostart_suspicious"
            | "win_wmi_persistence"
            | "defender_realtime_off"
            | "defender_tamper_off"
            | "autologon_plaintext"
            | "auto_login"
            | "guest_enabled"
            | "mac_sharing_on"
            | "dns_unknown"
            | "trusted_root_added"
            | "browser_ext_risky"
            | "browser_start_hijack"
            | "wifi_insecure"
            | "unix_ssh_root_keys"
            | "unix_ssh_forced_command"
            | "win_office_macros"
            | "win_lsa_unprotected"
            | "win_rdp_nla_off"
            | "win_ps_logging_off"
            | "hosts_pharming"
            | "hosts_update_blocked"
            | "mac_keyboard_taps"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_policy_parses_all_checks() {
        let rules = parse_policy_document(DEFAULT_POLICY_YAML).unwrap();
        assert_eq!(rules.len(), 42);
        assert!(rules.iter().any(|r| r.id == "smb1_enabled" && r.attack == vec!["T1210"]));
        assert!(rules.iter().any(|r| r.id == "mac_sip_off" && r.platform == "macos"));
        assert!(rules.iter().any(|r| r.id == "patch_stale" && r.platform == "windows"));
    }

    #[test]
    fn rejects_unknown_condition_and_bad_version() {
        let bad_condition = r#"
version: 1
checks:
  - id: x
    condition: not_exists
    category: 测试
    severity: high
    title: 标题
    advice: 建议
"#;
        assert!(parse_policy_document(bad_condition)
            .unwrap_err()
            .contains("condition"));
        let bad_version = "version: 2\nchecks: []\n";
        assert!(parse_policy_document(bad_version).is_err());
    }

    #[test]
    fn external_policy_loads_and_fingerprint_tracks_changes() {
        let dir = std::env::temp_dir().join(format!(
            "ransom-guard-posture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pdir = dir.join("posture");
        fs::create_dir_all(&pdir).unwrap();
        let doc = |title: &str| {
            format!(
                r#"
version: 1
checks:
  - id: custom
    condition: firewall_off
    category: 防护状态
    severity: high
    title: "{title}"
    advice: 建议
"#
            )
        };
        fs::write(pdir.join("custom.yaml"), doc("标题一")).unwrap();
        let first = load_policy_state(Some(&dir));
        assert_eq!(first.files_loaded, 1);
        assert_eq!(first.rules.len(), 1);
        assert_eq!(first.rules[0].title, "标题一");

        fs::write(pdir.join("custom.yaml"), doc("标题二")).unwrap();
        let second = load_policy_state(Some(&dir));
        assert_eq!(second.rules[0].title, "标题二");
        assert_ne!(first.fingerprint, second.fingerprint);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supports_enabled_flag_and_attack_normalization() {
        let doc = r#"
version: 1
checks:
  - id: custom
    condition: firewall_off
    category: 防护状态
    severity: critical
    title: 自定义标题
    advice: 自定义建议
    attack: ["t1562.004", "t1562.004"]
    enabled: false
"#;
        let rules = parse_policy_document(doc).unwrap();
        assert_eq!(rules.len(), 1);
        assert!(!rules[0].enabled);
        assert_eq!(rules[0].attack, vec!["T1562.004"]);
    }
}

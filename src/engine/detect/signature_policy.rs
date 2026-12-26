//! Santa 风格代码签名策略 / Santa-style code signature policy
//!
//! 策略文件位于外置 `rules/signature/*.yaml`，定义 `default_action` 与规则列表；
//! 规则类型按优先级从高到低：`binary` > `certificate` > `team_id` > `signing_id` > `cdhash` > `identifier`，
//! 同优先级 `deny` 胜出，未命中任何规则时采用 `default_action`。若未找到外置策略，
//! 使用内嵌默认策略兜底（默认放行，不产生误报）。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::Deserialize;

use crate::domain::{CodeSignature, Severity};

use super::registry::{discovered_rules_dir, file_fingerprint, DirFingerprint};
use super::schema::{normalize_attack, parse_severity};

/// 策略动作
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
}

impl Action {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" | "allowlist" | "allow_list" => Ok(Action::Allow),
            "deny" | "denylist" | "deny_list" | "block" => Ok(Action::Deny),
            other => Err(format!("未知签名策略动作: {other}")),
        }
    }
}

/// 规则匹配目标类型（决定优先级）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Binary,
    Certificate,
    TeamId,
    SigningId,
    CdHash,
    Identifier,
}

impl Target {
    /// 数值越小优先级越高（对齐 Santa 规则优先级）
    pub fn precedence(self) -> u8 {
        match self {
            Target::Binary => 0,
            Target::Certificate => 1,
            Target::TeamId => 2,
            Target::SigningId => 3,
            Target::CdHash => 4,
            Target::Identifier => 5,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Target::Binary => "binary",
            Target::Certificate => "certificate",
            Target::TeamId => "team_id",
            Target::SigningId => "signing_id",
            Target::CdHash => "cdhash",
            Target::Identifier => "identifier",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "binary" | "sha256" => Ok(Target::Binary),
            "certificate" | "cert" | "cert_sha256" | "certificate_sha256" => Ok(Target::Certificate),
            "team_id" | "teamid" | "team" => Ok(Target::TeamId),
            "signing_id" | "signingid" | "signing" => Ok(Target::SigningId),
            "cdhash" | "cd_hash" => Ok(Target::CdHash),
            "identifier" => Ok(Target::Identifier),
            other => Err(format!("未知签名规则类型: {other}")),
        }
    }
}

/// 单条签名策略规则
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureRule {
    pub target: Target,
    /// 规范化为小写的匹配值，支持 `*` / `?` 通配
    pub value: String,
    pub action: Action,
    pub title: String,
    pub severity: Severity,
    /// MITRE ATT&CK 技术编号
    pub attack: Vec<String>,
    /// 可选路径作用域：非空时仅路径匹配其中任一通配模式才生效
    pub paths: Vec<String>,
    /// 可选排除路径：路径匹配其中任一模式时规则不生效
    pub exclude_paths: Vec<String>,
}

impl SignatureRule {
    fn scope_matches(&self, path: Option<&str>) -> bool {
        if self.paths.is_empty() && self.exclude_paths.is_empty() {
            return true;
        }
        let Some(path) = path else {
            // 规则限定路径但调用方未提供路径时，保守判定不命中
            return false;
        };
        let p = path.to_ascii_lowercase();
        if self
            .exclude_paths
            .iter()
            .any(|pat| wildcard_match(&pat.to_ascii_lowercase(), &p))
        {
            return false;
        }
        if self.paths.is_empty() {
            return true;
        }
        self.paths
            .iter()
            .any(|pat| wildcard_match(&pat.to_ascii_lowercase(), &p))
    }

    fn matches(
        &self,
        sig: Option<&CodeSignature>,
        binary_sha256: Option<&str>,
        cert_sha256: Option<&str>,
        path: Option<&str>,
    ) -> bool {
        if !self.scope_matches(path) {
            return false;
        }
        match self.target {
            Target::Binary => binary_sha256
                .map(|h| wildcard_match(&self.value, &h.to_ascii_lowercase()))
                .unwrap_or(false),
            Target::Certificate => cert_sha256
                .map(|h| wildcard_match(&self.value, &h.to_ascii_lowercase()))
                .unwrap_or(false),
            Target::TeamId => sig
                .and_then(|s| s.team_id.as_deref())
                .map(|v| wildcard_match(&self.value, &v.to_ascii_lowercase()))
                .unwrap_or(false),
            Target::SigningId => sig
                .map(|s| {
                    !s.signing_id.is_empty()
                        && wildcard_match(&self.value, &s.signing_id.to_ascii_lowercase())
                })
                .unwrap_or(false),
            Target::CdHash => sig
                .and_then(|s| s.cd_hash.as_deref())
                .map(|v| wildcard_match(&self.value, &v.to_ascii_lowercase()))
                .unwrap_or(false),
            Target::Identifier => sig
                .map(|s| {
                    !s.identifier.is_empty()
                        && wildcard_match(&self.value, &s.identifier.to_ascii_lowercase())
                })
                .unwrap_or(false),
        }
    }
}

/// 代码签名策略
#[derive(Clone, Debug, PartialEq)]
pub struct SignaturePolicy {
    pub default_action: Action,
    pub rules: Vec<SignatureRule>,
}

/// 策略判定结果
#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation {
    pub action: Action,
    /// 命中的规则；None 表示未命中任何规则，采用 default_action
    pub rule: Option<SignatureRule>,
}

impl SignaturePolicy {
    /// 策略中是否包含 binary（SHA-256）规则，用于决定是否需要计算文件哈希
    pub fn has_binary_rules(&self) -> bool {
        self.rules.iter().any(|r| r.target == Target::Binary)
    }

    /// 策略中是否包含 certificate（叶子证书 SHA-256）规则，用于决定是否提取证书
    pub fn has_certificate_rules(&self) -> bool {
        self.rules.iter().any(|r| r.target == Target::Certificate)
    }

    /// 策略是否可能产生 deny 判定；全放行策略可整轮跳过检测，避免为每个进程拉起 codesign
    pub fn can_deny(&self) -> bool {
        self.default_action == Action::Deny
            || self.rules.iter().any(|r| r.action == Action::Deny)
    }

    /// 判定 deny 是否需要读取代码签名信息（仅按路径 / 哈希 / 证书即可判定的策略可跳过 codesign）
    pub fn needs_signature(&self) -> bool {
        if self.default_action == Action::Deny {
            return true;
        }
        self.rules.iter().any(|r| {
            r.action == Action::Deny
                && matches!(
                    r.target,
                    Target::TeamId | Target::SigningId | Target::CdHash | Target::Identifier
                )
        })
    }

    /// 对一份代码签名与（可选的）二进制 / 叶子证书 SHA-256 执行策略判定
    pub fn evaluate(
        &self,
        sig: Option<&CodeSignature>,
        binary_sha256: Option<&str>,
        cert_sha256: Option<&str>,
    ) -> Evaluation {
        self.evaluate_scoped(sig, binary_sha256, cert_sha256, None)
    }

    /// 带路径作用域的判定：规则配置了 `paths` / `exclude_paths` 时按路径过滤
    pub fn evaluate_scoped(
        &self,
        sig: Option<&CodeSignature>,
        binary_sha256: Option<&str>,
        cert_sha256: Option<&str>,
        path: Option<&str>,
    ) -> Evaluation {
        let mut best: Option<&SignatureRule> = None;
        for rule in &self.rules {
            if !rule.matches(sig, binary_sha256, cert_sha256, path) {
                continue;
            }
            best = Some(match best {
                None => rule,
                Some(cur) => {
                    let (nr, nc) = (rule.target.precedence(), cur.target.precedence());
                    if nr < nc
                        || (nr == nc && rule.action == Action::Deny && cur.action != Action::Deny)
                    {
                        rule
                    } else {
                        cur
                    }
                }
            });
        }
        match best {
            Some(rule) => Evaluation {
                action: rule.action,
                rule: Some(rule.clone()),
            },
            None => Evaluation {
                action: self.default_action,
                rule: None,
            },
        }
    }
}

/// 通配符匹配（支持 `*` 匹配任意长度、`?` 匹配单个字符，ASCII 大小写不敏感）
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Deserialize)]
struct RawPolicy {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    default_action: Option<String>,
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    #[serde(rename = "type", alias = "target")]
    kind: String,
    value: String,
    action: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    attack: Vec<String>,
    /// 兼容 Sigma 风格 tags（attack.t1553.002 → T1553.002）
    #[serde(default)]
    tags: Vec<String>,
    /// 可选路径作用域（通配符），非空时仅匹配这些路径
    #[serde(default, alias = "path")]
    paths: Vec<String>,
    /// 可选排除路径（通配符）
    #[serde(default)]
    exclude_paths: Vec<String>,
}

struct PolicyState {
    policy: Arc<SignaturePolicy>,
    errors: Vec<String>,
    files_loaded: usize,
    fingerprint: DirFingerprint,
}

const DEFAULT_POLICY_YAML: &str = include_str!("../../../rules/signature/macos.yaml");

static POLICY: RwLock<Option<Arc<PolicyState>>> = RwLock::new(None);

/// 当前生效的签名策略 / Current effective signature policy
pub fn policy() -> Arc<SignaturePolicy> {
    current().policy.clone()
}

/// 策略加载错误（外置文件解析失败等）
pub fn errors() -> Vec<String> {
    current().errors.clone()
}

/// 外置策略文件加载数量（0 表示使用内嵌默认策略）
pub fn files_loaded() -> usize {
    current().files_loaded
}

/// 强制重新加载签名策略，外置策略全部失效时保留上一版
pub fn reload() -> Result<usize, String> {
    let mut guard = POLICY.write().unwrap();
    let loaded = reload_from_dir(guard.as_deref())?;
    let count = loaded.policy.rules.len();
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
        .map(|d| !signature_files(d).is_empty())
        .unwrap_or(false);
    if external_present
        && loaded.files_loaded == 0
        && existing.map(|old| old.files_loaded > 0).unwrap_or(false)
    {
        let detail = if loaded.errors.is_empty() {
            "没有可解析的签名策略文件".to_string()
        } else {
            loaded.errors.join("；")
        };
        return Err(format!("签名策略热加载失败，保留当前策略: {detail}"));
    }
    Ok(loaded)
}

fn signature_files(dir: &Path) -> Vec<PathBuf> {
    let pdir = dir.join("signature");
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
    let files = signature_files(dir);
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
        let files = signature_files(dir);
        if !files.is_empty() {
            let mut rules = Vec::new();
            let mut default_action: Option<Action> = None;
            let mut errors = Vec::new();
            let mut loaded = 0usize;
            for file in files {
                match fs::read_to_string(&file) {
                    Ok(text) => match parse_policy_parts(&text) {
                        Ok((action, parsed)) => {
                            loaded += 1;
                            if default_action.is_none() {
                                default_action = action;
                            }
                            rules.extend(parsed);
                        }
                        Err(e) => errors.push(format!("{}: {e}", file.display())),
                    },
                    Err(e) => errors.push(format!("读取 {} 失败: {e}", file.display())),
                }
            }
            if loaded > 0 {
                return PolicyState {
                    policy: Arc::new(SignaturePolicy {
                        default_action: default_action.unwrap_or(Action::Allow),
                        rules,
                    }),
                    errors,
                    files_loaded: loaded,
                    fingerprint,
                };
            }
            // 外置策略全部解析失败时回退内嵌默认策略，并保留错误用于诊断
            let fallback = parse_policy_document(DEFAULT_POLICY_YAML)
                .unwrap_or(SignaturePolicy {
                    default_action: Action::Allow,
                    rules: Vec::new(),
                });
            return PolicyState {
                policy: Arc::new(fallback),
                errors,
                files_loaded: 0,
                fingerprint,
            };
        }
    }
    match parse_policy_document(DEFAULT_POLICY_YAML) {
        Ok(policy) => PolicyState {
            policy: Arc::new(policy),
            errors: Vec::new(),
            files_loaded: 0,
            fingerprint,
        },
        Err(e) => PolicyState {
            policy: Arc::new(SignaturePolicy {
                default_action: Action::Allow,
                rules: Vec::new(),
            }),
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

/// 解析策略文档为完整策略（default_action 缺省为 allow）
pub(crate) fn parse_policy_document(text: &str) -> Result<SignaturePolicy, String> {
    let (default_action, rules) = parse_policy_parts(text)?;
    Ok(SignaturePolicy {
        default_action: default_action.unwrap_or(Action::Allow),
        rules,
    })
}

fn parse_policy_parts(text: &str) -> Result<(Option<Action>, Vec<SignatureRule>), String> {
    let raw: RawPolicy =
        serde_yaml_ng::from_str(text).map_err(|e| format!("解析签名策略失败: {e}"))?;
    if let Some(v) = raw.version {
        if v != 1 {
            return Err(format!("不支持的签名策略版本: {v}"));
        }
    }
    let default_action = match raw.default_action {
        Some(ref v) if !v.trim().is_empty() => Some(Action::parse(v)?),
        _ => None,
    };
    let mut rules = Vec::with_capacity(raw.rules.len());
    for (idx, r) in raw.rules.into_iter().enumerate() {
        let target = Target::parse(&r.kind)?;
        let value = r.value.trim().to_ascii_lowercase();
        if value.is_empty() {
            return Err(format!("第 {} 条签名规则 value 为空", idx + 1));
        }
        let action = Action::parse(&r.action)?;
        let title = r
            .title
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| format!("{} {}", target.as_str(), value));
        let severity = match r.severity {
            Some(ref s) if !s.trim().is_empty() => parse_severity(s)?,
            _ => Severity::High,
        };
        let attack = normalize_attack(r.attack, r.tags);
        let norm_paths = |list: Vec<String>| -> Vec<String> {
            list.into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        };
        rules.push(SignatureRule {
            target,
            value,
            action,
            title,
            severity,
            attack,
            paths: norm_paths(r.paths),
            exclude_paths: norm_paths(r.exclude_paths),
        });
    }
    Ok((default_action, rules))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sig() -> CodeSignature {
        CodeSignature {
            identifier: "com.example.app".into(),
            team_id: Some("TEAM1".into()),
            signing_id: "TEAM1:com.example.app".into(),
            cd_hash: Some("aabbcc".into()),
            authorities: vec!["Developer ID Application: Example".into()],
            is_platform: false,
            is_adhoc: false,
        }
    }

    #[test]
    fn external_policy_loads_and_fingerprint_tracks_changes() {
        let dir = std::env::temp_dir().join(format!(
            "ransom-guard-signature-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pdir = dir.join("signature");
        fs::create_dir_all(&pdir).unwrap();
        let doc = |title: &str| {
            format!(
                r#"
version: 1
default_action: allow
rules:
  - type: team_id
    value: "TEAM1"
    action: deny
    title: "{title}"
"#
            )
        };
        fs::write(pdir.join("macos.yaml"), doc("拒绝团队一")).unwrap();
        let first = load_policy_state(Some(&dir));
        assert_eq!(first.files_loaded, 1);
        assert_eq!(first.policy.rules.len(), 1);
        assert_eq!(first.policy.rules[0].title, "拒绝团队一");

        fs::write(pdir.join("macos.yaml"), doc("拒绝团队二")).unwrap();
        let second = load_policy_state(Some(&dir));
        assert_eq!(second.policy.rules[0].title, "拒绝团队二");
        assert_ne!(first.fingerprint, second.fingerprint);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_policy_defaults_to_allow() {
        let policy = parse_policy_document(DEFAULT_POLICY_YAML).unwrap();
        assert_eq!(policy.default_action, Action::Allow);
        assert!(policy.rules.is_empty());
        assert!(!policy.has_binary_rules());
        let eval = policy.evaluate(None, None, None);
        assert_eq!(eval.action, Action::Allow);
        assert!(eval.rule.is_none());
    }

    #[test]
    fn precedence_and_same_priority_deny_wins() {
        let doc = r#"
version: 1
default_action: allow
rules:
  - type: identifier
    value: "com.apple.*"
    action: deny
    title: "拒绝 identifier"
  - type: cdhash
    value: "aabbcc"
    action: deny
    title: "拒绝 cdhash"
  - type: team_id
    value: "TEAM1"
    action: allow
    title: "允许团队"
  - type: signing_id
    value: "TEAM1:com.example.*"
    action: allow
    title: "允许签名 allow"
  - type: signing_id
    value: "TEAM1:com.example.app"
    action: deny
    title: "拒绝签名 deny"
"#;
        let policy = parse_policy_document(doc).unwrap();
        let sig = sample_sig();
        // team_id 优先级最高（高于 signing_id / cdhash / identifier）
        let eval = policy.evaluate(Some(&sig), None, None);
        assert_eq!(eval.action, Action::Allow);
        assert_eq!(eval.rule.unwrap().title, "允许团队");

        // 去掉 team_id 规则后，同优先级 signing_id 中 deny 胜出
        let mut policy2 = policy.clone();
        policy2.rules.retain(|r| r.target != Target::TeamId);
        let eval2 = policy2.evaluate(Some(&sig), None, None);
        assert_eq!(eval2.action, Action::Deny);
        assert_eq!(eval2.rule.unwrap().title, "拒绝签名 deny");

        // binary 优先级高于 team_id
        let mut policy3 = policy.clone();
        policy3.rules.push(SignatureRule {
            target: Target::Binary,
            value: "deadbeef*".into(),
            action: Action::Deny,
            title: "拒绝二进制".into(),
            severity: Severity::Critical,
            attack: vec!["T1553.002".into()],
            paths: Vec::new(),
            exclude_paths: Vec::new(),
        });
        let eval3 = policy3.evaluate(Some(&sig), Some("deadbeef1234"), None);
        assert_eq!(eval3.action, Action::Deny);
        assert_eq!(eval3.rule.unwrap().title, "拒绝二进制");
        // 未提供哈希时不命中 binary 规则
        let eval4 = policy3.evaluate(Some(&sig), None, None);
        assert_eq!(eval4.action, Action::Allow);
    }

    #[test]
    fn certificate_rule_precedes_team_id_and_matches_hash() {
        let doc = r#"
version: 1
default_action: allow
rules:
  - type: certificate
    value: "cafe*"
    action: deny
    title: "拒绝不受信证书"
  - type: team_id
    value: "TEAM1"
    action: allow
    title: "允许团队"
"#;
        let policy = parse_policy_document(doc).unwrap();
        assert!(policy.has_certificate_rules());
        let sig = sample_sig();
        // certificate 优先级高于 team_id
        let eval = policy.evaluate(Some(&sig), None, Some("cafebabe"));
        assert_eq!(eval.action, Action::Deny);
        assert_eq!(eval.rule.unwrap().title, "拒绝不受信证书");
        // 未提供证书哈希时不命中 certificate 规则，回落 team_id
        let eval2 = policy.evaluate(Some(&sig), None, None);
        assert_eq!(eval2.action, Action::Allow);
        assert_eq!(eval2.rule.unwrap().title, "允许团队");
    }

    #[test]
    fn path_scope_filters_rules() {
        let doc = r#"
version: 1
default_action: allow
rules:
  - type: team_id
    value: "TEAM1"
    action: deny
    title: "仅限制下载目录"
    paths:
      - "/Users/*/Downloads/*"
    exclude_paths:
      - "/Users/*/Downloads/trusted/*"
"#;
        let policy = parse_policy_document(doc).unwrap();
        let sig = sample_sig();
        // 命中 paths → deny
        let e1 = policy.evaluate_scoped(
            Some(&sig),
            None,
            None,
            Some("/Users/alice/Downloads/tool.app/Contents/MacOS/tool"),
        );
        assert_eq!(e1.action, Action::Deny);
        // 命中 exclude_paths → 规则不生效，回落 default allow
        let e2 = policy.evaluate_scoped(
            Some(&sig),
            None,
            None,
            Some("/Users/alice/Downloads/trusted/tool"),
        );
        assert_eq!(e2.action, Action::Allow);
        assert!(e2.rule.is_none());
        // 不在 paths 范围内 → allow
        let e3 = policy.evaluate_scoped(Some(&sig), None, None, Some("/Applications/tool"));
        assert_eq!(e3.action, Action::Allow);
        // 未提供路径时带作用域规则保守不命中
        let e4 = policy.evaluate(Some(&sig), None, None);
        assert_eq!(e4.action, Action::Allow);
        assert!(e4.rule.is_none());
    }

    #[test]
    fn wildcard_matching_handles_star_and_question() {
        assert!(wildcard_match("com.apple.*", "com.apple.ls"));
        assert!(wildcard_match("*:com.example.?pp", "team1:com.example.app"));
        assert!(!wildcard_match("com.apple.*", "com.example.app"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("exact", "EXACT"));
        assert!(!wildcard_match("", "x"));
    }

    #[test]
    fn default_deny_blocks_unsigned_binary() {
        let policy = SignaturePolicy {
            default_action: Action::Deny,
            rules: vec![SignatureRule {
                target: Target::TeamId,
                value: "team1".into(),
                action: Action::Allow,
                title: "允许团队".into(),
                severity: Severity::High,
                attack: Vec::new(),
                paths: Vec::new(),
                exclude_paths: Vec::new(),
            }],
        };
        // 未签名 → default deny
        let eval = policy.evaluate(None, None, None);
        assert_eq!(eval.action, Action::Deny);
        assert!(eval.rule.is_none());
        // 命中 allow 规则 → 放行
        let eval2 = policy.evaluate(Some(&sample_sig()), None, None);
        assert_eq!(eval2.action, Action::Allow);
    }

    #[test]
    fn policy_can_skip_signature_when_allow_only() {
        let allow_all =
            parse_policy_document("version: 1\ndefault_action: allow\nrules: []\n").unwrap();
        assert!(!allow_all.can_deny());
        assert!(!allow_all.needs_signature());

        let deny_by_path = parse_policy_document(
            "version: 1\ndefault_action: allow\nrules:\n  - type: identifier\n    value: \"com.evil.*\"\n    action: deny\n    paths: [\"/tmp/*\"]\n",
        )
        .unwrap();
        assert!(deny_by_path.can_deny());
        assert!(deny_by_path.needs_signature());

        let deny_binary = parse_policy_document(
            "version: 1\ndefault_action: allow\nrules:\n  - type: binary\n    value: \"abcd\"\n    action: deny\n",
        )
        .unwrap();
        assert!(deny_binary.can_deny());
        assert!(!deny_binary.needs_signature());

        let default_deny =
            parse_policy_document("version: 1\ndefault_action: deny\nrules: []\n").unwrap();
        assert!(default_deny.can_deny());
        assert!(default_deny.needs_signature());
    }

    #[test]
    fn rejects_invalid_policy_documents() {
        assert!(parse_policy_document("version: 2\nrules: []\n").is_err());
        assert!(parse_policy_document(
            "version: 1\nrules:\n  - type: nope\n    value: x\n    action: allow\n"
        )
        .is_err());
        assert!(parse_policy_document(
            "version: 1\nrules:\n  - type: team_id\n    value: x\n    action: maybe\n"
        )
        .is_err());
        assert!(parse_policy_document(
            "version: 1\nrules:\n  - type: team_id\n    value: \"\"\n    action: allow\n"
        )
        .is_err());
    }

    #[test]
    fn parses_tags_and_custom_severity() {
        let doc = r#"
version: 1
default_action: deny
rules:
  - type: binary
    value: "ABCDEF"
    action: deny
    severity: critical
    tags: ["attack.t1553.002"]
"#;
        let policy = parse_policy_document(doc).unwrap();
        assert_eq!(policy.default_action, Action::Deny);
        assert!(policy.has_binary_rules());
        assert_eq!(policy.rules[0].value, "abcdef");
        assert_eq!(policy.rules[0].severity, Severity::Critical);
        assert_eq!(policy.rules[0].attack, vec!["T1553.002"]);
    }
}

//! 规则 YAML 结构 / Rule YAML schema

use chrono::NaiveDate;
use serde::Deserialize;

use crate::domain::Severity;

use super::signature_policy::wildcard_match;

/// 单个规则文件解析结果
#[derive(Clone, Debug, PartialEq)]
pub struct RulesFile {
    pub version: u32,
    pub command_rules: Vec<CommandRule>,
    pub exceptions: Vec<RuleException>,
}

/// 命令行特征规则（Sigma 风格子集：pattern / title / severity / ATT&CK 标签）
#[derive(Clone, Debug, PartialEq)]
pub struct CommandRule {
    pub pattern: String,
    pub title: String,
    pub severity: Severity,
    /// MITRE ATT&CK 技术编号（如 T1490）
    pub attack: Vec<String>,
}

/// 规则例外（Falco exceptions / Sigma Filters 风格）/ Rule exception with audit metadata
#[derive(Clone, Debug, PartialEq)]
pub struct RuleException {
    /// 规则标题或 `*` 表示所有命令行规则
    pub rule: String,
    /// 进程名通配符，如 `my-helper` 或 `com.example.*`
    pub process: Option<String>,
    /// 可执行路径子串
    pub path_contains: Option<String>,
    /// 命令行子串
    pub cmd_contains: Option<String>,
    pub reason: String,
    pub owner: String,
    /// 过期 Unix 时间戳；None 表示长期有效
    pub expires_unix: Option<i64>,
}

impl RuleException {
    /// 是否仍生效 / Whether the exception has not expired
    pub fn is_active(&self) -> bool {
        match self.expires_unix {
            Some(ts) => chrono::Utc::now().timestamp() <= ts,
            None => true,
        }
    }

    /// 判断当前进程是否命中例外 / Match rule exception against process context
    pub fn matches(&self, rule_title: &str, name: &str, exe: &str, cmd_l: &str) -> bool {
        if !self.is_active() {
            return false;
        }
        if self.rule != "*" && !self.rule.eq_ignore_ascii_case(rule_title) {
            return false;
        }
        if let Some(pat) = &self.process {
            if !wildcard_match(pat, name) {
                return false;
            }
        }
        if let Some(path) = &self.path_contains {
            if !exe.to_ascii_lowercase().contains(path) {
                return false;
            }
        }
        if let Some(cmd) = &self.cmd_contains {
            if !cmd_l.contains(cmd) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Deserialize)]
struct RawRulesFile {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    command_rules: Vec<RawCommandRule>,
    #[serde(default)]
    exceptions: Vec<RawRuleException>,
}

#[derive(Debug, Deserialize)]
struct RawCommandRule {
    pattern: String,
    title: String,
    severity: String,
    #[serde(default)]
    attack: Vec<String>,
    /// 兼容 Sigma 风格 tags（attack.t1490 → T1490）
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawRuleException {
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    process: Option<String>,
    #[serde(default)]
    path_contains: Option<String>,
    #[serde(default)]
    cmd_contains: Option<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    expires_at: Option<String>,
}

/// 规范化 ATT&CK 标签：统一大写、去重，兼容 Sigma `attack.t1490` 写法
pub(crate) fn normalize_attack(attack: Vec<String>, tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in attack {
        let tag = raw.trim().to_ascii_uppercase();
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    for raw in tags {
        let low = raw.trim().to_ascii_lowercase();
        let tag = if let Some(rest) = low.strip_prefix("attack.") {
            rest.to_ascii_uppercase()
        } else if let Some(rest) = low.strip_prefix("attack:") {
            rest.to_ascii_uppercase()
        } else {
            continue;
        };
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

/// 解析单个 YAML 规则文档并校验字段
pub fn parse_rules_document(text: &str) -> Result<RulesFile, String> {
    let raw: RawRulesFile =
        serde_yaml_ng::from_str(text).map_err(|e| format!("YAML 解析失败: {e}"))?;
    let version = raw.version.unwrap_or(1);
    if version != 1 {
        return Err(format!("不支持的规则版本: {version}"));
    }
    let mut command_rules = Vec::with_capacity(raw.command_rules.len());
    for (idx, r) in raw.command_rules.into_iter().enumerate() {
        let pattern = r.pattern.trim().to_ascii_lowercase();
        let title = r.title.trim().to_string();
        if pattern.is_empty() {
            return Err(format!("第 {} 条规则 pattern 为空", idx + 1));
        }
        if title.is_empty() {
            return Err(format!("第 {} 条规则 title 为空", idx + 1));
        }
        let severity = parse_severity(&r.severity)?;
        let attack = normalize_attack(r.attack, r.tags);
        command_rules.push(CommandRule {
            pattern,
            title,
            severity,
            attack,
        });
    }
    let mut exceptions = Vec::with_capacity(raw.exceptions.len());
    for (idx, e) in raw.exceptions.into_iter().enumerate() {
        let rule = e
            .rule
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let process = e
            .process
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        let path_contains = e
            .path_contains
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        let cmd_contains = e
            .cmd_contains
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        if process.is_none() && path_contains.is_none() && cmd_contains.is_none() {
            return Err(format!(
                "第 {} 条例外必须至少指定 process / path_contains / cmd_contains 之一",
                idx + 1
            ));
        }
        let reason = e.reason.trim().to_string();
        if reason.is_empty() {
            return Err(format!("第 {} 条例外 reason 为空", idx + 1));
        }
        let owner = e
            .owner
            .trim()
            .to_string();
        let owner = if owner.is_empty() {
            "local".to_string()
        } else {
            owner
        };
        let expires_unix = match e.expires_at.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(parse_exception_expiry(s)?),
            _ => None,
        };
        exceptions.push(RuleException {
            rule,
            process,
            path_contains,
            cmd_contains,
            reason,
            owner,
            expires_unix,
        });
    }
    Ok(RulesFile {
        version,
        command_rules,
        exceptions,
    })
}

fn parse_exception_expiry(raw: &str) -> Result<i64, String> {
    if let Ok(ts) = raw.parse::<i64>() {
        return Ok(ts);
    }
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .map_err(|_| format!("例外 expires_at 非法（需 YYYY-MM-DD 或 Unix 秒）: {raw}"))?;
    Ok(date
        .and_hms_opt(23, 59, 59)
        .unwrap_or_else(|| date.and_hms_opt(0, 0, 0).unwrap())
        .and_utc()
        .timestamp())
}

pub(crate) fn parse_severity(raw: &str) -> Result<Severity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "info" => Ok(Severity::Info),
        other => Err(format!("未知 severity: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_command_rules_document() {
        let doc = r#"
version: 1
command_rules:
  - pattern: "VSSAdmin Delete Shadows"
    title: "删除卷影副本"
    severity: critical
  - pattern: "csrutil disable"
    title: "关闭 SIP"
    severity: high
"#;
        let parsed = parse_rules_document(doc).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.command_rules.len(), 2);
        assert_eq!(parsed.command_rules[0].pattern, "vssadmin delete shadows");
        assert_eq!(parsed.command_rules[0].severity, Severity::Critical);
        assert_eq!(parsed.command_rules[1].severity, Severity::High);
    }

    #[test]
    fn parses_attack_tags_and_sigma_style_tags() {
        let doc = r#"
version: 1
command_rules:
  - pattern: "vssadmin delete shadows"
    title: "删除卷影副本"
    severity: critical
    attack: ["T1490"]
    tags: ["attack.t1486", "attack.persistence"]
  - pattern: "csrutil disable"
    title: "关闭 SIP"
    severity: high
    tags: ["attack.t1562.001"]
"#;
        let parsed = parse_rules_document(doc).unwrap();
        assert_eq!(
            parsed.command_rules[0].attack,
            vec!["T1490", "T1486", "PERSISTENCE"]
        );
        assert_eq!(parsed.command_rules[1].attack, vec!["T1562.001"]);
    }

    #[test]
    fn rejects_invalid_rules() {
        assert!(parse_rules_document("command_rules: [").is_err());
        assert!(parse_rules_document(
            "version: 2\ncommand_rules: []\n"
        )
        .is_err());
        assert!(parse_rules_document(
            "version: 1\ncommand_rules:\n  - pattern: x\n    title: t\n    severity: unknown\n"
        )
        .is_err());
        assert!(parse_rules_document(
            "version: 1\ncommand_rules:\n  - pattern: \"\"\n    title: t\n    severity: high\n"
        )
        .is_err());
    }

    #[test]
    fn parses_rule_exceptions_with_scope_and_expiry() {
        let doc = r#"
version: 1
exceptions:
  - rule: "osascript 执行 Shell 脚本"
    process: "my-helper*"
    path_contains: "/opt/company"
    cmd_contains: "do shell script"
    reason: "内部自动化脚本"
    owner: "IT"
    expires_at: "2099-12-31"
  - rule: "*"
    process: "legacy-tool"
    reason: "已确认的旧版工具"
    expires_at: "2020-01-01"
"#;
        let parsed = parse_rules_document(doc).unwrap();
        assert_eq!(parsed.exceptions.len(), 2);
        let first = &parsed.exceptions[0];
        assert!(first.is_active());
        assert_eq!(first.owner, "IT");
        assert!(first.matches(
            "osascript 执行 Shell 脚本",
            "my-helper-agent",
            "/opt/company/bin/my-helper-agent",
            "osascript -e 'do shell script id'"
        ));
        assert!(!first.matches(
            "osascript 执行 Shell 脚本",
            "my-helper-agent",
            "/tmp/my-helper-agent",
            "osascript -e 'do shell script id'"
        ));
        assert!(!first.matches(
            "其它规则",
            "my-helper-agent",
            "/opt/company/bin/my-helper-agent",
            "osascript -e 'do shell script id'"
        ));
        assert!(!parsed.exceptions[1].is_active());
        assert!(!parsed.exceptions[1].matches("任意规则", "legacy-tool", "/tmp/legacy-tool", ""));
    }

    #[test]
    fn rejects_invalid_rule_exceptions() {
        assert!(parse_rules_document(
            "version: 1\nexceptions:\n  - rule: x\n    reason: test\n"
        )
        .is_err());
        assert!(parse_rules_document(
            "version: 1\nexceptions:\n  - rule: x\n    process: y\n"
        )
        .is_err());
        assert!(parse_rules_document(
            "version: 1\nexceptions:\n  - rule: x\n    process: y\n    reason: test\n    expires_at: not-a-date\n"
        )
        .is_err());
    }
}

//! 规则 YAML 结构 / Rule YAML schema

use serde::Deserialize;

use crate::model::Severity;

/// 单个规则文件解析结果
#[derive(Clone, Debug, PartialEq)]
pub struct RulesFile {
    pub version: u32,
    pub command_rules: Vec<CommandRule>,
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

#[derive(Debug, Deserialize)]
struct RawRulesFile {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    command_rules: Vec<RawCommandRule>,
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
    Ok(RulesFile {
        version,
        command_rules,
    })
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
}

//! 代码签名规则检测 / Code signature policy detection
//!
//! 对齐 Santa 的 Binary / Certificate / TeamID / SigningID / CDHash / Identifier 规则：
//! - 快照检测：遍历进程可执行文件执行策略判定
//! - ESF exec / mmap / AUTH_EXEC 事件：复用 `check_path` / `check_path_with_sig`
//! 仅在支持代码签名读取的平台（macOS）生效，策略默认放行不产生误报。

use crate::engine::respond::policy::Action;
use crate::util::text::truncate;
use crate::domain::*;
use crate::platform;

use super::engine::{mark, push_alert_with_attack};
use super::signature_policy::{self, Action as SigAction, SignaturePolicy};
use crate::engine::state::Shared;

/// 单次签名策略命中的结果（供快照检测与 ESF exec 事件复用）
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureFinding {
    /// 命中规则键（用于告警去重）
    pub rule_key: String,
    pub title: String,
    pub severity: Severity,
    pub detail: String,
    pub attack: Vec<String>,
}

/// 检查单个可执行文件路径；仅当策略判定为 deny 时返回发现
pub fn check_path(
    policy: &SignaturePolicy,
    pid: u32,
    name: &str,
    path: &str,
) -> Option<SignatureFinding> {
    check_path_with_sig(policy, pid, name, path, None)
}

/// 检查单个可执行文件路径，可传入 ESF 事件自带的签名信息（免去 codesign 调用）
pub fn check_path_with_sig(
    policy: &SignaturePolicy,
    pid: u32,
    name: &str,
    path: &str,
    provided_sig: Option<&CodeSignature>,
) -> Option<SignatureFinding> {
    if !platform::signature_supported() {
        return None;
    }
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    let inspected = if provided_sig.is_some() || !policy.needs_signature() {
        None
    } else {
        platform::inspect_code_signature(path)
    };
    let sig = provided_sig.cloned().or(inspected);
    // 仅当策略包含 binary / certificate 规则时才计算文件或证书哈希，避免常态扫描产生磁盘 IO
    let hash = if policy.has_binary_rules() {
        platform::binary_sha256(path)
    } else {
        None
    };
    let cert_hash = if policy.has_certificate_rules() {
        platform::leaf_cert_sha256(path)
    } else {
        None
    };
    let eval = policy.evaluate_scoped(
        sig.as_ref(),
        hash.as_deref(),
        cert_hash.as_deref(),
        Some(path),
    );
    if eval.action != SigAction::Deny {
        return None;
    }
    let (rule_key, title, severity, attack) = match &eval.rule {
        Some(r) => (
            format!("{}:{}", r.target.as_str(), r.value),
            r.title.clone(),
            r.severity,
            r.attack.clone(),
        ),
        None => (
            "default_deny".to_string(),
            "未命中签名白名单".to_string(),
            Severity::High,
            vec!["T1553.002".to_string()],
        ),
    };
    let sig_desc = match &sig {
        Some(s) => format!(
            "signing_id={} team_id={} cdhash={}",
            s.signing_id,
            s.team_id.as_deref().unwrap_or("-"),
            s.cd_hash.as_deref().unwrap_or("-")
        ),
        None => "未签名或无法读取签名".to_string(),
    };
    let hash_desc = hash
        .as_deref()
        .map(|h| format!(" sha256={}", truncate(h, 16)))
        .unwrap_or_default();
    let cert_desc = cert_hash
        .as_deref()
        .map(|h| format!(" cert_sha256={}", truncate(h, 16)))
        .unwrap_or_default();
    let detail = format!(
        "PID {} {} | {} | {}{}{}",
        pid,
        name,
        truncate(path, 200),
        sig_desc,
        hash_desc,
        cert_desc
    );
    Some(SignatureFinding {
        rule_key,
        title,
        severity,
        detail,
        attack,
    })
}

/// 对快照中的全部进程执行代码签名策略检测
pub fn evaluate(s: &mut Shared, snap: &Snapshot, actions: &mut Vec<Action>) {
    if !platform::signature_supported() {
        return;
    }
    let policy = signature_policy::policy();
    // 默认策略为全放行时直接跳过：避免首轮扫描为每个进程拉起 codesign 子进程造成启动卡顿
    if !policy.can_deny() {
        return;
    }
    for p in &snap.procs {
        let Some(path) = p.executable_path.as_deref() else {
            continue;
        };
        if let Some(f) = check_path(policy.as_ref(), p.process_id, &p.name, path) {
            push_alert_with_attack(
                s,
                actions,
                f.severity,
                "签名校验",
                &format!("签名策略拦截: {}", f.title),
                &f.detail,
                Some(p.process_id),
                None,
                format!("sig:{}:{}:{}", p.process_id, f.rule_key, path),
                f.attack,
            );
            mark(s, p.process_id, &format!("签名策略: {}", f.title));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::detect::signature_policy::parse_policy_document;

    #[test]
    fn policy_decision_works_for_system_binary_on_macos() {
        if !platform::signature_supported() {
            return;
        }
        // /bin/ls 为 Apple 平台签名二进制，identifier=com.apple.ls
        let deny_all = parse_policy_document("version: 1\ndefault_action: deny\nrules: []\n").unwrap();
        let hit = check_path(&deny_all, 4242, "ls", "/bin/ls").expect("白名单模式应拦截未授权二进制");
        assert_eq!(hit.rule_key, "default_deny");
        assert_eq!(hit.attack, vec!["T1553.002"]);
        assert!(hit.detail.contains("com.apple.ls"));

        let allow_apple = parse_policy_document(
            "version: 1\ndefault_action: deny\nrules:\n  - type: identifier\n    value: \"com.apple.*\"\n    action: allow\n    title: \"允许 Apple 平台程序\"\n",
        )
        .unwrap();
        assert!(check_path(&allow_apple, 4242, "ls", "/bin/ls").is_none());
    }
}

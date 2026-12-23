//! macOS EndpointSecurity 事件流 / EndpointSecurity event feed
//!
//! 原生 ESF 客户端需要 Apple 特批的 `com.apple.developer.endpoint-security.client`
//! entitlement；未具备时通过 `--esf-feed <path>`（或环境变量 `RANSOM_GUARD_ESF_FEED`）
//! 接入外部已授权 ESF 采集端输出的 JSONL 事件流（文件、FIFO 或 `-` 表示 stdin）。
//!
//! 事件能力对齐 Santa：
//! - `exec`：代码签名策略（Binary / Certificate / TeamID / SigningID / CDHash / Identifier，
//!   支持事件自带签名字段免去 codesign 调用）与命令行规则检测
//! - `mmap`：可执行内存映射的签名策略与可疑目录检测
//! - `rename` / `write` / `unlink`：诱饵蜜罐完整性校验、勒索后缀命中与文件熵采样
//! - `auth_*`：文件操作拦截决策，`auth_exec` 按代码签名策略返回 allow / deny

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::constants::limits::{ENTROPY_SAMPLE_BYTES, ENTROPY_THRESHOLD};
use crate::core::detect::signature_policy::SignaturePolicy;
use crate::core::detect::{registry, rules_signature, signature_policy};
use crate::core::respond::file_guard::{self, GuardDecision};
use crate::core::util::file::sample_file_entropy;
use crate::core::util::text::truncate;
use crate::core::util::time::now_hms;
use crate::core::detect::ransom_behavior::OpKind;
use crate::core::watch::behavior_feed;
use crate::core::watch::canary::{is_canary_path, resolve_process_for_pid, verify_canary};
use crate::core::watch::filters::{
    normalize_extensions, suspicious_extension, ten_min_bucket,
};
use crate::model::*;
use crate::platform;

/// 规范化后的 ESF 事件
#[derive(Clone, Debug, PartialEq)]
pub enum EsfEvent {
    /// 进程执行（NOTIFY_EXEC）
    Exec {
        pid: u32,
        ppid: u32,
        path: String,
        args: Vec<String>,
        /// 事件自带的签名信息（可选，来自外部 ESF 客户端）
        signing: Option<CodeSignature>,
    },
    /// 可执行内存映射（NOTIFY_MMAP，仅保留可执行映射）
    Mmap { pid: u32, path: String },
    /// 文件重命名（NOTIFY_RENAME）
    Rename {
        pid: u32,
        path: String,
        target: String,
    },
    /// 文件删除（NOTIFY_UNLINK）
    Unlink { pid: u32, path: String },
    /// 文件写入（NOTIFY_WRITE / 写模式 open / 已修改 close）
    Write { pid: u32, path: String },
    /// 文件系统挂载 / 卸载（NOTIFY_MOUNT / NOTIFY_UNMOUNT）
    Mount {
        pid: u32,
        path: String,
        unmount: bool,
    },
    /// 进程 fork（NOTIFY_FORK）：`pid` 为父进程，`child_pid` 为子进程
    Fork { pid: u32, child_pid: u32 },
    /// 进程退出（NOTIFY_EXIT）
    Exit { pid: u32 },
    /// 文件操作授权请求（AUTH_WRITE / AUTH_RENAME / AUTH_UNLINK / AUTH_OPEN / AUTH_EXEC 等）
    ///
    /// 需要返回 allow / deny 决策，由外部已授权 ESF 客户端在内核态强制执行
    Auth {
        id: u64,
        pid: u32,
        /// open / write / create / rename / unlink / exec 等（小写）
        action: String,
        path: String,
        /// rename 的目标路径
        target: Option<String>,
        /// auth_exec 事件自带的签名信息（可选）
        signing: Option<CodeSignature>,
    },
}

/// 将决策编码为响应 JSONL（回传给 ESF 客户端）
pub fn format_response(id: u64, decision: &GuardDecision) -> String {
    serde_json::json!({
        "id": id,
        "action": if decision.allow { "allow" } else { "deny" },
        "reason": decision.reason,
    })
    .to_string()
}

fn field_str(v: &serde_json::Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = v.get(*key).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn field_u32(v: &serde_json::Value, keys: &[&str]) -> u32 {
    for key in keys {
        if let Some(x) = v.get(*key) {
            if let Some(n) = x.as_u64() {
                return n as u32;
            }
            if let Some(s) = x.as_str() {
                if let Ok(n) = s.trim().parse::<u32>() {
                    return n;
                }
            }
        }
    }
    0
}

fn field_u64(v: &serde_json::Value, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(x) = v.get(*key) {
            if let Some(n) = x.as_u64() {
                return Some(n);
            }
            if let Some(s) = x.as_str() {
                if let Ok(n) = s.trim().parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn field_bool(v: &serde_json::Value, keys: &[&str]) -> bool {
    for key in keys {
        if let Some(x) = v.get(*key) {
            if let Some(b) = x.as_bool() {
                return b;
            }
            if let Some(s) = x.as_str() {
                let s = s.trim().to_ascii_lowercase();
                if s == "true" || s == "yes" || s == "1" {
                    return true;
                }
            }
        }
    }
    false
}

/// 从 exec 事件中提取外部 ESF 客户端提供的签名信息（TeamID / SigningID / CDHash / Identifier）
fn field_signing(v: &serde_json::Value) -> Option<CodeSignature> {
    let team_id = field_str(v, &["team_id", "team_identifier", "teamid"]);
    let mut signing_id = field_str(v, &["signing_id", "signingid"]);
    let cd_hash = field_str(v, &["cd_hash", "cdhash"]).map(|s| s.to_ascii_lowercase());
    let identifier = field_str(v, &["identifier", "signing_identifier"]).unwrap_or_default();
    let authorities = match v.get("authorities") {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    let is_platform = field_bool(v, &["is_platform", "platform"])
        || signing_id
            .as_deref()
            .map(|s| s.to_ascii_lowercase().starts_with("platform:"))
            .unwrap_or(false);
    let is_adhoc = field_bool(v, &["is_adhoc", "adhoc"])
        || field_str(v, &["signature"])
            .map(|s| s.eq_ignore_ascii_case("adhoc"))
            .unwrap_or(false);
    if team_id.is_none() && signing_id.is_none() && cd_hash.is_none() && identifier.is_empty() {
        return None;
    }
    if signing_id.is_none() {
        signing_id = Some(if let Some(team) = &team_id {
            format!("{team}:{identifier}")
        } else if is_platform {
            format!("platform:{identifier}")
        } else {
            identifier.clone()
        });
    }
    Some(CodeSignature {
        identifier,
        team_id,
        signing_id: signing_id.unwrap_or_default(),
        cd_hash,
        authorities,
        is_platform,
        is_adhoc,
    })
}

fn field_args(v: &serde_json::Value) -> Vec<String> {
    match v.get("args").or_else(|| v.get("argv")) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|x| match x {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Some(serde_json::Value::String(s)) => {
            s.split_whitespace().map(|x| x.to_string()).collect()
        }
        _ => Vec::new(),
    }
}

/// 解析单行 JSONL 事件；`Ok(None)` 表示可忽略事件（空行、只读 open 等）
pub fn parse_line(line: &str) -> Result<Option<EsfEvent>, String> {
    let text = line.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let raw_type = v
        .get("event")
        .or_else(|| v.get("type"))
        .or_else(|| v.get("event_type"))
        .and_then(|x| x.as_str())
        .ok_or_else(|| "缺少 event 字段".to_string())?;
    let raw_kind = raw_type.trim().to_ascii_lowercase();
    let mut stripped = raw_kind.as_str();
    for prefix in ["es_event_type_", "es_event_"] {
        stripped = stripped.strip_prefix(prefix).unwrap_or(stripped);
    }
    let is_auth = stripped.starts_with("auth");
    let mut kind = stripped;
    if let Some(rest) = kind.strip_prefix("auth_") {
        kind = rest;
    } else if kind == "auth" {
        kind = "";
    }
    let kind = kind.strip_prefix("notify_").unwrap_or(kind);

    let pid = field_u32(&v, &["pid", "process_id"]);
    if is_auth {
        let id = field_u64(&v, &["id", "seq", "event_id", "auth_id"])
            .ok_or_else(|| "auth 事件缺少 id".to_string())?;
        let action = if kind.is_empty() {
            field_str(&v, &["action", "op", "operation", "mode"])
                .unwrap_or_else(|| "write".into())
                .to_ascii_lowercase()
        } else if kind == "open" {
            field_str(&v, &["action", "mode"])
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| kind.to_string())
        } else {
            kind.to_string()
        };
        if action.contains("rename") {
            let path = field_str(&v, &["path", "source", "src", "old_path"])
                .ok_or_else(|| "auth rename 事件缺少 path".to_string())?;
            let target = field_str(&v, &["target", "dest", "dst", "new_path", "to"])
                .ok_or_else(|| "auth rename 事件缺少 target".to_string())?;
            return Ok(Some(EsfEvent::Auth {
                id,
                pid,
                action,
                path,
                target: Some(target),
                signing: None,
            }));
        }
        if action.contains("exec") {
            let path = field_str(&v, &["path", "executable", "target"])
                .ok_or_else(|| "auth exec 事件缺少 path".to_string())?;
            return Ok(Some(EsfEvent::Auth {
                id,
                pid,
                action,
                path,
                target: None,
                signing: field_signing(&v),
            }));
        }
        let path = field_str(&v, &["path", "target", "file"])
            .ok_or_else(|| "auth 事件缺少 path".to_string())?;
        return Ok(Some(EsfEvent::Auth {
            id,
            pid,
            action,
            path,
            target: None,
            signing: None,
        }));
    }
    match kind {
        "exec" => {
            let path = field_str(&v, &["path", "executable", "target"])
                .ok_or_else(|| "exec 事件缺少 path".to_string())?;
            Ok(Some(EsfEvent::Exec {
                pid,
                ppid: field_u32(&v, &["ppid", "parent_pid"]),
                path,
                args: field_args(&v),
                signing: field_signing(&v),
            }))
        }
        "mmap" => {
            let path = field_str(&v, &["path", "target", "file"])
                .ok_or_else(|| "mmap 事件缺少 path".to_string())?;
            let prot = field_str(&v, &["protection", "prot", "flags"])
                .unwrap_or_default()
                .to_ascii_lowercase();
            let executable = v
                .get("executable")
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
                || prot.is_empty()
                || prot.contains("exec")
                || prot.contains('x');
            if !executable {
                return Ok(None);
            }
            Ok(Some(EsfEvent::Mmap { pid, path }))
        }
        "rename" => {
            let path = field_str(&v, &["path", "source", "src", "old_path"])
                .ok_or_else(|| "rename 事件缺少 path".to_string())?;
            let target = field_str(&v, &["target", "dest", "dst", "new_path", "to"])
                .ok_or_else(|| "rename 事件缺少 target".to_string())?;
            Ok(Some(EsfEvent::Rename { pid, path, target }))
        }
        "unlink" | "remove" | "delete" => {
            let path = field_str(&v, &["path", "target", "file"])
                .ok_or_else(|| "unlink 事件缺少 path".to_string())?;
            Ok(Some(EsfEvent::Unlink { pid, path }))
        }
        "write" | "create" => {
            let path = field_str(&v, &["path", "target", "file"])
                .ok_or_else(|| "write 事件缺少 path".to_string())?;
            Ok(Some(EsfEvent::Write { pid, path }))
        }
        "close" => {
            // 仅关注已修改文件的关闭事件（NOTIFY_CLOSE modified=true）
            let modified = v
                .get("modified")
                .and_then(|x| x.as_bool())
                .unwrap_or_else(|| field_bool(&v, &["modified", "written"]));
            if !modified {
                return Ok(None);
            }
            let path = field_str(&v, &["path", "target", "file"])
                .ok_or_else(|| "close 事件缺少 path".to_string())?;
            Ok(Some(EsfEvent::Write { pid, path }))
        }
        "mount" | "unmount" => {
            let path = field_str(&v, &["path", "mount_point", "target"])
                .unwrap_or_else(|| "/".to_string());
            Ok(Some(EsfEvent::Mount {
                pid,
                path,
                unmount: kind == "unmount",
            }))
        }
        "fork" => {
            let parent = field_u32(&v, &["parent_pid", "ppid", "pid"]);
            let nested_child = v
                .get("child")
                .and_then(|c| c.get("pid"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as u32;
            let child = field_u32(&v, &["child_pid", "new_pid", "child"]).max(nested_child);
            if child == 0 {
                return Err("fork 事件缺少 child_pid".to_string());
            }
            Ok(Some(EsfEvent::Fork {
                pid: parent,
                child_pid: child,
            }))
        }
        "exit" => {
            let pid = field_u32(&v, &["pid", "process_id"]);
            if pid == 0 {
                return Err("exit 事件缺少 pid".to_string());
            }
            Ok(Some(EsfEvent::Exit { pid }))
        }
        "open" => {
            let action = field_str(&v, &["action", "mode"])
                .unwrap_or_default()
                .to_ascii_lowercase();
            if action.contains("write") || action.contains("create") || action.contains("modify") {
                let path = field_str(&v, &["path", "target", "file"])
                    .ok_or_else(|| "open 事件缺少 path".to_string())?;
                Ok(Some(EsfEvent::Write { pid, path }))
            } else {
                // 只读访问忽略，避免 Spotlight / 备份扫描误报
                Ok(None)
            }
        }
        other => Err(format!("不支持的事件类型: {other}")),
    }
}

/// 处理单条 ESF 事件（写入告警并刷新风险分）
pub fn handle_event(shared: &Arc<Mutex<Shared>>, event: &EsfEvent) {
    let _ = handle_event_decide(shared, event);
}

/// 把事件写入共享环形缓冲，供「进程行为」页签的时间线按 PID 过滤
fn record_proc_event(shared: &Arc<Mutex<Shared>>, event: &EsfEvent) {
    let (pid, kind, detail) = match event {
        EsfEvent::Exec { pid, path, args, .. } => {
            let mut detail = path.clone();
            if !args.is_empty() {
                detail.push(' ');
                detail.push_str(&args.join(" "));
            }
            (*pid, "exec".to_string(), truncate(&detail, 240))
        }
        EsfEvent::Mmap { pid, path } => (*pid, "mmap".to_string(), path.clone()),
        EsfEvent::Rename { pid, path, target } => {
            (*pid, "rename".to_string(), format!("{path} → {target}"))
        }
        EsfEvent::Unlink { pid, path } => (*pid, "unlink".to_string(), path.clone()),
        EsfEvent::Write { pid, path } => (*pid, "write".to_string(), path.clone()),
        EsfEvent::Mount {
            pid,
            path,
            unmount,
        } => (
            *pid,
            if *unmount { "umount" } else { "mount" }.to_string(),
            path.clone(),
        ),
        EsfEvent::Fork { pid, child_pid } => (
            *pid,
            "fork".to_string(),
            format!("派生子进程 PID {child_pid}"),
        ),
        EsfEvent::Exit { pid } => (*pid, "exit".to_string(), String::new()),
        EsfEvent::Auth {
            pid,
            action,
            path,
            target,
            ..
        } => {
            let detail = match target {
                Some(t) => format!("{path} → {t}"),
                None => path.clone(),
            };
            (*pid, action.to_ascii_lowercase(), detail)
        }
    };
    let mut s = shared.lock().unwrap();
    if s.esf_events.len() >= crate::constants::limits::MAX_PROC_EVENTS {
        s.esf_events.pop_front();
    }
    s.esf_events
        .push_back(crate::model::ProcEvent::new(pid, now_hms(), kind, detail));
}

/// 处理单条 ESF 事件；AUTH 事件返回 allow / deny 决策
pub fn handle_event_decide(
    shared: &Arc<Mutex<Shared>>,
    event: &EsfEvent,
) -> Option<GuardDecision> {
    record_proc_event(shared, event);
    let decision = match event {
        EsfEvent::Exec {
            pid,
            path,
            args,
            signing,
            ..
        } => {
            let before = shared.lock().unwrap().alerts.first().map(|a| a.id).unwrap_or(0);
            handle_exec(shared, *pid, path, args, signing.as_ref());
            let (hits, procs) = {
                let s = shared.lock().unwrap();
                let hits = behavior_feed::precursor_hits(&s, before);
                let procs = if hits.is_empty() { Vec::new() } else { s.procs.clone() };
                (hits, procs)
            };
            behavior_feed::prime_precursors(&hits, &procs);
            None
        }
        EsfEvent::Mmap { pid, path } => {
            handle_mmap(shared, *pid, path);
            None
        }
        EsfEvent::Mount {
            pid,
            path,
            unmount,
        } => {
            handle_mount(shared, *pid, path, *unmount);
            None
        }
        EsfEvent::Fork { pid, child_pid } => {
            let mut s = shared.lock().unwrap();
            if s.esf_parents.len() > 8192 {
                s.esf_parents.clear();
            }
            s.esf_parents.insert(*child_pid, *pid);
            None
        }
        EsfEvent::Exit { pid } => {
            {
                let mut s = shared.lock().unwrap();
                s.esf_parents.remove(pid);
            }
            behavior_feed::forget_pid(*pid);
            None
        }
        EsfEvent::Rename { pid, path, target } => {
            handle_file_event(shared, *pid, path, "rename", Some(target));
            behavior_feed::submit_pid_event(shared, *pid, OpKind::Rename, path, Some(target));
            None
        }
        EsfEvent::Unlink { pid, path } => {
            handle_file_event(shared, *pid, path, "unlink", None);
            behavior_feed::submit_pid_event(shared, *pid, OpKind::Delete, path, None);
            None
        }
        EsfEvent::Write { pid, path } => {
            handle_file_event(shared, *pid, path, "write", None);
            behavior_feed::submit_pid_event(shared, *pid, OpKind::Write, path, None);
            None
        }
        EsfEvent::Auth {
            pid,
            action,
            path,
            target,
            signing,
            ..
        } => Some(handle_auth(
            shared,
            *pid,
            action,
            path,
            target.as_deref(),
            signing.as_ref(),
        )),
    };
    {
        let mut s = shared.lock().unwrap();
        s.esf_stats.processed += 1;
        s.esf_stats.touch();
        match event {
            EsfEvent::Exec { .. } => s.esf_stats.exec_events += 1,
            EsfEvent::Auth { .. } => match &decision {
                Some(d) if d.allow => s.esf_stats.auth_allowed += 1,
                Some(_) => s.esf_stats.auth_denied += 1,
                None => {}
            },
            EsfEvent::Fork { .. } | EsfEvent::Exit { .. } => {}
            _ => s.esf_stats.file_events += 1,
        }
    }
    decision
}

/// 基于 ESF fork 事件维护的 PID→父 PID 映射，生成简短进程链描述
fn lineage_desc(s: &Shared, pid: u32) -> String {
    let mut chain: Vec<u32> = Vec::new();
    let mut cur = pid;
    for _ in 0..4 {
        let Some(parent) = s.esf_parents.get(&cur).copied() else {
            break;
        };
        if parent == 0 || parent == cur || chain.contains(&parent) {
            break;
        }
        chain.push(parent);
        cur = parent;
    }
    if chain.is_empty() {
        return String::new();
    }
    let names: Vec<String> = chain
        .iter()
        .map(|p| {
            s.procs
                .iter()
                .find(|x| x.process_id == *p)
                .map(|x| format!("{} ({})", x.name, p))
                .unwrap_or_else(|| format!("PID {p}"))
        })
        .collect();
    format!(" | 进程链: {} -> PID {}", names.join(" -> "), pid)
}

/// 判定 AUTH_EXEC 是否放行：按 Santa 风格代码签名策略（TeamID / CDHash / Binary / Certificate 等）
pub fn decide_exec_with_policy(
    settings: &Settings,
    policy: &SignaturePolicy,
    pid: u32,
    path: &str,
) -> GuardDecision {
    decide_exec_with_sig(settings, policy, pid, path, None)
}

/// 判定 AUTH_EXEC 是否放行，可传入事件自带的签名信息（免去 codesign 调用）
pub fn decide_exec_with_sig(
    settings: &Settings,
    policy: &SignaturePolicy,
    pid: u32,
    path: &str,
    signing: Option<&CodeSignature>,
) -> GuardDecision {
    if !settings.shield_enabled {
        return GuardDecision::allow("实时防护已暂停");
    }
    if !settings.exec_guard_enabled {
        return GuardDecision::allow("执行拦截未启用");
    }
    if !platform::signature_supported() {
        return GuardDecision::allow("当前平台不支持代码签名读取");
    }
    let path = path.trim();
    if path.is_empty() {
        return GuardDecision::allow("路径为空");
    }
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path);
    match rules_signature::check_path_with_sig(policy, pid, name, path, signing) {
        Some(f) => GuardDecision::deny(format!("签名策略拒绝: {}", f.title)),
        None => GuardDecision::allow("未命中签名拒绝规则"),
    }
}

fn handle_auth(
    shared: &Arc<Mutex<Shared>>,
    pid: u32,
    action: &str,
    path: &str,
    target: Option<&str>,
    signing: Option<&CodeSignature>,
) -> GuardDecision {
    let settings = { shared.lock().unwrap().settings.clone() };
    let action_l = action.to_ascii_lowercase();
    let is_exec = action_l.contains("exec");
    let decision = if is_exec {
        let policy = signature_policy::policy();
        decide_exec_with_sig(&settings, policy.as_ref(), pid, path, signing)
    } else {
        file_guard::decide(&settings, pid, action, path, target)
    };
    let canary_path: Option<String> = {
        let p = path.trim();
        let t = target.map(str::trim).filter(|x| !x.is_empty());
        if is_canary_path(Path::new(p)) {
            Some(p.to_string())
        } else if let Some(t) = t {
            if is_canary_path(Path::new(t)) {
                Some(t.to_string())
            } else {
                None
            }
        } else {
            None
        }
    };
    let is_read_like = ["open", "read", "access", "stat"]
        .iter()
        .any(|k| action_l.contains(k));

    if !decision.allow {
        let bucket = ten_min_bucket();
        let target_desc = target
            .map(|t| format!(" -> {}", truncate(t, 200)))
            .unwrap_or_default();
        let (category, title, dedup, attack, danger_reason) = if is_exec {
            (
                "签名校验",
                "ESF AUTH_EXEC 已阻止未授权程序执行",
                format!("esf:auth:exec:{}:{}:{}", pid, truncate(path, 80), bucket),
                vec!["T1553.002".into()],
                "执行拦截",
            )
        } else {
            (
                "文件",
                "文件驱动拦截: 已阻断勒索文件操作",
                format!("esf:auth:{}:{}:{}", pid, truncate(path, 80), bucket),
                vec!["T1486".into()],
                "文件驱动拦截",
            )
        };
        let mut s = shared.lock().unwrap();
        let (attacker, attacker_detail) = resolve_process_for_pid(&s.procs, pid);
        let lineage = lineage_desc(&s, pid);
        let detail = format!(
            "ESF AUTH 已拦截 | 操作: {} | 进程: {} (PID {}) | 路径: {}{} | 原因: {}{}",
            action,
            attacker,
            pid,
            truncate(path, 200),
            target_desc,
            decision.reason,
            lineage
        );
        if s.raise_tagged(
            Severity::Critical,
            category,
            title,
            &detail,
            Some(pid),
            None,
            dedup,
            attack,
        )
        .is_some()
        {
            if !is_exec {
                if let Some(cp) = &canary_path {
                    let now = chrono::Local::now()
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string();
                    let exists = Path::new(cp).exists();
                    if let Some(info) = s.canaries.iter_mut().find(|c| c.path == *cp) {
                        info.state = if exists {
                            "攻击已拦截".to_string()
                        } else {
                            "已被删除".to_string()
                        };
                        info.size = if exists {
                            std::fs::metadata(cp).map(|m| m.len()).unwrap_or(0)
                        } else {
                            0
                        };
                        info.record_hit(
                            Some(pid),
                            &attacker,
                            &attacker_detail,
                            &format!("已拦截: {action}"),
                            &now,
                        );
                    }
                }
                s.last_file_hit = canary_path
                    .clone()
                    .unwrap_or_else(|| target.unwrap_or(path).to_string());
            }
            s.danger_pids.insert(pid);
            s.danger_reason.insert(pid, danger_reason.into());
            refresh_risk(&mut s);
        }
    } else if let Some(cp) = &canary_path {
        if is_read_like && !is_exec {
            // 只读访问蜜罐也记录进程溯源，不触发高危告警，避免 Spotlight / 备份扫描刷屏
            let mut s = shared.lock().unwrap();
            let (attacker, attacker_detail) = resolve_process_for_pid(&s.procs, pid);
            let now = chrono::Local::now()
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
            let exists = Path::new(cp).exists();
            if let Some(info) = s.canaries.iter_mut().find(|c| c.path == *cp) {
                if info.state == "已布防" || info.state == "访问触发" {
                    info.state = if exists {
                        "访问触发".to_string()
                    } else {
                        "已被删除".to_string()
                    };
                }
                info.size = if exists {
                    std::fs::metadata(cp).map(|m| m.len()).unwrap_or(0)
                } else {
                    0
                };
                info.record_hit(
                    Some(pid),
                    &attacker,
                    &attacker_detail,
                    "读取访问",
                    &now,
                );
            }
        }
    }
    decision
}

/// 处理文件系统挂载 / 卸载事件（NOTIFY_MOUNT / NOTIFY_UNMOUNT）
fn handle_mount(shared: &Arc<Mutex<Shared>>, pid: u32, path: &str, unmount: bool) {
    let path = path.trim();
    let (title, attack) = if unmount {
        ("ESF 检测到文件系统卸载", "T1562.001")
    } else {
        ("ESF 检测到文件系统挂载", "T1091")
    };
    let detail = format!(
        "ESF {} | PID {} | 挂载点 {}",
        if unmount { "unmount" } else { "mount" },
        pid,
        truncate(path, 200)
    );
    let bucket = ten_min_bucket();
    let dedup = format!(
        "esf:{}:{}:{}:{}",
        if unmount { "unmount" } else { "mount" },
        pid,
        truncate(path, 80),
        bucket
    );
    let mut s = shared.lock().unwrap();
    if s.raise_tagged(
        Severity::Medium,
        "文件",
        title,
        &detail,
        Some(pid),
        None,
        dedup,
        vec![attack.into()],
    )
    .is_some()
    {
        refresh_risk(&mut s);
    }
}

/// 处理可执行内存映射（NOTIFY_MMAP）：命中签名策略拒绝或来自可疑目录时告警
fn handle_mmap(shared: &Arc<Mutex<Shared>>, pid: u32, path: &str) {
    let path = path.trim();
    if path.is_empty() {
        return;
    }
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path);
    let policy = signature_policy::policy();
    let finding = rules_signature::check_path(policy.as_ref(), pid, name, path);
    let path_l = path.to_ascii_lowercase();
    let suspicious_dir = path_l.starts_with("/tmp/")
        || path_l.starts_with("/private/tmp/")
        || path_l.starts_with("/var/tmp/")
        || path_l.starts_with("/users/shared/")
        || path_l.contains("/library/caches/");
    let (sev, title, detail, attack) = if let Some(f) = finding {
        (
            f.severity,
            format!("ESF 可执行内存映射命中签名策略: {}", f.title),
            format!(
                "ESF mmap | PID {} {} | {} | {}",
                pid,
                name,
                truncate(path, 180),
                f.detail
            ),
            f.attack,
        )
    } else if suspicious_dir {
        (
            Severity::High,
            "ESF 检测到可疑目录可执行内存映射".to_string(),
            format!("ESF mmap | PID {} {} | {}", pid, name, truncate(path, 200)),
            vec!["T1055".into()],
        )
    } else {
        return;
    };
    let bucket = ten_min_bucket();
    let dedup = format!("esf:mmap:{}:{}:{}", pid, truncate(path, 80), bucket);
    let mut s = shared.lock().unwrap();
    if s.raise_tagged(
        sev,
        "签名校验",
        &title,
        &detail,
        Some(pid),
        None,
        dedup,
        attack,
    )
    .is_some()
    {
        s.danger_pids.insert(pid);
        s.danger_reason.insert(pid, "可疑可执行内存映射".into());
        refresh_risk(&mut s);
    }
}

fn handle_exec(
    shared: &Arc<Mutex<Shared>>,
    pid: u32,
    path: &str,
    args: &[String],
    signing: Option<&CodeSignature>,
) {
    let path = path.trim();
    if path.is_empty() {
        return;
    }
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string();
    let cmd = if args.is_empty() {
        path.to_string()
    } else {
        args.join(" ")
    };
    let cmd_l = cmd.to_ascii_lowercase();

    // 1) 代码签名策略判定（macOS；优先使用事件自带签名信息）
    let policy = signature_policy::policy();
    let sig_finding =
        rules_signature::check_path_with_sig(policy.as_ref(), pid, &name, path, signing);

    // 2) 命令行特征规则
    let mut cmd_hits: Vec<(Severity, String, Vec<String>)> = Vec::new();
    let exceptions = registry::rule_exceptions();
    for rule in registry::command_rules().iter() {
        if cmd_l.contains(&rule.pattern)
            && !exceptions
                .iter()
                .any(|e| e.matches(&rule.title, &name, path, &cmd_l))
        {
            cmd_hits.push((rule.severity, rule.title.clone(), rule.attack.clone()));
        }
    }
    if sig_finding.is_none() && cmd_hits.is_empty() {
        return;
    }

    let mut s = shared.lock().unwrap();
    let mut changed = false;
    if let Some(f) = sig_finding {
        let dedup = format!("esf:sig:{}:{}:{}", pid, f.rule_key, path);
        let detail = format!("{}{}", f.detail, lineage_desc(&s, pid));
        if s.raise_tagged(
            f.severity,
            "签名校验",
            &format!("ESF 签名策略拦截: {}", f.title),
            &detail,
            Some(pid),
            None,
            dedup,
            f.attack,
        )
        .is_some()
        {
            s.danger_pids.insert(pid);
            s.danger_reason
                .insert(pid, format!("签名策略: {}", f.title));
            changed = true;
        }
    }
    for (sev, title, attack) in cmd_hits {
        let detail = format!(
            "ESF exec | PID {} {} | {} | {}{}",
            pid,
            name,
            truncate(path, 180),
            truncate(&cmd, 220),
            lineage_desc(&s, pid)
        );
        let dedup = format!("esf:cmd:{}:{}:{}", pid, title, path);
        if s.raise_tagged(
            sev,
            "命令行",
            &format!("可疑命令: {}", title),
            &detail,
            Some(pid),
            None,
            dedup,
            attack,
        )
        .is_some()
        {
            s.danger_pids.insert(pid);
            s.danger_reason.insert(pid, title.clone());
            changed = true;
        }
    }
    if changed {
        refresh_risk(&mut s);
    }
}

fn handle_file_event(
    shared: &Arc<Mutex<Shared>>,
    pid: u32,
    path: &str,
    event_label: &str,
    rename_target: Option<&str>,
) {
    let path = path.trim();
    if path.is_empty() {
        return;
    }
    let exts = {
        let s = shared.lock().unwrap();
        normalize_extensions(&s.settings.watch_exts)
    };
    let bucket = ten_min_bucket();

    // 诱饵路径：rename 时源路径与目标路径任一为蜜罐均触发
    let canary_path: Option<&str> = if is_canary_path(Path::new(path)) {
        Some(path)
    } else {
        rename_target.filter(|t| is_canary_path(Path::new(t)))
    };
    let canary_detail = canary_path.map(|p| verify_canary(Path::new(p)));

    // 勒索后缀：优先检查 rename 目标路径
    let mut ext_hit: Option<(String, String, Option<f64>)> = None;
    for candidate in std::iter::once(path).chain(rename_target.into_iter()) {
        if let Some(ext) = suspicious_extension(Path::new(candidate), &exts) {
            let entropy = sample_file_entropy(Path::new(candidate), ENTROPY_SAMPLE_BYTES);
            ext_hit = Some((candidate.to_string(), ext, entropy));
            break;
        }
    }

    if canary_path.is_none() && ext_hit.is_none() {
        return;
    }

    let mut s = shared.lock().unwrap();
    let mut changed = false;
    if let Some(p) = canary_path {
        let (tampered, entropy) = canary_detail.unwrap_or((true, None));
        let exists = Path::new(p).exists();
        let state = if exists {
            if tampered {
                "内容哈希不一致"
            } else {
                "事件触发"
            }
        } else {
            "文件已被删除/改名"
        };
        let action_label = match event_label {
            "rename" => "改名",
            "unlink" => "删除",
            "write" => "写入修改",
            other => other,
        };
        let (attacker, attacker_detail) = resolve_process_for_pid(&s.procs, pid);
        let now = chrono::Local::now()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        if let Some(info) = s.canaries.iter_mut().find(|c| c.path == p) {
            info.state = if !exists {
                "已被删除".to_string()
            } else if tampered {
                "已被篡改".to_string()
            } else {
                "访问触发".to_string()
            };
            info.size = if exists {
                std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            info.record_hit(
                Some(pid),
                &attacker,
                &attacker_detail,
                action_label,
                &now,
            );
        }
        let ent = entropy
            .map(|e| format!(" | 熵值 {:.2}/8.0", e))
            .unwrap_or_default();
        let dedup = format!("esf:canary:{}:{bucket}", p);
        if s.raise_tagged(
            Severity::Critical,
            "文件",
            "ESF 检测到诱饵文件被篡改（高度疑似勒索加密）",
            &format!(
                "事件: {} | 进程: {} (PID {}) | 蜜罐文件: {} | 状态: {}{}",
                event_label,
                attacker,
                pid,
                truncate(p, 200),
                state,
                ent
            ),
            Some(pid),
            None,
            dedup,
            vec!["T1486".into()],
        )
        .is_some()
        {
            s.last_file_hit = p.to_string();
            changed = true;
        }
    }
    if let Some((p, ext, entropy)) = ext_hit {
        let ent = entropy
            .map(|e| {
                let high = if e >= ENTROPY_THRESHOLD {
                    "（高熵，疑似已加密）"
                } else {
                    ""
                };
                format!(" | 熵值 {:.2}/8.0{}", e, high)
            })
            .unwrap_or_default();
        let dedup = format!("esf:ext:{}:{bucket}", ext);
        if s.raise_tagged(
            Severity::Critical,
            "文件",
            "ESF 检测到勒索加密后缀文件",
            &format!(
                "事件: {} | PID {} | 文件: {}{}",
                event_label,
                pid,
                truncate(&p, 200),
                ent
            ),
            Some(pid),
            None,
            dedup,
            vec!["T1486".into()],
        )
        .is_some()
        {
            s.last_file_hit = p;
            changed = true;
        }
    }
    if changed {
        refresh_risk(&mut s);
    }
}

/// 启动 ESF 事件流消费线程；`feed` 为 JSONL 文件路径、FIFO 或 `-`（stdin）
pub fn start_feed(shared: Arc<Mutex<Shared>>, feed: String) {
    start_feed_with_response(shared, feed, None);
}

/// 启动 ESF 事件流消费线程并写回 AUTH 决策响应
///
/// `response`：`None` 不写响应；`Some("-")` 写到 stdout；其他值为追加写入的文件路径。
pub fn start_feed_with_response(
    shared: Arc<Mutex<Shared>>,
    feed: String,
    response: Option<String>,
) {
    thread::spawn(move || {
        let mut sink: Option<Box<dyn Write + Send>> = match response {
            None => None,
            Some(p) if p == "-" => Some(Box::new(std::io::stdout())),
            Some(p) => match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&p)
            {
                Ok(f) => Some(Box::new(f)),
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    s.log(format!("ESF 响应输出打开失败 {p}: {e}"));
                    None
                }
            },
        };
        let reader: Box<dyn BufRead> = if feed == "-" {
            Box::new(BufReader::new(std::io::stdin()))
        } else {
            match File::open(&feed) {
                Ok(f) => Box::new(BufReader::new(f)),
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    s.log(format!("ESF 事件流打开失败 {feed}: {e}"));
                    return;
                }
            }
        };
        let mut processed = 0u64;
        let mut errors = 0u64;
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(e) => {
                    errors += 1;
                    if let Ok(mut s) = shared.lock() {
                        s.esf_stats.errors += 1;
                        s.esf_stats.touch();
                        if errors <= 5 {
                            s.log(format!("ESF 事件流读取失败: {e}"));
                        }
                    }
                    break;
                }
            };
            match parse_line(&line) {
                Ok(Some(ev)) => {
                    processed += 1;
                    let decision = handle_event_decide(&shared, &ev);
                    if let (
                        EsfEvent::Auth { id, .. },
                        Some(dec),
                    ) = (&ev, decision)
                    {
                        if let Some(w) = sink.as_mut() {
                            let _ = writeln!(w, "{}", format_response(*id, &dec));
                            let _ = w.flush();
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    errors += 1;
                    if let Ok(mut s) = shared.lock() {
                        s.esf_stats.errors += 1;
                        s.esf_stats.touch();
                        if errors <= 5 {
                            s.log(format!("ESF 事件解析跳过: {e}"));
                        }
                    }
                }
            }
        }
        let mut s = shared.lock().unwrap();
        s.log(format!(
            "ESF 事件流结束: {feed}（处理 {} 条，错误 {} 条）",
            processed, errors
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::watch::canary::{canary_names, ensure_canaries, list_canaries};
    use std::time::{Duration, Instant};

    fn test_shared() -> Arc<Mutex<Shared>> {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.shield_enabled = true;
            s.settings.watch_exts = vec![".locked".into(), ".sorry1".into()];
        }
        shared
    }

    #[test]
    fn parses_exec_rename_unlink_write_events() {
        let exec = parse_line(
            r#"{"event":"NOTIFY_EXEC","pid":123,"ppid":1,"path":"/usr/bin/curl","args":["curl","http://x"]}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            exec,
            EsfEvent::Exec {
                pid: 123,
                ppid: 1,
                path: "/usr/bin/curl".into(),
                args: vec!["curl".into(), "http://x".into()],
                signing: None,
            }
        );

        let rename = parse_line(
            r#"{"type":"es_event_type_notify_rename","pid":"7","source":"/tmp/a.docx","dest":"/tmp/a.docx.locked"}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rename,
            EsfEvent::Rename {
                pid: 7,
                path: "/tmp/a.docx".into(),
                target: "/tmp/a.docx.locked".into(),
            }
        );

        let unlink = parse_line(r#"{"event":"unlink","pid":8,"path":"/tmp/x"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            unlink,
            EsfEvent::Unlink {
                pid: 8,
                path: "/tmp/x".into()
            }
        );

        // 写模式 open 归一化为 Write；只读 open 忽略
        let write = parse_line(
            r#"{"event":"open","pid":9,"action":"write","path":"/tmp/y.locked"}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            write,
            EsfEvent::Write {
                pid: 9,
                path: "/tmp/y.locked".into()
            }
        );
        assert!(parse_line(r#"{"event":"open","action":"read","path":"/tmp/y"}"#)
            .unwrap()
            .is_none());
        assert!(parse_line("").unwrap().is_none());
        assert!(parse_line("not json").is_err());
        assert!(parse_line(r#"{"event":"unknown_kind","pid":1}"#).is_err());
        assert!(parse_line(r#"{"event":"exec","pid":1}"#).is_err());
    }

    #[test]
    fn exec_event_matches_command_rule_and_sets_attack() {
        let shared = test_shared();
        let ev = EsfEvent::Exec {
            pid: 4242,
            ppid: 1,
            path: "/bin/sh".into(),
            args: vec!["sh".into(), "-c".into(), "vssadmin delete shadows /all".into()],
            signing: None,
        };
        handle_event(&shared, &ev);
        let s = shared.lock().unwrap();
        let alert = s
            .alerts
            .iter()
            .find(|a| a.title.contains("删除卷影副本"))
            .expect("应命中命令行规则");
        assert_eq!(alert.category, "命令行");
        assert!(alert.attack.contains(&"T1490".to_string()));
        assert_eq!(alert.pid, Some(4242));
        assert!(s.danger_pids.contains(&4242));
        assert!(s.risk > 0);
        // 重复事件由去重键抑制
        drop(s);
        handle_event(&shared, &ev);
        let s = shared.lock().unwrap();
        assert_eq!(
            s.alerts
                .iter()
                .filter(|a| a.title.contains("删除卷影副本"))
                .count(),
            1
        );
    }

    #[test]
    fn file_events_detect_canary_and_suspicious_extension() {
        let dir = std::env::temp_dir().join(format!("rg-esf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dirs = vec![dir.to_string_lossy().to_string()];
        ensure_canaries(&dirs);
        let (root_names, _) = canary_names(&dir);
        let canary = dir.join(&root_names[0]);
        let canary_str = canary.to_string_lossy().to_string();

        let shared = test_shared();
        shared.lock().unwrap().canaries = list_canaries(&dirs);
        // 改写蜜罐内容后触发 write 事件
        std::fs::write(&canary, b"encrypted-by-ransomware").unwrap();
        handle_event(
            &shared,
            &EsfEvent::Write {
                pid: 77,
                path: canary_str.clone(),
            },
        );
        // 普通文件写入勒索后缀（先于 rename，确保采样到文件熵值）
        let locked = dir.join("report.docx.locked");
        let random: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        std::fs::write(&locked, random).unwrap();
        handle_event(
            &shared,
            &EsfEvent::Write {
                pid: 78,
                path: locked.to_string_lossy().to_string(),
            },
        );
        // rename 蜜罐到新后缀
        let renamed = dir.join("renamed.locked");
        handle_event(
            &shared,
            &EsfEvent::Rename {
                pid: 77,
                path: canary_str.clone(),
                target: renamed.to_string_lossy().to_string(),
            },
        );
        // 删除蜜罐
        let _ = std::fs::remove_file(&canary);
        handle_event(
            &shared,
            &EsfEvent::Unlink {
                pid: 79,
                path: canary_str.clone(),
            },
        );

        let s = shared.lock().unwrap();
        let canary_alerts: Vec<_> = s
            .alerts
            .iter()
            .filter(|a| a.title.contains("诱饵文件被篡改"))
            .collect();
        assert!(!canary_alerts.is_empty());
        assert!(canary_alerts
            .iter()
            .all(|a| a.attack.contains(&"T1486".to_string())));
        let ext_alerts: Vec<_> = s
            .alerts
            .iter()
            .filter(|a| a.title.contains("勒索加密后缀"))
            .collect();
        assert!(!ext_alerts.is_empty());
        assert!(ext_alerts.iter().any(|a| a.detail.contains("熵值")));
        assert!(s.risk > 0);

        // 诱饵条目同步记录最近攻击进程与命中次数
        let info = s
            .canaries
            .iter()
            .find(|c| c.path == canary_str)
            .expect("诱饵列表应包含对应条目");
        assert_eq!(info.state, "已被删除");
        assert_eq!(info.last_pid, Some(79));
        assert!(!info.last_process.is_empty());
        assert_eq!(info.last_action, "删除");
        assert!(info.hit_count >= 3);
        assert_eq!(info.size, 0);
        assert!(canary_alerts.iter().any(|a| a.detail.contains("进程")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_exec_signing_mmap_and_auth_exec() {
        // exec 事件可携带外部 ESF 客户端提供的签名信息
        let ev = parse_line(
            r#"{"event":"exec","pid":2,"path":"/Applications/Foo.app/Contents/MacOS/Foo","team_id":"TEAM1","cdhash":"AABB","identifier":"com.foo","signature":"adhoc"}"#,
        )
        .unwrap()
        .unwrap();
        match ev {
            EsfEvent::Exec { signing: Some(sig), .. } => {
                assert_eq!(sig.team_id.as_deref(), Some("TEAM1"));
                assert_eq!(sig.cd_hash.as_deref(), Some("aabb"));
                assert_eq!(sig.signing_id, "TEAM1:com.foo");
                assert_eq!(sig.identifier, "com.foo");
                assert!(sig.is_adhoc);
            }
            other => panic!("应解析出签名信息: {other:?}"),
        }

        // mmap 仅保留可执行映射
        assert!(parse_line(
            r#"{"event":"mmap","pid":3,"path":"/tmp/a.dylib","protection":"PROT_READ|PROT_WRITE"}"#
        )
        .unwrap()
        .is_none());
        assert_eq!(
            parse_line(r#"{"event":"NOTIFY_MMAP","pid":3,"path":"/tmp/a.dylib","protection":"r-x"}"#)
                .unwrap()
                .unwrap(),
            EsfEvent::Mmap {
                pid: 3,
                path: "/tmp/a.dylib".into()
            }
        );

        // auth_exec 归一化为 Auth { action: "exec" }
        assert_eq!(
            parse_line(r#"{"event":"es_event_type_auth_exec","id":21,"pid":80,"path":"/bin/ls"}"#)
                .unwrap()
                .unwrap(),
            EsfEvent::Auth {
                id: 21,
                pid: 80,
                action: "exec".into(),
                path: "/bin/ls".into(),
                target: None,
                signing: None,
            }
        );
        assert!(parse_line(r#"{"event":"auth_exec","id":22,"pid":80}"#).is_err());
    }

    #[test]
    fn parses_close_mount_and_auth_exec_signing() {
        // close 事件仅关注 modified=true
        assert!(parse_line(r#"{"event":"close","pid":5,"path":"/tmp/a","modified":false}"#)
            .unwrap()
            .is_none());
        assert_eq!(
            parse_line(r#"{"event":"NOTIFY_CLOSE","pid":5,"path":"/tmp/a","modified":true}"#)
                .unwrap()
                .unwrap(),
            EsfEvent::Write {
                pid: 5,
                path: "/tmp/a".into()
            }
        );
        // mount / unmount
        assert_eq!(
            parse_line(r#"{"event":"mount","pid":6,"path":"/Volumes/USB"}"#)
                .unwrap()
                .unwrap(),
            EsfEvent::Mount {
                pid: 6,
                path: "/Volumes/USB".into(),
                unmount: false
            }
        );
        assert_eq!(
            parse_line(r#"{"event":"notify_unmount","pid":6,"mount_point":"/Volumes/USB"}"#)
                .unwrap()
                .unwrap(),
            EsfEvent::Mount {
                pid: 6,
                path: "/Volumes/USB".into(),
                unmount: true
            }
        );
        // auth_exec 可携带事件签名
        let ev = parse_line(
            r#"{"event":"auth_exec","id":31,"pid":82,"path":"/Applications/Foo.app/Contents/MacOS/Foo","team_id":"TEAM9","cdhash":"DEADBEEF"}"#,
        )
        .unwrap()
        .unwrap();
        match ev {
            EsfEvent::Auth {
                id: 31,
                pid: 82,
                action,
                signing: Some(sig),
                ..
            } => {
                assert_eq!(action, "exec");
                assert_eq!(sig.team_id.as_deref(), Some("TEAM9"));
                assert_eq!(sig.cd_hash.as_deref(), Some("deadbeef"));
            }
            other => panic!("auth_exec 应解析出签名: {other:?}"),
        }
    }

    #[test]
    fn tracks_fork_exit_lineage_and_stats() {
        let shared = test_shared();
        let fork = parse_line(r#"{"event":"NOTIFY_FORK","pid":10,"child_pid":11}"#)
            .unwrap()
            .unwrap();
        assert_eq!(fork, EsfEvent::Fork { pid: 10, child_pid: 11 });
        let fork2 = parse_line(r#"{"event":"fork","pid":11,"child":{"pid":12}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(fork2, EsfEvent::Fork { pid: 11, child_pid: 12 });
        assert!(parse_line(r#"{"event":"fork","pid":10}"#).is_err());
        let exit = parse_line(r#"{"event":"exit","pid":12}"#).unwrap().unwrap();
        assert_eq!(exit, EsfEvent::Exit { pid: 12 });
        assert!(parse_line(r#"{"event":"exit"}"#).is_err());

        handle_event(&shared, &fork);
        handle_event(&shared, &fork2);
        {
            let s = shared.lock().unwrap();
            assert_eq!(s.esf_parents.get(&11), Some(&10));
            assert_eq!(s.esf_parents.get(&12), Some(&11));
            assert_eq!(s.esf_stats.processed, 2);
        }
        // exec 告警 detail 应包含进程链
        let ev = EsfEvent::Exec {
            pid: 12,
            ppid: 11,
            path: "/bin/sh".into(),
            args: vec!["sh".into(), "-c".into(), "vssadmin delete shadows /all".into()],
            signing: None,
        };
        handle_event(&shared, &ev);
        {
            let s = shared.lock().unwrap();
            assert!(s
                .alerts
                .iter()
                .any(|a| a.detail.contains("进程链:") && a.detail.contains("-> PID 12")));
            assert_eq!(s.esf_stats.exec_events, 1);
            assert_eq!(s.esf_stats.processed, 3);
        }
        handle_event(&shared, &exit);
        {
            let s = shared.lock().unwrap();
            assert!(!s.esf_parents.contains_key(&12));
            assert_eq!(s.esf_stats.processed, 4);
            assert!(s.esf_stats.summary().contains("处理 4 条"));
        }
    }

    #[test]
    fn mount_event_alerts() {
        let shared = test_shared();
        handle_event(
            &shared,
            &EsfEvent::Mount {
                pid: 82,
                path: "/Volumes/USB".into(),
                unmount: false,
            },
        );
        let s = shared.lock().unwrap();
        assert!(s
            .alerts
            .iter()
            .any(|a| a.title.contains("文件系统挂载") && a.pid == Some(82)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn auth_exec_uses_event_provided_signing() {
        use crate::core::detect::signature_policy::parse_policy_document;
        let settings = Settings {
            shield_enabled: true,
            exec_guard_enabled: true,
            ..Settings::default()
        };
        let policy = parse_policy_document(
            "version: 1\ndefault_action: allow\nrules:\n  - type: cdhash\n    value: \"deadbeef*\"\n    action: deny\n    title: \"拒绝恶意 CDHash\"\n",
        )
        .unwrap();
        let sig = CodeSignature {
            identifier: "com.evil".into(),
            team_id: None,
            signing_id: "com.evil".into(),
            cd_hash: Some("deadbeef".into()),
            authorities: Vec::new(),
            is_platform: false,
            is_adhoc: false,
        };
        let d = decide_exec_with_sig(&settings, &policy, 90, "/nonexistent/evil", Some(&sig));
        assert!(!d.allow);
        assert!(d.reason.contains("拒绝恶意 CDHash"));
        // 未提供签名且文件不存在时不命中规则
        assert!(decide_exec_with_sig(&settings, &policy, 90, "/nonexistent/evil", None).allow);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn auth_exec_denies_when_signature_policy_blocks() {
        use crate::core::detect::signature_policy::parse_policy_document;
        let settings = Settings {
            shield_enabled: true,
            exec_guard_enabled: true,
            ..Settings::default()
        };
        let deny_all =
            parse_policy_document("version: 1\ndefault_action: deny\nrules: []\n").unwrap();
        let d = decide_exec_with_policy(&settings, &deny_all, 80, "/bin/ls");
        assert!(!d.allow);
        assert!(d.reason.contains("签名策略拒绝"));

        let allow_apple = parse_policy_document(
            "version: 1\ndefault_action: deny\nrules:\n  - type: identifier\n    value: \"com.apple.*\"\n    action: allow\n",
        )
        .unwrap();
        assert!(decide_exec_with_policy(&settings, &allow_apple, 80, "/bin/ls").allow);

        let mut off = settings.clone();
        off.exec_guard_enabled = false;
        assert!(decide_exec_with_policy(&off, &deny_all, 80, "/bin/ls").allow);
    }

    #[test]
    fn mmap_event_alerts_for_suspicious_dir() {
        let shared = test_shared();
        handle_event(
            &shared,
            &EsfEvent::Mmap {
                pid: 81,
                path: "/private/tmp/evil.dylib".into(),
            },
        );
        let s = shared.lock().unwrap();
        assert!(s
            .alerts
            .iter()
            .any(|a| a.title.contains("可执行内存映射") && a.pid == Some(81)));
        assert!(s.danger_pids.contains(&81));
    }

    #[test]
    fn parses_and_decides_auth_events() {
        let ev = parse_line(
            r#"{"event":"es_event_type_auth_write","id":11,"pid":77,"path":"/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx"}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ev,
            EsfEvent::Auth {
                id: 11,
                pid: 77,
                action: "write".into(),
                path: "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx".into(),
                target: None,
                signing: None,
            }
        );
        let rename = parse_line(
            r#"{"event":"auth_rename","id":12,"pid":78,"source":"/Users/a/Documents/a.docx","dest":"/Users/a/Documents/a.docx.locked"}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rename,
            EsfEvent::Auth {
                id: 12,
                pid: 78,
                action: "rename".into(),
                path: "/Users/a/Documents/a.docx".into(),
                target: Some("/Users/a/Documents/a.docx.locked".into()),
                signing: None,
            }
        );
        assert!(parse_line(r#"{"event":"auth_write","pid":1,"path":"/tmp/a"}"#).is_err());
        assert!(parse_line(r#"{"event":"auth_rename","id":1,"pid":1,"path":"/tmp/a"}"#).is_err());

        let shared = test_shared();
        let canary = EsfEvent::Auth {
            id: 13,
            pid: 79,
            action: "write".into(),
            path: "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx".into(),
            target: None,
            signing: None,
        };
        let deny = handle_event_decide(&shared, &canary).unwrap();
        assert!(!deny.allow);
        let line = format_response(13, &deny);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 13);
        assert_eq!(v["action"], "deny");
        assert!(v["reason"].as_str().unwrap().contains("诱饵"));

        let normal = EsfEvent::Auth {
            id: 14,
            pid: 79,
            action: "write".into(),
            path: "/Users/a/Documents/report.docx".into(),
            target: None,
            signing: None,
        };
        let allow = handle_event_decide(&shared, &normal).unwrap();
        assert!(allow.allow);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&format_response(14, &allow)).unwrap()["action"],
            "allow"
        );

        let s = shared.lock().unwrap();
        assert!(s
            .alerts
            .iter()
            .any(|a| a.title.contains("文件驱动拦截") && a.pid == Some(79)));
        assert!(s.danger_pids.contains(&79));
    }

    #[test]
    fn start_feed_writes_auth_responses() {
        let base = std::env::temp_dir().join(format!("rg-esf-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let feed = base.join("feed.jsonl");
        let response = base.join("response.jsonl");
        std::fs::write(
            &feed,
            concat!(
                "{\"event\":\"auth_write\",\"id\":1,\"pid\":9,\"path\":\"/tmp/report.docx\"}\n",
                "{\"event\":\"auth_write\",\"id\":2,\"pid\":9,\"path\":\"/tmp/x.locked\"}\n"
            ),
        )
        .unwrap();
        let shared = test_shared();
        start_feed_with_response(
            shared.clone(),
            feed.to_string_lossy().to_string(),
            Some(response.to_string_lossy().to_string()),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if shared
                .lock()
                .unwrap()
                .auto_log
                .iter()
                .any(|l| l.contains("ESF 事件流结束"))
            {
                break;
            }
            assert!(Instant::now() < deadline, "事件流应在超时前结束");
            thread::sleep(Duration::from_millis(20));
        }
        let text = std::fs::read_to_string(&response).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["action"], "allow");
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["action"], "deny");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn start_feed_consumes_jsonl_file() {
        let feed = std::env::temp_dir().join(format!("rg-esf-feed-{}.jsonl", std::process::id()));
        std::fs::write(
            &feed,
            "{\"event\":\"exec\",\"pid\":5151,\"path\":\"/bin/sh\",\"args\":[\"sh\",\"-c\",\"vssadmin delete shadows /all\"]}\nnot-json\n",
        )
        .unwrap();
        let shared = test_shared();
        start_feed(shared.clone(), feed.to_string_lossy().to_string());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if shared
                .lock()
                .unwrap()
                .alerts
                .iter()
                .any(|a| a.title.contains("删除卷影副本"))
            {
                break;
            }
            assert!(Instant::now() < deadline, "事件流应在超时前产生告警");
            thread::sleep(Duration::from_millis(20));
        }
        // 等待消费线程写出结束日志
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if shared
                .lock()
                .unwrap()
                .auto_log
                .iter()
                .any(|l| l.contains("ESF 事件流结束"))
            {
                break;
            }
            assert!(Instant::now() < deadline, "事件流应在超时前结束");
            thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&feed);
    }
}

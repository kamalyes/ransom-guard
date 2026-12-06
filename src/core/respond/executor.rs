//! 处置执行 / Response executor

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::model::*;
use crate::platform;

use super::policy::{should_auto_respond, Action};

/// 执行自动处置：结束严重告警关联进程、封禁黑名单 IP，并回写告警与审计日志
pub fn apply_actions(shared: &Arc<Mutex<Shared>>, settings: &Settings, actions: Vec<Action>) {
    // 演示模式与暂停防护时绝不执行真实处置，避免演示数据触发本机误封/误杀
    if settings.demo || !settings.shield_enabled {
        return;
    }
    let mut killed: HashSet<u32> = HashSet::new();
    let mut blocked: HashSet<String> = HashSet::new();
    for a in actions {
        // 仅对严重告警自动处置；高危告警交由人工确认，降低误杀/误封风险
        if !should_auto_respond(settings, &a) {
            continue;
        }
        let mut done: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        if let Some(pid) = a.pid {
            if settings.auto_kill && killed.insert(pid) {
                match platform::kill_process(pid, a.expected_exe.as_deref()) {
                    Ok(msg) => done.push(msg),
                    Err(e) => failed.push(format!("结束 PID {pid}: {e}")),
                }
            }
        }
        if let Some(ref ip) = a.ip {
            if settings.auto_block_ip && blocked.insert(ip.clone()) {
                match crate::core::respond::bouncer::enforce_block(
                    shared,
                    settings,
                    ip,
                    "自动处置",
                    Some(a.id),
                ) {
                    Ok(msg) => done.push(msg),
                    Err(e) => failed.push(format!("封禁 IP {ip}: {e}")),
                }
            }
        }
        if !done.is_empty() {
            let msg = done.join("；");
            let mut s = shared.lock().unwrap();
            s.set_alert_auto_action(a.id, &msg);
            s.log(format!("自动处置: {msg}"));
        }
        if !failed.is_empty() {
            let msg = failed.join("；");
            let mut s = shared.lock().unwrap();
            let note = format!("处置失败: {msg}");
            let combined = s
                .alerts
                .iter()
                .find(|x| x.id == a.id)
                .map(|al| al.auto_action.clone())
                .map(|cur| {
                    if cur.is_empty() {
                        note.clone()
                    } else {
                        format!("{cur}；{note}")
                    }
                })
                .unwrap_or(note);
            s.set_alert_auto_action(a.id, &combined);
            s.log(format!("自动处置未执行/失败（需管理员权限或已拦截）: {msg}"));
        }
    }
}

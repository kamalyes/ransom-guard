//! 封禁决策与执行器 / Decision store and Bouncer
//!
//! 借鉴 CrowdSec Decision + Bouncer 模型：
//! - 封禁产生带 TTL 的 `Decision`，并持久化到数据目录 `decisions.json`
//! - 到期由 `purge_expired` 自动解除封禁（调用平台 `unblock_ip`）
//! - 支持手动撤销单个决策，重复封禁同一 IP 时续期而不是重复添加规则

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::config::{config_dir, write_atomic};
use crate::domain::constants::limits::{BLOCK_TTL_MAX, BLOCK_TTL_MIN, MAX_DECISIONS};
use crate::engine::respond::guard;
use crate::domain::{Decision, Settings};
use crate::engine::state::Shared;
use crate::platform;

/// 决策持久化文件路径
pub fn decisions_path() -> PathBuf {
    config_dir().join("decisions.json")
}

/// 从指定文件读取决策列表（文件缺失或损坏返回空列表）
pub fn load_from(path: &Path) -> Vec<Decision> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// 原子写入决策列表
pub fn save_to(path: &Path, decisions: &[Decision]) -> Result<(), String> {
    let text = serde_json::to_string_pretty(decisions)
        .map_err(|e| format!("序列化封禁决策失败: {e}"))?;
    write_atomic(path, text.as_bytes())
}

/// 启动时恢复历史决策记录（不重复执行平台封禁，规则仍在生效）
pub fn restore(shared: &Arc<Mutex<Shared>>) {
    let list = load_from(&decisions_path());
    if list.is_empty() {
        return;
    }
    let mut s = shared.lock().unwrap();
    let max_id = list.iter().map(|d| d.id).max().unwrap_or(0);
    s.next_decision_id = s.next_decision_id.max(max_id);
    s.decisions = list;
}

/// 封禁出站 IP 并生成带 TTL 的决策；同一目标已生效时续期
pub fn enforce_block(
    shared: &Arc<Mutex<Shared>>,
    settings: &Settings,
    ip: &str,
    reason: &str,
    alert_id: Option<u64>,
) -> Result<String, String> {
    if settings.demo || !settings.shield_enabled {
        return Err("演示模式或防护已暂停，跳过封禁".into());
    }
    let ip = guard::validate_ip(ip)?;
    let ttl = settings.block_ttl_secs.clamp(BLOCK_TTL_MIN, BLOCK_TTL_MAX);
    let msg = platform::block_ip(&ip)?;
    let now = chrono::Local::now().timestamp();
    let expires_at = now + ttl as i64;

    let mut s = shared.lock().unwrap();
    if let Some(d) = s.decisions.iter_mut().find(|d| d.active && d.target == ip) {
        d.expires_at = expires_at;
        d.reason = reason.to_string();
        if alert_id.is_some() {
            d.alert_id = alert_id;
        }
    } else {
        s.next_decision_id += 1;
        let id = s.next_decision_id;
        s.decisions.push(Decision {
            id,
            target: ip.clone(),
            reason: reason.to_string(),
            alert_id,
            created_at: now,
            expires_at,
            active: true,
        });
    }
    trim_decisions(&mut s.decisions);
    if let Err(e) = save_to(&decisions_path(), &s.decisions) {
        s.log(format!("保存封禁决策失败: {e}"));
    }
    let ttl_label = format_ttl(ttl);
    s.log(format!(
        "Decision: 封禁出站 IP {}（TTL {}）原因: {}",
        ip, ttl_label, reason
    ));
    Ok(format!("{msg}（TTL {}）", ttl_label))
}

/// 手动撤销一个生效中的决策并解除封禁
pub fn revoke(
    shared: &Arc<Mutex<Shared>>,
    settings: &Settings,
    id: u64,
) -> Result<String, String> {
    let (target, demo) = {
        let s = shared.lock().unwrap();
        let target = s
            .decisions
            .iter()
            .find(|d| d.id == id && d.active)
            .map(|d| d.target.clone())
            .ok_or_else(|| format!("未找到生效中的封禁决策 #{id}"))?;
        (target, s.settings.demo)
    };
    let res = if demo || settings.demo {
        Ok("演示模式已跳过解除封禁".to_string())
    } else {
        platform::unblock_ip(&target)
    };
    match res {
        Ok(msg) => {
            let mut s = shared.lock().unwrap();
            if let Some(d) = s.decisions.iter_mut().find(|d| d.id == id) {
                d.active = false;
            }
            let _ = save_to(&decisions_path(), &s.decisions);
            s.log(format!(
                "Decision: 手动解除封禁 IP {}（决策 #{}）: {}",
                target, id, msg
            ));
            Ok(msg)
        }
        Err(e) => Err(format!("解除封禁 IP {target} 失败: {e}")),
    }
}

/// 清理所有已到期决策并解除平台封禁，返回本次到期数量
pub fn purge_expired(shared: &Arc<Mutex<Shared>>) -> usize {
    let now = chrono::Local::now().timestamp();
    let (due, demo) = {
        let s = shared.lock().unwrap();
        let due: Vec<(u64, String)> = s
            .decisions
            .iter()
            .filter(|d| d.active && d.is_expired(now))
            .map(|d| (d.id, d.target.clone()))
            .collect();
        (due, s.settings.demo)
    };
    if due.is_empty() {
        return 0;
    }
    let mut purged = 0usize;
    for (id, target) in due {
        let res = if demo {
            Ok("演示模式已跳过解除封禁".to_string())
        } else {
            platform::unblock_ip(&target)
        };
        let mut s = shared.lock().unwrap();
        if let Some(d) = s.decisions.iter_mut().find(|d| d.id == id) {
            d.active = false;
        }
        match res {
            Ok(msg) => {
                purged += 1;
                s.log(format!(
                    "Decision: #{id} 到期解除封禁 IP {target}: {msg}"
                ));
            }
            Err(e) => {
                s.log(format!(
                    "Decision: #{id} 到期解除封禁 IP {target} 失败: {e}"
                ));
            }
        }
        // 演示模式只改内存，不写数据目录：否则会用演示数据覆盖真实的封禁决策
        if !demo {
            if let Err(e) = save_to(&decisions_path(), &s.decisions) {
                s.log(format!("保存封禁决策失败: {e}"));
            }
        }
    }
    purged
}

/// 将 TTL 秒数格式化为易读文本
pub fn format_ttl(secs: u64) -> String {
    if secs >= 3600 && secs % 3600 == 0 {
        format!("{} 小时", secs / 3600)
    } else if secs >= 60 {
        format!("{} 分钟", (secs + 59) / 60)
    } else {
        format!("{secs} 秒")
    }
}

fn trim_decisions(decisions: &mut Vec<Decision>) {
    while decisions.len() > MAX_DECISIONS {
        // 优先淘汰最旧的非生效记录，否则淘汰最旧记录
        if let Some(pos) = decisions.iter().position(|d| !d.active) {
            decisions.remove(pos);
        } else {
            decisions.remove(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_roundtrip_and_ttl_format() {
        let dir = crate::util::testdir::TestDir::new("bouncer-test");
        let path = dir.join("decisions.json");
        let list = vec![Decision {
            id: 3,
            target: "1.2.3.4".into(),
            reason: "自动处置".into(),
            alert_id: Some(7),
            created_at: 100,
            expires_at: 1900,
            active: true,
        }];
        save_to(&path, &list).unwrap();
        assert_eq!(load_from(&path), list);
        assert_eq!(format_ttl(45), "45 秒");
        assert_eq!(format_ttl(1800), "30 分钟");
        assert_eq!(format_ttl(7200), "2 小时");
    }

    #[test]
    fn enforce_block_rejects_demo_mode() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        let settings = shared.lock().unwrap().settings.clone();
        let err = enforce_block(&shared, &settings, "1.2.3.4", "测试", None).unwrap_err();
        assert!(err.contains("演示模式"));
    }

    #[test]
    fn purge_expired_marks_decision_inactive_in_demo() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.demo = true;
            s.decisions.push(Decision {
                id: 1,
                target: "1.2.3.4".into(),
                reason: "测试".into(),
                alert_id: None,
                created_at: 0,
                expires_at: 1,
                active: true,
            });
        }
        let real = decisions_path();
        let before = std::fs::metadata(&real).and_then(|m| m.modified()).ok();
        assert_eq!(purge_expired(&shared), 1);
        let s = shared.lock().unwrap();
        assert!(!s.decisions[0].active);
        assert_eq!(
            std::fs::metadata(&real).and_then(|m| m.modified()).ok(),
            before,
            "演示模式不得写数据目录里的 decisions.json"
        );
    }
}

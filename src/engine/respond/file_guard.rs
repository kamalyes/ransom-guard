//! 文件驱动拦截决策 / File interception policy (ESF AUTH)
//!
//! 对接外部已授权 ESF 客户端的 AUTH 事件：对写 / 创建 / 重命名 / 删除请求返回
//! `allow` 或 `deny`，由内核态客户端强制执行，实现内核级文件操作阻断。
//! Windows 预留同一决策接口（协议为 JSONL `{"id","action","reason"}`），
//! 后续接入 minifilter 驱动时复用。

use std::path::Path;

use crate::engine::sensors::watch::canary::is_canary_path;
use crate::engine::sensors::watch::filters::{normalize_extensions, suspicious_extension};
use crate::domain::Settings;

/// 文件操作拦截决策
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardDecision {
    pub allow: bool,
    pub reason: String,
}

impl GuardDecision {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            allow: true,
            reason: reason.into(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            reason: reason.into(),
        }
    }
}

/// 根据配置判定文件操作是否放行
///
/// - 未启用防护或文件驱动拦截：放行
/// - 只读操作（open/read）：放行，避免影响正常读取与备份
/// - 任何涉及诱饵蜜罐文件的写 / 创建 / 改名 / 删除：拒绝
/// - 写入或改名为勒索加密后缀：拒绝（删除勒索后缀文件放行，便于清理）
pub fn decide(
    settings: &Settings,
    pid: u32,
    action: &str,
    path: &str,
    target: Option<&str>,
) -> GuardDecision {
    if !settings.shield_enabled {
        return GuardDecision::allow("实时防护已暂停");
    }
    if !settings.file_guard_enabled {
        return GuardDecision::allow("文件驱动拦截未启用");
    }
    let act = action.trim().to_ascii_lowercase();
    let write_like = ["write", "create", "rename", "unlink", "remove", "delete", "truncate", "modify"]
        .iter()
        .any(|k| act.contains(k));
    if !write_like {
        return GuardDecision::allow("只读访问放行");
    }
    let path = path.trim();
    let target = target.map(str::trim).filter(|t| !t.is_empty());

    // 保险箱：受保护业务目录只允许白名单进程写入（金蝶云 / Redis / 数据库等）
    if crate::engine::recovery::vault::enabled(settings) && !path.is_empty()
        && crate::engine::recovery::vault::is_vault_path(settings, Path::new(path))
        && !crate::engine::recovery::vault::writer_allowed(settings, pid)
    {
        return GuardDecision::deny("保险箱目录：进程不在写入白名单");
    }
    if let Some(t) = target {
        if crate::engine::recovery::vault::enabled(settings)
            && crate::engine::recovery::vault::is_vault_path(settings, Path::new(t))
            && !crate::engine::recovery::vault::writer_allowed(settings, pid)
        {
            return GuardDecision::deny("保险箱目录：拒绝未授权进程写入");
        }
    }

    // 诱饵蜜罐：源路径或改名目标路径任一命中即拒绝
    if !path.is_empty() && is_canary_path(Path::new(path)) {
        return GuardDecision::deny("拒绝修改/删除诱饵蜜罐文件");
    }
    if let Some(t) = target {
        if is_canary_path(Path::new(t)) {
            return GuardDecision::deny("拒绝覆盖诱饵蜜罐文件");
        }
    }

    let exts = normalize_extensions(&settings.watch_exts);
    let is_rename = act.contains("rename");
    let is_unlink = act.contains("unlink") || act.contains("remove") || act.contains("delete");
    let check_path = if is_rename {
        target.unwrap_or(path)
    } else {
        path
    };
    if !is_unlink && !check_path.is_empty() {
        if let Some(ext) = suspicious_extension(Path::new(check_path), &exts) {
            return GuardDecision::deny(format!("拒绝写入/改名勒索加密后缀 .{ext}"));
        }
    }
    GuardDecision::allow("未命中拦截规则")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            shield_enabled: true,
            file_guard_enabled: true,
            watch_exts: vec![".locked".into(), ".sorry1".into()],
            ..Settings::default()
        }
    }

    #[test]
    fn denies_canary_and_ransom_extension_operations() {
        let st = settings();
        let canary = "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx";
        assert!(!decide(&st, 100, "write", canary, None).allow);
        assert!(!decide(&st, 100, "unlink", canary, None).allow);
        assert!(!decide(
            &st,
            100,
            "rename",
            "/Users/a/Documents/report.docx",
            Some("/Users/a/Documents/report.docx.locked")
        )
        .allow);
        assert!(!decide(
            &st,
            100,
            "write",
            "/Users/a/Documents/report.docx.locked",
            None
        )
        .allow);
        assert!(!decide(
            &st,
            100,
            "rename",
            canary,
            Some("/Users/a/Documents/x.docx")
        )
        .allow);

        // 正常读写与清理勒索后缀文件放行
        assert!(decide(&st, 100, "open", "/Users/a/Documents/report.docx", None).allow);
        assert!(decide(&st, 100, "write", "/Users/a/Documents/report.docx", None).allow);
        assert!(decide(
            &st,
            100,
            "rename",
            "/Users/a/Documents/report.docx",
            Some("/Users/a/Documents/report-final.docx")
        )
        .allow);
        assert!(decide(&st, 100, "unlink", "/Users/a/Documents/a.locked", None).allow);
    }

    #[test]
    fn respects_disable_switches() {
        let mut st = settings();
        st.file_guard_enabled = false;
        let canary = "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx";
        assert!(decide(&st, 1, "write", canary, None).allow);
        st.file_guard_enabled = true;
        st.shield_enabled = false;
        assert!(decide(&st, 1, "write", canary, None).allow);
    }
}

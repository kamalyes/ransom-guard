//! 插件与授权分级 / Plugin & license tiers
//!
//! 免费基础版提供完整检测、告警、处置与取证；保险箱、业务托管、集群、无人值守
//! 升级等按模块通过 Ed25519 授权码解锁，公开版未授权时模块只展示入口与说明。

use crate::services::trial;
use crate::domain::Settings;

/// 插件定义
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plugin {
    pub key: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    /// 免费基础能力
    pub free: bool,
}

/// 全部插件（顺序即界面展示顺序）
pub const PLUGINS: [Plugin; 6] = [
    Plugin {
        key: "base",
        name: "基础防护",
        desc: "实时监控、行为检测、蜜罐诱饵、自动处置、取证与审计",
        free: true,
    },
    Plugin {
        key: "vault",
        name: "保险箱",
        desc: "受保护业务目录白名单写入，拦截未授权进程加密 / 篡改业务数据",
        free: false,
    },
    Plugin {
        key: "business",
        name: "业务托管",
        desc: "托管金蝶云 / Redis / 数据库等业务进程，自动拉起并监控异常写入",
        free: false,
    },
    Plugin {
        key: "cluster",
        name: "集群管控",
        desc: "Master / Agent / Control 多终端统一策略、远程处置与审计汇总",
        free: false,
    },
    Plugin {
        key: "unattended",
        name: "无人值守",
        desc: "自动签名升级、升级前后 hook、失败回滚与全程无人值守重启",
        free: false,
    },
    Plugin {
        key: "remote",
        name: "远程桌面",
        desc: "基于 Agent 出站通道的屏幕查看与键鼠控制，双人审批、TTL 与全程审计",
        free: false,
    },
];

pub fn plugin(key: &str) -> Option<&'static Plugin> {
    PLUGINS.iter().find(|p| p.key == key)
}

/// 当前是否已授权某插件；免费插件恒为 true
pub fn enabled(_settings: &Settings, key: &str) -> bool {
    if plugin(key).map(|p| p.free).unwrap_or(false) {
        return true;
    }
    match trial::current().map(|e| e.verdict.clone()) {
        Some(trial::Verdict::Licensed(info)) => info.has_module(key),
        _ => false,
    }
}

/// 插件状态标签（界面展示）
pub fn label(settings: &Settings, key: &str) -> (&'static str, bool) {
    if enabled(settings, key) {
        ("已授权", true)
    } else {
        ("需激活码", false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_plugin_is_always_enabled() {
        let s = Settings::default();
        assert!(enabled(&s, "base"));
        assert!(plugin("base").unwrap().free);
    }

    #[test]
    fn paid_plugins_require_license() {
        let s = Settings::default();
        for key in ["vault", "business", "cluster", "unattended", "remote"] {
            assert!(!enabled(&s, key), "{key} 不应在免费版启用");
            assert_eq!(label(&s, key).0, "需激活码");
        }
    }

    #[test]
    fn plugin_registry_keys_are_unique() {
        let mut keys: Vec<&str> = PLUGINS.iter().map(|p| p.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), PLUGINS.len());
    }
}

//! 命令行规则 / Command line rules
//!
//! 特征规则由 `registry` 从外置 `rules/` 目录动态加载

use crate::core::respond::policy::Action;
use crate::core::util::text::truncate;
use crate::model::{ProcInfo, Severity, Shared};

use super::engine::{mark, push_alert, push_alert_with_attack};
use super::registry;

/// 对单个进程执行命令行特征规则与组合条件检测
pub(super) fn detect_command_rules(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    p: &ProcInfo,
    name: &str,
    cmd: &str,
    cmd_l: &str,
    installer: bool,
) {
    // 1) 命令行特征规则（外置 YAML 规则）
    for rule in registry::command_rules().iter() {
        if cmd_l.contains(&rule.pattern) {
            push_alert_with_attack(
                s,
                actions,
                rule.severity,
                "命令行",
                &format!("可疑命令: {}", rule.title),
                &format!("PID {} {} | {}", p.process_id, name, truncate(cmd, 220)),
                Some(p.process_id),
                None,
                format!("cmd:{}:{}", p.process_id, rule.title),
                rule.attack.clone(),
            );
            mark(s, p.process_id, &rule.title);
        }
    }

    // 2) 组合条件
    if cmd_l.contains("syshealth")
        && (cmd_l.contains("schtasks")
            || cmd_l.contains("programdata")
            || cmd_l.contains("msbuild"))
    {
        push_alert(
            s,
            actions,
            Severity::Critical,
            "持久化",
            "SysHealth 伪装持久化/执行",
            &format!("PID {} {} | {}", p.process_id, name, truncate(cmd, 220)),
            Some(p.process_id),
            None,
            format!("syshealth:{}", p.process_id),
        );
        mark(s, p.process_id, "SysHealth 伪装持久化");
    }
    if cmd_l.contains("sc create") || cmd_l.contains("sc.exe create") {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "持久化",
            "创建新系统服务",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("sccreate:{}", p.process_id),
        );
        mark(s, p.process_id, "创建服务");
    }
    if cmd_l.contains("reg add") && cmd_l.contains("currentversion\\run") {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "持久化",
            "写入开机启动项注册表",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("runkey:{}", p.process_id),
        );
        mark(s, p.process_id, "写入 Run 键");
    }
    if cmd_l.contains("net user") && cmd_l.contains("/add") {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "账户",
            "创建本地账户",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("netuser:{}", p.process_id),
        );
        mark(s, p.process_id, "创建本地账户");
    }
    if cmd_l.contains("iisreset") && cmd_l.contains("/stop") {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "服务",
            "停止 IIS 服务",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("iisreset:{}", p.process_id),
        );
        mark(s, p.process_id, "停止 IIS");
    }
    if (cmd_l.contains("curl ") || cmd_l.contains("wget "))
        && (cmd_l.contains("sh ./") || cmd_l.contains("| sh") || cmd_l.contains("/tmp/"))
    {
        // 脚本安装 / 开发环境初始化很常见；命中伪装特征时仍保持严重
        let disguised = cmd_l.contains("syshealth") || cmd_l.contains("base64");
        push_alert(
            s,
            actions,
            if disguised {
                Severity::Critical
            } else {
                Severity::Medium
            },
            "命令行",
            if disguised {
                "Linux Shell 下载并执行载荷"
            } else {
                "Shell 下载并执行（脚本安装，已降级）"
            },
            &format!("PID {} {} | {}", p.process_id, name, truncate(cmd, 220)),
            Some(p.process_id),
            None,
            format!("shload:{}", p.process_id),
        );
        mark(s, p.process_id, "下载执行 Shell 载荷");
    }
    if cmd_l.contains("schtasks")
        && cmd_l.contains("/create")
        && (cmd_l.contains("\\temp\\")
            || cmd_l.contains("/tmp/")
            || cmd_l.contains("programdata")
            || cmd_l.contains("library/launchagents"))
    {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "持久化",
            "创建可疑计划任务",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("schtasks:{}", p.process_id),
        );
        mark(s, p.process_id, "创建可疑计划任务");
    }
    if (cmd_l.contains("launchctl load") || cmd_l.contains("launchctl bootstrap"))
        && (cmd_l.contains("/tmp/")
            || cmd_l.contains("/library/launchagents")
            || cmd_l.contains("/library/caches/")
            || cmd_l.contains("/users/shared/"))
    {
        push_alert(
            s,
            actions,
            if installer {
                Severity::Medium
            } else {
                Severity::High
            },
            "持久化",
            "launchd 加载可疑持久化项",
            &format!(
                "PID {} {} | {}{}",
                p.process_id,
                name,
                if installer { "安装器行为 | " } else { "" },
                truncate(cmd, 220)
            ),
            Some(p.process_id),
            None,
            format!("launchctl:{}", p.process_id),
        );
        mark(s, p.process_id, "launchd 可疑持久化");
    }
}

//! 进程规则 / Process rules

use std::collections::HashMap;

use crate::core::respond::policy::Action;
use crate::core::util::text::truncate;
use crate::model::*;

use super::engine::{mark, push_alert};
use super::rules_command;

pub(super) fn detect_processes(
    s: &mut Shared,
    actions: &mut Vec<Action>,
    snap: &Snapshot,
    by_pid: &HashMap<u32, &ProcInfo>,
) {
    for p in &snap.procs {
        let name = p.name.to_ascii_lowercase();
        let exe = p.executable_path.clone().unwrap_or_default().to_ascii_lowercase();
        let cmd = p.command_line.clone().unwrap_or_default();
        let cmd_l = cmd.to_ascii_lowercase();

        let in_temp = exe.contains("\\temp\\")
            || exe.starts_with("/tmp/")
            || exe.starts_with("/private/tmp/")
            || exe.starts_with("/var/tmp/");
        // 安装 / 更新器会正常从 Temp 运行、创建服务与启动项，仅降级不直接判定恶意
        let parent_name = by_pid
            .get(&p.parent_process_id)
            .map(|x| x.name.to_ascii_lowercase())
            .unwrap_or_default();
        let installer = crate::core::watch::benign::is_installer_process(&name, &cmd_l)
            || crate::core::watch::benign::is_installer_process(&parent_name, "");
        // 向上收集父链，用于识别终端 / IDE 启动的开发构建产物与 IIS 执行链
        let mut ancestors: Vec<String> = Vec::new();
        let mut cur = p.parent_process_id;
        for _ in 0..6 {
            if cur == 0 || cur == p.process_id {
                break;
            }
            match by_pid.get(&cur) {
                Some(pp) => {
                    ancestors.push(pp.name.to_ascii_lowercase());
                    cur = pp.parent_process_id;
                }
                None => break,
            }
        }
        let from_dev_shell = ancestors.iter().any(|n| {
            matches!(
                n.as_str(),
                "terminal"
                    | "iterm"
                    | "iterm2"
                    | "code"
                    | "xcode"
                    | "idea"
                    | "pycharm"
                    | "goland"
                    | "clion"
                    | "alacritty"
                    | "kitty"
                    | "warp"
                    | "tmux"
            )
        });

        // 0) 威胁情报恶意哈希：命中订阅 IOC 或在线信誉缓存中的恶意哈希
        let intel_hit = if s.settings.intel_enabled && !s.intel.sha256.is_empty() {
            p.executable_path.as_deref().and_then(|path| {
                let hash = crate::core::intel::file_sha256_cached_or_queue(path)?;
                s.intel.is_bad_hash(&hash).map(|reason| (hash, reason))
            })
        } else {
            None
        };
        if let Some((hash, reason)) = intel_hit {
            push_alert(
                s,
                actions,
                Severity::Critical,
                "进程",
                "进程命中威胁情报恶意哈希",
                &format!(
                    "PID {} | {} | sha256={} | {}",
                    p.process_id,
                    truncate(&exe, 180),
                    truncate(&hash, 16),
                    reason
                ),
                Some(p.process_id),
                None,
                format!("intel:hash:{}:{}", p.process_id, hash),
            );
            mark(s, p.process_id, "威胁情报恶意哈希");
        }

        // 0.1) 命令行命中情报域名 / URL / IP（如 curl 拉取恶意载荷地址）
        let cmd_intel_hit = if s.settings.intel_enabled && !cmd.is_empty() {
            s.intel.match_text(&cmd)
        } else {
            None
        };
        if let Some(reason) = cmd_intel_hit {
            push_alert(
                s,
                actions,
                Severity::Critical,
                "进程",
                "命令行命中威胁情报",
                &format!(
                    "PID {} | {} | {} | {}",
                    p.process_id,
                    truncate(&exe, 120),
                    reason,
                    truncate(&cmd, 180)
                ),
                Some(p.process_id),
                None,
                format!("intel:cmd:{}:{}", p.process_id, truncate(&reason, 80)),
            );
            mark(s, p.process_id, "命令行命中威胁情报");
        }

        // 1) 伪装成 Chrome 组件的可疑进程（Temp 目录下的 chrome-*）
        if name == "chrome-helper.exe" || (name.starts_with("chrome-") && in_temp) {
            push_alert(
                s,
                actions,
                Severity::Critical,
                "进程",
                "伪装 Chrome 后门进程",
                &format!("PID {} | {} | {}", p.process_id, exe, truncate(&cmd, 200)),
                Some(p.process_id),
                None,
                format!("proc:fakechrome:{}", p.process_id),
            );
            mark(s, p.process_id, "伪装 Chrome 后门");
        }

        // 2) 临时目录/伪装目录可执行文件
        if exe.ends_with(".exe") && exe.contains("\\windows\\temp\\") && !installer {
            push_alert(
                s,
                actions,
                Severity::High,
                "进程",
                "Windows\\Temp 目录可执行文件运行",
                &format!("PID {} | {} | {}", p.process_id, exe, truncate(&cmd, 180)),
                Some(p.process_id),
                None,
                format!("proc:temp:{}", p.process_id),
            );
            mark(s, p.process_id, "Temp 目录可执行");
        }
        if exe.ends_with(".exe") && exe.contains("\\appdata\\local\\temp\\") && !installer {
            push_alert(
                s,
                actions,
                Severity::High,
                "进程",
                "AppData\\Temp 目录可执行文件运行",
                &format!("PID {} | {} | {}", p.process_id, exe, truncate(&cmd, 180)),
                Some(p.process_id),
                None,
                format!("proc:apptemp:{}", p.process_id),
            );
            mark(s, p.process_id, "AppData Temp 可执行");
        }
        if exe.contains("\\programdata\\syshealth") {
            push_alert(
                s,
                actions,
                Severity::Critical,
                "进程",
                "SysHealth 伪装目录执行",
                &format!("PID {} | {} | {}", p.process_id, exe, truncate(&cmd, 180)),
                Some(p.process_id),
                None,
                format!("proc:devhealth:{}", p.process_id),
            );
            mark(s, p.process_id, "SysHealth 伪装目录");
        }

        // 2.5) macOS 可疑执行目录：/tmp、/private/tmp、/var/tmp、/Users/Shared、用户 Caches
        // Caches 下的 .app 应用更新器（如 Sparkle updater）属于正常行为，排除以降低误报
        let mac_tmp = exe.starts_with("/tmp/")
            || exe.starts_with("/private/tmp/")
            || exe.starts_with("/var/tmp/")
            || exe.starts_with("/users/shared/");
        let mac_caches = exe.contains("/library/caches/") && !exe.contains(".app/contents/macos/");
        if !exe.is_empty() && (mac_tmp || mac_caches) && !installer && !from_dev_shell {
            push_alert(
                s,
                actions,
                Severity::High,
                "进程",
                "macOS 临时/共享目录可执行文件运行",
                &format!("PID {} | {} | {}", p.process_id, exe, truncate(&cmd, 180)),
                Some(p.process_id),
                None,
                format!("proc:mactemp:{}", p.process_id),
            );
            mark(s, p.process_id, "macOS 临时目录可执行");
        }

        // 3) IIS 应用池 → MSBuild 异常执行链（WebShell 特征）
        if name == "msbuild.exe" {
            let from_iis = ancestors.iter().any(|n| n == "w3wp.exe");
            let bad_cmd =
                exe.contains("\\temp\\") || cmd_l.contains("syshealth") || cmd_l.contains("programdata");
            if from_iis || bad_cmd {
                let sev = if from_iis || cmd_l.contains("syshealth") {
                    Severity::Critical
                } else {
                    Severity::High
                };
                push_alert(
                    s,
                    actions,
                    sev,
                    "进程",
                    "IIS / MSBuild 异常执行链（WebShell 特征）",
                    &format!(
                        "PID {} 父链 {:?} | {}",
                        p.process_id,
                        ancestors,
                        truncate(&cmd, 150)
                    ),
                    Some(p.process_id),
                    None,
                    format!("proc:msbuild:{}", p.process_id),
                );
                mark(s, p.process_id, "IIS→MSBuild 异常链");
            }
        }

        // 4) 命令行特征规则与组合条件
        rules_command::detect_command_rules(s, actions, p, &name, &cmd, &cmd_l, installer);
    }
}

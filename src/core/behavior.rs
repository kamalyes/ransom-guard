//! 单进程深度行为采集 / Per-process deep behavior collection
//!
//! 「进程行为」页签按需调用：先在锁内克隆一次共享快照（进程、活动指标、连接、告警、ESF 事件、
//! launchd 服务），随后释放锁，再执行一次性的系统命令采集（启动信息、文件句柄、加载库、监听端点、
//! 代码签名、隔离属性），避免长时间持锁阻塞采集线程。
//!
//! 平台差异：句柄 / 库 / 启动信息 / 隔离属性依赖 macOS 的 `ps`、`lsof`、`xattr`；
//! 其它平台仍返回共享快照聚合结果，并在 `notes` 中说明不可用项。

use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::constants::limits::{
    MAX_BEHAVIOR_FILES, MAX_BEHAVIOR_LIBS, MAX_PROC_EVENTS,
};
use crate::core::util::time::now_str;
use crate::model::*;

/// 祖先链最大层数
const MAX_ANCESTORS: usize = 8;
/// 该 PID 相关告警最多展示条数
const MAX_PID_ALERTS: usize = 30;

/// 采集指定 PID 的深度行为画像（阻塞调用，应在后台线程执行）
pub fn collect(shared: &Arc<Mutex<Shared>>, pid: u32) -> ProcBehavior {
    let (procs, activities, conns, alerts, services, events, parents, demo, risk_reason) = {
        let g = shared.lock().unwrap();
        (
            g.procs.clone(),
            g.activities.clone(),
            g.conns.clone(),
            g.alerts.clone(),
            g.services.clone(),
            g.esf_events.clone(),
            g.esf_parents.clone(),
            g.settings.demo,
            g.danger_reason.get(&pid).cloned(),
        )
    };

    let mut b = ProcBehavior {
        pid,
        collected_at: now_str(),
        risk_reason,
        ..Default::default()
    };

    // 进程基础信息：名称 / 父 PID / 路径 / 命令行
    match procs.iter().find(|p| p.process_id == pid) {
        Some(p) => {
            b.name = p.name.clone();
            b.ppid = p.parent_process_id;
            b.path = p.executable_path.clone();
            b.cmd = p.command_line.clone();
        }
        None => b.notes.push("当前进程快照中找不到该 PID（进程可能已退出）".into()),
    }
    if let Some(a) = activities.iter().find(|a| a.process_id == pid) {
        b.user = a.user.clone();
        b.cpu_percent = a.cpu_percent;
        b.memory_bytes = a.memory_bytes;
        b.threads = a.threads;
    }

    let (ancestors, children) = lineage(pid, &procs, &parents);
    b.ancestors = ancestors;
    b.children = children;

    b.conns = conns
        .iter()
        .filter(|c| c.owning_process == pid)
        .cloned()
        .collect();

    let mut pid_alerts: Vec<Alert> = alerts.into_iter().filter(|a| a.pid == Some(pid)).collect();
    pid_alerts.reverse();
    pid_alerts.truncate(MAX_PID_ALERTS);
    b.alerts = pid_alerts;

    // ESF 事件：最新在前
    b.events = events
        .iter()
        .filter(|e| e.pid == pid)
        .rev()
        .take(MAX_PROC_EVENTS / 2)
        .cloned()
        .collect();

    if let Some(exe) = b.path.as_deref() {
        let exe_lower = exe.to_ascii_lowercase();
        b.launch_items = services
            .iter()
            .filter(|s| {
                s.path_name
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains(&exe_lower))
                    .unwrap_or(false)
            })
            .map(|s| {
                let state = if s.state.is_empty() { "-" } else { s.state.as_str() };
                format!("{} · {} · {}", s.name, state, s.start_mode)
            })
            .collect();
    }

    if demo {
        b.notes
            .push("演示模式：仅聚合快照数据，未执行 ps / lsof / codesign 等系统命令".into());
        return b;
    }

    collect_platform(&mut b);
    b
}

/// 按 PID 构建祖先链与直接子进程（纯函数，便于测试）
pub fn lineage(
    pid: u32,
    procs: &[ProcInfo],
    extra_parents: &HashMap<u32, u32>,
) -> (Vec<(u32, String)>, Vec<(u32, String)>) {
    let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.process_id, p)).collect();
    let mut ancestors = Vec::new();
    let mut cursor = by_pid
        .get(&pid)
        .map(|p| p.parent_process_id)
        .or_else(|| extra_parents.get(&pid).copied())
        .unwrap_or(0);
    let mut guard = 0;
    while cursor > 0 && guard < MAX_ANCESTORS {
        guard += 1;
        match by_pid.get(&cursor) {
            Some(p) => {
                ancestors.push((cursor, p.name.clone()));
                cursor = p.parent_process_id;
            }
            None => {
                // 快照里没有父进程时用 ESF 维护的映射兜底，再往上就无法解析了
                ancestors.push((cursor, "未知进程".into()));
                cursor = extra_parents.get(&cursor).copied().unwrap_or(0);
            }
        }
        if ancestors.iter().any(|(p, _)| *p == pid) {
            break;
        }
    }
    let mut children: Vec<(u32, String)> = procs
        .iter()
        .filter(|p| p.parent_process_id == pid && p.process_id != pid)
        .map(|p| (p.process_id, p.name.clone()))
        .collect();
    // ESF fork 事件补充快照之外的子进程
    for (child, parent) in extra_parents {
        if *parent == pid && !children.iter().any(|(c, _)| c == child) {
            let name = by_pid
                .get(child)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未知进程".into());
            children.push((*child, name));
        }
    }
    children.sort_by_key(|(p, _)| *p);
    (ancestors, children)
}

/// 解析 `lsof -Fftn` 字段模式输出为句柄列表
pub fn parse_lsof_fields(text: &str) -> Vec<OpenFile> {
    let mut out: Vec<OpenFile> = Vec::new();
    let mut cur = OpenFile::default();
    let mut pending = false;
    for line in text.lines() {
        let mut chars = line.chars();
        let Some(tag) = chars.next() else { continue };
        let rest = chars.as_str();
        match tag {
            'p' => {
                if pending {
                    out.push(cur.clone());
                }
                cur = OpenFile::default();
                pending = false;
            }
            'f' => {
                if pending {
                    out.push(cur.clone());
                }
                cur = OpenFile::default();
                cur.fd = rest.to_string();
                pending = true;
            }
            't' => cur.kind = rest.to_string(),
            'n' => {
                cur.name = rest.to_string();
                if pending {
                    out.push(cur.clone());
                    cur = OpenFile::default();
                    pending = false;
                }
            }
            _ => {}
        }
    }
    if pending {
        out.push(cur);
    }
    out
}

/// 解析 `ps -o pid=,user=,lstart=,etime=,time= -p PID` 单行输出
///
/// 返回 (user, 启动时刻, 已运行时长, 累计 CPU 时间)
pub fn parse_ps_info(text: &str) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let line = text.lines().find(|l| !l.trim().is_empty());
    let Some(line) = line else {
        return (None, None, None, None);
    };
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // pid user [lstart 5 段] etime time
    if tokens.len() < 9 {
        return (None, None, None, None);
    }
    let user = Some(tokens[1].to_string());
    let started = Some(tokens[2..7].join(" "));
    let elapsed = Some(tokens[tokens.len() - 2].to_string());
    let cpu_time = Some(tokens[tokens.len() - 1].to_string());
    (user, started, elapsed, cpu_time)
}

/// 把句柄列表拆分为普通文件 / 加载库 / 监听端点 / 特殊句柄
pub fn split_handles(
    files: Vec<OpenFile>,
) -> (Vec<OpenFile>, Vec<String>, Vec<String>, Vec<OpenFile>) {
    let mut normal = Vec::new();
    let mut dylibs = Vec::new();
    let mut listeners = Vec::new();
    let mut specials = Vec::new();
    for f in files {
        let name_lower = f.name.to_ascii_lowercase();
        if f.name.contains("(LISTEN)") {
            if listeners.len() < MAX_BEHAVIOR_FILES {
                listeners.push(f.name.clone());
            }
            continue;
        }
        if name_lower.ends_with(".dylib")
            || name_lower.contains(".dylib ")
            || name_lower.ends_with(".so")
            || name_lower.contains(".framework/")
        {
            if dylibs.len() < MAX_BEHAVIOR_LIBS && !dylibs.contains(&f.name) {
                dylibs.push(f.name.clone());
            }
            continue;
        }
        let kind = f.kind.as_str();
        if matches!(kind, "REG" | "DIR") && f.fd.chars().all(|c| c.is_ascii_digit() || c == 'c')
        {
            if normal.len() < MAX_BEHAVIOR_FILES {
                normal.push(f);
            }
        } else if normal.len() < MAX_BEHAVIOR_FILES && kind == "REG" {
            normal.push(f);
        } else if specials.len() < MAX_BEHAVIOR_FILES {
            specials.push(f);
        }
    }
    (normal, dylibs, listeners, specials)
}

#[cfg(target_os = "macos")]
fn collect_platform(b: &mut ProcBehavior) {
    // 启动信息：启动时刻 / 运行时长 / 累计 CPU 时间
    if let Ok(out) = run_cmd(
        "/bin/ps",
        &["-o", "pid=,user=,lstart=,etime=,time=", "-p", &b.pid.to_string()],
    ) {
        let (user, started, elapsed, cpu_time) = parse_ps_info(&out);
        if b.user.is_none() {
            b.user = user;
        }
        b.started = started;
        b.elapsed = elapsed;
        b.cpu_time = cpu_time;
    }

    // 文件句柄 / 加载库 / 监听端点
    if let Ok(out) = run_cmd("/usr/sbin/lsof", &["-p", &b.pid.to_string(), "-Fftn"]) {
        let (files, dylibs, listeners, specials) = split_handles(parse_lsof_fields(&out));
        if files.is_empty() && dylibs.is_empty() && listeners.is_empty() && specials.is_empty() {
            b.notes.push(
                "lsof 未返回句柄：系统进程或其它用户进程通常需要 root 权限".into(),
            );
        }
        b.files = files;
        b.dylibs = dylibs;
        b.listeners = listeners;
        b.specials = specials;
    } else {
        b.notes
            .push("读取文件句柄失败：lsof 无权限或进程已退出".into());
    }

    // 代码签名与二进制哈希
    if let Some(path) = b.path.clone() {
        b.signature = crate::platform::inspect_code_signature(&path);
        b.binary_sha256 = crate::platform::binary_sha256(&path);
        b.quarantine = read_quarantine(&path);
        if b.signature.is_none() {
            b.notes
                .push("未读到代码签名：文件可能未签名或路径不可读".into());
        }
    } else {
        b.notes.push("缺少可执行文件路径，跳过签名与隔离属性采集".into());
    }
}

#[cfg(target_os = "macos")]
fn read_quarantine(path: &str) -> Option<String> {
    run_cmd("/usr/bin/xattr", &["-p", "com.apple.quarantine", path])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
fn run_cmd(path: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{path}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("{path} 退出码 {:?}", out.status.code())
        } else {
            err
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(not(target_os = "macos"))]
fn collect_platform(b: &mut ProcBehavior) {
    b.notes.push(
        "当前平台暂不支持文件句柄 / 加载库 / 启动信息采集（仅 macOS 提供 ps、lsof、xattr）".into(),
    );
    if let Some(path) = b.path.clone() {
        b.signature = crate::platform::inspect_code_signature(&path);
        b.binary_sha256 = crate::platform::binary_sha256(&path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(pid: u32, ppid: u32, name: &str) -> ProcInfo {
        ProcInfo {
            process_id: pid,
            parent_process_id: ppid,
            name: name.to_string(),
            executable_path: None,
            command_line: None,
        }
    }

    #[test]
    fn lineage_builds_ancestors_and_children() {
        let procs = vec![
            info(1, 0, "launchd"),
            info(100, 1, "zsh"),
            info(200, 100, "bash"),
            info(300, 200, "curl"),
        ];
        let (ancestors, children) = lineage(200, &procs, &HashMap::new());
        assert_eq!(
            ancestors,
            vec![(100, "zsh".to_string()), (1, "launchd".to_string())]
        );
        assert_eq!(children, vec![(300, "curl".to_string())]);
    }

    #[test]
    fn lineage_stops_on_cycles() {
        let procs = vec![info(10, 11, "a"), info(11, 10, "b")];
        let (ancestors, _) = lineage(10, &procs, &HashMap::new());
        assert!(ancestors.len() <= MAX_ANCESTORS);
        assert!(ancestors.iter().all(|(p, _)| *p != 0));
    }

    #[test]
    fn lineage_uses_esf_parents_for_unknown_children() {
        let procs = vec![info(1, 0, "launchd")];
        let mut extra = HashMap::new();
        extra.insert(500, 1);
        let (_, children) = lineage(1, &procs, &extra);
        assert_eq!(children, vec![(500, "未知进程".to_string())]);
    }

    #[test]
    fn parse_lsof_field_output() {
        let text = "p1234\nfcwd\ntDIR\nn/Users/kamalyes\nf3\ntREG\nn/usr/lib/dyld\nf4\ntIPv4\nn127.0.0.1:8080 (LISTEN)\n";
        let files = parse_lsof_fields(text);
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].fd, "cwd");
        assert_eq!(files[0].kind, "DIR");
        assert_eq!(files[0].name, "/Users/kamalyes");
        assert_eq!(files[1].fd, "3");
        assert_eq!(files[2].name, "127.0.0.1:8080 (LISTEN)");
    }

    #[test]
    fn split_handles_classifies_entries() {
        let files = vec![
            OpenFile {
                fd: "3".into(),
                kind: "REG".into(),
                name: "/tmp/a.log".into(),
            },
            OpenFile {
                fd: "txt".into(),
                kind: "REG".into(),
                name: "/usr/lib/libSystem.B.dylib".into(),
            },
            OpenFile {
                fd: "7".into(),
                kind: "IPv4".into(),
                name: "0.0.0.0:9000 (LISTEN)".into(),
            },
            OpenFile {
                fd: "8".into(),
                kind: "unix".into(),
                name: "/var/run/socket".into(),
            },
        ];
        let (normal, dylibs, listeners, specials) = split_handles(files);
        assert_eq!(normal.len(), 1);
        assert_eq!(dylibs, vec!["/usr/lib/libSystem.B.dylib".to_string()]);
        assert_eq!(listeners, vec!["0.0.0.0:9000 (LISTEN)".to_string()]);
        assert_eq!(specials.len(), 1);
    }

    #[test]
    fn parse_ps_line_fields() {
        let line = "  4242 kamalyes Fri Dec 19 20:46:00 2026 01-02:03:04 0:12.34\n";
        let (user, started, elapsed, cpu) = parse_ps_info(line);
        assert_eq!(user.as_deref(), Some("kamalyes"));
        assert_eq!(started.as_deref(), Some("Fri Dec 19 20:46:00 2026"));
        assert_eq!(elapsed.as_deref(), Some("01-02:03:04"));
        assert_eq!(cpu.as_deref(), Some("0:12.34"));
    }

    #[test]
    fn parse_ps_short_line_returns_none() {
        let (user, started, _, _) = parse_ps_info("  1 root\n");
        assert!(user.is_none() && started.is_none());
    }
}

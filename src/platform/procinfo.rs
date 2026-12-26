//! 进程行为细节采集 / Per-process behavior details
//!
//! macOS 用 `ps` 取启动信息、`lsof` 取打开文件 / 加载库 / 监听端口、`xattr` 取下载隔离标记；
//! 其它平台暂不支持，只写一条说明。解析函数与平台无关，单独可测。
#![allow(unused_imports)]

use std::process::{Command, Stdio};

use crate::domain::constants::limits::{MAX_BEHAVIOR_FILES, MAX_BEHAVIOR_LIBS};
use crate::domain::*;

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
pub fn parse_ps_info(
    text: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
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
        if matches!(kind, "REG" | "DIR") && f.fd.chars().all(|c| c.is_ascii_digit() || c == 'c') {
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
pub fn collect_platform(b: &mut ProcBehavior) {
    // 启动信息：启动时刻 / 运行时长 / 累计 CPU 时间
    if let Ok(out) = run_cmd(
        "/bin/ps",
        &[
            "-o",
            "pid=,user=,lstart=,etime=,time=",
            "-p",
            &b.pid.to_string(),
        ],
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
            b.notes
                .push("lsof 未返回句柄：系统进程或其它用户进程通常需要 root 权限".into());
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
        b.notes
            .push("缺少可执行文件路径，跳过签名与隔离属性采集".into());
    }
}

#[cfg(target_os = "macos")]
pub fn read_quarantine(path: &str) -> Option<String> {
    run_cmd("/usr/bin/xattr", &["-p", "com.apple.quarantine", path])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
pub fn run_cmd(path: &str, args: &[&str]) -> Result<String, String> {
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
pub fn collect_platform(b: &mut ProcBehavior) {
    b.notes.push(
        "当前平台暂不支持文件句柄 / 加载库 / 启动信息采集（仅 macOS 提供 ps、lsof、xattr）".into(),
    );
    if let Some(path) = b.path.clone() {
        b.signature = crate::platform::inspect_code_signature(&path);
        b.binary_sha256 = crate::platform::binary_sha256(&path);
    }
}

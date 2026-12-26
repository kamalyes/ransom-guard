//! 登录与开机审计采集 / Login & boot audit collection
//!
//! macOS：`sysctl kern.boottime`、`who`、`last`，深度模式再用 `log show` 统计失败登录；
//! Windows：CIM 开机时间、`query user`、安全日志 4624/4625 事件。结果直接填入审计报告。
#![allow(unused_imports)]

use chrono::TimeZone;

use crate::domain::sysaudit::{AuditSession, SysAuditReport};

/// 最近会话最多保留条数
const MAX_SESSIONS: usize = 20;

/// 采集登录、会话与开机信息写入 `r`；不支持的平台只写说明
pub fn collect(r: &mut SysAuditReport, deep: bool) {
    #[cfg(target_os = "macos")]
    collect_macos(r, deep);
    #[cfg(target_os = "windows")]
    collect_windows(r, deep);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = deep;
        r.probe_note
            .push_str("当前平台未实现登录与开机审计（仅 macOS / Windows）");
    }
}

#[cfg(target_os = "macos")]
fn collect_macos(r: &mut SysAuditReport, deep: bool) {
    match run_cmd("/usr/sbin/sysctl", &["-n", "kern.boottime"]) {
        Ok(out) => match parse_boottime_sec(&out) {
            Some(sec) => {
                r.boot_epoch = Some(sec);
                r.boot = chrono::Local
                    .timestamp_opt(sec, 0)
                    .single()
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
            }
            None => r.probe_note.push_str("kern.boottime 解析失败；"),
        },
        Err(e) => r.probe_note.push_str(&format!("读取开机时间失败: {e}；")),
    }
    match run_cmd("/usr/bin/who", &[]) {
        Ok(out) => r.current_users = parse_who(&out),
        Err(e) => r.probe_note.push_str(&format!("who 不可用: {e}；")),
    }
    match run_cmd("/usr/bin/last", &["-20"]) {
        Ok(out) => r.sessions = parse_last(&out),
        Err(e) => r.probe_note.push_str(&format!("读取登录记录失败: {e}；")),
    }
    if !deep {
        // 快速审计不统计失败登录，由界面在失败登录指标块提示「深度统计」，这里不写入 probe_note
        return;
    }
    // 失败认证：log show 输出体量极大，交给 grep -c 只取行数，并限制超时长度
    // predicate 为常量，拼接进 sh -c 不含外部输入
    let script = format!(
        "/usr/bin/log show --last 24h --style compact --predicate '{}' | /usr/bin/grep -c .",
        "eventMessage CONTAINS[c] \"failed to authenticate\" OR eventMessage CONTAINS[c] \"authentication failure\""
    );
    match run_cmd_timeout("/bin/sh", &["-c", &script], 45) {
        Ok(out) => match out.trim().parse::<usize>() {
            Ok(n) => r.failures = Some(n),
            // 输出不可解析时不假装 0 次，如实写进说明
            Err(_) => r
                .probe_note
                .push_str("失败登录统计未返回可解析结果（log show 受限或为空）；"),
        },
        Err(e) => r.probe_note.push_str(&format!("读取失败登录失败: {e}；")),
    }
}

#[cfg(target_os = "windows")]
fn collect_windows(r: &mut SysAuditReport, deep: bool) {
    if let Ok(out) = run_cmd(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')",
        ],
    ) {
        if let Some(sec) = parse_iso_epoch(out.trim()) {
            r.boot_epoch = Some(sec);
            r.boot = chrono::Local
                .timestamp_opt(sec, 0)
                .single()
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
        } else {
            r.probe_note.push_str("LastBootUpTime 解析失败；");
        }
    } else {
        r.probe_note
            .push_str("读取开机时间失败（PowerShell 不可用）；");
    }
    match run_cmd("query", &["user"]) {
        Ok(out) => r.current_users = parse_query_user(&out),
        Err(e) => r.probe_note.push_str(&format!("query user 不可用: {e}；")),
    }
    if deep {
        // 失败登录：安全日志 4625，需要管理员权限
        let script = "try { (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)} -ErrorAction Stop | Measure-Object).Count } catch { 'DENIED' }";
        match run_cmd(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        ) {
            Ok(out) => {
                let text = out.trim();
                if text == "DENIED" {
                    r.probe_note
                        .push_str("读取安全日志 4625 需要管理员权限，失败登录未统计；");
                } else {
                    r.failures = text.parse::<usize>().ok();
                }
            }
            Err(e) => r.probe_note.push_str(&format!("读取失败登录失败: {e}；")),
        }
    }
    r.probe_note
        .push_str("Windows 历史登录明细需读取安全日志 4624，本版本仅统计在线会话与失败登录；");
}

/// 解析 macOS `sysctl -n kern.boottime` 输出中的秒数
pub fn parse_boottime_sec(text: &str) -> Option<i64> {
    let idx = text.find("sec =")? + "sec =".len();
    let digits: String = text[idx..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// 解析 `who` 输出为 `user@tty` 列表
pub fn parse_who(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let user = it.next()?;
            let tty = it.next().unwrap_or("-");
            Some(format!("{user}@{tty}"))
        })
        .collect()
}

/// 解析 `last` 输出：登录、仍在线、重启与关机记录
pub fn parse_last(text: &str) -> Vec<AuditSession> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("wtmp") || t.starts_with("btmp") {
            continue;
        }
        let mut it = t.split_whitespace();
        let Some(user) = it.next() else { continue };
        let tty = it.next().unwrap_or("—").to_string();
        let rest = it.collect::<Vec<_>>().join(" ");
        if rest.is_empty() {
            continue;
        }
        let status = if rest.contains("still logged in") {
            "在线"
        } else if user == "reboot" {
            "重启"
        } else if user == "shutdown" {
            "关机"
        } else {
            "已退出"
        };
        out.push(AuditSession {
            user: user.to_string(),
            tty,
            time: rest,
            status: status.to_string(),
        });
        if out.len() >= MAX_SESSIONS {
            break;
        }
    }
    out
}

/// 统计失败认证行数
pub fn count_failures(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("failed to authenticate")
                || l.contains("authentication failure")
                || l.contains("failed password")
        })
        .count()
}

#[cfg(target_os = "windows")]
fn parse_query_user(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let user = it.next()?;
            if user.starts_with('>') {
                return Some(format!("{user}（当前）"));
            }
            Some(user.to_string())
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn parse_iso_epoch(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|t| t.timestamp())
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn run_cmd(path: &str, args: &[&str]) -> Result<String, String> {
    use std::process::{Command, Stdio};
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

/// 带超时的命令：超时直接结束子进程并返回错误，避免采集线程无限挂起
#[cfg(target_os = "macos")]
fn run_cmd_timeout(path: &str, args: &[&str], secs: u64) -> Result<String, String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{path}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{path} 超时 {secs} 秒未返回，已终止"));
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => return Err(format!("{path} 等待失败: {e}")),
        }
    }
    let mut buf = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut buf);
    }
    Ok(buf)
}

/// 最近 `minutes` 分钟的远程登录成功 / 失败事件（供爆破防护）。
/// Windows 读安全日志 4624 / 4625（网络与远程桌面登录，需管理员）；
/// macOS 仅在开启「远程登录」时读 sshd 日志；其余平台为空
pub fn recent_remote_logons(minutes: u32) -> Result<Vec<crate::engine::detect::bruteforce::LogonEvent>, String> {
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; $since=(Get-Date).AddMinutes(-{minutes}); \
             Get-WinEvent -FilterHashtable @{{LogName='Security';Id=4624,4625;StartTime=$since}} -MaxEvents 5000 | ForEach-Object {{ \
               $x=[xml]$_.ToXml(); $d=@{{}}; foreach ($n in $x.Event.EventData.Data) {{ $d[$n.Name]=$n.'#text' }}; \
               if ($d.LogonType -eq '3' -or $d.LogonType -eq '10') {{ @(([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds(),$_.Id,$d.IpAddress,$d.TargetUserName,$d.LogonType) -join [char]9 }} }}"
        );
        Ok(crate::engine::detect::bruteforce::parse_windows(&powershell(&script)?))
    }
    #[cfg(target_os = "macos")]
    {
        let ssh_on = std::process::Command::new("/bin/launchctl")
            .args(["print", "system/com.openssh.sshd"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ssh_on {
            return Ok(Vec::new());
        }
        let last = format!("{minutes}m");
        let text = run_cmd_timeout(
            "/usr/bin/log",
            &["show", "--style", "syslog", "--last", &last, "--predicate", "process BEGINSWITH \"sshd\""],
            40,
        )?;
        Ok(crate::engine::detect::bruteforce::parse_sshd(&text))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = minutes;
        Ok(Vec::new())
    }
}

/// 最近 `minutes` 分钟的「日志已清除」事件：安全日志 1102 与系统日志 104（Windows，需管理员；其余平台为空）
pub fn recent_log_clears(minutes: u32) -> Result<Vec<crate::engine::detect::log_clear::Cleared>, String> {
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; $since=(Get-Date).AddMinutes(-{minutes}); \
             @(Get-WinEvent -FilterHashtable @{{LogName='Security';Id=1102;StartTime=$since}}) + @(Get-WinEvent -FilterHashtable @{{LogName='System';Id=104;StartTime=$since}}) | ForEach-Object {{ \
               $x=[xml]$_.ToXml(); $c=$x.Event.UserData.LogFileCleared; \
               $log= if ($_.Id -eq 1102) {{ 'Security' }} else {{ $c.Channel }}; \
               @(([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds(),$log,$c.SubjectUserName) -join [char]9 }}"
        );
        Ok(crate::engine::detect::log_clear::parse(&powershell(&script)?))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = minutes;
        Ok(Vec::new())
    }
}

/// 不弹窗口地跑一段 PowerShell，返回标准输出
#[cfg(target_os = "windows")]
fn powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let out = std::process::Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(all(test, target_os = "windows"))]
mod log_clear_tests {
    /// 清空 CI 机器上的「Windows PowerShell」日志，采集应读到对应的 104 事件（仅 CI 执行，需管理员）
    #[test]
    fn reads_real_log_clear_event() {
        if std::env::var_os("CI").is_none() {
            return;
        }
        let st = std::process::Command::new("wevtutil").args(["cl", "Windows PowerShell"]).status().expect("wevtutil");
        assert!(st.success(), "清空日志失败");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let evs = super::recent_log_clears(5).expect("读取日志清除事件");
        println!("最近日志清除事件：{evs:?}");
        assert!(evs.iter().any(|e| e.log == "Windows PowerShell"), "应读到 Windows PowerShell 日志被清空");
    }
}

#[cfg(all(test, target_os = "windows"))]
mod remote_logon_tests {
    /// 用错误密码连接本机共享制造真实的 4625 失败登录，采集应能读到（Windows CI 执行，需管理员）
    #[test]
    fn reads_real_failed_network_logons() {
        for _ in 0..3 {
            let _ = std::process::Command::new("net")
                .args(["use", r"\\127.0.0.1\IPC$", "/user:rg-ci-probe", "definitely-wrong-password"])
                .output();
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        let evs = super::recent_remote_logons(5).expect("读取安全日志");
        let probe: Vec<_> = evs.iter().filter(|e| e.user.eq_ignore_ascii_case("rg-ci-probe")).collect();
        println!("最近远程登录事件 {} 条，探针失败 {} 条：{:?}", evs.len(), probe.len(), probe.first());
        if probe.is_empty() {
            // 区分「采集脚本问题」与「本机未开启登录失败审计」
            let raw = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", "(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue | Measure-Object).Count; auditpol /get /subcategory:\"Logon\""])
                .output();
            if let Ok(o) = raw {
                println!("安全日志原始 4625 条数与审计策略：{}", String::from_utf8_lossy(&o.stdout));
            }
        }
        assert!(probe.iter().any(|e| !e.success), "应读到探针账户的失败登录");
    }
}

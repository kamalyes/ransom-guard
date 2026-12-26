//! 原生 ESF 客户端接入 / Native EndpointSecurity client bridge
//!
//! `esf` 模块通过外部 JSONL 事件流接入；本模块直接托管随包分发的
//! `RansomGuardESF` helper（Swift + EndpointSecurity），由 helper 在内核态
//! 对写入 / 创建 / 截断 / 改名 / 删除返回 deny，并把拦截与状态事件以 NDJSON
//! 回传给界面。
//!
//! 关键约束：helper 需要 Apple 特批的 `com.apple.developer.endpoint-security.client`
//! entitlement 且以 root 运行；缺少时 helper 会输出可读错误并退出，界面据此提示。

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use crate::config::config_dir;
use crate::domain::constants::canary::{CANARY_PREFIX, CANARY_SUBDIRS};
use crate::util::text::truncate;
use crate::util::time::now_hms;
use crate::engine::recovery::vault;
use crate::engine::sensors::watch::canary::is_canary_path;
use crate::engine::sensors::watch::filters::{normalize_extensions, ten_min_bucket};
use crate::domain::*;
use crate::engine::state::Shared;

/// helper 可执行文件名
pub const HELPER_NAME: &str = "RansomGuardESF";
/// helper 策略文件名（写入数据目录）
pub const POLICY_NAME: &str = "esf_policy.json";

/// helper 托管的子进程（同一时刻只允许一个）
static CHILD: OnceLock<Mutex<Option<Child>>> = OnceLock::new();

fn child_slot() -> &'static Mutex<Option<Child>> {
    CHILD.get_or_init(|| Mutex::new(None))
}

/// helper 解析出的 NDJSON 事件
#[derive(Clone, Debug, PartialEq)]
pub enum NativeEvent {
    /// 连接 / 探活状态
    Status { state: String, message: String },
    /// 内核已拒绝的文件操作
    Block {
        pid: u32,
        action: String,
        path: String,
        target: Option<String>,
        reason: String,
        process: String,
    },
    /// 周期统计（processed / denied）
    Stats { processed: u64, denied: u64 },
    /// helper 启动或运行错误
    Error { code: i64, message: String },
    /// 已放行的文件写操作（带精确 PID），供勒索行为评分引擎使用
    File {
        pid: u32,
        action: String,
        path: String,
        target: Option<String>,
    },
    /// 进程退出
    Exit { pid: u32 },
    /// 新进程带 DYLD_* 环境变量启动（helper 只回传这类进程）
    Exec { pid: u32, ppid: u32, path: String, args: Vec<String>, env: Vec<String> },
}

fn field_str(v: &serde_json::Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(s) = v.get(*key).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn field_u64(v: &serde_json::Value, keys: &[&str]) -> u64 {
    for key in keys {
        if let Some(n) = v.get(*key).and_then(|x| x.as_u64()) {
            return n;
        }
        if let Some(s) = v.get(*key).and_then(|x| x.as_str()) {
            if let Ok(n) = s.trim().parse::<u64>() {
                return n;
            }
        }
    }
    0
}

/// 解析 helper 单行 NDJSON；空行与非本协议事件返回 `Ok(None)`
pub fn parse_line(line: &str) -> Result<Option<NativeEvent>, String> {
    let text = line.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let kind = v
        .get("event")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match kind.as_str() {
        "esf_status" => Ok(Some(NativeEvent::Status {
            state: field_str(&v, &["state"]),
            message: field_str(&v, &["message"]),
        })),
        "esf_block" => {
            let path = field_str(&v, &["path"]);
            let action = field_str(&v, &["action"]);
            if path.is_empty() || action.is_empty() {
                return Err("esf_block 缺少 path 或 action".into());
            }
            let target = field_str(&v, &["target"]);
            Ok(Some(NativeEvent::Block {
                pid: field_u64(&v, &["pid"]) as u32,
                action,
                path,
                target: if target.is_empty() { None } else { Some(target) },
                reason: field_str(&v, &["reason"]),
                process: field_str(&v, &["process"]),
            }))
        }
        "esf_stats" => Ok(Some(NativeEvent::Stats {
            processed: field_u64(&v, &["processed"]),
            denied: field_u64(&v, &["denied"]),
        })),
        "esf_file" => {
            let path = field_str(&v, &["path"]);
            let action = field_str(&v, &["action"]).to_ascii_lowercase();
            let pid = field_u64(&v, &["pid"]) as u32;
            if path.is_empty() || action.is_empty() || pid == 0 {
                return Err("esf_file 缺少 pid、path 或 action".into());
            }
            let target = field_str(&v, &["target"]);
            Ok(Some(NativeEvent::File {
                pid,
                action,
                path,
                target: if target.is_empty() { None } else { Some(target) },
            }))
        }
        "esf_exit" => Ok(Some(NativeEvent::Exit {
            pid: field_u64(&v, &["pid"]) as u32,
        })),
        "esf_exec" => {
            let list = |key: &str| -> Vec<String> {
                v.get(key)
                    .and_then(|x| x.as_array())
                    .map(|a| a.iter().filter_map(|e| e.as_str().map(str::to_string)).collect())
                    .unwrap_or_default()
            };
            Ok(Some(NativeEvent::Exec {
                pid: field_u64(&v, &["pid"]) as u32,
                ppid: field_u64(&v, &["ppid"]) as u32,
                path: field_str(&v, &["path"]),
                args: list("args"),
                env: list("env"),
            }))
        }
        "esf_error" => Ok(Some(NativeEvent::Error {
            code: field_u64(&v, &["code"]) as i64,
            message: field_str(&v, &["message"]),
        })),
        _ => Ok(None),
    }
}

/// 生成 helper 策略：保险箱目录 / 写入白名单 / 诱饵特征 / 勒索后缀
pub fn policy_json(settings: &Settings) -> serde_json::Value {
    let exts = normalize_extensions(&settings.watch_exts);
    let ransom_exts: Vec<String> = exts
        .iter()
        .map(|e| {
            let e = e.trim().to_ascii_lowercase();
            if e.starts_with('.') {
                e
            } else {
                format!(".{e}")
            }
        })
        .filter(|e| e.len() > 1)
        .collect();
    serde_json::json!({
        "version": 1,
        "enforce": true,
        "file_guard": settings.file_guard_enabled,
        "vault_enabled": vault::enabled(settings),
        "vault_dirs": settings.vault_dirs,
        "allowed_processes": settings.vault_allowed_processes,
        "canary_prefix": CANARY_PREFIX,
        "canary_subdirs": CANARY_SUBDIRS,
        "ransom_exts": ransom_exts,
    })
}

/// 策略文件路径（数据目录）
pub fn policy_path() -> PathBuf {
    config_dir().join(POLICY_NAME)
}

/// 写入策略文件，返回路径
pub fn write_policy(settings: &Settings) -> Result<PathBuf, String> {
    let path = policy_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败: {e}"))?;
    }
    let text = serde_json::to_string_pretty(&policy_json(settings))
        .map_err(|e| format!("生成 ESF 策略失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 ESF 策略失败 {}: {e}", path.display()))?;
    Ok(path)
}

/// 定位 helper：环境变量覆盖 → 可执行文件同级 → App Contents/Resources
pub fn helper_path() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("RANSOM_GUARD_ESF_HELPER") {
        let p = PathBuf::from(v.trim());
        if p.is_absolute() && p.is_file() {
            return Some(p);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let mut candidates = vec![dir.join(HELPER_NAME)];
    if let Some(contents) = dir.parent() {
        candidates.push(contents.join("Resources").join(HELPER_NAME));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// 读取 helper 的 EndpointSecurity entitlement 状态（仅 macOS）
pub fn entitlement_state(helper: &Path) -> String {
    if !crate::platform::HAS_NATIVE_ESF {
        return "仅 macOS 支持原生 ESF".into();
    }
    match Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(helper)
        .output()
    {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if text.contains("com.apple.developer.endpoint-security.client") {
                "已具备 EndpointSecurity entitlement".into()
            } else {
                "未具备 entitlement（ad-hoc 签名会被系统拒绝，需 Apple 特批证书）".into()
            }
        }
        Err(e) => format!("读取 entitlement 失败: {e}"),
    }
}

fn record_block(shared: &Arc<Mutex<Shared>>, ev: &NativeEvent) {
    let NativeEvent::Block {
        pid,
        action,
        path,
        target,
        reason,
        process,
    } = ev
    else {
        return;
    };
    let mut s = shared.lock().unwrap();
    let proc_label = if process.is_empty() {
        format!("PID {pid}")
    } else {
        format!("{} (PID {})", truncate(process, 120), pid)
    };
    let target_desc = target
        .as_ref()
        .map(|t| format!(" → {}", truncate(t, 200)))
        .unwrap_or_default();
    let detail = format!(
        "ESF 内核拦截 | 操作: {} | 进程: {} | 路径: {}{} | 原因: {}",
        action,
        proc_label,
        truncate(path, 200),
        target_desc,
        reason
    );
    let dedup = format!(
        "esf-native:{}:{}:{}",
        pid,
        truncate(path, 80),
        ten_min_bucket()
    );
    let raised = s
        .raise_tagged(
            Severity::Critical,
            "保险箱",
            "ESF 内核拦截：已阻断未授权文件操作",
            &detail,
            Some(*pid),
            None,
            dedup,
            vec!["T1486".into()],
        )
        .is_some();

    if raised {
        s.danger_pids.insert(*pid);
        s.danger_reason.insert(*pid, "ESF 内核拦截".into());
        s.last_file_hit = target.clone().unwrap_or_else(|| path.clone());
        // 蜜罐条目同步为「攻击已拦截」，保留进程溯源
        let hit_path = if is_canary_path(Path::new(path)) {
            Some(path.clone())
        } else {
            target
                .as_ref()
                .filter(|t| is_canary_path(Path::new(t)))
                .cloned()
        };
        if let Some(cp) = hit_path {
            let now = chrono::Local::now()
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
            if let Some(info) = s.canaries.iter_mut().find(|c| c.path == cp) {
                info.state = "攻击已拦截".to_string();
                info.record_hit(
                    Some(*pid),
                    if process.is_empty() { "-" } else { process },
                    &proc_label,
                    &format!("已拦截: {action}"),
                    &now,
                );
            }
        }
        if s.esf_events.len() >= crate::domain::constants::limits::MAX_PROC_EVENTS {
            s.esf_events.pop_front();
        }
        s.esf_events.push_back(crate::domain::ProcEvent::new(
            *pid,
            now_hms(),
            action.clone(),
            format!("内核已拦截{}{}", truncate(path, 160), target_desc),
        ));
        refresh_risk(&mut s);
    }
    s.esf_stats.auth_denied += 1;
    s.esf_stats.touch();
}

/// 处理 helper 的一行输出：更新状态、抬告警、同步统计
pub fn handle_line(shared: &Arc<Mutex<Shared>>, line: &str) -> Result<(), String> {
    let Some(ev) = parse_line(line)? else {
        return Ok(());
    };
    match &ev {
        NativeEvent::Status { state, message } => {
            let status = match state.as_str() {
                "connected" => {
                    if message.is_empty() {
                        "内核拦截已就绪".to_string()
                    } else {
                        format!("内核拦截已就绪 · {message}")
                    }
                }
                "entitled" => "EndpointSecurity 客户端可用".to_string(),
                _ if message.is_empty() => state.clone(),
                _ => message.clone(),
            };
            let mut s = shared.lock().unwrap();
            if s.esf_native_status != status {
                s.esf_native_status = status.clone();
                s.log(format!("ESF 原生客户端: {status}"));
            }
        }
        NativeEvent::Block { .. } => record_block(shared, &ev),
        NativeEvent::File {
            pid,
            action,
            path,
            target,
        } => {
            use crate::engine::detect::ransom_behavior::OpKind;
            crate::engine::sensors::watch::behavior_feed::set_precise_source(true);
            let kind = match action.as_str() {
                "create" => OpKind::Create,
                "rename" => OpKind::Rename,
                "unlink" => OpKind::Delete,
                _ => OpKind::Write,
            };
            crate::engine::sensors::watch::behavior_feed::submit_pid_event(
                shared,
                *pid,
                kind,
                path,
                target.as_deref(),
            );
        }
        NativeEvent::Exit { pid } => crate::engine::sensors::watch::behavior_feed::forget_pid(*pid),
        NativeEvent::Exec { pid, ppid, path, args, env } => {
            if !env.is_empty() {
                crate::engine::sensors::inject_guard::on_exec(shared, *pid, path, env);
            }
            crate::engine::detect::evaluate_spawn(shared, ProcInfo::spawned(*pid, *ppid, path, &args.join(" ")));
        }
        NativeEvent::Stats { processed, denied } => {
            let mut s = shared.lock().unwrap();
            s.esf_stats.processed = s.esf_stats.processed.max(*processed);
            s.esf_stats.auth_denied = s.esf_stats.auth_denied.max(*denied);
            s.esf_stats.touch();
            s.esf_native_status = format!(
                "内核拦截运行中 · 处理 {processed} 次写操作 · 拦截 {denied} 次"
            );
        }
        NativeEvent::Error { code, message } => {
            let status = format!("启动失败（错误码 {code}）：{message}");
            // 只有 helper 存在且具备 entitlement 时才是真正的运行故障；缺失 helper / 未签名只做状态提示
            let ready = helper_path()
                .map(|p| entitlement_state(&p).contains("已具备"))
                .unwrap_or(false);
            let mut s = shared.lock().unwrap();
            s.esf_native_status = status.clone();
            s.log(format!("ESF 原生客户端{status}"));
            if s.settings.esf_native_enabled && ready {
                s.raise_tagged(
                    Severity::Medium,
                    "保险箱",
                    "ESF 内核拦截未生效",
                    &format!("{status}；文件操作仍由轮询监控兜底"),
                    None,
                    None,
                    format!(
                        "esf-native:error:{code}:{}",
                        chrono::Local::now().format("%Y%m%d%H")
                    ),
                    vec!["T1562.001".into()],
                );
            }
        }
    }
    Ok(())
}

/// 停止 helper
pub fn stop() -> Result<String, String> {
    let mut slot = child_slot().lock().unwrap();
    let Some(mut child) = slot.take() else {
        return Err("ESF helper 未在运行".into());
    };
    let pid = child.id();
    let _ = child.kill();
    let _ = child.wait();
    Ok(format!("已停止 ESF helper（PID {pid}）"))
}

/// 启动 helper 并把 NDJSON 事件接入共享状态
pub fn start(shared: &Arc<Mutex<Shared>>) -> Result<String, String> {
    if !crate::platform::HAS_NATIVE_ESF {
        return Err("原生 ESF 客户端仅支持 macOS".into());
    }
    {
        let slot = child_slot().lock().unwrap();
        if slot.is_some() {
            return Err("ESF helper 已在运行".into());
        }
    }
    let settings = { shared.lock().unwrap().settings.clone() };
    if !settings.esf_native_enabled {
        return Err("ESF 内核拦截未启用".into());
    }
    let helper = helper_path()
        .ok_or_else(|| format!("未找到 {HELPER_NAME}（请运行 scripts/build-esf-macos.sh 或使用安装包）"))?;
    let policy = write_policy(&settings)?;

    let mut cmd = Command::new(&helper);
    cmd.arg("--policy")
        .arg(&policy)
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 ESF helper 失败 {}: {e}", helper.display()))?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    *child_slot().lock().unwrap() = Some(child);

    {
        let mut s = shared.lock().unwrap();
        s.esf_native_status = format!("已启动 helper（PID {pid}），等待内核连接");
        s.log(format!(
            "ESF 原生客户端: 启动 {}（PID {pid}，策略 {}）",
            helper.display(),
            policy.display()
        ));
    }

    if let Some(out) = stdout {
        let shared_out = shared.clone();
        thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                match line {
                    Ok(line) => {
                        if let Err(e) = handle_line(&shared_out, &line) {
                            let mut s = shared_out.lock().unwrap();
                            s.log(format!("ESF helper 输出解析失败: {e}"));
                        }
                    }
                    Err(e) => {
                        if let Ok(mut s) = shared_out.lock() {
                            s.log(format!("ESF helper 输出读取失败: {e}"));
                        }
                        break;
                    }
                }
            }
            // helper 退出：回收子进程并更新状态
            let mut slot = child_slot().lock().unwrap();
            if let Some(mut child) = slot.take() {
                let code = child.wait().ok().and_then(|st| st.code());
                let mut s = shared_out.lock().unwrap();
                s.esf_native_status = format!(
                    "helper 已退出（{}）",
                    code.map(|c| format!("退出码 {c}"))
                        .unwrap_or_else(|| "被信号终止".into())
                );
                s.log(format!("ESF 原生客户端已退出（{:?}）", code));
            }
        });
    }

    if let Some(err) = stderr {
        let shared_err = shared.clone();
        thread::spawn(move || {
            let mut count = 0u32;
            for line in BufReader::new(err).lines().flatten() {
                count += 1;
                if count <= 20 {
                    if let Ok(mut s) = shared_err.lock() {
                        s.log(format!("ESF helper stderr: {line}"));
                    }
                }
            }
        });
    }

    Ok(format!("ESF 原生客户端已启动（helper PID {pid}）"))
}

/// 前台诊断：写策略 → 探活 → 流式打印拦截事件，运行 `secs` 秒后退出
pub fn diagnose(settings: &Settings, json: bool, secs: u64) -> i32 {
    if !crate::platform::HAS_NATIVE_ESF {
        eprintln!("原生 ESF 客户端仅支持 macOS");
        return 2;
    }
    let policy = match write_policy(settings) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let Some(helper) = helper_path() else {
        let msg = format!("未找到 {HELPER_NAME}，请先运行 scripts/build-esf-macos.sh");
        if json {
            println!("{}", serde_json::json!({"ok": false, "error": msg}));
        } else {
            eprintln!("{msg}");
        }
        return 2;
    };
    let entitlement = entitlement_state(&helper);

    let probe = Command::new(&helper)
        .arg("--policy")
        .arg(&policy)
        .arg("--probe")
        .output();
    let probe_line = match probe {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if out.is_empty() {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            } else {
                out
            }
        }
        Err(e) => format!("{{\"event\":\"esf_error\",\"message\":\"探活失败: {e}\"}}"),
    };
    let probe_ok = probe_line.contains("\"esf_status\"");
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": probe_ok,
                "helper": helper.display().to_string(),
                "policy": policy.display().to_string(),
                "entitlement": entitlement,
                "probe": probe_line,
            })
        );
    } else {
        println!("helper: {}", helper.display());
        println!("策略: {}", policy.display());
        println!("entitlement: {entitlement}");
        println!("探活: {probe_line}");
    }
    if !probe_ok {
        return 2;
    }

    // 探活通过后前台运行，实时输出拦截事件
    let mut child = match Command::new(&helper)
        .arg("--policy")
        .arg(&policy)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("启动 helper 失败: {e}");
            return 2;
        }
    };
    let stdout = child.stdout.take();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs.max(1));
    if let Some(out) = stdout {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            println!("{line}");
            let _ = std::io::stdout().flush();
            if std::time::Instant::now() >= deadline {
                break;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            shield_enabled: true,
            file_guard_enabled: true,
            watch_exts: vec![".locked".into(), "sorry".into()],
            vault_dirs: vec!["/data/kingdee".into()],
            vault_allowed_processes: vec!["K3CloudManager.exe".into()],
            ..Settings::default()
        }
    }

    #[test]
    fn policy_contains_vault_canary_and_extensions() {
        let policy = policy_json(&settings());
        assert_eq!(policy["file_guard"], true);
        assert_eq!(policy["vault_dirs"][0], "/data/kingdee");
        assert_eq!(policy["allowed_processes"][0], "K3CloudManager.exe");
        assert_eq!(policy["canary_prefix"], CANARY_PREFIX);
        assert!(policy["canary_subdirs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == CANARY_SUBDIRS[0]));
        let exts: Vec<&str> = policy["ransom_exts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(exts.contains(&".locked"));
        assert!(exts.contains(&".sorry"));
    }

    #[test]
    fn parses_native_events() {
        assert_eq!(
            parse_line(r#"{"event":"esf_status","state":"connected","message":"就绪"}"#)
                .unwrap()
                .unwrap(),
            NativeEvent::Status {
                state: "connected".into(),
                message: "就绪".into()
            }
        );
        let block = parse_line(
            r#"{"event":"esf_block","pid":9,"action":"write","path":"/data/a.docx","target":"","reason":"诱饵","process":"/tmp/evil"}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            block,
            NativeEvent::Block {
                pid: 9,
                action: "write".into(),
                path: "/data/a.docx".into(),
                target: None,
                reason: "诱饵".into(),
                process: "/tmp/evil".into()
            }
        );
        assert!(parse_line(r#"{"event":"esf_block","pid":9}"#).is_err());
        assert!(parse_line("not json").is_err());
        assert!(parse_line("").unwrap().is_none());
        assert!(parse_line(r#"{"event":"other"}"#).unwrap().is_none());
        assert_eq!(
            parse_line(r#"{"event":"esf_stats","processed":10,"denied":2}"#)
                .unwrap()
                .unwrap(),
            NativeEvent::Stats {
                processed: 10,
                denied: 2
            }
        );
        assert_eq!(
            parse_line(r#"{"event":"esf_error","code":5,"message":"需 root"}"#)
                .unwrap()
                .unwrap(),
            NativeEvent::Error {
                code: 5,
                message: "需 root".into()
            }
        );
    }

    #[test]
    fn block_event_raises_vault_alert() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.settings.esf_native_enabled = true;
        }
        handle_line(
            &shared,
            r#"{"event":"esf_block","pid":77,"action":"rename","path":"/data/a.docx","target":"/data/a.docx.locked","reason":"拒绝写入/改名勒索加密后缀","process":"/tmp/evil"}"#,
        )
        .unwrap();
        let s = shared.lock().unwrap();
        let alert = s
            .alerts
            .iter()
            .find(|a| a.title.contains("ESF 内核拦截"))
            .expect("应产生内核拦截告警");
        assert_eq!(alert.category, "保险箱");
        assert_eq!(alert.pid, Some(77));
        assert!(alert.detail.contains("拒绝写入/改名勒索加密后缀"));
        assert_eq!(alert.attack, vec!["T1486".to_string()]);
        assert!(s.danger_pids.contains(&77));
        assert_eq!(s.esf_stats.auth_denied, 1);
        assert_eq!(s.last_file_hit, "/data/a.docx.locked");
    }

    #[test]
    fn status_and_error_update_state() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.esf_native_enabled = true;
        handle_line(
            &shared,
            r#"{"event":"esf_status","state":"connected","message":"白名单 1 项"}"#,
        )
        .unwrap();
        assert!(shared
            .lock()
            .unwrap()
            .esf_native_status
            .contains("白名单 1 项"));
        handle_line(
            &shared,
            r#"{"event":"esf_error","code":2,"message":"缺少 entitlement"}"#,
        )
        .unwrap();
        let s = shared.lock().unwrap();
        assert!(s.esf_native_status.contains("缺少 entitlement"));
        // helper 缺失 / 未签名只做状态提示，不再产生告警，避免默认配置下误提示
        assert!(!s
            .alerts
            .iter()
            .any(|a| a.title.contains("ESF 内核拦截未生效")));
    }

    #[test]
    fn parses_file_telemetry_events() {
        let ev = parse_line(r#"{"event":"esf_file","pid":321,"action":"rename","path":"/u/a.docx","target":"/u/a.docx.k9"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            ev,
            NativeEvent::File {
                pid: 321,
                action: "rename".into(),
                path: "/u/a.docx".into(),
                target: Some("/u/a.docx.k9".into()),
            }
        );
        let ev = parse_line(r#"{"event":"esf_file","pid":321,"action":"write","path":"/u/b.txt","target":""}"#)
            .unwrap()
            .unwrap();
        assert!(matches!(ev, NativeEvent::File { target: None, .. }));
        assert!(parse_line(r#"{"event":"esf_file","pid":0,"action":"write","path":"/u/b"}"#).is_err());
        assert_eq!(
            parse_line(r#"{"event":"esf_exit","pid":9}"#).unwrap(),
            Some(NativeEvent::Exit { pid: 9 })
        );
    }
}

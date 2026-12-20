//! 保险箱与业务托管 / Protected vault & managed business processes
//!
//! 保险箱对业务目录做写入白名单：只有授权进程（如金蝶云、Redis、数据库）可以写入，
//! 其它进程一写入即产生严重告警；接入 ESF AUTH 时直接返回 deny 由内核阻断。
//!
//! 业务托管由本程序拉起金蝶云 / Redis 等业务进程，统一开始 / 停止 / 自动重启，
//! 并把运行状态同步到界面。所有能力都按插件授权解锁（vault / business）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::config::config_dir;
use crate::core::plugin;
use crate::model::{Settings, Shared, VaultService, VaultServiceState};

/// 托管子进程句柄：按业务名持有，进程退出后由 refresh 回收
static CHILDREN: OnceLock<Mutex<HashMap<String, Child>>> = OnceLock::new();
/// 最近一次启动时间：用于自动重启退避，避免失败业务反复拉起
static LAST_SPAWN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
/// 自动重启次数统计
static RESTARTS: OnceLock<Mutex<HashMap<String, u32>>> = OnceLock::new();

fn children() -> &'static Mutex<HashMap<String, Child>> {
    CHILDREN.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_spawn() -> &'static Mutex<HashMap<String, Instant>> {
    LAST_SPAWN.get_or_init(|| Mutex::new(HashMap::new()))
}

fn restarts() -> &'static Mutex<HashMap<String, u32>> {
    RESTARTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 业务模板：常见业务的一键接入配置（命令需按实际安装路径调整）
#[derive(Clone, Copy, Debug)]
pub struct VaultPreset {
    pub key: &'static str,
    pub name: &'static str,
    pub command: &'static str,
    pub args: &'static [&'static str],
    pub processes: &'static [&'static str],
    pub note: &'static str,
}

pub const PRESETS: [VaultPreset; 4] = [
    VaultPreset {
        key: "kingdee",
        name: "金蝶云星空",
        command: "K3CloudManager.exe",
        args: &["start"],
        processes: &["K3CloudManager.exe", "w3wp.exe", "Kingdee.K3.Cloud.Server.exe"],
        note: "按实际安装路径修改命令与账套数据目录，并把 IIS / 金蝶服务进程加入白名单",
    },
    VaultPreset {
        key: "redis",
        name: "Redis",
        command: "redis-server",
        args: &["--port", "6379", "--appendonly", "yes"],
        processes: &["redis-server"],
        note: "把 dump.rdb / appendonly.aof 所在目录加入保险箱，并确认 redis-server 路径",
    },
    VaultPreset {
        key: "mysql",
        name: "MySQL",
        command: "mysqld",
        args: &["--defaults-file=/etc/my.cnf"],
        processes: &["mysqld", "mysqld.exe"],
        note: "把数据目录（datadir）加入保险箱，并确认 mysqld 路径与配置文件",
    },
    VaultPreset {
        key: "postgres",
        name: "PostgreSQL",
        command: "postgres",
        args: &["-D", "/var/lib/postgresql/data"],
        processes: &["postgres"],
        note: "把 PGDATA 数据目录加入保险箱，并确认 postgres 路径与数据目录",
    },
];

fn norm(path: &str) -> String {
    // Windows 配置里常混用 / 与 \，统一成 / 并忽略大小写后再比较，避免保险箱目录匹配失败
    let p = path.trim().replace('\\', "/");
    let p = p.trim_end_matches('/');
    if cfg!(target_os = "windows") {
        p.to_ascii_lowercase()
    } else {
        p.to_string()
    }
}

/// 保险箱能力是否启用（开关 + vault 插件授权）
pub fn enabled(settings: &Settings) -> bool {
    settings.vault_enabled && plugin::enabled(settings, "vault")
}

/// 路径是否落在保险箱受保护目录内（调用方需先确认 enabled）
pub fn is_vault_path(settings: &Settings, path: &Path) -> bool {
    if !settings.vault_enabled || settings.vault_dirs.is_empty() {
        return false;
    }
    let p = norm(&path.to_string_lossy());
    settings.vault_dirs.iter().any(|d| {
        let d = norm(d);
        if d.is_empty() {
            return false;
        }
        p == d || p.starts_with(&format!("{d}/"))
    })
}

/// 进程是否在白名单内，可写入保险箱目录
pub fn writer_allowed(settings: &Settings, pid: u32) -> bool {
    if settings.vault_allowed_processes.is_empty() {
        return false;
    }
    let Some((name, exe)) = crate::platform::process_identity(pid) else {
        return false;
    };
    let base = exe
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&exe)
        .to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let exe_l = exe.to_ascii_lowercase();
    settings
        .vault_allowed_processes
        .iter()
        .any(|x| {
            let x = x.trim().to_ascii_lowercase();
            !x.is_empty() && (x == base || x == name || x == exe_l)
        })
}

fn state_for(
    cfg: &VaultService,
    running: bool,
    pid: Option<u32>,
    restarts: u32,
    last_error: &str,
) -> VaultServiceState {
    VaultServiceState {
        name: cfg.name.clone(),
        pid,
        running,
        status: if running {
            format!("运行中 · PID {}", pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()))
        } else if last_error.is_empty() {
            "未启动".to_string()
        } else {
            format!("异常：{last_error}")
        },
        restarts,
        last_error: last_error.to_string(),
        started_at: if running {
            chrono::Local::now().format("%H:%M:%S").to_string()
        } else {
            String::new()
        },
    }
}

fn spawn_service(cfg: &VaultService) -> Result<u32, String> {
    let mut cmd = Command::new(&cfg.command);
    cmd.args(&cfg.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !cfg.work_dir.trim().is_empty() {
        cmd.current_dir(&cfg.work_dir);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动 {} 失败: {e}", cfg.name))?;
    let pid = child.id();
    children().lock().unwrap().insert(cfg.name.clone(), child);
    last_spawn().lock().unwrap().insert(cfg.name.clone(), Instant::now());
    Ok(pid)
}

/// 手动启动某个托管业务
pub fn start(shared: &Arc<Mutex<Shared>>, name: &str) -> Result<String, String> {
    let settings = { shared.lock().unwrap().settings.clone() };
    if settings.demo {
        return Err("演示模式不启动真实业务进程".into());
    }
    if !plugin::enabled(&settings, "business") {
        return Err("业务托管未授权：请使用包含 business 模块的激活码".into());
    }
    if !settings.vault_enabled {
        return Err("请先在保险箱页启用保险箱".into());
    }
    let cfg = settings
        .vault_services
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("未找到托管业务 {name}"))?;
    if children().lock().unwrap().contains_key(name) {
        return Ok(format!("{name} 已在托管运行中"));
    }
    let pid = spawn_service(cfg)?;
    restarts().lock().unwrap().insert(name.to_string(), 0);
    let msg = format!("已启动 {name}（PID {pid}）");
    {
        let mut s = shared.lock().unwrap();
        s.vault_message = msg.clone();
        s.log(format!("保险箱托管: {msg}"));
    }
    Ok(msg)
}

/// 停止某个托管业务
pub fn stop(shared: &Arc<Mutex<Shared>>, name: &str) -> Result<String, String> {
    let mut child = children()
        .lock()
        .unwrap()
        .remove(name)
        .ok_or_else(|| format!("{name} 未在托管运行中"))?;
    let pid = child.id();
    let _ = child.kill();
    let _ = child.wait();
    let msg = format!("已停止 {name}（PID {pid}）");
    {
        let mut s = shared.lock().unwrap();
        s.vault_message = msg.clone();
        s.log(format!("保险箱托管: {msg}"));
    }
    Ok(msg)
}

/// 同步托管业务状态；按配置自动拉起退出的业务
pub fn refresh(shared: &Arc<Mutex<Shared>>) {
    let settings = { shared.lock().unwrap().settings.clone() };
    if settings.demo {
        return;
    }
    let business_ok = plugin::enabled(&settings, "business");
    let vault_on = settings.vault_enabled;
    // 周期为受保护目录建立 / 补充可信副本
    if vault_on {
        maybe_baseline(shared);
    }

    // 回收已退出子进程
    let mut exited: Vec<(String, String)> = Vec::new();
    {
        let mut ch = children().lock().unwrap();
        for (name, child) in ch.iter_mut() {
            match child.try_wait() {
                Ok(Some(st)) => {
                    exited.push((name.clone(), format!("退出码 {:?}", st.code())));
                }
                Ok(None) => {}
                Err(e) => exited.push((name.clone(), format!("状态获取失败 {e}"))),
            }
        }
        for (name, _) in &exited {
            ch.remove(name);
        }
    }

    // 自动拉起策略：仅在启用保险箱且已授权业务托管时执行，5 秒退避
    let mut to_start: Vec<VaultService> = Vec::new();
    if business_ok && vault_on && !settings.vault_services.is_empty() {
        let ch = children().lock().unwrap();
        let last = last_spawn().lock().unwrap();
        for svc in &settings.vault_services {
            if !svc.auto_start || ch.contains_key(&svc.name) {
                continue;
            }
            let backoff = last
                .get(&svc.name)
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true);
            if backoff {
                to_start.push(svc.clone());
            }
        }
    }
    for svc in to_start {
        if spawn_service(&svc).is_ok() {
            let mut r = restarts().lock().unwrap();
            *r.entry(svc.name.clone()).or_insert(0) += 1;
            let mut s = shared.lock().unwrap();
            s.log(format!("保险箱托管: {} 异常退出，已自动拉起", svc.name));
        } else {
            last_spawn()
                .lock()
                .unwrap()
                .insert(svc.name.clone(), Instant::now());
        }
    }

    // 汇总状态写入共享状态供界面展示
    let ch = children().lock().unwrap();
    let errors: HashMap<String, String> = exited.into_iter().collect();
    let rs = restarts().lock().unwrap().clone();
    let states = settings
        .vault_services
        .iter()
        .map(|cfg| {
            if let Some(child) = ch.get(&cfg.name) {
                state_for(
                    cfg,
                    true,
                    Some(child.id()),
                    *rs.get(&cfg.name).unwrap_or(&0),
                    "",
                )
            } else {
                let err = errors.get(&cfg.name).cloned().unwrap_or_default();
                state_for(
                    cfg,
                    false,
                    None,
                    *rs.get(&cfg.name).unwrap_or(&0),
                    &err,
                )
            }
        })
        .collect();
    shared.lock().unwrap().vault_states = states;
}

/// 生成「保险箱」写拦截告警去重键
pub fn dedup_key(path: &str, bucket: &str) -> String {
    format!("vault:{path}:{bucket}")
}

// ---------------------------------------------------------------------------
// 保险箱副本：为业务文件保留最近一次可信版本，未授权写入被挂起后立即回滚
// ---------------------------------------------------------------------------

/// 单文件副本上限 16MB，总量上限约 512MB，避免占用过多磁盘
const SHADOW_FILE_MAX: u64 = 16 * 1024 * 1024;
const SHADOW_TOTAL_MAX: u64 = 512 * 1024 * 1024;
/// 基线扫描上限
const BASELINE_MAX_FILES: usize = 400;

static SHADOW_BYTES: OnceLock<Mutex<u64>> = OnceLock::new();
static SHADOW_TOUCHED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static LAST_BASELINE: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

fn shadow_bytes() -> &'static Mutex<u64> {
    SHADOW_BYTES.get_or_init(|| Mutex::new(0))
}

fn shadow_touched() -> &'static Mutex<HashMap<String, Instant>> {
    SHADOW_TOUCHED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_baseline() -> &'static Mutex<Option<Instant>> {
    LAST_BASELINE.get_or_init(|| Mutex::new(None))
}

fn shadow_root() -> PathBuf {
    config_dir().join("vault_shadow")
}

fn shadow_key(path: &str) -> String {
    let mut h = Sha256::new();
    h.update(path.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 记录文件的可信副本（只保留第一次写入的版本，后续覆盖只更新允许进程的合法变更）
pub fn remember(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > SHADOW_FILE_MAX {
        return false;
    }
    let key = shadow_key(&path.to_string_lossy());
    let root = shadow_root();
    if std::fs::create_dir_all(&root).is_err() {
        return false;
    }
    let bak = root.join(format!("{key}.bak"));
    let mut total = shadow_bytes().lock().unwrap();
    if !bak.exists() {
        if *total + meta.len() > SHADOW_TOTAL_MAX {
            return false;
        }
    }
    let Ok(data) = std::fs::read(path) else {
        return false;
    };
    if std::fs::write(&bak, &data).is_err() {
        return false;
    }
    let _ = std::fs::write(root.join(format!("{key}.path")), path.to_string_lossy().as_bytes());
    *total = (*total).saturating_add(data.len() as u64);
    shadow_touched()
        .lock()
        .unwrap()
        .insert(path.to_string_lossy().to_string(), Instant::now());
    true
}

/// 用保险箱副本回滚文件；返回是否执行了回滚
pub fn restore(path: &Path) -> bool {
    let key = shadow_key(&path.to_string_lossy());
    let bak = shadow_root().join(format!("{key}.bak"));
    if !bak.exists() {
        return false;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::copy(&bak, path) {
        Ok(_) => true,
        Err(_) => false,
    }
}

/// 删除文件的保险箱副本（用于沙箱清理）
pub fn forget(path: &Path) {
    let key = shadow_key(&path.to_string_lossy());
    let root = shadow_root();
    let _ = std::fs::remove_file(root.join(format!("{key}.bak")));
    let _ = std::fs::remove_file(root.join(format!("{key}.path")));
}

/// 列出所有已记录可信副本的原始路径
pub fn shadow_targets() -> Vec<PathBuf> {
    let root = shadow_root();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("path") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            let target = text.trim();
            if !target.is_empty() {
                out.push(PathBuf::from(target));
            }
        }
    }
    out
}

/// 回滚全部可信副本，返回 (成功数, 失败数)
pub fn restore_all() -> (usize, usize) {
    let mut ok = 0usize;
    let mut failed = 0usize;
    for target in shadow_targets() {
        if restore(&target) {
            ok += 1;
        } else {
            failed += 1;
        }
    }
    (ok, failed)
}

/// 基线扫描：为受保护目录内现有文件建立可信副本（程序启动与手动触发时执行）
pub fn baseline_now(shared: &Arc<Mutex<Shared>>) -> usize {
    let (settings, demo) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.settings.demo)
    };
    if demo || !settings.vault_enabled || !plugin::enabled(&settings, "vault") {
        return 0;
    }
    let mut count = 0usize;
    for dir in &settings.vault_dirs {
        count += baseline_dir(Path::new(dir), 0, BASELINE_MAX_FILES.saturating_sub(count));
        if count >= BASELINE_MAX_FILES {
            break;
        }
    }
    *last_baseline().lock().unwrap() = Some(Instant::now());
    count
}

fn baseline_dir(dir: &Path, depth: usize, budget: usize) -> usize {
    if budget == 0 || depth > 2 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        if count >= budget {
            break;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            count += baseline_dir(&path, depth + 1, budget - count);
        } else if ft.is_file() {
            let key = shadow_key(&path.to_string_lossy());
            if !shadow_root().join(format!("{key}.bak")).exists() && remember(&path) {
                count += 1;
            }
        }
    }
    count
}

/// 允许进程写入后刷新副本（2 秒内同一路径只刷新一次，避免高频写放大）
pub fn remember_throttled(path: &Path) {
    let ps = path.to_string_lossy().to_string();
    {
        let touched = shadow_touched().lock().unwrap();
        if let Some(t) = touched.get(&ps) {
            if t.elapsed() < Duration::from_secs(2) {
                return;
            }
        }
    }
    let _ = remember(path);
}

/// 周期基线：每 60 秒为新增业务文件补副本
pub fn maybe_baseline(shared: &Arc<Mutex<Shared>>) {
    let due = last_baseline()
        .lock()
        .unwrap()
        .map(|t| t.elapsed() >= Duration::from_secs(60))
        .unwrap_or(true);
    if due {
        baseline_now(shared);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings_with_vault() -> Settings {
        Settings {
            vault_enabled: true,
            vault_dirs: vec!["/data/vault".into()],
            vault_allowed_processes: vec!["redis-server".into()],
            ..Settings::default()
        }
    }

    #[test]
    fn vault_path_matches_directory_boundary() {
        let s = settings_with_vault();
        assert!(is_vault_path(&s, Path::new("/data/vault/a.rdb")));
        assert!(is_vault_path(&s, Path::new("/data/vault")));
        assert!(!is_vault_path(&s, Path::new("/data/vault-other/a.rdb")));
        assert!(!is_vault_path(&s, Path::new("/data/other.rdb")));
    }

    #[test]
    fn vault_disabled_or_empty_is_inactive() {
        let mut s = settings_with_vault();
        s.vault_enabled = false;
        assert!(!is_vault_path(&s, Path::new("/data/vault/a.rdb")));
        s.vault_enabled = true;
        s.vault_dirs.clear();
        assert!(!is_vault_path(&s, Path::new("/data/vault/a.rdb")));
    }

    #[test]
    fn presets_are_non_empty_and_unique() {
        let mut keys: Vec<&str> = PRESETS.iter().map(|p| p.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), PRESETS.len());
        assert!(PRESETS.iter().all(|p| !p.command.is_empty()));
    }

    #[test]
    fn shadow_copy_restores_after_encryption() {
        let dir = std::env::temp_dir().join(format!(
            "rg-vault-shadow-test-{}-{}",
            std::process::id(),
            chrono::Local::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("account.rdb");
        std::fs::write(&file, b"trusted-business-data").unwrap();
        assert!(remember(&file));
        std::fs::write(&file, b"ENCRYPTED-BY-RANSOMWARE").unwrap();
        assert!(restore(&file));
        assert_eq!(std::fs::read(&file).unwrap(), b"trusted-business-data");
        forget(&file);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

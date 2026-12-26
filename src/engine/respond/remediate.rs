//! 中毒后应急处置 / Post-infection remediation
//!
//! 检测到勒索行为或持久化后，按计划执行：结束 / 挂起危险进程、隔离恶意可执行文件、
//! 停用开机自启动项、回滚保险箱可信副本，并把每一步结果返回给界面与 CLI。
//!
//! 安全边界：演示模式、防护暂停、体验期只读模式下拒绝执行；关键系统进程与系统目录
//! 下的可执行文件不会被隔离；所有动作都记录日志，隔离文件保留原始路径元数据可恢复。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::config_dir;
use crate::engine::respond::guard::ensure_killable;
use crate::services::trial;
use crate::engine::recovery::vault;
use crate::domain::{ServiceInfo};
use crate::engine::state::Shared;
use crate::platform;

/// 单个危险进程处置目标
#[derive(Clone, Debug, Serialize)]
pub struct ProcessTarget {
    pub pid: u32,
    pub name: String,
    pub exe: String,
}

/// 处置计划（执行前展示给用户确认）
#[derive(Clone, Debug, Serialize)]
pub struct RemediationPlan {
    pub allowed: bool,
    pub note: String,
    pub processes: Vec<ProcessTarget>,
    pub files: Vec<String>,
    pub persistence: Vec<ServiceInfo>,
    pub vault_files: usize,
    pub skipped: Vec<String>,
}

impl RemediationPlan {
    pub fn actionable(&self) -> bool {
        !self.processes.is_empty()
            || !self.files.is_empty()
            || !self.persistence.is_empty()
            || self.vault_files > 0
    }
}

/// 单步处置结果
#[derive(Clone, Debug, Serialize)]
pub struct RemediationStep {
    pub title: String,
    pub ok: bool,
    pub detail: String,
}

/// 隔离区条目
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original: String,
    pub size: u64,
    pub sha256: String,
    pub when: String,
    pub reason: String,
}

fn base(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

/// 系统目录下的可执行文件不隔离，避免误删系统组件
fn in_system_dir(path: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "/system/",
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "c:/windows/",
        "c:/program files/windowsapps/",
    ];
    let p = path.replace('\\', "/").to_ascii_lowercase();
    PREFIXES.iter().any(|x| p.starts_with(x))
}

/// 可疑持久化路径：临时目录、共享目录或用户临时目录
fn suspicious_persistence_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    const MARKERS: [&str; 7] = [
        "/tmp/",
        "/var/tmp/",
        "/private/tmp/",
        "/users/shared/",
        "/appdata/local/temp/",
        "/downloads/",
        "\\temp\\",
    ];
    MARKERS.iter().any(|m| p.contains(m))
}

fn quarantinable(path: &str) -> bool {
    let p = Path::new(path);
    if !p.is_file() || in_system_dir(path) {
        return false;
    }
    std::fs::metadata(p)
        .map(|m| m.len() <= 256 * 1024 * 1024)
        .unwrap_or(false)
}

/// 生成处置计划：危险进程、可隔离文件、可疑持久化项与待回滚副本
pub fn plan(shared: &Arc<Mutex<Shared>>) -> RemediationPlan {
    let (demo, shield, danger, services) = {
        let s = shared.lock().unwrap();
        (
            s.settings.demo,
            s.settings.shield_enabled,
            s.danger_pids.iter().copied().collect::<Vec<u32>>(),
            s.services.clone(),
        )
    };
    if demo || !shield || trial::restricted() {
        return RemediationPlan {
            allowed: false,
            note: if demo {
                "演示模式不执行真实处置".into()
            } else if !shield {
                "防护已暂停，请先恢复防护再执行应急处置".into()
            } else {
                "体验期已结束（只读模式），应急处置暂不可用".into()
            },
            processes: Vec::new(),
            files: Vec::new(),
            persistence: Vec::new(),
            vault_files: 0,
            skipped: Vec::new(),
        };
    }

    let mut processes = Vec::new();
    let mut skipped = Vec::new();
    let mut exes = HashSet::new();
    for pid in danger {
        let Some((name, exe)) = platform::process_identity(pid) else {
            skipped.push(format!("PID {pid}: 进程已退出或无法读取路径"));
            continue;
        };
        if let Err(e) = ensure_killable(pid, Some(&exe)) {
            skipped.push(format!("PID {pid}: {e}"));
            continue;
        }
        exes.insert(exe.clone());
        processes.push(ProcessTarget { pid, name, exe });
    }

    let files: Vec<String> = exes
        .iter()
        .filter(|p| quarantinable(p))
        .cloned()
        .collect();
    let exe_bases: HashSet<String> = exes.iter().map(|p| base(p)).collect();

    let mut seen = HashSet::new();
    let persistence: Vec<ServiceInfo> = services
        .into_iter()
        .filter(|s| {
            let Some(ref path) = s.path_name else {
                return false;
            };
            if path.trim().is_empty() {
                return false;
            }
            exe_bases.contains(&base(path)) || suspicious_persistence_path(path)
        })
        .filter(|s| seen.insert(s.name.clone()))
        .collect();

    RemediationPlan {
        allowed: true,
        note: if processes.is_empty()
            && files.is_empty()
            && persistence.is_empty()
            && vault::shadow_targets().is_empty()
        {
            "当前没有需要处置的危险进程、可疑自启动项或待回滚文件".into()
        } else {
            "处置会结束进程并隔离可执行文件，请确认后执行".into()
        },
        processes,
        files,
        persistence,
        vault_files: vault::shadow_targets().len(),
        skipped,
    }
}

pub fn quarantine_root() -> PathBuf {
    std::env::var_os("RANSOM_GUARD_QUARANTINE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir().join("quarantine"))
}

/// 隔离文件：复制到隔离区、记录 SHA-256 与原始路径，再尝试移除原文件
pub fn quarantine_file(path: &Path, reason: &str) -> Result<QuarantineItem, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读取文件信息失败: {e}"))?;
    if !meta.is_file() {
        return Err("仅支持隔离普通文件".into());
    }
    if meta.len() > 256 * 1024 * 1024 {
        return Err("文件超过 256MB，已跳过隔离".into());
    }
    let data = std::fs::read(path).map_err(|e| format!("读取文件失败: {e}"))?;
    let digest = Sha256::digest(&data);
    let hash = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let root = quarantine_root();
    std::fs::create_dir_all(&root).map_err(|e| format!("创建隔离区失败: {e}"))?;
    let when = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let id = format!(
        "{}-{}",
        chrono::Local::now().format("%Y%m%d-%H%M%S"),
        &hash[..8]
    );
    let bin = root.join(format!("{id}.bin"));
    std::fs::write(&bin, &data).map_err(|e| format!("写入隔离副本失败: {e}"))?;
    // 原文件删不掉就不算隔离：删掉刚写的副本并说明原因，避免「显示已处理、下次又扫出来」
    if let Err(e) = std::fs::remove_file(path) {
        let _ = std::fs::remove_file(&bin);
        return Err(remove_failure(path, &e));
    }
    let item = QuarantineItem {
        id,
        original: path.to_string_lossy().to_string(),
        size: meta.len(),
        sha256: hash,
        when,
        reason: reason.to_string(),
    };
    let meta_path = root.join(format!("{}.json", item.id));
    if let Ok(text) = serde_json::to_string_pretty(&item) {
        let _ = std::fs::write(meta_path, text);
    }
    Ok(item)
}

/// 删除原文件失败的原因：系统保护（SIP / 应用签名封存，改不了也不该改）与文件被占用分开说
fn remove_failure(path: &Path, e: &std::io::Error) -> String {
    let p = path.to_string_lossy();
    let system = ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"].iter().any(|d| p.starts_with(d))
        || (p.starts_with("/Applications/") && p.contains(".app/"));
    if e.kind() == std::io::ErrorKind::PermissionDenied && (cfg!(target_os = "macos") && system) {
        return "系统保护的文件（SIP / 应用签名封存），任何程序都无法删除，系统也会自动还原；如确认是误报，请点「信任」".into();
    }
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("没有权限删除原文件（{e}）；可结束相关进程或以管理员身份重试"),
        _ => format!("原文件正被占用无法删除（{e}）；结束相关进程后重试"),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// 列出隔离区条目（最新在前）
pub fn list_quarantine() -> Vec<QuarantineItem> {
    let root = quarantine_root();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(item) = serde_json::from_str::<QuarantineItem>(&text) {
                out.push(item);
            }
        }
    }
    out.sort_by(|a, b| b.when.cmp(&a.when));
    out
}

/// 从隔离区恢复文件到原始路径
pub fn restore_quarantine(id: &str) -> Result<String, String> {
    if !valid_id(id) {
        return Err("非法隔离编号".into());
    }
    let root = quarantine_root();
    let meta_path = root.join(format!("{id}.json"));
    let bin = root.join(format!("{id}.bin"));
    let text = std::fs::read_to_string(&meta_path).map_err(|e| format!("读取隔离记录失败: {e}"))?;
    let item: QuarantineItem =
        serde_json::from_str(&text).map_err(|e| format!("隔离记录格式错误: {e}"))?;
    if !bin.is_file() {
        return Err("隔离副本不存在".into());
    }
    let target = Path::new(&item.original);
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::copy(&bin, target).map_err(|e| format!("恢复文件失败: {e}"))?;
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(&meta_path);
    Ok(format!("已恢复 {}", item.original))
}

/// 永久删除隔离条目
pub fn delete_quarantine(id: &str) -> Result<String, String> {
    if !valid_id(id) {
        return Err("非法隔离编号".into());
    }
    let root = quarantine_root();
    let meta_path = root.join(format!("{id}.json"));
    let bin = root.join(format!("{id}.bin"));
    let item = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|t| serde_json::from_str::<QuarantineItem>(&t).ok());
    let mut removed = false;
    if bin.is_file() {
        std::fs::remove_file(&bin).map_err(|e| format!("删除隔离副本失败: {e}"))?;
        removed = true;
    }
    let _ = std::fs::remove_file(&meta_path);
    if !removed {
        return Err("隔离副本不存在".into());
    }
    Ok(format!(
        "已删除隔离条目 {}",
        item.map(|i| i.original).unwrap_or_else(|| id.to_string())
    ))
}

/// 永久删除全部隔离条目，返回 (成功条数, 失败原因)
pub fn clear_quarantine() -> (usize, Vec<String>) {
    clear_quarantine_in(&quarantine_root())
}

fn clear_quarantine_in(root: &Path) -> (usize, Vec<String>) {
    let mut ok = 0;
    let mut failed = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else { return (0, failed) };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "bin") {
            continue;
        }
        match std::fs::remove_file(&p) {
            Ok(()) => {
                let _ = std::fs::remove_file(p.with_extension("json"));
                ok += 1;
            }
            Err(err) => failed.push(format!("{}：{err}", p.display())),
        }
    }
    (ok, failed)
}

/// 执行处置；`dry_run` 只生成步骤不产生真实动作
pub fn execute(shared: &Arc<Mutex<Shared>>, dry_run: bool) -> Vec<RemediationStep> {
    let plan = plan(shared);
    if !plan.allowed {
        return vec![RemediationStep {
            title: "处置未执行".into(),
            ok: false,
            detail: plan.note,
        }];
    }
    if !plan.actionable() {
        return vec![RemediationStep {
            title: "无需处置".into(),
            ok: true,
            detail: plan.note,
        }];
    }

    let mut steps = Vec::new();
    let mut killed = HashSet::new();
    for p in &plan.processes {
        if dry_run {
            steps.push(RemediationStep {
                title: format!("结束进程 {}", p.name),
                ok: true,
                detail: format!("将结束 PID {}（{}）", p.pid, p.exe),
            });
            continue;
        }
        match platform::kill_process(p.pid, Some(&p.exe)) {
            Ok(msg) => {
                killed.insert(p.pid);
                steps.push(RemediationStep {
                    title: format!("结束进程 {}", p.name),
                    ok: true,
                    detail: msg,
                });
            }
            Err(e) => steps.push(RemediationStep {
                title: format!("结束进程 {}", p.name),
                ok: false,
                detail: e,
            }),
        }
    }

    for file in &plan.files {
        if dry_run {
            steps.push(RemediationStep {
                title: "隔离可执行文件".into(),
                ok: true,
                detail: format!("将隔离 {file}"),
            });
            continue;
        }
        match quarantine_file(Path::new(file), "应急处置：隔离危险进程可执行文件") {
            Ok(item) => steps.push(RemediationStep {
                title: "隔离可执行文件".into(),
                ok: true,
                detail: format!("已隔离并移除 {}", item.original),
            }),
            Err(e) => steps.push(RemediationStep {
                title: "隔离可执行文件".into(),
                ok: false,
                detail: format!("{file}: {e}"),
            }),
        }
    }

    for svc in &plan.persistence {
        if dry_run {
            steps.push(RemediationStep {
                title: "停用持久化项".into(),
                ok: true,
                detail: format!("将停用 {}（{}）", svc.name, svc.start_mode),
            });
            continue;
        }
        match platform::disable_persistence(svc) {
            Ok(msg) => steps.push(RemediationStep {
                title: "停用持久化项".into(),
                ok: true,
                detail: msg,
            }),
            Err(e) => steps.push(RemediationStep {
                title: "停用持久化项".into(),
                ok: false,
                detail: format!("{}: {e}", svc.name),
            }),
        }
    }

    if plan.vault_files > 0 {
        if dry_run {
            steps.push(RemediationStep {
                title: "回滚保险箱文件".into(),
                ok: true,
                detail: format!("将回滚 {} 个可信副本", plan.vault_files),
            });
        } else {
            let (ok, failed) = vault::restore_all();
            steps.push(RemediationStep {
                title: "回滚保险箱文件".into(),
                ok: failed == 0,
                detail: format!("已回滚 {ok} 个文件，失败 {failed} 个"),
            });
        }
    }

    if !dry_run {
        let mut s = shared.lock().unwrap();
        for pid in killed {
            s.danger_pids.remove(&pid);
            s.danger_reason.remove(&pid);
        }
        let ok_count = steps.iter().filter(|x| x.ok).count();
        s.log(format!(
            "应急处置{}: {} 个步骤成功 / {} 个失败（进程 {}、文件 {}、持久化 {}、副本 {}）",
            if dry_run { "预演" } else { "完成" },
            ok_count,
            steps.len() - ok_count,
            plan.processes.len(),
            plan.files.len(),
            plan.persistence.len(),
            plan.vault_files
        ));
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_quarantine_removes_everything() {
        // 独立目录：不影响并行测试共用的隔离区
        let dir = crate::util::testdir::TestDir::new("clearq");
        for id in ["20261225-000000-aaaa", "20261225-000000-bbbb"] {
            std::fs::write(dir.join(format!("{id}.bin")), b"MZ").unwrap();
            std::fs::write(dir.join(format!("{id}.json")), "{}").unwrap();
        }
        let (ok, failed) = clear_quarantine_in(&dir);
        assert_eq!((ok, failed.len()), (2, 0));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "副本与记录都删除");
    }

    #[test]
    fn system_paths_are_not_quarantined() {
        assert!(in_system_dir("/usr/bin/python3"));
        assert!(in_system_dir("/System/Library/CoreServices/x"));
        assert!(in_system_dir(r"C:\Windows\System32\calc.exe"));
        assert!(!in_system_dir("/tmp/evil"));
        assert!(!in_system_dir(r"C:\Users\a\AppData\Local\Temp\evil.exe"));
    }

    #[test]
    fn suspicious_persistence_detection() {
        assert!(suspicious_persistence_path("/tmp/evil"));
        assert!(suspicious_persistence_path("/Users/a/Downloads/evil.app"));
        assert!(suspicious_persistence_path(
            r"C:\Users\a\AppData\Local\Temp\evil.exe"
        ));
        assert!(!suspicious_persistence_path("/Applications/Kingdee.app"));
    }

    #[test]
    fn demo_mode_blocks_plan() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        let plan = plan(&shared);
        assert!(!plan.allowed);
        assert!(plan.note.contains("演示模式"));
        let steps = execute(&shared, false);
        assert_eq!(steps.len(), 1);
        assert!(!steps[0].ok);
    }

    #[test]
    fn quarantine_id_validation() {
        assert!(valid_id("20261220-120000-deadbeef"));
        assert!(!valid_id("../etc/passwd"));
        assert!(!valid_id(""));
        assert!(!valid_id("a/b"));
    }
}

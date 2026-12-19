//! 安全沙箱 / Safe sandbox
//!
//! 在系统临时目录内真实跑一遍「诱饵布防 → 诱饵篡改 → 批量改名加密 → 高熵写入 → 检测告警
//! → 文件拦截决策 → 挂起 / 结束处置 → 保活自愈」全链路，用来验证防护能力是否真的生效。
//!
//! 约束：所有样本文件都创建在独立临时目录，检测由真实文件监控线程完成，
//! 处置只针对沙箱自己拉起的测试子进程，绝不触碰任何真实业务文件或真实进程。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::constants::limits::{
    BURST_THRESHOLD_MIN, ENTROPY_SAMPLE_BYTES, ENTROPY_THRESHOLD,
};
use crate::core::respond::file_guard;
use crate::core::util::file::sample_file_entropy;
use crate::core::{selfprotect, watch};
use crate::model::{Settings, Shared};

/// 单个验证阶段结果
#[derive(Clone, Debug)]
pub struct StageResult {
    pub name: String,
    /// pass / fail / skip
    pub status: &'static str,
    pub detail: String,
    pub elapsed_ms: u128,
}

/// 沙箱验证报告
#[derive(Clone, Debug)]
pub struct SandboxReport {
    pub platform: String,
    pub started_at: String,
    pub dir: String,
    pub stages: Vec<StageResult>,
}

impl SandboxReport {
    fn new(dir: &Path) -> Self {
        Self {
            platform: crate::platform::platform_name().to_string(),
            started_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            dir: dir.display().to_string(),
            stages: Vec::new(),
        }
    }

    fn push(&mut self, name: &str, ok: Option<bool>, detail: impl Into<String>, started: Instant) {
        let status = match ok {
            Some(true) => "pass",
            Some(false) => "fail",
            None => "skip",
        };
        self.stages.push(StageResult {
            name: name.to_string(),
            status,
            detail: detail.into(),
            elapsed_ms: started.elapsed().as_millis(),
        });
    }

    pub fn passed(&self) -> usize {
        self.stages.iter().filter(|s| s.status == "pass").count()
    }

    pub fn failed(&self) -> usize {
        self.stages.iter().filter(|s| s.status == "fail").count()
    }

    pub fn skipped(&self) -> usize {
        self.stages.iter().filter(|s| s.status == "skip").count()
    }

    pub fn verdict(&self) -> &'static str {
        if self.failed() == 0 {
            "通过"
        } else {
            "未通过"
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "platform": self.platform,
            "started_at": self.started_at,
            "dir": self.dir,
            "stages": self.stages.iter().map(|s| serde_json::json!({
                "name": s.name,
                "status": s.status,
                "detail": s.detail,
                "elapsed_ms": s.elapsed_ms,
            })).collect::<Vec<_>>(),
            "passed": self.passed(),
            "failed": self.failed(),
            "skipped": self.skipped(),
            "verdict": self.verdict(),
        })
    }

    pub fn print(&self) {
        println!(
            "sandbox platform={} dir={} stages={} passed={} failed={} skipped={} verdict={}",
            self.platform,
            self.dir,
            self.stages.len(),
            self.passed(),
            self.failed(),
            self.skipped(),
            self.verdict()
        );
        for s in &self.stages {
            println!("[{}] {} | {}", s.status, s.name, s.detail);
        }
    }
}

/// 临时目录守卫：无论成功失败都清理沙箱文件
struct SandboxDir(PathBuf);

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut cond: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// xorshift64 生成近似随机字节，用于模拟加密后的高熵内容（不依赖外部随机源）
fn pseudo_random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn find_alert(
    shared: &Arc<Mutex<Shared>>,
    needle: &str,
) -> Option<(u64, String, String)> {
    find_alert_after(shared, needle, 0)
}

/// 只匹配 ID 大于 `after` 的新告警，避免命中此前阶段的旧告警
fn find_alert_after(
    shared: &Arc<Mutex<Shared>>,
    needle: &str,
    after: u64,
) -> Option<(u64, String, String)> {
    let s = shared.lock().unwrap();
    s.alerts
        .iter()
        .find(|a| a.id > after && (a.title.contains(needle) || a.detail.contains(needle)))
        .map(|a| (a.id, a.title.clone(), a.detail.clone()))
}

fn canary_paths(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(".ransomguard_canary_") {
                out.push(entry.path());
            }
        }
    }
    out
}

/// 检查安装脚本是否注册了「被杀后自动拉起」的保活服务
fn kill_guard_status() -> (Option<bool>, String) {
    #[cfg(target_os = "macos")]
    {
        let plist = Path::new("/Library/LaunchDaemons/com.kamalyes.ransom-guard.plist");
        if !plist.exists() {
            return (
                None,
                "未检测到 LaunchDaemon（开发运行或未安装）：被杀后不会自动拉起".to_string(),
            );
        }
        let text = std::fs::read_to_string(plist).unwrap_or_default();
        let watchdog = text.contains("--watchdog");
        let keepalive = text.contains("<key>KeepAlive</key>");
        (
            Some(watchdog && keepalive),
            format!(
                "LaunchDaemon 已注册 · watchdog={} · KeepAlive={}：进程被杀后由 launchd 3 秒内重新拉起",
                if watchdog { "是" } else { "否" },
                if keepalive { "是" } else { "否" }
            ),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", "RansomGuard"])
            .output();
        match out {
            Ok(o) if o.status.success() => (
                Some(true),
                "计划任务 RansomGuard 已注册（watchdog 保活）：进程被杀后自动重启".to_string(),
            ),
            _ => (
                None,
                "未检测到计划任务 RansomGuard（开发运行或未安装）：被杀后不会自动拉起".to_string(),
            ),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        (
            None,
            "当前平台未提供保活服务集成，建议配合 systemd 等外部守护".to_string(),
        )
    }
}

/// 运行沙箱验证；`json` 为真时输出结构化 JSON
pub fn run(json: bool) -> i32 {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let dir = std::env::temp_dir().join(format!(
        "ransom-guard-sandbox-{}-{stamp}",
        std::process::id()
    ));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("创建沙箱目录失败 {}: {e}", dir.display());
        return 1;
    }
    let guard = SandboxDir(dir.clone());
    let mut report = SandboxReport::new(&dir);

    // 阶段 1：沙箱隔离 —— 只创建临时样本文件
    let t = Instant::now();
    let mut samples = Vec::new();
    for i in 0..24 {
        let path = dir.join(format!("财务样本-{i:02}.docx"));
        let body = format!(
            "RansomGuard 沙箱样本 {i}：这是可安全删除的测试内容，不包含任何真实业务数据\n"
        );
        if std::fs::write(&path, body).is_ok() {
            samples.push(path);
        }
    }
    let temp_root = std::env::temp_dir();
    let isolated = dir.starts_with(&temp_root)
        && samples.len() == 24
        && samples.iter().all(|p| p.exists());
    report.push(
        "沙箱隔离",
        Some(isolated),
        format!(
            "临时目录 {} · 创建 {} 个测试样本 · 不触碰真实文件",
            dir.display(),
            samples.len()
        ),
        t,
    );

    // 启动真实文件监控线程，指向沙箱目录
    let shared = Arc::new(Mutex::new(Shared::new(true)));
    {
        let mut s = shared.lock().unwrap();
        s.settings.watch_dirs = vec![dir.display().to_string()];
        s.settings.watch_exts = vec![".locked".into(), ".enc".into()];
        s.settings.burst_threshold = BURST_THRESHOLD_MIN;
        s.settings.auto_suspend = false;
        s.settings.auto_kill = false;
        s.settings.auto_block_ip = false;
        s.settings.auto_forensics = false;
        s.settings.notify_enabled = false;
    }
    watch::start(shared.clone());

    // 阶段 2：诱饵布防
    let t = Instant::now();
    let armed = wait_until(Duration::from_secs(10), || {
        let s = shared.lock().unwrap();
        s.canary_count > 0
    });
    let canaries = canary_paths(&dir);
    report.push(
        "诱饵布防",
        Some(armed && !canaries.is_empty()),
        if armed {
            format!("已布防 {} 个诱饵文件（哈希指纹本地生成）", canaries.len())
        } else {
            "10 秒内未完成诱饵布防".to_string()
        },
        t,
    );

    // 阶段 3：诱饵篡改检测（真实写入诱饵文件）
    let t = Instant::now();
    let mut canary_hit: Option<(u64, String, String)> = None;
    if let Some(canary) = canaries.first() {
        let tampered = {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(canary)
                .and_then(|mut f| f.write_all(b"TAMPERED-BY-SANDBOX"))
                .is_ok()
        };
        if tampered {
            let found = wait_until(Duration::from_secs(8), || {
                canary_hit = find_alert(&shared, "诱饵");
                canary_hit.is_some()
            });
            if !found {
                canary_hit = find_alert(&shared, "诱饵");
            }
        }
    }
    report.push(
        "诱饵篡改检测",
        Some(canary_hit.is_some()),
        match &canary_hit {
            Some((id, title, detail)) => {
                format!("已告警 #{id} {title} | {}", truncate(detail, 160))
            }
            None => "写入诱饵后 8 秒内未产生告警".to_string(),
        },
        t,
    );

    // 阶段 4：批量改名加密检测（真实重命名样本文件）
    let t = Instant::now();
    let mut renamed = 0usize;
    for path in samples.iter().take(10) {
        let target = path.with_extension("docx.locked");
        if std::fs::rename(path, &target).is_ok() {
            renamed += 1;
        }
    }
    let mut ext_hit: Option<(u64, String, String)> = None;
    if renamed > 0 {
        wait_until(Duration::from_secs(8), || {
            ext_hit = find_alert(&shared, "勒索加密后缀")
                .or_else(|| find_alert(&shared, "批量改名"));
            ext_hit.is_some()
        });
    }
    report.push(
        "批量改名加密检测",
        Some(renamed > 0 && ext_hit.is_some()),
        match &ext_hit {
            Some((id, title, detail)) => {
                format!("改名 {renamed} 个文件 · 已告警 #{id} {title} | {}", truncate(detail, 160))
            }
            None => format!("改名 {renamed} 个文件 · 未产生告警"),
        },
        t,
    );

    // 阶段 5：高熵（已加密）写入检测
    let t = Instant::now();
    let high_entropy_baseline = shared
        .lock()
        .unwrap()
        .alerts
        .iter()
        .map(|a| a.id)
        .max()
        .unwrap_or(0);
    let encrypted = dir.join("客户台账.xlsx.enc");
    let payload = pseudo_random_bytes(ENTROPY_SAMPLE_BYTES, 0x5DEE_CE66_1234_5678);
    let write_ok = std::fs::write(&encrypted, &payload).is_ok();
    let entropy = sample_file_entropy(&encrypted, ENTROPY_SAMPLE_BYTES).unwrap_or(0.0);
    let mut entropy_hit: Option<(u64, String, String)> = None;
    if write_ok {
        wait_until(Duration::from_secs(8), || {
            entropy_hit = find_alert_after(&shared, "熵值", high_entropy_baseline)
                .filter(|(_, _, detail)| detail.contains("熵值"));
            entropy_hit.is_some()
        });
    }
    report.push(
        "高熵写入检测",
        Some(write_ok && entropy >= ENTROPY_THRESHOLD && entropy_hit.is_some()),
        match &entropy_hit {
            Some((id, title, _)) => format!(
                "写入 {} 字节 · 熵值 {entropy:.2}/8.0 · 已告警 #{id} {title}",
                payload.len()
            ),
            None => format!("写入 {} 字节 · 熵值 {entropy:.2}/8.0 · 未产生告警", payload.len()),
        },
        t,
    );

    // 阶段 6：文件驱动拦截决策（ESF AUTH 决策接口）
    let t = Instant::now();
    let mut settings = shared.lock().unwrap().settings.clone();
    settings.file_guard_enabled = true;
    settings.shield_enabled = true;
    let canary_path = canaries
        .first()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let benign = dir.join("正常文档.docx").display().to_string();
    let rename_target = dir.join("正常文档.docx.locked").display().to_string();
    let deny_canary = !file_guard::decide(&settings, 0, "write", &canary_path, None).allow;
    let deny_rename = !file_guard::decide(&settings, 0, "rename", &benign, Some(&rename_target)).allow;
    let allow_read = file_guard::decide(&settings, 0, "open", &benign, None).allow;
    let allow_write = file_guard::decide(&settings, 0, "write", &benign, None).allow;
    let guard_ok = deny_canary && deny_rename && allow_read && allow_write;
    report.push(
        "文件拦截决策",
        Some(guard_ok),
        format!(
            "诱饵写入={} · 改名勒索后缀={} · 正常读取={} · 正常写入={}（接入 ESF 客户端后由内核执行拒绝）",
            deny_label(deny_canary),
            deny_label(deny_rename),
            deny_label(!allow_read),
            deny_label(!allow_write)
        ),
        t,
    );

    // 阶段 7：白名单归因（进程名 / 镜像路径匹配）
    let t = Instant::now();
    let mut attribution: Option<bool> = None;
    let mut attribution_detail = "当前平台无法读取进程身份".to_string();
    if let Some((name, exe)) = crate::platform::process_identity(std::process::id()) {
        let base = exe
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&exe)
            .to_string();
        let mut probe = Settings::default();
        probe.vault_allowed_processes = vec![base.clone()];
        let self_allowed = crate::core::vault::writer_allowed(&probe, std::process::id());
        probe.vault_allowed_processes = vec!["definitely-not-this-process".into()];
        let other_denied = !crate::core::vault::writer_allowed(&probe, std::process::id());
        attribution = Some(self_allowed && other_denied);
        attribution_detail = format!(
            "进程 {} ({}) · 白名单命中={} · 非白名单拒绝={}",
            name,
            base,
            yes_no(self_allowed),
            yes_no(other_denied)
        );
    }
    report.push("白名单归因", attribution, attribution_detail, t);

    // 阶段 8：保险箱副本回滚（即使加密已发生，也能还原业务文件）
    let t = Instant::now();
    let vault_file = dir.join("业务账套.dat");
    let original = pseudo_random_bytes(4096, 0xC0FF_EE00_1234_5678);
    let vault_ok = std::fs::write(&vault_file, &original).is_ok();
    let remembered = vault_ok && crate::core::vault::remember(&vault_file);
    let encrypted_payload = pseudo_random_bytes(8192, 0xDEAD_BEEF_9876_5432);
    let attacked = std::fs::write(&vault_file, &encrypted_payload).is_ok();
    let restored = crate::core::vault::restore(&vault_file);
    let same = std::fs::read(&vault_file)
        .map(|data| data == original)
        .unwrap_or(false);
    crate::core::vault::forget(&vault_file);
    report.push(
        "保险箱副本回滚",
        Some(remembered && attacked && restored && same),
        format!(
            "建立可信副本={} · 模拟加密覆盖={} · 回滚还原={} · 内容一致={}",
            yes_no(remembered),
            yes_no(attacked),
            yes_no(restored),
            yes_no(same)
        ),
        t,
    );

    // 阶段 9：处置闭环（真实挂起 / 恢复 / 结束测试子进程）
    let t = Instant::now();
    let response = run_response_stage();
    let response_detail = match response {
        Some(true) => "测试子进程：挂起 → 状态确认冻结 → 恢复 → 结束，全链路通过".to_string(),
        Some(false) => "处置链路未通过（可能缺少权限或被系统策略拦截）".to_string(),
        None => "当前平台未提供进程挂起 / 结束接口".to_string(),
    };
    report.push("挂起与结束处置", response, response_detail, t);

    // 阶段 10：保活自愈（被杀后能否自动拉起）
    let t = Instant::now();
    let (registered, detail) = kill_guard_status();
    let installed = selfprotect::is_installed_location();
    let self_protect_on = shared.lock().unwrap().settings.self_protect;
    report.push(
        "保活自愈",
        registered.map(|ok| ok || !installed),
        format!(
            "{detail} · 自我防护开关={} · 运行于安装位置={}",
            if self_protect_on { "开" } else { "关" },
            if installed { "是" } else { "否" }
        ),
        t,
    );

    // 阶段 11：沙箱清理
    let t = Instant::now();
    drop(guard);
    let cleaned = !dir.exists();
    report.push(
        "沙箱清理",
        Some(cleaned),
        format!("临时目录已删除={cleaned}"),
        t,
    );

    if json {
        match serde_json::to_string_pretty(&report.to_json()) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("序列化沙箱报告失败: {e}");
                return 1;
            }
        }
    } else {
        report.print();
    }
    if report.failed() == 0 {
        0
    } else {
        1
    }
}

fn deny_label(denied: bool) -> &'static str {
    if denied {
        "拒绝"
    } else {
        "放行"
    }
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "是"
    } else {
        "否"
    }
}

fn truncate(s: &str, max: usize) -> String {
    crate::core::util::text::truncate(s, max)
}

/// 拉起测试子进程并验证挂起 / 恢复 / 结束链路
fn run_response_stage() -> Option<bool> {
    if !crate::platform::supported() {
        return None;
    }
    #[cfg(target_os = "macos")]
    let mut child = match std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Some(false),
    };
    #[cfg(target_os = "windows")]
    let mut child = match std::process::Command::new("cmd")
        .args(["/C", "ping -n 30 127.0.0.1 > NUL"])
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Some(false),
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut child = match std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Some(false),
    };

    let pid = child.id();
    // 处置接口要求提供预期镜像路径以防 PID 复用，从子进程自身读取
    let exe = crate::platform::process_identity(pid).map(|(_, path)| path);
    let expected = exe.as_deref();
    let mut ok = true;
    if crate::platform::suspend_process(pid, expected).is_err() {
        ok = false;
    } else if !wait_until(Duration::from_secs(2), || {
        crate::platform::process_suspended(pid) == Some(true)
    }) {
        ok = false;
    }
    if ok && crate::platform::resume_process(pid, expected).is_err() {
        ok = false;
    } else if ok
        && !wait_until(Duration::from_secs(2), || {
            crate::platform::process_suspended(pid) == Some(false)
        })
    {
        ok = false;
    }
    if ok && crate::platform::kill_process(pid, expected).is_err() {
        ok = false;
    }
    // 回收子进程，确认确实已结束（避免僵尸态被误判为仍存活）
    let reaped = wait_until(Duration::from_secs(3), || {
        matches!(child.try_wait(), Ok(Some(_)))
    });
    let _ = child.kill();
    let _ = child.wait();
    Some(ok && reaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_verdict_tracks_failures() {
        let mut report = SandboxReport::new(Path::new("/tmp/rg-sandbox-test"));
        let t = Instant::now();
        report.push("隔离", Some(true), "ok", t);
        report.push("布防", None, "跳过", t);
        assert_eq!(report.passed(), 1);
        assert_eq!(report.failed(), 0);
        assert_eq!(report.skipped(), 1);
        assert_eq!(report.verdict(), "通过");
        report.push("检测", Some(false), "未告警", t);
        assert_eq!(report.failed(), 1);
        assert_eq!(report.verdict(), "未通过");
    }

    #[test]
    fn pseudo_random_payload_is_high_entropy() {
        let data = pseudo_random_bytes(ENTROPY_SAMPLE_BYTES, 42);
        assert_eq!(data.len(), ENTROPY_SAMPLE_BYTES);
        let entropy = crate::core::util::file::shannon_entropy(&data);
        assert!(
            entropy >= ENTROPY_THRESHOLD,
            "随机字节熵值应高于阈值，实际 {entropy}"
        );
    }

    #[test]
    fn sandbox_report_json_shape() {
        let mut report = SandboxReport::new(Path::new("/tmp/rg-sandbox-test"));
        report.push("隔离", Some(true), "ok", Instant::now());
        let json = report.to_json();
        assert_eq!(json["verdict"], "通过");
        assert_eq!(json["stages"][0]["name"], "隔离");
        assert_eq!(json["stages"][0]["status"], "pass");
    }
}

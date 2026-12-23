use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ransom_guard::app::args::{arg_or_env, flag_value};
use ransom_guard::config::{config_dir, lock_path};
use ransom_guard::core::audit::{append_audit, canary_trace_to_json, verify_audit_log};
use ransom_guard::core::respond::bouncer;
use ransom_guard::core::{
    backup, collect, detect, dllhijack, esf, esf_native, family, hunt, intel, intel_scan, keystream,
    license, memscan, patch, remediate, rescue, sandbox, selfprotect, sysaudit, trial, update,
    vault, virusdb, watch,
};
use ransom_guard::model::*;
use ransom_guard::{platform, ui};

/// 单实例锁：防止多实例重复监控与重复处置，退出时自动清理
struct InstanceLock {
    path: PathBuf,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// 获取单实例锁；若已有存活实例返回 None；陈旧锁（进程已不存在）自动清理
fn acquire_instance_lock(path: PathBuf) -> Result<Option<InstanceLock>, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败: {e}"))?;
    }
    for _ in 0..2 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = write!(f, "{}", std::process::id());
                return Ok(Some(InstanceLock { path }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let alive = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .map(platform::process_alive)
                    .unwrap_or(false);
                if alive {
                    return Ok(None);
                }
                let _ = std::fs::remove_file(&path);
            }
            Err(e) => return Err(format!("创建单实例锁失败: {e}")),
        }
    }
    Ok(None)
}

/// 构造只读诊断配置：关闭自动处置、自动取证与外发通知，避免诊断动作误杀/误封本机进程
fn read_only_settings(shared: &Arc<Mutex<Shared>>) -> Settings {
    let mut settings = shared.lock().unwrap().settings.clone();
    settings.auto_suspend = false;
    settings.auto_kill = false;
    settings.auto_block_ip = false;
    settings.auto_forensics = false;
    settings.notify_enabled = false;
    {
        let mut s = shared.lock().unwrap();
        s.settings = settings.clone();
    }
    settings
}

/// 授权码命令行工具：密钥生成 / 签发授权码 / 校验授权码 / 输出机器码
fn run_license_cli(args: &[String]) -> Option<i32> {
    if args.iter().any(|a| a == "--machine-code") {
        println!("{}", license::current_machine_code());
        return Some(0);
    }
    if args.iter().any(|a| a == "--license-keygen") {
        let path = flag_value(args, "--license-keygen")
            .filter(|v| !v.starts_with("--"))
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir().join("license_private_key.txt"));
        match license::generate_keypair() {
            Ok((pubkey, privkey)) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = std::fs::write(&path, &privkey) {
                    eprintln!("保存私钥失败 {}: {e}", path.display());
                    return Some(1);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                println!("授权公钥（写入构建环境 RANSOM_GUARD_LICENSE_PUBKEY_HEX）: {pubkey}");
                println!("授权私钥已保存: {}", path.display());
                Some(0)
            }
            Err(e) => {
                eprintln!("生成授权密钥对失败: {e}");
                Some(1)
            }
        }
    } else if args.iter().any(|a| a == "--gen-license") {
        let machine = match flag_value(args, "--machine").filter(|v| !v.starts_with("--")) {
            Some(v) => v,
            None => {
                eprintln!("用法: ransom-guard --gen-license --machine <机器码> [--key-file <私钥文件>] [--kind license|uninstall] [--edition personal|pro|enterprise] [--days 365] [--holder 名称] [--serial 编号] [--modules vault,business,cluster,unattended]");
                return Some(2);
            }
        };
        let key_file = flag_value(args, "--key-file")
            .filter(|v| !v.starts_with("--"))
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("RANSOM_GUARD_LICENSE_PRIVATE_KEY_FILE")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| config_dir().join("license_private_key.txt"));
        let privkey = match license::read_private_key_file(&key_file) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let kind = flag_value(args, "--kind")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| "license".to_string());
        let edition = flag_value(args, "--edition")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| "pro".to_string());
        let days = flag_value(args, "--days")
            .filter(|v| !v.starts_with("--"))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(365);
        let expires = if days <= 0 {
            "never".to_string()
        } else {
            (chrono::Local::now().date_naive() + chrono::Duration::days(days))
                .format("%Y-%m-%d")
                .to_string()
        };
        let holder = flag_value(args, "--holder")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_default();
        let serial = flag_value(args, "--serial")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| chrono::Local::now().format("%Y%m%d%H%M%S").to_string());
        let modules = flag_value(args, "--modules")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_default();
        match license::sign_license(
            &privkey,
            &machine,
            &kind,
            &edition,
            &expires,
            &holder,
            &serial,
            &modules,
        ) {
            Ok(code) => {
                println!("{code}");
                Some(0)
            }
            Err(e) => {
                eprintln!("签发授权码失败: {e}");
                Some(1)
            }
        }
    } else if args.iter().any(|a| a == "--verify-auth-code") {
        let code = match flag_value(args, "--verify-auth-code").filter(|v| !v.starts_with("--")) {
            Some(v) => v,
            None => {
                eprintln!("缺少授权码参数");
                return Some(2);
            }
        };
        match license::verify_for_uninstall(&code) {
            Ok(info) => {
                println!(
                    "授权码校验通过：{} · {} · {}",
                    info.kind_label(),
                    info.edition_label(),
                    info.expires_label()
                );
                Some(0)
            }
            Err(e) => {
                eprintln!("授权码校验失败: {e}");
                Some(1)
            }
        }
    } else {
        None
    }
}

/// 看门狗模式：拉起主进程，主进程非正常退出时 3 秒后自动重启（配合 launchd / 计划任务实现自保护）
fn run_watchdog() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("watchdog: 无法获取自身路径: {e}");
            return 1;
        }
    };
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--watchdog")
        .collect();
    append_audit("watchdog: 已启动");
    loop {
        match std::process::Command::new(&exe).args(&args).status() {
            Ok(st) if st.code() == Some(0) => return 0,
            Ok(st) => append_audit(&format!(
                "watchdog: 主进程异常退出（{st:?}），3 秒后重启"
            )),
            Err(e) => append_audit(&format!(
                "watchdog: 启动主进程失败（{e}），3 秒后重试"
            )),
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// 命令行备份与快照检查：枚举本地快照并提示云版本历史
fn run_backup_check(shared: &Arc<Mutex<Shared>>, dir: Option<&str>, json: bool) -> i32 {
    let dirs = if let Some(d) = dir {
        vec![d.to_string()]
    } else {
        shared
            .lock()
            .ok()
            .map(|s| s.settings.watch_dirs.clone())
            .unwrap_or_default()
    };
    match backup::check(&dirs) {
        Ok(r) => {
            if json {
                match serde_json::to_string_pretty(&r.to_json()) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("序列化备份检查结果失败: {e}");
                        return 1;
                    }
                }
                return 0;
            }
            println!(
                "backup platform={} snapshots={} clouds={} tool={}",
                r.platform,
                r.items.len(),
                r.clouds.len(),
                r.tool
            );
            for i in &r.items {
                println!("[快照] {}", i.summary());
            }
            for c in &r.clouds {
                println!("[云同步] {} | {} | {}", c.service, c.path, c.hint);
            }
            println!("{}", r.message);
            if let Some(p) = &r.report {
                println!("报告: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("备份与快照检查失败: {e}");
            1
        }
    }
}

/// 命令行系统安全审计：开机时间、登录会话与失败登录（--deep 才统计失败登录）
fn run_sysaudit(deep: bool, json: bool) -> i32 {
    let r = sysaudit::run_with(deep);
    if json {
        match serde_json::to_string_pretty(&r.to_json()) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("序列化安全审计结果失败: {e}");
                return 1;
            }
        }
        return 0;
    }
    println!(
        "audit platform={} boot={} uptime={} users={} failures={}",
        r.platform,
        r.boot.clone().unwrap_or_else(|| "未知".to_string()),
        r.uptime,
        r.current_users.len(),
        r.failures
            .map(|n| n.to_string())
            .unwrap_or_else(|| "未统计".to_string())
    );
    if !r.current_users.is_empty() {
        println!("当前会话: {}", r.current_users.join("、"));
    }
    for s in &r.sessions {
        println!("[会话] {}", s.summary());
    }
    println!("{}", r.message);
    if !r.probe_note.is_empty() {
        println!("说明: {}", r.probe_note);
    }
    if let Some(p) = &r.report {
        println!("报告: {}", p.display());
    }
    0
}

/// 命令行 DLL 劫持检测：解析 PE 导出表，识别同名系统 DLL 与 proxy DLL
fn run_dll_hijack(shared: &Arc<Mutex<Shared>>, dir: Option<&str>, json: bool) -> i32 {
    let dirs = if let Some(d) = dir {
        vec![d.to_string()]
    } else {
        let watch = shared
            .lock()
            .map(|s| s.settings.watch_dirs.clone())
            .unwrap_or_default();
        dllhijack::default_dirs(&watch)
    };
    if dirs.is_empty() {
        eprintln!("未找到可扫描目录：非 Windows 平台请用 --dir 指定包含 DLL 的目录");
        return 2;
    }
    match dllhijack::scan(&dirs) {
        Ok(r) => {
            if json {
                match serde_json::to_string_pretty(&r.to_json()) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("序列化 DLL 检测结果失败: {e}");
                        return 1;
                    }
                }
                return 0;
            }
            println!(
                "dllhijack dirs={} scanned={} findings={} high={}",
                r.dirs.len(),
                r.scanned,
                r.findings.len(),
                r.high_count()
            );
            for f in &r.findings {
                println!(
                    "[{}] {} | {} | 导出 {} / 转发 {}（{}%）| 签名: {}",
                    f.severity.label(),
                    f.label,
                    f.path.display(),
                    f.exports,
                    f.forwarders,
                    f.forward_ratio(),
                    f.signature_label()
                );
                println!("       证据: {}", f.evidence.join("；"));
            }
            println!("{}", r.message);
            if let Some(p) = &r.report {
                println!("报告: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("DLL 劫持检测失败: {e}");
            1
        }
    }
}

/// 命令行家族识别：按后缀与勒索信匹配内置特征库，可选打包待提交样本
fn run_family_identify(
    shared: &Arc<Mutex<Shared>>,
    dir: Option<&str>,
    package: bool,
    json: bool,
) -> i32 {
    let dir = dir
        .map(PathBuf::from)
        .or_else(|| {
            let s = shared.lock().ok()?;
            s.settings.watch_dirs.first().map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let result = if package {
        family::identify_and_package(&dir)
    } else {
        family::identify(&dir)
    };
    match result {
        Ok(r) => {
            if json {
                match serde_json::to_string_pretty(&r.to_json()) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("序列化家族识别结果失败: {e}");
                        return 1;
                    }
                }
                return 0;
            }
            println!(
                "family dir={} encrypted={} candidates={}",
                r.dir.display(),
                r.encrypted_files,
                r.candidates.len()
            );
            for c in &r.candidates {
                println!(
                    "[候选] {} | {} 分 | {} | 证据 {}",
                    c.name,
                    c.score,
                    c.decryptor,
                    c.evidence.join("、")
                );
                println!("       建议: {} | {}", c.action, c.url);
            }
            for n in &r.notes {
                println!("[勒索信] {}", n.summary());
            }
            println!("{}", r.message);
            if let Some(p) = &r.report {
                println!("报告: {}", p.display());
            }
            if let Some(p) = &r.package {
                println!("样本包: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("家族识别失败: {e}");
            1
        }
    }
}

/// 命令行已知明文分析：历史明文 + 当前密文推导 keystream，并解出复用文件
fn run_keystream_analysis(
    plain: Option<&str>,
    cipher: Option<&str>,
    dir: Option<&str>,
    skip: Option<usize>,
    json: bool,
) -> i32 {
    let (Some(plain), Some(cipher)) = (plain, cipher) else {
        eprintln!(
            "用法: ransom-guard --keystream --plain <历史明文> --cipher <当前密文> [--scan-dir DIR] [--skip N] [--json]"
        );
        return 2;
    };
    let plain = PathBuf::from(plain);
    let cipher = PathBuf::from(cipher);
    let dir = dir
        .map(PathBuf::from)
        .or_else(|| cipher.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    match keystream::analyze_and_recover(&plain, &cipher, &dir, skip) {
        Ok(a) => {
            if json {
                match serde_json::to_string_pretty(&a.to_json()) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("序列化已知明文结果失败: {e}");
                        return 1;
                    }
                }
                return 0;
            }
            println!(
                "keystream offset={} len={} period={:?} hits={} recovered={} scanned={}",
                a.offset,
                a.keystream_len,
                a.period,
                a.hits.len(),
                a.recovered,
                a.scanned
            );
            for h in &a.hits {
                println!("[复用] {}", h.summary());
            }
            for h in &a.ecb_hits {
                println!("[ECB] {}", h.summary());
            }
            for h in &a.iv_hits {
                println!("[IV] {}", h.summary());
            }
            println!("{}", a.message);
            if let Some(p) = &a.report {
                println!("报告: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("已知明文分析失败: {e}");
            1
        }
    }
}

/// 命令行内存扫描：扫描指定进程（或快照中的进程）与取证转储文件
fn run_memory_scan(
    shared: &Arc<Mutex<Shared>>,
    pid: Option<u32>,
    json: bool,
) -> i32 {
    let (settings, intel) = {
        let s = shared.lock().unwrap();
        (s.settings.clone(), s.intel.clone())
    };
    let patterns = memscan::patterns_from_settings(&settings, &intel);
    let mut reports: Vec<memscan::MemoryScanReport> = Vec::new();

    if let Some(pid) = pid {
        reports.push(memscan::scan_process(pid, &patterns));
    } else {
        let mut ro = settings.clone();
        ro.auto_suspend = false;
        ro.auto_kill = false;
        ro.auto_block_ip = false;
        ro.auto_forensics = false;
        ro.notify_enabled = false;
        let own_pid = std::process::id();
        let mut scanned_own = false;
        match collect::collect_snapshot(&ro) {
            Ok(snap) => {
                for p in snap.procs.iter().take(64) {
                    let r = memscan::scan_process(p.process_id, &patterns);
                    let own = p.process_id == own_pid;
                    if own {
                        scanned_own = true;
                    }
                    if r.error.is_none() || own {
                        reports.push(r);
                    }
                }
            }
            Err(e) => {
                eprintln!("采集进程列表失败: {e}");
            }
        }
        if !scanned_own {
            reports.push(memscan::scan_process(own_pid, &patterns));
        }
    }

    let forensics_root = config_dir().join("forensics");
    for file in memscan::list_dump_files(&forensics_root).into_iter().take(64) {
        let target = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dump")
            .to_string();
        match memscan::scan_file(&file, &patterns) {
            Ok((bytes, hits)) => {
                reports.push(memscan::MemoryScanReport::ok(target, None, bytes, hits))
            }
            Err(e) => {
                reports.push(memscan::MemoryScanReport::failed(target, None, e))
            }
        }
    }

    if json {
        let value = serde_json::json!({
            "patterns": patterns.len(),
            "reports": reports.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
        });
        match serde_json::to_string_pretty(&value) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("序列化扫描结果失败: {e}");
                return 1;
            }
        }
        return 0;
    }

    let scanned = reports.iter().filter(|r| r.error.is_none()).count();
    let failed = reports.iter().filter(|r| r.error.is_some()).count();
    let total_hits: usize = reports.iter().map(|r| r.hits.len()).sum();
    println!(
        "memory_scan targets={} scanned={} failed={} hits={} patterns={}",
        reports.len(),
        scanned,
        failed,
        total_hits,
        patterns.len()
    );
    for r in &reports {
        if let Some(e) = &r.error {
            println!("[跳过] {} | {}", r.target, e);
            continue;
        }
        println!(
            "[扫描] {} | {} 字节 | 命中 {} 条",
            r.target,
            r.bytes_scanned,
            r.hits.len()
        );
        for h in &r.hits {
            println!(
                "  - [{}] {} | offset=0x{:x} | {} | 上下文: {}",
                h.severity.label(),
                h.pattern,
                h.offset,
                h.encoding,
                h.context
            );
        }
    }
    0
}

/// 输出活动监视 Top N（按 CPU 降序，CPU 不可用时按内存降序）
fn print_activity_top(acts: &[ProcActivity], top_n: usize) {
    let mut sorted: Vec<&ProcActivity> = acts.iter().collect();
    sorted.sort_by(|a, b| {
        let ca = a.cpu_percent.unwrap_or(-1.0);
        let cb = b.cpu_percent.unwrap_or(-1.0);
        cb.partial_cmp(&ca)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.memory_bytes
                    .unwrap_or(0)
                    .cmp(&a.memory_bytes.unwrap_or(0))
            })
    });
    let opt = |v: Option<String>| v.unwrap_or_else(|| "-".to_string());
    for a in sorted.iter().take(top_n) {
        println!(
            "[活动] pid={} name={} cpu={} mem={}MB threads={} disk_rw={}/{}B/s net_rx_tx={}/{}B/s energy={} gpu={}",
            a.process_id,
            a.name,
            opt(a.cpu_percent.map(|v| format!("{v:.1}%"))),
            opt(a.memory_bytes.map(|v| format!("{:.1}", v as f64 / (1024.0 * 1024.0)))),
            opt(a.threads.map(|v| v.to_string())),
            opt(a.disk_read_bps.map(|v| v.to_string())),
            opt(a.disk_write_bps.map(|v| v.to_string())),
            opt(a.net_rx_bps.map(|v| v.to_string())),
            opt(a.net_tx_bps.map(|v| v.to_string())),
            opt(a.energy_watts.map(|v| format!("{v:.1}W"))),
            opt(a.gpu_percent.map(|v| format!("{v:.0}%"))),
        );
    }
}

/// 打印 JSON 结果；序列化失败返回 1
fn print_json_or_fail(value: &serde_json::Value, what: &str) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(e) => {
            eprintln!("序列化{what}失败: {e}");
            1
        }
    }
}

/// 命令行：C3RB3R / .L0CK3D 副本 588 字节 EOF 尾部布局检查
fn run_rescue_inspect(path: Option<&str>, json: bool) -> i32 {
    let Some(path) = path else {
        eprintln!("用法: ransom-guard --rescue-inspect <密文副本> [--json]");
        return 2;
    };
    match rescue::inspect_copy(std::path::Path::new(path)) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "布局检查结果");
            }
            println!(
                "rescue inspect path={} layout=reviewed-588-byte-EOF marker={} mode={}({}) original_size={} encrypted_bytes={} ranges={}",
                r.path.display(),
                r.marker,
                r.mode,
                r.mode_label(),
                r.original_size,
                r.expected_encrypted_bytes,
                r.encrypted_ranges.len()
            );
            for seg in &r.encrypted_ranges {
                println!("[区间] offset={} length={}", seg.offset, seg.length);
            }
            println!("footer_sha256={}", r.footer_sha256);
            println!("{}", r.validation);
            0
        }
        Err(e) => {
            eprintln!("布局检查失败: {e}");
            1
        }
    }
}

/// 命令行：严格副本解密（独占输出、会话标记绑定、可选已知原件 SHA-256 验证）
#[allow(clippy::too_many_arguments)]
fn run_rescue_decrypt(
    copy_root: Option<&str>,
    input_copy: Option<&str>,
    master_file: Option<&str>,
    output: Option<&str>,
    marker: Option<&str>,
    expected_sha: Option<&str>,
    json: bool,
) -> i32 {
    let (Some(copy_root), Some(input_copy), Some(master_file), Some(output), Some(marker)) =
        (copy_root, input_copy, master_file, output, marker)
    else {
        eprintln!(
            "用法: ransom-guard --rescue-decrypt --copy-root <副本根目录> --input-copy <密文副本> --master-file <48字节主材料> --output <新文件> --marker <8位十六进制> [--expected-sha256 <64位十六进制>] [--json]"
        );
        return 2;
    };
    let expected_marker = match rescue::footer::parse_marker(marker) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let req = rescue::DecryptRequest {
        copy_root: std::path::Path::new(copy_root),
        input_copy: std::path::Path::new(input_copy),
        master_file: std::path::Path::new(master_file),
        output: std::path::Path::new(output),
        expected_marker,
        expected_sha256: expected_sha,
    };
    match rescue::decrypt_copy(&req) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "解密结果");
            }
            println!(
                "rescue decrypt input={} output={} bytes={} sha256={} mode={} percent={} blocks={} marker={}->{} verification=\"{}\"",
                r.input.display(),
                r.output.display(),
                r.bytes,
                r.sha256,
                r.mode,
                r.percent_parameter,
                r.cipher_blocks_consumed,
                r.observed_marker,
                r.expected_marker,
                r.verification
            );
            if !r.format_hint.is_empty() {
                println!("明文格式提示: {}", r.format_hint);
            }
            0
        }
        Err(e) => {
            eprintln!("副本解密失败: {e}");
            1
        }
    }
}

/// 命令行：扫描内存转储 / RAM 副本提取 C3RB3R master 与 ChaCha8 状态候选
fn run_rescue_scan(path: Option<&str>, out: Option<&str>, json: bool) -> i32 {
    let Some(path) = path else {
        eprintln!("用法: ransom-guard --rescue-scan <内存转储或RAM副本> [--out <候选输出目录>] [--json]");
        return 2;
    };
    let base = out.map(std::path::Path::new);
    match rescue::scan_saved_file(std::path::Path::new(path), base) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "密钥候选结果");
            }
            println!(
                "rescue scan source={} bytes={} masters={} chacha8_states={}",
                r.source.display(),
                r.bytes_scanned,
                r.masters(),
                r.states()
            );
            for c in &r.candidates {
                println!("[候选] {}", c.summary());
                if !c.file.is_empty() {
                    println!("       主材料文件: {}", c.file);
                }
            }
            println!("{}", r.message);
            if let Some(p) = &r.report_path {
                println!("报告: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("密钥候选扫描失败: {e}");
            1
        }
    }
}

/// 命令行：在已保存副本 / 内存转储中扫描固定攻击指示器
fn run_rescue_indicators(
    path: Option<&str>,
    out: Option<&str>,
    max_per_marker: usize,
    json: bool,
) -> i32 {
    let Some(path) = path else {
        eprintln!(
            "用法: ransom-guard --rescue-indicators <已保存文件> [--out <报告文件>] [--max <每标记上限>] [--json]"
        );
        return 2;
    };
    let report_path = out.map(std::path::Path::new);
    match rescue::indicators::scan_saved_file(
        std::path::Path::new(path),
        max_per_marker,
        report_path,
    ) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "指示器报告");
            }
            println!(
                "rescue indicators file={} bytes={} hits={}",
                r.file.display(),
                r.bytes,
                r.hits.len()
            );
            for h in r.hits.iter().take(20) {
                if h.truncated {
                    println!("[命中] {} @ 0x{:X}（超出上限，后续省略）", h.marker, h.offset);
                } else {
                    println!("[命中] {} @ 0x{:X} | {}", h.marker, h.offset, h.context);
                }
            }
            if let Some(p) = &r.report_path {
                println!("报告（私有）: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("指示器扫描失败: {e}");
            1
        }
    }
}

/// 命令行：封存一份静止证据目录
fn run_seal_evidence(source: Option<&str>, dest: Option<&str>, json: bool) -> i32 {
    let (Some(source), Some(dest)) = (source, dest) else {
        eprintln!("用法: ransom-guard --seal-evidence <源目录> --dest <新目标目录> [--json]");
        return 2;
    };
    match rescue::seal_evidence(std::path::Path::new(source), std::path::Path::new(dest)) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "封存结果");
            }
            println!("{}", r.message);
            println!("封存清单: {}", r.destination.join("SEAL.json").display());
            0
        }
        Err(e) => {
            eprintln!("证据封存失败: {e}");
            1
        }
    }
}

/// 命令行：校验一份已封存证据目录
fn run_verify_seal(dir: Option<&str>, json: bool) -> i32 {
    let Some(dir) = dir else {
        eprintln!("用法: ransom-guard --verify-seal <已封存目录> [--json]");
        return 2;
    };
    match rescue::verify_seal(std::path::Path::new(dir)) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "封存校验结果");
            }
            println!("{}", r.message);
            0
        }
        Err(e) => {
            eprintln!("封存校验失败: {e}");
            1
        }
    }
}

/// 在主程序内运行异步角色模式（Agent / Tunnel Edge）
fn block_on_role<F>(future: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("初始化异步运行时失败: {e}"))?;
    runtime.block_on(future)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Windows 随包附带 Mesa llvmpipe 软件 OpenGL，兼容虚拟机 / 远程桌面等无 OpenGL 2.0 环境
    #[cfg(target_os = "windows")]
    if std::env::var_os("GALLIUM_DRIVER").is_none() {
        std::env::set_var("GALLIUM_DRIVER", "llvmpipe");
    }

    let args: Vec<String> = std::env::args().collect();
    let mode = flag_value(&args, "--mode").unwrap_or_else(|| "standalone".to_string());
    if mode == "panel" {
        let control_url = arg_or_env(
            &args,
            "--control",
            "RANSOM_GUARD_CONTROL_URL",
            "http://127.0.0.1:8284",
        );
        let token = flag_value(&args, "--token")
            .or_else(|| std::env::var("RANSOM_GUARD_CONTROL_TOKEN").ok())
            .filter(|t| !t.trim().is_empty());
        let control_ca = flag_value(&args, "--control-ca")
            .or_else(|| std::env::var("RANSOM_GUARD_CONTROL_CA").ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let check = args.iter().any(|a| a == "--check");
        ui::remote::run(ui::remote::RemoteOptions {
            control_url,
            token,
            control_ca,
            check,
        })
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(());
    }
    if mode == "agent" {
        let options = ransom_guard::agent::options_from_args(&args);
        block_on_role(ransom_guard::agent::run(options))
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(());
    }
    if mode == "tunnel-edge" || mode == "tunnel" {
        let options = ransom_guard::tunnel::edge::options_from_args(&args);
        block_on_role(ransom_guard::tunnel::edge::run(options))
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(());
    }
    if mode != "standalone" {
        eprintln!("未知模式 {mode}：可用模式 standalone / panel / agent / tunnel-edge；master / control 请使用对应 ransom-guard-* 可执行文件");
        std::process::exit(2);
    }

    if let Some(code) = run_license_cli(&args) {
        std::process::exit(code);
    }

    // --check-update [--json]：查询 GitHub Releases / 签名升级清单后退出（只读）
    if args.iter().any(|a| a == "--check-update") {
        let (settings, _) = ransom_guard::config::load_settings_with_warnings();
        let (licensed, serial) = match license::verify_code(&settings.license_code) {
            Ok(info) if !info.is_uninstall() => (true, Some(info.serial)),
            _ => (false, None),
        };
        let manifest = flag_value(&args, "--manifest")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| settings.update_manifest_url.clone());
        let channel = flag_value(&args, "--channel")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| settings.update_channel.clone());
        let ctx = update::CheckContext {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            machine: license::current_machine_code(),
            license_serial: serial,
            licensed,
            channel,
            manifest_url: manifest,
        };
        match update::check_with_context(&ctx) {
            Ok(update::CheckResult::Available(info)) => {
                if args.iter().any(|a| a == "--json") {
                    let value = serde_json::json!({
                        "status": "available",
                        "current": info.current,
                        "latest": info.latest,
                        "required": info.required,
                        "published_at": info.published_at,
                        "page_url": info.page_url,
                        "signed": info.signed,
                        "sha256": info.sha256,
                        "asset": info.asset.as_ref().map(|a| serde_json::json!({
                            "name": a.name,
                            "url": a.url,
                            "size": a.size,
                        })),
                    });
                    println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
                } else {
                    println!(
                        "update_available current={} latest={} required={} published={}",
                        info.current, info.latest, info.required, info.published_at
                    );
                    if let Some(a) = &info.asset {
                        println!("asset: {}（{} 字节）\n{}", a.name, a.size, a.url);
                    }
                    println!("page: {}", info.page_url);
                }
                return Ok(());
            }
            Ok(update::CheckResult::UpToDate { latest }) => {
                println!("up_to_date current={} latest={latest}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Ok(update::CheckResult::Blocked { reason }) => {
                println!("update_blocked reason={reason}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("检查更新失败: {e}");
                std::process::exit(1);
            }
        }
    }

    let rules_status = detect::registry::status();
    for err in &rules_status.errors {
        eprintln!("规则加载警告: {err}");
    }
    for err in detect::signature_policy::errors() {
        eprintln!("签名策略警告: {err}");
    }
    for err in detect::posture_policy::errors() {
        eprintln!("自检策略警告: {err}");
    }

    // 审计日志哈希链校验（只读）：通过返回 0，失败返回 1
    if args.iter().any(|a| a == "--verify-audit") {
        match verify_audit_log() {
            Ok(n) => println!("审计日志哈希链校验通过: {n} 条记录"),
            Err(e) => {
                eprintln!("审计日志哈希链校验失败: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    let demo = args.iter().any(|a| a == "--demo");
    let cli_check = args.iter().any(|a| a == "--check");
    let watchdog = args.iter().any(|a| a == "--watchdog");
    let daemon = args.iter().any(|a| a == "--daemon");
    let collect_mode = args.iter().any(|a| a == "--collect");
    let collect_dir = flag_value(&args, "--collect").filter(|v| !v.starts_with("--"));
    let hunt_mode = args.iter().any(|a| a == "--hunt");
    let hunt_query = flag_value(&args, "--hunt").filter(|v| !v.starts_with("--"));
    let esf_feed = flag_value(&args, "--esf-feed")
        .filter(|v| !v.starts_with("--"))
        .or_else(|| {
            std::env::var("RANSOM_GUARD_ESF_FEED")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    let esf_response = flag_value(&args, "--esf-response").filter(|v| !v.starts_with("--"));
    let sync_intel = args.iter().any(|a| a == "--sync-intel");
    let scan_memory = args.iter().any(|a| a == "--scan-memory");
    let scan_pid = flag_value(&args, "--pid").and_then(|v| v.trim().parse::<u32>().ok());
    let keystream_mode = args.iter().any(|a| a == "--keystream");
    let ks_plain = flag_value(&args, "--plain").filter(|v| !v.starts_with("--"));
    let ks_cipher = flag_value(&args, "--cipher").filter(|v| !v.starts_with("--"));
    let ks_dir = flag_value(&args, "--scan-dir").filter(|v| !v.starts_with("--"));
    let ks_skip = flag_value(&args, "--skip").and_then(|v| v.trim().parse::<usize>().ok());
    let family_mode = args.iter().any(|a| a == "--family");
    let family_dir = flag_value(&args, "--dir").filter(|v| !v.starts_with("--"));
    let family_package = args.iter().any(|a| a == "--package");
    let backup_mode = args.iter().any(|a| a == "--backup-check");
    let dll_mode = args.iter().any(|a| a == "--dll-hijack");
    let sysaudit_mode = args.iter().any(|a| a == "--security-audit");
    let activity_mode = args.iter().any(|a| a == "--activity");
    let canary_report = args.iter().any(|a| a == "--canary-report");
    let intel_check = args.iter().any(|a| a == "--intel-check");
    let patch_scan = args.iter().any(|a| a == "--patch-scan");
    let patch_install = args.iter().any(|a| a == "--patch-install");
    let sandbox_mode = args.iter().any(|a| a == "--sandbox");
    let esf_status_mode = args.iter().any(|a| a == "--esf-status");
    let esf_native_mode = args.iter().any(|a| a == "--esf-native");
    let remediate_mode = args.iter().any(|a| a == "--remediate");
    // C3RB3R / .L0CK3D 应急恢复与证据封存命令行入口（只读或写入显式新路径后退出）
    let rescue_inspect_mode = args.iter().any(|a| a == "--rescue-inspect");
    let rescue_inspect_path = flag_value(&args, "--rescue-inspect").filter(|v| !v.starts_with("--"));
    let rescue_decrypt_mode = args.iter().any(|a| a == "--rescue-decrypt");
    let rescue_copy_root = flag_value(&args, "--copy-root").filter(|v| !v.starts_with("--"));
    let rescue_input_copy = flag_value(&args, "--input-copy").filter(|v| !v.starts_with("--"));
    let rescue_master_file = flag_value(&args, "--master-file").filter(|v| !v.starts_with("--"));
    let rescue_output = flag_value(&args, "--output").filter(|v| !v.starts_with("--"));
    let rescue_marker = flag_value(&args, "--marker").filter(|v| !v.starts_with("--"));
    let rescue_expected_sha = flag_value(&args, "--expected-sha256").filter(|v| !v.starts_with("--"));
    let rescue_scan_mode = args.iter().any(|a| a == "--rescue-scan");
    let rescue_scan_path = flag_value(&args, "--rescue-scan").filter(|v| !v.starts_with("--"));
    let rescue_out_base = flag_value(&args, "--out").filter(|v| !v.starts_with("--"));
    let rescue_indicators_mode = args.iter().any(|a| a == "--rescue-indicators");
    let rescue_indicators_path = flag_value(&args, "--rescue-indicators").filter(|v| !v.starts_with("--"));
    let rescue_max_per_marker = flag_value(&args, "--max")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(rescue::indicators::DEFAULT_MAX_PER_MARKER);
    let seal_evidence_mode = args.iter().any(|a| a == "--seal-evidence");
    let seal_evidence_source = flag_value(&args, "--seal-evidence").filter(|v| !v.starts_with("--"));
    let seal_evidence_dest = flag_value(&args, "--dest").filter(|v| !v.starts_with("--"));
    let verify_seal_mode = args.iter().any(|a| a == "--verify-seal");
    let verify_seal_dir = flag_value(&args, "--verify-seal").filter(|v| !v.starts_with("--"));
    let read_only_cli = cli_check
        || collect_mode
        || hunt_mode
        || sync_intel
        || scan_memory
        || keystream_mode
        || family_mode
        || backup_mode
        || dll_mode
        || sysaudit_mode
        || activity_mode
        || canary_report
        || intel_check
        || patch_scan
        || patch_install
        || sandbox_mode
        || esf_status_mode
        || esf_native_mode
        || rescue_inspect_mode
        || rescue_decrypt_mode
        || rescue_scan_mode
        || rescue_indicators_mode
        || seal_evidence_mode
        || verify_seal_mode;

    if watchdog {
        std::process::exit(run_watchdog());
    }

    // 真实监控模式启用单实例锁（演示/只读命令行模式不占用锁）
    let _instance_lock = if !demo && !read_only_cli {
        let lock_file = if daemon {
            lock_path().with_file_name("daemon.lock")
        } else {
            lock_path()
        };
        match acquire_instance_lock(lock_file) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                eprintln!("RansomGuard 已有实例在运行，本次启动退出");
                return Ok(());
            }
            Err(e) => {
                eprintln!("警告: {e}");
                None
            }
        }
    } else {
        None
    };

    let shared = Arc::new(Mutex::new(Shared::new(demo)));

    // 体验期 / 授权：首次启动开始计时；到期后进入只读模式（检测与告警照常，自动处置暂停）
    if !demo {
        let settings = shared.lock().unwrap().settings.clone();
        let ent = trial::refresh(&settings);
        // 体验期起点回写 config.json，与 trial.json、审计日志互为备份，删单个文件无法重开体验期
        if let Some(start) = ent.trial_first_run.clone() {
            if settings.trial_first_run != start {
                let mut saved = settings.clone();
                saved.trial_first_run = start;
                if ransom_guard::config::save_settings(&saved).is_ok() {
                    shared.lock().unwrap().settings = saved;
                }
            }
        }
        if ent.restricted {
            let mut s = shared.lock().unwrap();
            s.log(format!(
                "体验期状态: {} —— 自动处置已暂停，可在「防护设置」粘贴授权码激活",
                ent.headline()
            ));
        }
    }

    // 演示模式：生成模拟蜜罐诱饵清单，便于在「蜜罐诱饵」页面查看
    if demo {
        let mut s = shared.lock().unwrap();
        let dirs = s.settings.watch_dirs.clone();
        s.canaries = collect::demo::demo_canaries(&dirs);
        s.canary_count = s.canaries.len();
        if !dirs.is_empty() {
            s.watcher_status = format!(
                "演示模式 · 模拟监控 {} 个目录 · {} 个诱饵",
                dirs.len(),
                s.canary_count
            );
        }
    }

    // 恢复带 TTL 的封禁决策（演示模式不恢复）
    if !demo {
        bouncer::restore(&shared);
    }

    // --sandbox [--json]：在临时目录真实验证检测与处置全链路后退出
    if sandbox_mode {
        std::process::exit(sandbox::run(args.iter().any(|a| a == "--json")));
    }

    // --esf-status [--json]：输出 ESF 平台状态 / helper / entitlement / 运行状态后退出
    if esf_status_mode {
        let (enabled, policy, running) = {
            let s = shared.lock().unwrap();
            (
                s.settings.esf_native_enabled,
                esf_native::policy_path(),
                s.esf_native_status.clone(),
            )
        };
        let helper = esf_native::helper_path();
        let entitlement = helper
            .as_ref()
            .map(|p| esf_native::entitlement_state(p))
            .unwrap_or_else(|| "未找到 helper".into());
        let platform_status = platform::esf_status();
        let minifilter = platform::minifilter_status();
        if args.iter().any(|a| a == "--json") {
            println!(
                "{}",
                serde_json::json!({
                    "platform": platform_status,
                    "minifilter": minifilter,
                    "enabled": enabled,
                    "helper": helper.as_ref().map(|p| p.display().to_string()),
                    "entitlement": entitlement,
                    "policy": policy.display().to_string(),
                    "running": running,
                })
            );
        } else {
            println!("平台: {platform_status}");
            println!("内核对文件拦截: {minifilter}");
            println!(
                "配置: {}",
                if enabled { "已启用" } else { "未启用" }
            );
            println!(
                "helper: {}",
                helper
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "未找到（scripts/build-esf-macos.sh）".into())
            );
            println!("entitlement: {entitlement}");
            println!("策略: {}", policy.display());
            println!(
                "运行状态: {}",
                if running.is_empty() { "未运行" } else { running.as_str() }
            );
        }
        return Ok(());
    }

    // --esf-native [--json] [--seconds N]：前台探活并流式输出内核拦截事件
    if esf_native_mode {
        let secs = flag_value(&args, "--seconds")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(8);
        let settings = shared.lock().unwrap().settings.clone();
        std::process::exit(esf_native::diagnose(
            &settings,
            args.iter().any(|a| a == "--json"),
            secs,
        ));
    }

    // --remediate [--dry-run] [--json]：结束危险进程、隔离文件、停用自启动并回滚保险箱
    if remediate_mode {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let plan = remediate::plan(&shared);
        let steps = remediate::execute(&shared, dry_run);
        if args.iter().any(|a| a == "--json") {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": dry_run,
                    "plan": plan,
                    "steps": steps,
                })
            );
        } else {
            println!(
                "处置计划: 进程 {} / 文件 {} / 持久化 {} / 保险箱副本 {}{}",
                plan.processes.len(),
                plan.files.len(),
                plan.persistence.len(),
                plan.vault_files,
                if plan.note.is_empty() {
                    String::new()
                } else {
                    format!("（{}）", plan.note)
                }
            );
            for step in &steps {
                println!(
                    "[{}] {}: {}",
                    if step.ok { "成功" } else { "失败" },
                    step.title,
                    step.detail
                );
            }
        }
        std::process::exit(if steps.iter().all(|s| s.ok) { 0 } else { 1 });
    }

    // 自我防护：安装路径下对程序包/自启配置施加不可变保护并周期恢复
    selfprotect::start_guard(shared.clone());

    // --canary-report [--json] [--top N]：输出蜜罐攻击溯源报告后退出（只读命令行模式）
    if canary_report {
        let dirs = shared.lock().unwrap().settings.watch_dirs.clone();
        let canaries = if demo {
            collect::demo::demo_canaries(&dirs)
        } else {
            watch::canary::list_canaries(&dirs)
        };
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if args.iter().any(|a| a == "--json") {
            match canary_trace_to_json(&canaries, &now) {
                Ok(text) => println!("{text}"),
                Err(e) => {
                    eprintln!("生成蜜罐溯源报告失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            let report = watch::canary::build_canary_trace(&canaries, &now);
            let top_n = flag_value(&args, "--top")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(10)
                .min(200);
            println!(
                "platform={} canaries={} armed={} abnormal={} hit_canaries={} total_hits={} attackers={}",
                platform::platform_name(),
                report.total_canaries,
                report.armed_canaries,
                report.abnormal_canaries,
                report.hit_canaries,
                report.total_hits,
                report.attackers.len()
            );
            for att in report.attackers.iter().take(top_n) {
                let pid = att
                    .pid
                    .map(|p| format!(" (PID {p})"))
                    .unwrap_or_default();
                println!(
                    "attacker: {}{} hits={} canaries={} phase={} attack={} categories={} latest={} {} target={}",
                    att.process,
                    pid,
                    att.total_hits,
                    att.hit_canaries,
                    att.phase,
                    att.attack,
                    if att.categories.is_empty() {
                        "-".to_string()
                    } else {
                        att.categories.join("/")
                    },
                    att.latest_time,
                    att.latest_action,
                    att.latest_target
                );
            }
            for hit in report.hits.iter().take(top_n) {
                println!(
                    "hit: [{}] {} {} {} by {}{} at {}",
                    hit.category,
                    hit.name,
                    hit.state,
                    hit.action,
                    hit.process,
                    hit.pid
                        .map(|p| format!(" (PID {p})"))
                        .unwrap_or_default(),
                    hit.time
                );
            }
        }
        return Ok(());
    }

    // --sync-intel：同步云端 IOC 订阅后退出（只读命令行模式）
    if sync_intel {
        let settings = shared.lock().unwrap().settings.clone();
        match intel::sync_feed(&settings) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("威胁情报同步失败: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // --intel-check [--json]：比对本地连接 / 命令行 / 哈希 / 告警 / 蜜罐与威胁情报，输出中招排查报告
    if intel_check {
        let settings = read_only_settings(&shared);
        let (procs, conns, canaries) = if demo {
            let s = shared.lock().unwrap();
            (s.procs.clone(), s.conns.clone(), s.canaries.clone())
        } else {
            let snap = match collect::collect_snapshot(&settings) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("采集失败: {e}");
                    std::process::exit(1);
                }
            };
            detect::evaluate(&shared, &snap);
            let canaries = watch::canary::list_canaries(&settings.watch_dirs);
            (snap.procs, snap.con, canaries)
        };
        let (intel_store, alerts) = {
            let s = shared.lock().unwrap();
            (s.intel.clone(), s.alerts.clone())
        };
        let report = intel_scan::analyze_local(&intel_store, &procs, &conns, &alerts, &canaries);
        if args.iter().any(|a| a == "--json") {
            match serde_json::to_string_pretty(&report) {
                Ok(text) => println!("{text}"),
                Err(e) => {
                    eprintln!("输出排查报告失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            println!(
                "intel-check: ioc_total={} conns={} procs={} hashes={} alerts={} canaries={} findings={}",
                report.ioc_total,
                report.checked_conns,
                report.checked_procs,
                report.hashed_files,
                report.checked_alerts,
                report.checked_canaries,
                report.findings.len()
            );
            println!("verdict: {}", report.summary());
            for n in &report.notes {
                println!("note: {n}");
            }
            for f in &report.findings {
                println!(
                    "finding: [{}] {} {} | {} | {}",
                    f.severity, f.kind, f.process, f.target, f.detail
                );
            }
        }
        return Ok(());
    }

    // --patch-scan / --patch-install [--json]：扫描或安装系统更新后退出
    if patch_scan || patch_install {
        if demo {
            println!("patch: 演示模式不执行真实系统更新扫描 / 安装");
            return Ok(());
        }
        if patch_scan {
            match platform::scan_patches() {
                Ok(scan) => {
                    if args.iter().any(|a| a == "--json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&scan).unwrap_or_default()
                        );
                    } else {
                        println!("patch-scan: total={} summary={}", scan.total, scan.summary);
                        for u in &scan.updates {
                            println!("update: {u}");
                        }
                    }
                }
                Err(e) => {
                    eprintln!("扫描系统更新失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            match platform::install_patches() {
                Ok(inst) => {
                    if args.iter().any(|a| a == "--json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&inst).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "patch-install: installed={} reboot_required={} summary={}",
                            inst.installed, inst.reboot_required, inst.summary
                        );
                    }
                }
                Err(e) => {
                    eprintln!("安装系统更新失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        return Ok(());
    }

    // --scan-memory [--pid N] [--json]：扫描进程内存与取证转储后退出
    if scan_memory {
        std::process::exit(run_memory_scan(&shared, scan_pid, args.iter().any(|a| a == "--json")));
    }

    // --keystream --plain <明文> --cipher <密文>：已知明文推导 keystream 并解出复用文件后退出
    if keystream_mode {
        std::process::exit(run_keystream_analysis(
            ks_plain.as_deref(),
            ks_cipher.as_deref(),
            ks_dir.as_deref(),
            ks_skip,
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --family [--dir 目录] [--package] [--json]：识别勒索家族并匹配解密器后退出
    if family_mode {
        std::process::exit(run_family_identify(
            &shared,
            family_dir.as_deref(),
            family_package,
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --security-audit [--deep] [--json]：登录 / 开机 / 失败登录审计后退出
    if sysaudit_mode {
        std::process::exit(run_sysaudit(
            args.iter().any(|a| a == "--deep"),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --dll-hijack [--dir 目录] [--json]：检测同名系统 DLL 与 proxy DLL 后退出
    if dll_mode {
        std::process::exit(run_dll_hijack(
            &shared,
            family_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --backup-check [--dir 目录] [--json]：检查备份与快照可用性后退出
    if backup_mode {
        std::process::exit(run_backup_check(
            &shared,
            family_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --rescue-inspect <copy> [--json]：检查 C3RB3R 588 字节 EOF 尾部布局后退出
    if rescue_inspect_mode {
        std::process::exit(run_rescue_inspect(
            rescue_inspect_path.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --rescue-decrypt ...：严格解密 C3RB3R 副本后退出
    if rescue_decrypt_mode {
        std::process::exit(run_rescue_decrypt(
            rescue_copy_root.as_deref(),
            rescue_input_copy.as_deref(),
            rescue_master_file.as_deref(),
            rescue_output.as_deref(),
            rescue_marker.as_deref(),
            rescue_expected_sha.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --rescue-scan <dump> [--out 目录] [--json]：提取内存 / 转储里的 C3RB3R 密钥候选
    if rescue_scan_mode {
        std::process::exit(run_rescue_scan(
            rescue_scan_path.as_deref(),
            rescue_out_base.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --rescue-indicators <file> [--out 报告] [--max N] [--json]：扫描固定攻击指示器
    if rescue_indicators_mode {
        std::process::exit(run_rescue_indicators(
            rescue_indicators_path.as_deref(),
            rescue_out_base.as_deref(),
            rescue_max_per_marker,
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --seal-evidence <source> --dest <dir> [--json]：封存静止证据目录
    if seal_evidence_mode {
        std::process::exit(run_seal_evidence(
            seal_evidence_source.as_deref(),
            seal_evidence_dest.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --verify-seal <dir> [--json]：校验证据封存目录
    if verify_seal_mode {
        std::process::exit(run_verify_seal(
            verify_seal_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }

    // --hunt / --collect：只读命令行模式，先做一次采集与检测，再检索或输出离线取证包
    if hunt_mode || collect_mode {
        let settings = read_only_settings(&shared);
        let snap = match collect::collect_snapshot(&settings) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("采集失败: {e}");
                std::process::exit(1);
            }
        };
        detect::evaluate(&shared, &snap);
        if hunt_mode {
            let query = match hunt_query {
                Some(q) if !q.trim().is_empty() => q,
                _ => {
                    eprintln!("用法: ransom-guard --hunt <关键字> [--json]");
                    std::process::exit(2);
                }
            };
            let alerts = shared.lock().unwrap().alerts.clone();
            let report = hunt::hunt(&snap, &alerts, &query);
            if args.iter().any(|a| a == "--json") {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("序列化狩猎结果失败: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                println!(
                    "hunt query={:?} platform={} matches={}",
                    report.query, report.platform, report.total
                );
                for p in &report.processes {
                    println!(
                        "[进程] pid={} ppid={} {} | exe={} | cmd={} | matched={}",
                        p.pid,
                        p.ppid,
                        p.name,
                        if p.exe.is_empty() { "-" } else { &p.exe },
                        if p.cmd.is_empty() { "-" } else { &p.cmd },
                        p.matched.join(",")
                    );
                }
                for c in &report.connections {
                    println!(
                        "[连接] pid={} {} | {} -> {} | matched={}",
                        c.pid,
                        c.process,
                        c.local,
                        c.remote,
                        c.matched.join(",")
                    );
                }
                for svc in &report.services {
                    println!(
                        "[服务] {} | {} | state={} | path={} | matched={}",
                        svc.name,
                        svc.display_name,
                        svc.state,
                        if svc.path.is_empty() { "-" } else { &svc.path },
                        svc.matched.join(",")
                    );
                }
                for ev in &report.events {
                    println!(
                        "[事件] {} | {} | matched={}",
                        ev.time,
                        ev.message,
                        ev.matched.join(",")
                    );
                }
                for a in &report.alerts {
                    println!(
                        "[告警#{}] [{}] {} | {} | attack={} | matched={}",
                        a.id,
                        a.severity,
                        a.title,
                        a.detail,
                        if a.attack.is_empty() {
                            "-".into()
                        } else {
                            a.attack.join(",")
                        },
                        a.matched.join(",")
                    );
                }
                for ioc in &report.iocs {
                    println!("[IOC] {ioc}");
                }
            }
            return Ok(());
        }
        let dir = match collect_dir {
            Some(d) => PathBuf::from(d),
            None => config_dir().join(format!(
                "collect-{}",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            )),
        };
        let alerts = shared.lock().unwrap().alerts.clone();
        match collect::write_offline_bundle(&dir, &snap, &alerts) {
            Ok(bundle) => {
                let total: u64 = bundle.files.iter().map(|f| f.bytes).sum();
                println!(
                    "离线取证包已生成: {}（{} 个文件，{} 字节）",
                    bundle.dir,
                    bundle.files.len(),
                    total
                );
                for f in &bundle.files {
                    println!("  {} {} {}", f.name, f.bytes, f.sha256);
                }
            }
            Err(e) => {
                eprintln!("生成离线取证包失败: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // --activity [--json] [--top N]：两次采样计算实时速率并输出进程活动监视
    if activity_mode {
        let settings = read_only_settings(&shared);
        if let Err(e) = collect::collect_snapshot(&settings) {
            eprintln!("采集失败: {e}");
            std::process::exit(1);
        }
        // 真实模式等待约 1 秒建立第二次采样基线（演示数据自带速率，无需等待）
        if !settings.demo {
            thread::sleep(Duration::from_millis(1000));
        }
        let snap = match collect::collect_snapshot(&settings) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("采集失败: {e}");
                std::process::exit(1);
            }
        };
        detect::evaluate(&shared, &snap);
        if args.iter().any(|a| a == "--json") {
            match serde_json::to_string_pretty(&snap.act) {
                Ok(text) => println!("{text}"),
                Err(e) => {
                    eprintln!("序列化活动指标失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            let top_n = flag_value(&args, "--top")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(20)
                .min(1000);
            println!(
                "platform={} acts={} (sample=1s)",
                platform::platform_name(),
                snap.act.len()
            );
            print_activity_top(&snap.act, top_n);
        }
        return Ok(());
    }

    // --check：无界面命令行模式，适合在 Server Core / 计划任务里做一次体检
    // 体检模式为只读：禁用自动处置，避免诊断动作误杀/误封本机进程
    if cli_check {
        let settings = read_only_settings(&shared);
        if let Err(e) = collect::collect_snapshot(&settings).and_then(|snap| {
            detect::evaluate(&shared, &snap);
            Ok(())
        }) {
            eprintln!("采集失败: {e}");
            std::process::exit(1);
        }
        let s = shared.lock().unwrap();
        println!(
            "platform={} risk={} alerts={} checks={} procs={} conns={} acts={} warnings={}",
            platform::platform_name(),
            s.risk,
            s.alerts.len(),
            s.checks.len(),
            s.procs.len(),
            s.conns.len(),
            s.activities.len(),
            if s.collect_warning.is_empty() {
                "-"
            } else {
                s.collect_warning.as_str()
            }
        );
        // 活动监视 Top 5（按 CPU 降序，首次采样 CPU 不可用时按内存降序）
        print_activity_top(&s.activities, 5);
        for a in &s.alerts {
            println!(
                "[{}] {} {} | {}",
                a.severity.label(),
                a.time,
                a.title,
                a.detail
            );
        }
        for c in &s.checks {
            println!(
                "[自检/{}][{}] {} | {} | 建议: {}",
                c.severity.label(),
                c.category,
                c.title,
                c.detail,
                c.advice
            );
        }
        return Ok(());
    }

    // 后台采集 + 检测线程
    {
        let s2 = shared.clone();
        thread::spawn(move || {
            // 启动错峰：让窗口先完成首帧绘制与字体加载，再开始首轮采集与检测
            if !demo {
                thread::sleep(Duration::from_millis(1500));
            }
            loop {
            let settings = { s2.lock().unwrap().settings.clone() };
            match collect::collect_snapshot(&settings) {
                Ok(snap) => {
                    {
                        let mut s = s2.lock().unwrap();
                        s.collect_error.clear();
                    }
                    detect::evaluate(&s2, &snap);
                    // 自动打补丁：开启配置后按周期在后台安装系统更新
                    patch::maybe_auto_patch(&s2);
                }
                Err(e) => {
                    let mut s = s2.lock().unwrap();
                    if s.collect_error != e {
                        s.log(format!("采集异常: {e}"));
                    }
                    s.collect_error = e;
                }
            }
            // 到期封禁决策自动解除（Decision TTL）
            bouncer::purge_expired(&s2);
            // 保险箱托管业务状态同步与自动拉起
            vault::refresh(&s2);
            thread::sleep(Duration::from_secs(2));
            }
        });
    }

    // 外置规则热加载：每 15 秒检查 rules/ 文件变化，成功或失败都写入运行日志
    {
        let s2 = shared.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(15));
            if let Some(reload) = detect::reload_rules_if_changed() {
                let mut s = s2.lock().unwrap();
                let summary = format!(
                    "命令 {} 条 / 自检 {} 条 / 签名 {} 条",
                    reload.command_rules, reload.posture_rules, reload.signature_rules
                );
                if reload.errors.is_empty() {
                    s.log(format!("规则热加载完成: {summary}"));
                } else {
                    s.log(format!(
                        "规则热加载完成: {summary}（{} 条警告: {}）",
                        reload.errors.len(),
                        reload.errors.join("；")
                    ));
                }
            }
        });
    }

    // 文件系统实时监控（Windows / macOS 且非演示模式）
    if !demo && platform::supported() {
        watch::start(shared.clone());
    }

    // ESF 实时事件：接入外部 JSONL 事件流；未接入时记录 entitlement 状态
    if !demo && platform::supported() {
        match esf_feed.clone() {
            Some(feed) => {
                let resp = esf_response.clone().unwrap_or_else(|| "-".to_string());
                {
                    let mut s = shared.lock().unwrap();
                    s.log(format!("ESF 事件流接入: {feed}（AUTH 响应输出: {resp}）"));
                    s.esf_native_status = format!("已由外部事件流接管: {feed}");
                }
                esf::start_feed_with_response(shared.clone(), feed, Some(resp));
            }
            None if platform::signature_supported() => {
                let status = platform::esf_status();
                let mut s = shared.lock().unwrap();
                s.log(format!("ESF 状态: {status}"));
            }
            None => {}
        }
    }

    // 原生 ESF helper：由随包分发的 RansomGuardESF 在内核态直接拒绝未授权写入
    if !demo && cfg!(target_os = "macos") && esf_feed.is_none() {
        let enabled = shared.lock().unwrap().settings.esf_native_enabled;
        if enabled {
            match esf_native::start(&shared) {
                Ok(m) => {
                    let mut s = shared.lock().unwrap();
                    s.log(m);
                }
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    s.esf_native_status = format!("启动失败：{e}");
                    s.log(format!("ESF 内核拦截未启动: {e}"));
                }
            }
        }
    }

    // Windows minifilter：安装后由 SCM 加载，启动时检测状态并接入内核拦截事件通道
    if !demo && cfg!(target_os = "windows") {
        let status = platform::minifilter_status();
        {
            let mut s = shared.lock().unwrap();
            s.esf_native_status = status.clone();
            s.log(format!("Windows minifilter: {status}"));
        }
        platform::start_minifilter_events(shared.clone());
    }

    // Windows ETW 内核文件事件：免驱动获取带 PID 的文件操作，供进程级勒索行为评分
    #[cfg(target_os = "windows")]
    if !demo {
        let msg = match ransom_guard::core::etw::start(&shared) {
            Ok(m) => m,
            Err(e) => format!("ETW 内核文件事件未接入（回退到磁盘写入归因）: {e}"),
        };
        shared.lock().unwrap().log(msg);
    }

    // 启动时与运行期间按配置间隔自动同步云端威胁情报（多源订阅 + 命中告警通知）
    if !demo {
        let s2 = shared.clone();
        thread::spawn(move || {
            // 启动缓冲：安装后首次启动优先保证界面流畅，情报同步稍后在后台慢速进行
            thread::sleep(Duration::from_secs(12));
            let mut last: Option<std::time::Instant> = None;
            loop {
                let (enabled, refresh_secs) = {
                    let s = s2.lock().unwrap();
                    let on = s.settings.intel_enabled
                        && intel::has_configured_sources(&s.settings);
                    let hours = s.settings.intel_refresh_hours.clamp(1, 72);
                    (on, hours * 3600)
                };
                if !enabled {
                    last = None;
                } else {
                    let due = last
                        .map(|t| t.elapsed() >= Duration::from_secs(refresh_secs))
                        .unwrap_or(true);
                    if due {
                        last = Some(std::time::Instant::now());
                        match intel::sync_and_report(&s2) {
                            Ok(_) => {}
                            Err(e) => {
                                if let Ok(mut s) = s2.lock() {
                                    s.log(format!("同步威胁情报失败: {e}"));
                                }
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(30));
            }
        });
    }

    // 病毒库自动更新：按配置间隔拉取在线库（支持 RGUP1 签名包）并合并落盘
    if !demo {
        let s2 = shared.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(20));
            let mut last: Option<std::time::Instant> = None;
            loop {
                let (enabled, urls, hours) = {
                    let s = s2.lock().unwrap();
                    let urls: Vec<String> = s
                        .settings
                        .virus_update_url
                        .split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect();
                    (
                        s.settings.virus_auto_update && !urls.is_empty(),
                        urls,
                        s.settings.virus_update_hours.clamp(1, 168),
                    )
                };
                if !enabled {
                    last = None;
                } else {
                    let due = last
                        .map(|t| t.elapsed() >= Duration::from_secs(hours * 3600))
                        .unwrap_or(true);
                    if due {
                        last = Some(std::time::Instant::now());
                        match virusdb::fetch_urls(&urls) {
                            Ok((incoming, ok)) => {
                                let mut s = s2.lock().unwrap();
                                let added = s.virus.merge(incoming);
                                s.virus.version =
                                    format!("online-{}", ransom_guard::core::util::time::now_str());
                                s.virus.updated_at = ransom_guard::core::util::time::now_str();
                                s.virus.source = format!("自动更新 {}", ok.join(", "));
                                let db = s.virus.clone();
                                let _ = virusdb::save(&db);
                                s.log(format!(
                                    "病毒库自动更新完成：新增 {added} 条，来源 {} 个",
                                    ok.len()
                                ));
                            }
                            Err(e) => {
                                if let Ok(mut s) = s2.lock() {
                                    s.log(format!("病毒库自动更新失败: {e}"));
                                }
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(60));
            }
        });
    }

    // 后台守护模式：无界面常驻，通常由安装脚本通过计划任务 / launchd 配合 --watchdog 启动
    if daemon && !demo && !cli_check {
        let msg = format!("daemon: 后台守护已启动（pid={}）", std::process::id());
        append_audit(&msg);
        eprintln!("RansomGuard {msg}；按 Ctrl+C 或停止系统服务退出");
        loop {
            thread::sleep(Duration::from_secs(3600));
            append_audit("daemon: 心跳正常");
        }
    }

    // 界面单实例锁：演示与真实模式同一时间只允许一个主界面窗口，避免窗口重复叠加
    let _ui_lock = match acquire_instance_lock(lock_path().with_file_name("ui.lock")) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            eprintln!("RansomGuard 主界面已在运行，本次启动退出");
            return Ok(());
        }
        Err(e) => {
            eprintln!("警告: {e}");
            None
        }
    };
    ui::run(shared)?;
    // 窗口关闭后立即结束进程，避免后台采集/监控线程阻止退出
    std::process::exit(0);
}

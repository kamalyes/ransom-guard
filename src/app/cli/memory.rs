//! 内存与密钥流：--scan-memory、--keystream

#[allow(unused_imports)]
use super::*;

/// 命令行已知明文分析：历史明文 + 当前密文推导 keystream，并解出复用文件
pub(crate) fn run_keystream_analysis(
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
pub(crate) fn run_memory_scan(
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

/// --scan-memory：进程内存扫描
pub(crate) fn cmd_scan_memory(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let scan_memory = ctx.flags.scan_memory.clone();
    let scan_pid = ctx.flags.scan_pid.clone();
    // --scan-memory [--pid N] [--json]：扫描进程内存与取证转储后退出
    if scan_memory {
        std::process::exit(run_memory_scan(shared, scan_pid, args.iter().any(|a| a == "--json")));
    }
    Ok(Flow::Continue)
}

/// --keystream：已知明文推导 keystream
pub(crate) fn cmd_keystream(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let keystream_mode = ctx.flags.keystream_mode.clone();
    let ks_plain = ctx.flags.ks_plain.clone();
    let ks_cipher = ctx.flags.ks_cipher.clone();
    let ks_dir = ctx.flags.ks_dir.clone();
    let ks_skip = ctx.flags.ks_skip.clone();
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
    Ok(Flow::Continue)
}

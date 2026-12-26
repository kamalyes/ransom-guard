//! 威胁情报与狩猎：--sync-intel、--intel-check、--hunt、--collect

#[allow(unused_imports)]
use super::*;

/// --sync-intel：同步云端 IOC
pub(crate) fn cmd_sync_intel(ctx: &Ctx) -> AppResult<Flow> {
    let shared = &ctx.shared;
    let sync_intel = ctx.flags.sync_intel.clone();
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

/// --intel-check：中招排查报告
pub(crate) fn cmd_intel_check(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let demo = ctx.flags.demo.clone();
    let intel_check = ctx.flags.intel_check.clone();
    // --intel-check [--json]：比对本地连接 / 命令行 / 哈希 / 告警 / 蜜罐与威胁情报，输出中招排查报告
    if intel_check {
        let settings = read_only_settings(shared);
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
            detect::evaluate(shared, &snap);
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

/// --hunt / --collect：检索或输出离线取证包
pub(crate) fn cmd_hunt_or_collect(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let collect_mode = ctx.flags.collect_mode.clone();
    let collect_dir = ctx.flags.collect_dir.clone();
    let hunt_mode = ctx.flags.hunt_mode.clone();
    let hunt_query = ctx.flags.hunt_query.clone();
    // --hunt / --collect：只读命令行模式，先做一次采集与检测，再检索或输出离线取证包
    if hunt_mode || collect_mode {
        let settings = read_only_settings(shared);
        let snap = match collect::collect_snapshot(&settings) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("采集失败: {e}");
                std::process::exit(1);
            }
        };
        detect::evaluate(shared, &snap);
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
            return Ok(Flow::Done);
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

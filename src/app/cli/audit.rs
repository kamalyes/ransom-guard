//! 体检类命令：--security-audit、--dll-hijack、--backup-check

#[allow(unused_imports)]
use super::*;

/// 命令行备份与快照检查：枚举本地快照并提示云版本历史
pub(crate) fn run_backup_check(shared: &Arc<Mutex<Shared>>, dir: Option<&str>, json: bool) -> i32 {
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
pub(crate) fn run_sysaudit(deep: bool, json: bool) -> i32 {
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

pub(crate) fn run_dll_hijack(shared: &Arc<Mutex<Shared>>, dir: Option<&str>, json: bool) -> i32 {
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

/// --security-audit：登录 / 开机审计
pub(crate) fn cmd_security_audit(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let sysaudit_mode = ctx.flags.sysaudit_mode.clone();
    // --security-audit [--deep] [--json]：登录 / 开机 / 失败登录审计后退出
    if sysaudit_mode {
        std::process::exit(run_sysaudit(
            args.iter().any(|a| a == "--deep"),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --dll-hijack：DLL 劫持检测
pub(crate) fn cmd_dll_hijack(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let family_dir = ctx.flags.family_dir.clone();
    let dll_mode = ctx.flags.dll_mode.clone();
    // --dll-hijack [--dir 目录] [--json]：检测同名系统 DLL 与 proxy DLL 后退出
    if dll_mode {
        std::process::exit(run_dll_hijack(
            shared,
            family_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --backup-check：备份与快照可用性
pub(crate) fn cmd_backup_check(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let family_dir = ctx.flags.family_dir.clone();
    let backup_mode = ctx.flags.backup_mode.clone();
    // --backup-check [--dir 目录] [--json]：检查备份与快照可用性后退出
    if backup_mode {
        std::process::exit(run_backup_check(
            shared,
            family_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

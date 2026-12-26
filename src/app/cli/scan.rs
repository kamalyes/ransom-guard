//! 文件查杀：--scan

#[allow(unused_imports)]
use super::*;

/// 命令行 DLL 劫持检测：解析 PE 导出表，识别同名系统 DLL 与 proxy DLL
pub(crate) fn run_file_scan(shared: &Arc<Mutex<Shared>>, target: Option<&str>, quarantine: bool, no_cache: bool) -> i32 {
    use crate::engine::scan::{self, ScanMode};
    let mode = match target.unwrap_or("quick") {
        "quick" => ScanMode::Quick,
        "full" => ScanMode::Full,
        p => ScanMode::Custom(vec![std::path::PathBuf::from(p)]),
    };
    let db = shared.lock().unwrap().virus.clone();
    let progress = scan::Progress::new();
    println!("{}：{:?}", mode.label(), scan::targets(&mode));
    let trusted = scan::load_trusted();
    let report = if no_cache {
        scan::scan(&mode, &db, &trusted, &progress)
    } else {
        scan::scan_cached(&mode, &db, &trusted, &progress)
    };
    let mut entry = scan::history::Entry::new(mode.label(), "命令行", &report);
    for d in &report.detections {
        let action = if quarantine {
            scan::quarantine(d).unwrap_or_else(|e| format!("隔离失败: {e}"))
        } else {
            "未处理（加 --quarantine 自动隔离）".into()
        };
        if action.starts_with("已隔离") {
            entry.handled += 1;
        }
        println!(
            "[{}] {} | {} | {} | {} | {}",
            d.severity.label(),
            d.name,
            d.family,
            d.path.display(),
            d.detail,
            action
        );
    }
    scan::history::record(entry);
    println!(
        "遍历 {} 个文件，深度检查 {} 个（其中 {} 个未改动免读），发现威胁 {} 个，用时 {:.1} 秒",
        report.scanned,
        report.checked,
        report.cached,
        report.detections.len(),
        report.elapsed.as_secs_f32()
    );
    if report.detections.is_empty() {
        0
    } else {
        2
    }
}

/// --scan：文件查杀
pub(crate) fn cmd_file_scan(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let file_scan_mode = ctx.flags.file_scan_mode.clone();
    let file_scan_target = ctx.flags.file_scan_target.clone();
    // --scan [quick|full|路径] [--quarantine] [--no-cache]：文件查杀后退出（发现威胁时退出码 2）
    if file_scan_mode {
        std::process::exit(run_file_scan(
            shared,
            file_scan_target.as_deref(),
            args.iter().any(|a| a == "--quarantine"),
            args.iter().any(|a| a == "--no-cache"),
        ));
    }
    Ok(Flow::Continue)
}

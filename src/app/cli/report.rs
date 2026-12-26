//! 报告：--canary-report

#[allow(unused_imports)]
use super::*;

/// --canary-report：蜜罐攻击溯源报告
pub(crate) fn cmd_canary_report(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let demo = ctx.flags.demo.clone();
    let canary_report = ctx.flags.canary_report.clone();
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
            let top_n = flag_value(args, "--top")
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

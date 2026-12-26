//! 诊断类命令：--check、--activity、--sandbox

#[allow(unused_imports)]
use super::*;

/// --sandbox：在临时目录验证检测与处置全链路
pub(crate) fn cmd_sandbox(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let sandbox_mode = ctx.flags.sandbox_mode.clone();
    // --sandbox [--json]：在临时目录真实验证检测与处置全链路后退出
    if sandbox_mode {
        std::process::exit(sandbox::run(args.iter().any(|a| a == "--json")));
    }
    Ok(Flow::Continue)
}

/// --activity：进程活动监视
pub(crate) fn cmd_activity(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let activity_mode = ctx.flags.activity_mode.clone();
    // --activity [--json] [--top N]：两次采样计算实时速率并输出进程活动监视
    if activity_mode {
        let settings = read_only_settings(shared);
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
        detect::evaluate(shared, &snap);
        if args.iter().any(|a| a == "--json") {
            match serde_json::to_string_pretty(&snap.act) {
                Ok(text) => println!("{text}"),
                Err(e) => {
                    eprintln!("序列化活动指标失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            let top_n = flag_value(args, "--top")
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

/// --check：无界面体检
pub(crate) fn cmd_check(ctx: &Ctx) -> AppResult<Flow> {
    let shared = &ctx.shared;
    let cli_check = ctx.flags.cli_check.clone();
    // --check：无界面命令行模式，适合在 Server Core / 计划任务里做一次体检
    // 体检模式为只读：禁用自动处置，避免诊断动作误杀/误封本机进程
    if cli_check {
        let settings = read_only_settings(shared);
        if let Err(e) = collect::collect_snapshot(&settings).and_then(|snap| {
            detect::evaluate(shared, &snap);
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
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

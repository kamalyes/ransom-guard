//! 一键处置：--remediate

#[allow(unused_imports)]
use super::*;

/// --remediate：一键处置
pub(crate) fn cmd_remediate(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let remediate_mode = ctx.flags.remediate_mode.clone();
    // --remediate [--dry-run] [--json]：结束危险进程、隔离文件、停用自启动并回滚保险箱
    if remediate_mode {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let plan = remediate::plan(shared);
        let steps = remediate::execute(shared, dry_run);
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
    Ok(Flow::Continue)
}

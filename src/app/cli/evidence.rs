//! 取证与审计校验：--seal-evidence、--verify-seal、--verify-audit

#[allow(unused_imports)]
use super::*;

/// 命令行：封存一份静止证据目录
pub(crate) fn run_seal_evidence(source: Option<&str>, dest: Option<&str>, json: bool) -> i32 {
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
pub(crate) fn run_verify_seal(dir: Option<&str>, json: bool) -> i32 {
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

/// --verify-audit：审计日志哈希链校验
pub(crate) fn cmd_verify_audit(args: &[String]) -> AppResult<Flow> {
    // 审计日志哈希链校验（只读）：通过返回 0，失败返回 1
    if args.iter().any(|a| a == "--verify-audit") {
        match verify_audit_log() {
            Ok(n) => println!("审计日志哈希链校验通过: {n} 条记录"),
            Err(e) => {
                eprintln!("审计日志哈希链校验失败: {e}");
                std::process::exit(1);
            }
        }
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

/// --seal-evidence
pub(crate) fn cmd_seal_evidence(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let seal_evidence_mode = ctx.flags.seal_evidence_mode.clone();
    let seal_evidence_source = ctx.flags.seal_evidence_source.clone();
    let seal_evidence_dest = ctx.flags.seal_evidence_dest.clone();
    // --seal-evidence <source> --dest <dir> [--json]：封存静止证据目录
    if seal_evidence_mode {
        std::process::exit(run_seal_evidence(
            seal_evidence_source.as_deref(),
            seal_evidence_dest.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --verify-seal
pub(crate) fn cmd_verify_seal(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let verify_seal_mode = ctx.flags.verify_seal_mode.clone();
    let verify_seal_dir = ctx.flags.verify_seal_dir.clone();
    // --verify-seal <dir> [--json]：校验证据封存目录
    if verify_seal_mode {
        std::process::exit(run_verify_seal(
            verify_seal_dir.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

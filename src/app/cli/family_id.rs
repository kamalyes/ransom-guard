//! 勒索家族识别：--family

#[allow(unused_imports)]
use super::*;

/// 命令行家族识别：按后缀与勒索信匹配内置特征库，可选打包待提交样本
pub(crate) fn run_family_identify(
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

/// --family：识别勒索家族
pub(crate) fn cmd_family(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let family_mode = ctx.flags.family_mode.clone();
    let family_dir = ctx.flags.family_dir.clone();
    let family_package = ctx.flags.family_package.clone();
    // --family [--dir 目录] [--package] [--json]：识别勒索家族并匹配解密器后退出
    if family_mode {
        std::process::exit(run_family_identify(
            shared,
            family_dir.as_deref(),
            family_package,
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

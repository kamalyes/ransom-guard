//! 集群角色入口：--mode panel / agent / tunnel-edge

#[allow(unused_imports)]
use super::prelude::*;

/// 在主程序内运行异步角色模式（Agent / Tunnel Edge）
pub(crate) fn block_on_role<F>(future: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("初始化异步运行时失败: {e}"))?;
    runtime.block_on(future)
}

/// --mode panel / agent / tunnel-edge：集群角色入口；standalone 继续往下走
pub(crate) fn run(args: &[String]) -> AppResult<Flow> {
    let mode = flag_value(args, "--mode").unwrap_or_else(|| "standalone".to_string());
    if mode == "panel" {
        let control_url = arg_or_env(
            args,
            "--control",
            "RANSOM_GUARD_CONTROL_URL",
            "http://127.0.0.1:8284",
        );
        let token = flag_value(args, "--token")
            .or_else(|| std::env::var("RANSOM_GUARD_CONTROL_TOKEN").ok())
            .filter(|t| !t.trim().is_empty());
        let control_ca = flag_value(args, "--control-ca")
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
        return Ok(Flow::Done);
    }
    if mode == "agent" {
        let options = crate::agent::options_from_args(args);
        block_on_role(crate::agent::run(options))
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(Flow::Done);
    }
    if mode == "tunnel-edge" || mode == "tunnel" {
        let options = crate::tunnel::edge::options_from_args(args);
        block_on_role(crate::tunnel::edge::run(options))
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        return Ok(Flow::Done);
    }
    if mode != "standalone" {
        eprintln!("未知模式 {mode}：可用模式 standalone / panel / agent / tunnel-edge；master / control 请使用对应 ransom-guard-* 可执行文件");
        std::process::exit(2);
    }
    Ok(Flow::Continue)
}

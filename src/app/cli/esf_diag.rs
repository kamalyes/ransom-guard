//! ESF 诊断：--esf-status、--esf-native

#[allow(unused_imports)]
use super::*;

/// --esf-status：输出 ESF 平台状态
pub(crate) fn cmd_esf_status(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let esf_status_mode = ctx.flags.esf_status_mode.clone();
    // --esf-status [--json]：输出 ESF 平台状态 / helper / entitlement / 运行状态后退出
    if esf_status_mode {
        let (enabled, policy, running) = {
            let s = shared.lock().unwrap();
            (
                s.settings.esf_native_enabled,
                esf_native::policy_path(),
                s.esf_native_status.clone(),
            )
        };
        let helper = esf_native::helper_path();
        let entitlement = helper
            .as_ref()
            .map(|p| esf_native::entitlement_state(p))
            .unwrap_or_else(|| "未找到 helper".into());
        let platform_status = platform::esf_status();
        let minifilter = platform::minifilter_status();
        if args.iter().any(|a| a == "--json") {
            println!(
                "{}",
                serde_json::json!({
                    "platform": platform_status,
                    "minifilter": minifilter,
                    "enabled": enabled,
                    "helper": helper.as_ref().map(|p| p.display().to_string()),
                    "entitlement": entitlement,
                    "policy": policy.display().to_string(),
                    "running": running,
                })
            );
        } else {
            println!("平台: {platform_status}");
            println!("内核对文件拦截: {minifilter}");
            println!(
                "配置: {}",
                if enabled { "已启用" } else { "未启用" }
            );
            println!(
                "helper: {}",
                helper
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "未找到（scripts/build-esf-macos.sh）".into())
            );
            println!("entitlement: {entitlement}");
            println!("策略: {}", policy.display());
            println!(
                "运行状态: {}",
                if running.is_empty() { "未运行" } else { running.as_str() }
            );
        }
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

/// --esf-native：前台探活内核拦截事件
pub(crate) fn cmd_esf_native(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let shared = &ctx.shared;
    let esf_native_mode = ctx.flags.esf_native_mode.clone();
    // --esf-native [--json] [--seconds N]：前台探活并流式输出内核拦截事件
    if esf_native_mode {
        let secs = flag_value(args, "--seconds")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(8);
        let settings = shared.lock().unwrap().settings.clone();
        std::process::exit(esf_native::diagnose(
            &settings,
            args.iter().any(|a| a == "--json"),
            secs,
        ));
    }
    Ok(Flow::Continue)
}

//! 升级检查：--check-update

#[allow(unused_imports)]
use super::*;

/// --check-update：查询升级清单后退出
pub(crate) fn cmd_check_update(args: &[String]) -> AppResult<Flow> {
    // --check-update [--json]：查询 GitHub Releases / 签名升级清单后退出（只读）
    if args.iter().any(|a| a == "--check-update") {
        let (settings, _) = crate::config::load_settings_with_warnings();
        let (licensed, serial) = match license::verify_code(&settings.license_code) {
            Ok(info) if !info.is_uninstall() => (true, Some(info.serial)),
            _ => (false, None),
        };
        let manifest = flag_value(args, "--manifest")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| settings.update_manifest_url.clone());
        let channel = flag_value(args, "--channel")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| settings.update_channel.clone());
        let ctx = update::CheckContext {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            machine: license::current_machine_code(),
            license_serial: serial,
            licensed,
            channel,
            manifest_url: manifest,
        };
        match update::check_with_context(&ctx) {
            Ok(update::CheckResult::Available(info)) => {
                if args.iter().any(|a| a == "--json") {
                    let value = serde_json::json!({
                        "status": "available",
                        "current": info.current,
                        "latest": info.latest,
                        "required": info.required,
                        "published_at": info.published_at,
                        "page_url": info.page_url,
                        "signed": info.signed,
                        "sha256": info.sha256,
                        "asset": info.asset.as_ref().map(|a| serde_json::json!({
                            "name": a.name,
                            "url": a.url,
                            "size": a.size,
                        })),
                    });
                    println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
                } else {
                    println!(
                        "update_available current={} latest={} required={} published={}",
                        info.current, info.latest, info.required, info.published_at
                    );
                    if let Some(a) = &info.asset {
                        println!("asset: {}（{} 字节）\n{}", a.name, a.size, a.url);
                    }
                    println!("page: {}", info.page_url);
                }
                return Ok(Flow::Done);
            }
            Ok(update::CheckResult::UpToDate { latest }) => {
                println!("up_to_date current={} latest={latest}", env!("CARGO_PKG_VERSION"));
                return Ok(Flow::Done);
            }
            Ok(update::CheckResult::Blocked { reason }) => {
                println!("update_blocked reason={reason}");
                return Ok(Flow::Done);
            }
            Err(e) => {
                eprintln!("检查更新失败: {e}");
                std::process::exit(1);
            }
        }
    }
    Ok(Flow::Continue)
}

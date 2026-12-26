//! 系统补丁：--patch-scan、--patch-install

#[allow(unused_imports)]
use super::*;

/// --patch-scan / --patch-install
pub(crate) fn cmd_patch(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let demo = ctx.flags.demo.clone();
    let patch_scan = ctx.flags.patch_scan.clone();
    let patch_install = ctx.flags.patch_install.clone();
    // --patch-scan / --patch-install [--json]：扫描或安装系统更新后退出
    if patch_scan || patch_install {
        if demo {
            println!("patch: 演示模式不执行真实系统更新扫描 / 安装");
            return Ok(Flow::Done);
        }
        if patch_scan {
            match platform::scan_patches() {
                Ok(scan) => {
                    if args.iter().any(|a| a == "--json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&scan).unwrap_or_default()
                        );
                    } else {
                        println!("patch-scan: total={} summary={}", scan.total, scan.summary);
                        for u in &scan.updates {
                            println!("update: {u}");
                        }
                    }
                }
                Err(e) => {
                    eprintln!("扫描系统更新失败: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            match platform::install_patches() {
                Ok(inst) => {
                    if args.iter().any(|a| a == "--json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&inst).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "patch-install: installed={} reboot_required={} summary={}",
                            inst.installed, inst.reboot_required, inst.summary
                        );
                    }
                }
                Err(e) => {
                    eprintln!("安装系统更新失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        return Ok(Flow::Done);
    }
    Ok(Flow::Continue)
}

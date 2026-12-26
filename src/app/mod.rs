//! 应用编排层：参数解析 → 集群角色 / 子命令 / 守护进程。只负责组装，不写业务。
//! Application orchestration: roles, subcommands and the daemon.

pub mod args;
mod cli;
mod daemon;
mod flags;
mod instance;
pub(crate) mod prelude;
mod roles;

use self::prelude::*;

pub(crate) type AppResult<T> = Result<T, Box<dyn std::error::Error>>;

/// 子命令执行结果：Continue 表示没有命中、继续往下；Done 表示已处理完、正常退出
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Flow {
    Continue,
    Done,
}

/// 子命令与守护流程共用的上下文
pub(crate) struct Ctx {
    pub(crate) args: Vec<String>,
    pub(crate) flags: Flags,
    pub(crate) shared: Arc<Mutex<Shared>>,
}

/// 依次执行，命中任意一个（返回 Done）即结束
fn run_chain(steps: &[fn(&Ctx) -> AppResult<Flow>], ctx: &Ctx) -> AppResult<Flow> {
    for step in steps {
        if step(ctx)? == Flow::Done {
            return Ok(Flow::Done);
        }
    }
    Ok(Flow::Continue)
}

/// 主程序入口（`ransom-guard` 可执行文件的 main 只调用这里）
pub fn main_entry() -> Result<(), Box<dyn std::error::Error>> {
    // Windows 随包附带 Mesa llvmpipe 软件 OpenGL，兼容虚拟机 / 远程桌面等无 OpenGL 2.0 环境
    #[cfg(target_os = "windows")]
    if std::env::var_os("GALLIUM_DRIVER").is_none() {
        std::env::set_var("GALLIUM_DRIVER", "llvmpipe");
    }

    let args: Vec<String> = std::env::args().collect();
    if roles::run(&args)? == Flow::Done {
        return Ok(());
    }

    if let Some(code) = cli::run_license_cli(&args) {
        std::process::exit(code);
    }
    if cli::cmd_check_update(&args)? == Flow::Done {
        return Ok(());
    }
    cli::print_rule_warnings();
    if cli::cmd_verify_audit(&args)? == Flow::Done {
        return Ok(());
    }

    let flags = Flags::parse(&args);
    if flags.watchdog {
        std::process::exit(daemon::run_watchdog());
    }
    let Some((instance_lock, shared)) = daemon::bootstrap(&flags) else {
        return Ok(());
    };
    let ctx = Ctx { args, flags, shared };

    // 命令顺序与历史版本保持一致：自保护启动前只跑诊断 / 处置类命令
    if run_chain(&[cli::cmd_sandbox, cli::cmd_esf_status, cli::cmd_esf_native, cli::cmd_remediate], &ctx)? == Flow::Done {
        return Ok(());
    }
    // 自我防护：安装路径下对程序包/自启配置施加不可变保护并周期恢复
    selfprotect::start_guard(ctx.shared.clone());

    let after_guard: &[fn(&Ctx) -> AppResult<Flow>] = &[
        cli::cmd_canary_report,
        cli::cmd_sync_intel,
        cli::cmd_intel_check,
        cli::cmd_patch,
        cli::cmd_scan_memory,
        cli::cmd_keystream,
        cli::cmd_family,
        cli::cmd_security_audit,
        cli::cmd_file_scan,
        cli::cmd_dll_hijack,
        cli::cmd_backup_check,
        cli::cmd_rescue_inspect,
        cli::cmd_rescue_decrypt,
        cli::cmd_rescue_scan,
        cli::cmd_rescue_indicators,
        cli::cmd_seal_evidence,
        cli::cmd_verify_seal,
        cli::cmd_hunt_or_collect,
        cli::cmd_activity,
        cli::cmd_check,
    ];
    if run_chain(after_guard, &ctx)? == Flow::Done {
        return Ok(());
    }

    daemon::spawn_background(&ctx);
    let _instance_lock = instance_lock;
    daemon::run_foreground(ctx)
}

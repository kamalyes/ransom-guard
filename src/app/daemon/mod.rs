//! 守护进程：启动准备、后台线程、常驻或打开界面

#[allow(unused_imports)]
use super::prelude::*;

mod bootstrap;
mod spawn;
mod watchdog;
#[allow(unused_imports)]
pub(crate) use self::{bootstrap::*, spawn::*, watchdog::*};

/// 守护模式无界面常驻；否则取得界面单实例锁后打开主窗口
pub(crate) fn run_foreground(ctx: Ctx) -> AppResult<()> {
    let shared = ctx.shared.clone();
    let demo = ctx.flags.demo.clone();
    let cli_check = ctx.flags.cli_check.clone();
    let daemon = ctx.flags.daemon.clone();
    // 后台守护模式：无界面常驻，通常由安装脚本通过计划任务 / launchd 配合 --watchdog 启动
    if daemon && !demo && !cli_check {
        let msg = format!("daemon: 后台守护已启动（pid={}）", std::process::id());
        append_audit(&msg);
        eprintln!("RansomGuard {msg}；按 Ctrl+C 或停止系统服务退出");
        loop {
            thread::sleep(Duration::from_secs(3600));
            append_audit("daemon: 心跳正常");
        }
    }

    // 界面单实例锁：演示与真实模式同一时间只允许一个主界面窗口，避免窗口重复叠加
    let _ui_lock = match acquire_instance_lock(lock_path().with_file_name("ui.lock")) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            eprintln!("RansomGuard 主界面已在运行，本次启动退出");
            return Ok(());
        }
        Err(e) => {
            eprintln!("警告: {e}");
            None
        }
    };
    // 剪贴板属于登录用户会话，只能在界面进程里监测
    if !demo {
        crate::engine::sensors::clipboard_guard::start(shared.clone());
        // 新增启动项：要读当前登录用户的 HKCU，同样放在界面进程
        crate::engine::sensors::startup_guard::start(shared.clone());
        // 隐私授权：TCC.db / HKCU 都属于当前登录用户
        crate::engine::sensors::tcc_guard::start(shared.clone());
    }
    ui::run(shared)?;
    // 窗口关闭后立即结束进程，避免后台采集/监控线程阻止退出
    std::process::exit(0);
}

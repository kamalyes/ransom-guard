//! 看门狗：--watchdog

#[allow(unused_imports)]
use super::*;

/// 看门狗模式：拉起主进程，主进程非正常退出时 3 秒后自动重启（配合 launchd / 计划任务实现自保护）
pub(crate) fn run_watchdog() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("watchdog: 无法获取自身路径: {e}");
            return 1;
        }
    };
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--watchdog")
        .collect();
    append_audit("watchdog: 已启动");
    loop {
        match std::process::Command::new(&exe).args(&args).status() {
            Ok(st) if st.code() == Some(0) => return 0,
            Ok(st) => append_audit(&format!(
                "watchdog: 主进程异常退出（{st:?}），3 秒后重启"
            )),
            Err(e) => append_audit(&format!(
                "watchdog: 启动主进程失败（{e}），3 秒后重试"
            )),
        }
        thread::sleep(Duration::from_secs(3));
    }
}

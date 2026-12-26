//! 启动准备 / Bootstrap

#[allow(unused_imports)]
use super::*;

/// 启动准备：单实例锁 → 共享状态 → 体验期 → 演示数据 → 恢复封禁决策。
/// 已有实例在运行时返回 None（调用方直接退出）。
pub(crate) fn bootstrap(flags: &Flags) -> Option<(Option<InstanceLock>, Arc<Mutex<Shared>>)> {
    let demo = flags.demo;
    let daemon = flags.daemon;
    let read_only_cli = flags.read_only_cli;
    // 真实监控模式启用单实例锁（演示/只读命令行模式不占用锁）
    let _instance_lock = if !demo && !read_only_cli {
        let lock_file = if daemon {
            lock_path().with_file_name("daemon.lock")
        } else {
            lock_path()
        };
        match acquire_instance_lock(lock_file) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                // 界面已在后台（只显示桌面小盾）：请它把主窗口叫出来
                if !daemon {
                    let _ = std::fs::write(crate::config::ui_show_request_path(), b"show");
                }
                eprintln!("RansomGuard 已有实例在运行，本次启动退出");
                return None;
            }
            Err(e) => {
                eprintln!("警告: {e}");
                None
            }
        }
    } else {
        None
    };

    let shared = Arc::new(Mutex::new(Shared::new(demo)));

    // 体验期 / 授权：首次启动开始计时；到期后进入只读模式（检测与告警照常，自动处置暂停）
    if !demo {
        let settings = shared.lock().unwrap().settings.clone();
        let ent = trial::refresh(&settings);
        // 体验期起点回写 config.json，与 trial.json、审计日志互为备份，删单个文件无法重开体验期
        if let Some(start) = ent.trial_first_run.clone() {
            if settings.trial_first_run != start {
                let mut saved = settings.clone();
                saved.trial_first_run = start;
                if crate::config::save_settings(&saved).is_ok() {
                    shared.lock().unwrap().settings = saved;
                }
            }
        }
        if ent.restricted {
            let mut s = shared.lock().unwrap();
            s.log(format!(
                "体验期状态: {} —— 自动处置已暂停，可在「防护设置」粘贴授权码激活",
                ent.headline()
            ));
        }
    }

    // 演示模式：生成模拟蜜罐诱饵清单，便于在「蜜罐诱饵」页面查看
    if demo {
        let mut s = shared.lock().unwrap();
        let dirs = s.settings.watch_dirs.clone();
        s.canaries = collect::demo::demo_canaries(&dirs);
        s.canary_count = s.canaries.len();
        if !dirs.is_empty() {
            s.watcher_status = format!(
                "演示模式 · 模拟监控 {} 个目录 · {} 个诱饵",
                dirs.len(),
                s.canary_count
            );
        }
    }

    // 恢复带 TTL 的封禁决策（演示模式不恢复）
    if !demo {
        bouncer::restore(&shared);
    }
    Some((_instance_lock, shared))
}

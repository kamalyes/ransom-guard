//! 保护性卷快照 / Protective volume snapshot on suspected ransomware
//!
//! 行为引擎从「可疑」到「确认 + 挂起」之间仍会有少量文件被加密。主流 EDR 的回滚能力依赖
//! 在可疑行为出现时**立即**打一个卷快照。本模块在某主体首次达到可疑等级时异步创建：
//! - macOS：`/usr/bin/tmutil localsnapshot`（APFS 本地快照，秒级完成，可用 `tmutil restore` 或
//!   「时间机器」浏览还原）
//! - Windows：`Win32_ShadowCopy.Create`（卷影副本，可在文件属性「以前的版本」中还原）
//!
//! 全局节流 [`THROTTLE`]，避免持续可疑行为反复打快照；演示模式、暂停防护、体验期只读模式不执行。
//! 勒索软件通常会删除卷影：快照创建后若再出现删卷影命令，前兆规则会同时命中。
//!
//! **基线快照**：可疑时才打的快照晚于最先被加密的文件，挽救不了它们。回滚（[`super::rollback`]）
//! 依赖「加密之前」就存在的还原点，因此防护开启时按 `baseline_snapshot_minutes` 定期打快照
//! （macOS 默认 60 分钟、Windows 240 分钟；0 关闭），最坏只损失上次快照后的编辑。

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::domain::*;
use crate::engine::state::Shared;
use crate::platform::restore_points;
pub use crate::platform::restore_points::{create, parse_tmutil_created, windows_volume};

/// 两次保护性快照的最小间隔
pub const THROTTLE: Duration = Duration::from_secs(30 * 60);

fn last_run() -> &'static Mutex<Option<Instant>> {
    static LAST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

/// 节流判定：到期则占用本次名额
fn take_slot(now: Instant) -> bool {
    let mut last = last_run().lock().unwrap();
    if last.is_some_and(|t| now.saturating_duration_since(t) < THROTTLE) {
        return false;
    }
    *last = Some(now);
    true
}

fn last_baseline() -> &'static Mutex<Option<Instant>> {
    static LAST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

/// 基线快照是否到期：到期则占用本次名额（首次调用立即到期）
fn baseline_due(now: Instant, interval: Duration) -> bool {
    if interval.is_zero() {
        return false;
    }
    let mut last = last_baseline().lock().unwrap();
    if last.is_some_and(|t| now.saturating_duration_since(t) < interval) {
        return false;
    }
    *last = Some(now);
    true
}

/// 监控目录涉及的 Windows 卷（去重）；macOS 一次快照覆盖全部 APFS 卷，返回单个占位
pub fn baseline_volumes(watch_dirs: &[String]) -> Vec<Option<String>> {
    if !restore_points::PER_VOLUME_SNAPSHOTS {
        return vec![None];
    }
    let mut vols: Vec<String> = watch_dirs.iter().map(|d| windows_volume(Some(d))).collect();
    vols.sort();
    vols.dedup();
    if vols.is_empty() {
        vols.push(windows_volume(None));
    }
    vols.into_iter().map(Some).collect()
}

/// 周期调用：到期时在后台为监控目录所在的卷创建基线快照（结果写运行日志，不产生告警）
pub fn maybe_baseline(shared: &Arc<Mutex<Shared>>) {
    let (minutes, dirs) = {
        let s = shared.lock().unwrap();
        if s.settings.demo || !s.settings.shield_enabled || !s.settings.auto_rollback || crate::services::trial::restricted() {
            return;
        }
        (s.settings.baseline_snapshot_minutes, s.settings.watch_dirs.clone())
    };
    if !baseline_due(Instant::now(), Duration::from_secs(minutes * 60)) {
        return;
    }
    let shared = shared.clone();
    std::thread::spawn(move || {
        for vol in baseline_volumes(&dirs) {
            let sample = vol.as_deref().map(|v| format!("{v}x"));
            let res = create(sample.as_deref());
            let mut s = shared.lock().unwrap();
            match res {
                Ok(msg) => s.log(format!("基线快照（回滚还原点）: {msg}")),
                Err(e) => s.log(format!("基线快照失败（回滚将缺少加密前的还原点）: {e}")),
            }
        }
    });
}

/// 首次可疑判定时异步创建保护性快照，并以告警记录结果；返回是否已安排创建
pub fn protect(shared: &Arc<Mutex<Shared>>, sample: Option<String>) -> bool {
    {
        let s = shared.lock().unwrap();
        if s.settings.demo || !s.settings.shield_enabled || crate::services::trial::restricted() {
            return false;
        }
    }
    // 单元测试不创建真实系统快照（tmutil / 卷影副本）
    if cfg!(test) {
        return false;
    }
    if !take_slot(Instant::now()) {
        return false;
    }
    let shared = shared.clone();
    std::thread::spawn(move || {
        let res = create(sample.as_deref());
        let mut s = shared.lock().unwrap();
        let bucket = chrono::Local::now().format("%Y%m%d%H%M").to_string();
        match res {
            Ok(msg) => {
                s.raise_tagged(
                    Severity::Medium,
                    "恢复",
                    "已为疑似勒索行为创建保护性快照",
                    &format!("{msg} | 若确认被加密，先挂起 / 隔离进程，再从该快照还原，不要先运行解密工具"),
                    None,
                    None,
                    format!("rb:snapshot:ok:{bucket}"),
                    Vec::new(),
                );
                s.log(format!("保护性快照: {msg}"));
            }
            Err(e) => {
                s.raise_tagged(
                    Severity::Medium,
                    "恢复",
                    "保护性快照创建失败",
                    &format!("{e} | 请确认以管理员 / root 运行，并检查卷影服务（Windows）或磁盘空间"),
                    None,
                    None,
                    format!("rb:snapshot:err:{bucket}"),
                    Vec::new(),
                );
                s.log(format!("保护性快照失败: {e}"));
            }
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_volume_is_strictly_a_drive_letter() {
        assert_eq!(windows_volume(Some(r"d:\Data\a.docx")), "D:\\");
        assert_eq!(windows_volume(Some(r"\\server\share\a")), "C:\\");
        assert_eq!(windows_volume(Some("';calc;'")), "C:\\");
        assert_eq!(windows_volume(None), "C:\\");
    }

    #[test]
    fn parses_tmutil_output() {
        let text = "NOTE: local snapshots are considered purgeable...\nCreated local snapshot with date: 2026-12-23-085923\n";
        assert_eq!(parse_tmutil_created(text).as_deref(), Some("2026-12-23-085923"));
        assert!(parse_tmutil_created("Error: permission denied").is_none());
    }

    #[test]
    fn throttle_allows_one_snapshot_per_window() {
        let t0 = Instant::now() + Duration::from_secs(10 * 3600);
        assert!(take_slot(t0));
        assert!(!take_slot(t0 + Duration::from_secs(60)));
        assert!(take_slot(t0 + THROTTLE + Duration::from_secs(1)));
    }

    #[test]
    fn baseline_schedule_and_volumes() {
        let t0 = Instant::now() + Duration::from_secs(20 * 3600);
        assert!(!baseline_due(t0, Duration::ZERO), "间隔为 0 表示关闭");
        assert!(baseline_due(t0, Duration::from_secs(3600)));
        assert!(!baseline_due(t0 + Duration::from_secs(600), Duration::from_secs(3600)));
        assert!(baseline_due(t0 + Duration::from_secs(3601), Duration::from_secs(3600)));
        let vols = baseline_volumes(&[r"D:\data".into(), r"d:\other".into(), r"C:\Users\a".into()]);
        if cfg!(target_os = "windows") {
            assert_eq!(vols, vec![Some("C:\\".to_string()), Some("D:\\".to_string())]);
        } else {
            assert_eq!(vols, vec![None]);
        }
    }

    #[test]
    fn demo_mode_never_snapshots() {
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        shared.lock().unwrap().settings.demo = true;
        assert!(!protect(&shared, None));
    }
}

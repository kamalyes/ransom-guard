//! 系统补丁扫描与自动打补丁 / OS patch scan & auto patching
//!
//! 手动扫描 / 安装由安全自检页与 CLI 触发；自动打补丁在开启配置后由监控主循环按周期调用，
//! 复用同一后台执行链路并写入审计日志，避免阻塞采集与界面线程

use std::sync::{Arc, Mutex};

use crate::util::text::truncate;
use crate::domain::{PatchInstall, PatchScan, PatchStatus, Severity};
use crate::engine::state::Shared;
use crate::platform;

fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

/// 判断当前是否到达自动打补丁时机（纯函数，便于测试）
pub fn auto_patch_due(
    enabled: bool,
    demo: bool,
    running: bool,
    has_posture: bool,
    interval_hours: u64,
    last_attempt: u64,
    now: u64,
) -> bool {
    if !enabled || demo || running || !has_posture {
        return false;
    }
    let interval = interval_hours.clamp(1, 168).saturating_mul(3600);
    if last_attempt == 0 {
        return true;
    }
    now < last_attempt || now.saturating_sub(last_attempt) >= interval
}

fn demo_scan() -> PatchScan {
    PatchScan {
        total: 2,
        updates: vec![
            "Security Update 2026-01 (演示)".into(),
            "Cumulative Update 2026-02 (演示)".into(),
        ],
        summary: "发现 2 个可用系统更新（演示数据）".into(),
    }
}

fn demo_install() -> PatchInstall {
    PatchInstall {
        installed: 2,
        reboot_required: false,
        summary: "演示模式：已模拟安装 2 个系统更新，未修改真实系统".into(),
    }
}

/// 后台扫描可用系统更新并更新 Shared 状态
pub fn start_scan(shared: &Arc<Mutex<Shared>>) -> Result<(), String> {
    {
        let mut s = shared.lock().unwrap();
        if s.patch_status.running {
            return Err("补丁任务正在进行中，请等待当前任务完成".into());
        }
        let prev_available = s.patch_status.available;
        let prev_updates = s.patch_status.updates.clone();
        s.patch_status = PatchStatus {
            running: true,
            state: "扫描中".into(),
            action: "扫描更新".into(),
            message: "正在扫描可用系统更新...".into(),
            available: prev_available,
            updates: prev_updates,
            updated_at: now_hms(),
            reboot_required: false,
        };
        s.log("补丁管理: 开始扫描可用系统更新".into());
    }
    let shared_bg = shared.clone();
    std::thread::spawn(move || {
        let demo = shared_bg.lock().unwrap().settings.demo;
        let result = if demo {
            Ok(demo_scan())
        } else {
            platform::scan_patches()
        };
        let mut s = shared_bg.lock().unwrap();
        match result {
            Ok(scan) => {
                s.patch_status.running = false;
                s.patch_status.state = "成功".into();
                s.patch_status.action = "扫描更新".into();
                s.patch_status.available = scan.total;
                s.patch_status.updates = scan.updates.clone();
                s.patch_status.message = scan.summary.clone();
                s.patch_status.updated_at = now_hms();
                s.patch_status.reboot_required = false;
                s.log(format!("补丁管理: {}", scan.summary));
            }
            Err(e) => {
                s.patch_status.running = false;
                s.patch_status.state = "失败".into();
                s.patch_status.action = "扫描更新".into();
                s.patch_status.message = format!("扫描系统更新失败: {e}");
                s.patch_status.updated_at = now_hms();
                s.log(format!("补丁管理: 扫描系统更新失败: {e}"));
            }
        }
    });
    Ok(())
}

/// 后台安装系统更新（`manual=true` 为界面 / CLI 手动触发，false 为自动打补丁）
pub fn start_install(shared: &Arc<Mutex<Shared>>, manual: bool) -> Result<(), String> {
    {
        let mut s = shared.lock().unwrap();
        if s.patch_status.running {
            return Err("补丁任务正在进行中，请等待当前任务完成".into());
        }
        s.patch_status = PatchStatus {
            running: true,
            state: "安装中".into(),
            action: "安装补丁".into(),
            message: "正在下载并安装系统更新，请耐心等待...".into(),
            available: s.patch_status.available,
            updates: s.patch_status.updates.clone(),
            updated_at: now_hms(),
            reboot_required: false,
        };
        s.log(if manual {
            "补丁管理: 手动开始安装系统更新".into()
        } else {
            "补丁管理: 自动打补丁开始安装系统更新".into()
        });
    }
    let shared_bg = shared.clone();
    std::thread::spawn(move || {
        let demo = shared_bg.lock().unwrap().settings.demo;
        let result = if demo {
            Ok(demo_install())
        } else {
            platform::install_patches()
        };
        let mut s = shared_bg.lock().unwrap();
        match result {
            Ok(inst) => {
                s.patch_status.running = false;
                s.patch_status.state = "成功".into();
                s.patch_status.action = "安装补丁".into();
                s.patch_status.available = 0;
                s.patch_status.updates.clear();
                s.patch_status.message = inst.summary.clone();
                s.patch_status.reboot_required = inst.reboot_required;
                s.patch_status.updated_at = now_hms();
                s.log(format!(
                    "补丁管理: 安装系统更新完成（安装 {} 个{}）: {}",
                    inst.installed,
                    if inst.reboot_required { "，需要重启" } else { "" },
                    inst.summary
                ));
            }
            Err(e) => {
                s.patch_status.running = false;
                s.patch_status.state = "失败".into();
                s.patch_status.action = "安装补丁".into();
                s.patch_status.message = format!("安装系统更新失败: {e}");
                s.patch_status.updated_at = now_hms();
                s.log(format!("补丁管理: 安装系统更新失败: {e}"));
                let title = if manual {
                    "手动安装系统补丁失败"
                } else {
                    "自动打补丁失败"
                };
                s.raise_tagged(
                    Severity::Medium,
                    "补丁管理",
                    title,
                    &truncate(&e, 180),
                    None,
                    None,
                    format!("patch:install_fail:{}", truncate(&e, 60)),
                    vec!["T1190".into()],
                );
            }
        }
    });
    Ok(())
}

/// 监控主循环每轮调用：满足开启、周期冷却与非演示条件时自动安装系统更新
pub fn maybe_auto_patch(shared: &Arc<Mutex<Shared>>) {
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let (due, interval_hours) = {
        let s = shared.lock().unwrap();
        let has_posture = s.posture.is_some() || !s.checks.is_empty();
        let due = auto_patch_due(
            s.settings.auto_patch_enabled,
            s.settings.demo,
            s.patch_status.running,
            has_posture,
            s.settings.auto_patch_interval_hours,
            s.auto_patch_last_attempt,
            now,
        );
        (due, s.settings.auto_patch_interval_hours)
    };
    if !due {
        return;
    }
    {
        let mut s = shared.lock().unwrap();
        s.auto_patch_last_attempt = now;
        s.log(format!(
            "自动打补丁: 周期 {interval_hours} 小时到期或补丁滞后，触发系统更新安装"
        ));
    }
    if let Err(e) = start_install(shared, false) {
        let mut s = shared.lock().unwrap();
        s.log(format!("自动打补丁启动失败: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_patch_due_obeys_switch_cooldown_and_demo() {
        let now = 1_000_000u64;
        assert!(!auto_patch_due(false, false, false, true, 24, 0, now));
        assert!(!auto_patch_due(true, true, false, true, 24, 0, now));
        assert!(!auto_patch_due(true, false, true, true, 24, 0, now));
        assert!(!auto_patch_due(true, false, false, false, 24, 0, now));
        assert!(auto_patch_due(true, false, false, true, 24, 0, now));
        assert!(!auto_patch_due(
            true,
            false,
            false,
            true,
            24,
            now - 23 * 3600,
            now
        ));
        assert!(auto_patch_due(
            true,
            false,
            false,
            true,
            24,
            now - 24 * 3600,
            now
        ));
        // 间隔限幅到 1..=168 小时
        assert!(auto_patch_due(
            true,
            false,
            false,
            true,
            0,
            now - 3600,
            now
        ));
        // 时钟回拨也视为到期，避免永久跳过
        assert!(auto_patch_due(
            true,
            false,
            false,
            true,
            24,
            now + 100,
            now
        ));
    }
}

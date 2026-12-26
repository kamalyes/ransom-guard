//! 采集调度 / Collection service

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::domain::{Settings, Snapshot, SystemPosture};
use crate::platform;

use super::demo::demo_snapshot;

const POSTURE_TTL_SECS: u64 = 300;

/// 安全基线低频缓存（默认 5 分钟刷新一次，避免每 2 秒执行 Get-HotFix 等较慢查询）
fn cached_posture() -> Result<SystemPosture, String> {
    static CACHE: OnceLock<Mutex<Option<(Instant, SystemPosture)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cache.lock().unwrap();
        if let Some((at, p)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(POSTURE_TTL_SECS) {
                return Ok(p.clone());
            }
        }
    }
    let posture = platform::collect_posture()?;
    *cache.lock().unwrap() = Some((Instant::now(), posture.clone()));
    Ok(posture)
}

/// 采集一次快照；演示模式返回内置模拟数据，真实模式下调用平台采集
pub fn collect_snapshot(settings: &Settings) -> Result<Snapshot, String> {
    if settings.demo {
        return Ok(demo_snapshot());
    }
    if !platform::supported() {
        return Err(format!(
            "当前平台 {} 不支持真实采集（仅支持 Windows / macOS）",
            platform::platform_name()
        ));
    }
    let mut snap = platform::collect_snapshot()?;
    match cached_posture() {
        Ok(p) => snap.posture = p,
        Err(e) => snap.warnings.push(format!("安全自检采集失败: {e}")),
    }
    Ok(snap)
}

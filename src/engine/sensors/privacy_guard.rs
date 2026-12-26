//! 摄像头 / 麦克风 / 录屏防护（对标火绒摄像头保护、Objective-See OverSight）/ Privacy guard
//!
//! 程序刚开始使用摄像头、麦克风或录屏时，按 [`sensor_use::classify`] 分级：可信程序只记日志，其余告警。
//! macOS 实时跟读系统日志，Windows 每 20 秒查询一次使用记录

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::detect::sensor_use::{self, SensorKind, SensorUse, Tracker};
use crate::domain::Severity;
use crate::engine::state::Shared;

#[cfg(target_os = "windows")]
const POLL: Duration = Duration::from_secs(20);
#[cfg(not(target_os = "windows"))]
const RETRY: Duration = Duration::from_secs(30);

fn attack(kind: SensorKind) -> Vec<String> {
    vec![match kind {
        SensorKind::Camera => "T1125",
        SensorKind::Microphone => "T1123",
        SensorKind::Screen => "T1113",
    }
    .into()]
}

/// 处理刚开始使用的项，返回新产生的告警数
pub fn handle(shared: &Arc<Mutex<Shared>>, started: &[SensorUse]) -> usize {
    let mut s = shared.lock().unwrap();
    if !s.settings.shield_enabled {
        return 0;
    }
    let bucket = chrono::Local::now().timestamp() / 3600;
    let trusted = if started.is_empty() { Vec::new() } else { crate::engine::scan::trust::load().apps };
    let mut n = 0;
    for u in started {
        // 高危（无签名、从临时目录运行）不受信任区放行：信任的是正规程序，不是任何同名文件
        match sensor_use::classify(u).filter(|v| v.severity == Severity::High || !trusted.iter().any(|a| a.id == u.trust_key())) {
            None => s.log(format!("隐私防护: {} 开始使用{}", u.app, u.kind.label())),
            Some(v) => {
                let dedup = format!("sensor:{:?}:{}:{bucket}", u.kind, u.id);
                if s.raise_tagged(v.severity, "隐私", &v.title, &v.detail, None, None, dedup, attack(u.kind)).is_some() {
                    n += 1;
                }
            }
        }
    }
    if n > 0 {
        crate::domain::refresh_risk(&mut s);
    }
    n
}

/// 记录当前占用列表并处理刚开始使用的项
fn apply(shared: &Arc<Mutex<Shared>>, tracker: &mut Tracker, now: Vec<SensorUse>) {
    shared.lock().unwrap().sensors_active = now.clone();
    let started = tracker.update(now);
    handle(shared, &started);
}

/// 启动后台线程
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    std::thread::Builder::new()
        .name("privacy-guard".into())
        .spawn(move || {
            let mut tracker = Tracker::default();
            loop {
                match crate::platform::sensors::current() {
                    Ok(now) => apply(&shared, &mut tracker, now),
                    Err(e) => shared.lock().unwrap().log(format!("隐私防护：读取传感器使用情况失败（{e}）")),
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = crate::platform::sensors::stream(|now| apply(&shared, &mut tracker, now));
                    std::thread::sleep(RETRY);
                }
                #[cfg(target_os = "windows")]
                {
                    std::thread::sleep(POLL);
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                std::thread::sleep(RETRY);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_apps_only_log_and_unknown_raise_once() {
        // 演示模式：不打开本机告警数据库、不写审计日志
        let shared = Shared::armed_for_test();
        let facetime = SensorUse { kind: SensorKind::Camera, app: "FaceTime".into(), id: "com.apple.FaceTime".into() };
        let rec = SensorUse { kind: SensorKind::Microphone, app: "rec".into(), id: String::new() };
        assert_eq!(handle(&shared, &[facetime, rec.clone()]), 1);
        assert_eq!(handle(&shared, &[rec]), 0, "同一程序一小时内不重复告警");
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.category == "隐私").expect("应产生告警");
        assert_eq!(a.severity, Severity::High);
        assert!(a.title.contains("麦克风"), "{}", a.title);
        assert!(!s.alerts.iter().any(|a| a.detail.contains("FaceTime")));
    }

    #[test]
    fn trusted_app_only_logs_but_high_risk_still_alerts() {
        let shared = Shared::armed_for_test();
        let remote = SensorUse { kind: SensorKind::Screen, app: "AweSun_Desktop".into(), id: "com.oray.awesun.desktop".into() };
        let unsigned = SensorUse { kind: SensorKind::Camera, app: "spy".into(), id: String::new() };
        crate::engine::scan::trust::trust_app(remote.trust_key(), &remote.app).unwrap();
        crate::engine::scan::trust::trust_app(unsigned.trust_key(), &unsigned.app).unwrap();
        assert_eq!(handle(&shared, &[remote.clone(), unsigned]), 1, "只有高危的无签名程序告警");
        crate::engine::scan::trust::untrust_app(remote.trust_key()).unwrap();
        crate::engine::scan::trust::untrust_app("spy").unwrap();
        assert_eq!(handle(&shared, &[remote]), 1, "移出信任区后恢复告警");
    }
}

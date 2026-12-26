//! 恶意域名行为监测（对标 Defender 网络保护、火绒恶意网址拦截）/ DNS threat guard
//!
//! 每分钟读取最近 3 分钟的 DNS 查询，交给 [`dns_threat::assess`]，发现 DGA 域名生成或 DNS 隧道即告警，
//! 告警带发起查询的进程号，可在告警里直接结束进程。目前仅 Windows 有可用的数据源。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::detect::dns_threat;
use crate::engine::state::Shared;

const INTERVAL: Duration = Duration::from_secs(60);
const LOOKBACK_MINUTES: u32 = 3;

/// 处理一次评估结果，返回新产生的告警数
pub fn handle(shared: &Arc<Mutex<Shared>>, findings: &[dns_threat::Finding]) -> usize {
    let mut s = shared.lock().unwrap();
    let bucket = chrono::Local::now().timestamp() / 600;
    let mut n = 0;
    for f in findings {
        let proc_name = f
            .pid
            .and_then(|pid| s.procs.iter().find(|p| p.process_id == pid))
            .map(|p| format!("进程 {} | ", p.name))
            .unwrap_or_default();
        let dedup = format!(
            "dns:{:?}:{}:{}:{bucket}",
            f.kind,
            f.pid.unwrap_or(0),
            f.parent.as_deref().unwrap_or("")
        );
        let detail = format!("{proc_name}{}", f.detail());
        if s.raise_tagged(f.severity, "网络", f.title(), &detail, f.pid, None, dedup, f.attack()).is_some() {
            n += 1;
        }
    }
    if n > 0 {
        crate::domain::refresh_risk(&mut s);
    }
    n
}

/// 启动后台线程；当前平台没有数据源时直接返回
pub fn start(shared: Arc<Mutex<Shared>>) {
    if !cfg!(target_os = "windows") {
        return;
    }
    std::thread::Builder::new()
        .name("dns-guard".into())
        .spawn(move || {
            if let Err(e) = crate::platform::dns::enable_logging() {
                shared.lock().unwrap().log(format!("恶意域名监测未启用：{e}"));
                return;
            }
            let mut warn = super::periodic::WarnOnce::default();
            loop {
                std::thread::sleep(INTERVAL);
                if !shared.lock().unwrap().settings.shield_enabled {
                    continue;
                }
                match crate::platform::dns::recent_queries(LOOKBACK_MINUTES) {
                    Ok(q) => {
                        handle(&shared, &dns_threat::assess(&q));
                    }
                    Err(e) => warn.warn(&shared, || format!("恶意域名监测：读取 DNS 日志失败（{e}），稍后重试")),
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

    #[test]
    fn findings_raise_deduplicated_alerts_with_process_name() {
        // 演示模式：不打开本机告警数据库、不写审计日志
        let shared = Arc::new(Mutex::new(Shared::new(true)));
        {
            let mut s = shared.lock().unwrap();
            s.settings.notify_enabled = false;
            s.procs.push(crate::domain::ProcInfo {
                process_id: 4242,
                parent_process_id: 1,
                name: "evil.exe".into(),
                executable_path: None,
                command_line: None,
            });
        }
        let f = dns_threat::Finding {
            kind: dns_threat::Kind::Dga,
            pid: Some(4242),
            count: 9,
            failed: 7,
            parent: None,
            samples: vec!["qzxkvbtrplmwnj.com".into()],
            severity: Severity::High,
        };
        assert_eq!(handle(&shared, &[f.clone()]), 1);
        assert_eq!(handle(&shared, &[f]), 0, "10 分钟内同一进程不重复告警");
        let s = shared.lock().unwrap();
        let a = s.alerts.iter().find(|a| a.title.contains("DGA")).expect("应产生告警");
        assert_eq!(a.pid, Some(4242));
        assert!(a.detail.contains("evil.exe") && a.detail.contains("7 个不存在"), "{}", a.detail);
    }
}

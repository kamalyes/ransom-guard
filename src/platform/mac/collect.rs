//! macOS 采集编排 / macOS collection orchestration

use crate::model::Snapshot;

use super::{net, plist, proc};

/// 采集一次快照（进程 / TCP 连接 / launchd 持久化项）
pub fn collect_snapshot() -> Result<Snapshot, String> {
    let mut warnings: Vec<String> = Vec::new();
    let procs = proc::collect_processes()?;
    if procs.is_empty() {
        return Err("进程采集结果为空".into());
    }

    let con = match net::collect_connections() {
        Ok(c) => c,
        Err(e) => {
            warnings.push(e);
            Vec::new()
        }
    };
    let svc = plist::collect_launchd_services();
    Ok(Snapshot {
        procs,
        con,
        svc,
        evt: Vec::new(),
        posture: Default::default(),
        warnings,
    })
}

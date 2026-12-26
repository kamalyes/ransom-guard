//! 快照组装 / Snapshot assembly

use crate::domain::{ConnInfo, EventInfo, ProcInfo, ServiceInfo, Snapshot};

/// 由各维度采集结果与告警组装统一快照
pub fn assemble_snapshot(
    procs: Vec<ProcInfo>,
    con: Vec<ConnInfo>,
    svc: Vec<ServiceInfo>,
    evt: Vec<EventInfo>,
    warnings: Vec<String>,
) -> Snapshot {
    Snapshot {
        procs,
        con,
        svc,
        evt,
        posture: Default::default(),
        warnings,
        act: Vec::new(),
    }
}

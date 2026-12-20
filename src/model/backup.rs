//! 备份与快照可用性检查结果 / Backup and snapshot availability
//!
//! P3 能力：在动手解密之前，先确认有没有更稳的还原路径
//! （Windows 卷影副本 / 以前的版本、macOS Time Machine 本地快照、云同步版本历史）
//!
//! 结论优先级：可用快照 → 还原；无快照 → 云版本历史；都没有 → 外部备份与样本保留

use std::path::PathBuf;

/// 一个本地快照（APFS 本地快照或 VSS 卷影副本）
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotItem {
    /// 来源标识：apfs_local / vss
    pub source: String,
    /// 展示名：本地快照 / 卷影副本
    pub kind: String,
    /// 快照时间（原始格式，便于人工核对）
    pub time: String,
    /// 快照名或设备对象
    pub detail: String,
}

impl SnapshotItem {
    pub fn summary(&self) -> String {
        if self.time.is_empty() {
            format!("{} · {}", self.kind, self.detail)
        } else {
            format!("{} · {} · {}", self.kind, self.time, self.detail)
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "source": self.source,
            "kind": self.kind,
            "time": self.time,
            "detail": self.detail,
        })
    }
}

/// 云同步目录提示（版本历史是关机后最现实的恢复来源之一）
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CloudHint {
    pub service: String,
    pub path: String,
    pub hint: String,
}

impl CloudHint {
    pub fn summary(&self) -> String {
        format!("{}：{}", self.service, self.hint)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "service": self.service,
            "path": self.path,
            "hint": self.hint,
        })
    }
}

/// 一次备份与快照检查结果
#[derive(Clone, Debug, Default)]
pub struct BackupReport {
    pub platform: String,
    /// 使用的检查命令（成功时是命令，未实现时是说明）
    pub tool: String,
    /// 检查命令失败或不可用时的原因
    pub probe_note: String,
    /// 本次涉及的监控目录
    pub dirs: Vec<String>,
    pub items: Vec<SnapshotItem>,
    pub clouds: Vec<CloudHint>,
    pub message: String,
    pub report: Option<PathBuf>,
}

impl BackupReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "backup_snapshot_check",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": self.platform,
            "tool": self.tool,
            "probe_note": self.probe_note,
            "dirs": self.dirs,
            "snapshot_count": self.items.len(),
            "snapshots": self.items.iter().map(|i| i.to_json()).collect::<Vec<_>>(),
            "cloud_count": self.clouds.len(),
            "clouds": self.clouds.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
            "message": self.message,
            "notice": "快照与版本历史优先于解密；还原前不要在原盘上写入新数据",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_summary_includes_time() {
        let s = SnapshotItem {
            source: "apfs_local".into(),
            kind: "本地快照".into(),
            time: "2026-12-01-120000".into(),
            detail: "com.apple.TimeMachine.2026-12-01-120000.local".into(),
        };
        assert!(s.summary().contains("2026-12-01-120000"));
        assert_eq!(s.to_json()["source"], "apfs_local");
    }

    #[test]
    fn cloud_hint_summary_and_json() {
        let c = CloudHint {
            service: "iCloud Drive".into(),
            path: "/Users/me/Library/Mobile Documents".into(),
            hint: "右键恢复历史版本".into(),
        };
        assert!(c.summary().contains("iCloud Drive"));
        assert_eq!(c.to_json()["service"], "iCloud Drive");
    }

    #[test]
    fn report_json_has_counts() {
        let r = BackupReport {
            platform: "macOS".into(),
            items: vec![SnapshotItem::default()],
            clouds: vec![CloudHint::default()],
            ..Default::default()
        };
        let v = r.to_json();
        assert_eq!(v["kind"], "backup_snapshot_check");
        assert_eq!(v["snapshot_count"], 1);
        assert_eq!(v["cloud_count"], 1);
    }
}

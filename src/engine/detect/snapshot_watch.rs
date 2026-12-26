//! 备份快照被删（对标 Sophos Intercept X「卷影副本保护」）/ Backup snapshot deletion
//!
//! 勒索软件加密前几乎必删快照，让人无法回滚。命令行规则只认得 `vssadmin delete`、`tmutil deletelocalsnapshots`
//! 这类写法，走 WMI / COM 接口或改名工具就漏了；这里直接盯快照数量，不管用什么手段删都能发现：
//! - 一轮之间全部快照消失：严重；
//! - 较新的快照被删（不是系统按时间轮换掉最旧的）：一个为高危，两个以上为严重；
//! - 只少了最旧的几个：正常（时间机器每小时精简、卷影存储满了自动轮换），不报。
//! macOS 磁盘快满时系统也会自己清空本地快照：全部消失但磁盘剩余不足 10% 时降为中危并说明。

use std::collections::HashSet;

use crate::domain::backup::SnapshotItem;
use crate::domain::Severity;

/// 一次快照消失的判定
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vanished {
    pub severity: Severity,
    pub title: &'static str,
    pub detail: String,
}

/// `free_ratio`：系统盘剩余空间比例，查不到为 None
pub fn judge(prev: &[SnapshotItem], cur: &[SnapshotItem], free_ratio: impl Fn() -> Option<f64>) -> Option<Vanished> {
    let now: HashSet<&str> = cur.iter().map(|s| s.detail.as_str()).collect();
    let gone: Vec<&SnapshotItem> = prev.iter().filter(|s| !now.contains(s.detail.as_str())).collect();
    if gone.is_empty() {
        return None;
    }
    let kind = gone[0].kind.as_str();
    let mut by_age: Vec<&SnapshotItem> = prev.iter().collect();
    by_age.sort_by(|a, b| a.time.cmp(&b.time));
    let oldest: HashSet<&str> = by_age.iter().take(gone.len()).map(|s| s.detail.as_str()).collect();
    let only_oldest = gone.iter().all(|s| oldest.contains(s.detail.as_str()));
    let span = || {
        let mut t: Vec<&str> = gone.iter().map(|s| s.time.as_str()).collect();
        t.sort();
        if t.len() == 1 { t[0].to_string() } else { format!("{} ~ {}", t[0], t[t.len() - 1]) }
    };

    if cur.is_empty() && prev.len() >= 2 {
        if let Some(r) = free_ratio().filter(|r| *r < 0.10) {
            return Some(Vanished {
                severity: Severity::Medium,
                title: "备份快照全部消失（磁盘空间不足）",
                detail: format!(
                    "{} 个{kind}（{}）全部消失；系统盘仅剩 {:.0}% 空间，可能是系统为腾空间自动清理。如非如此，请立即检查是否有程序在删除备份",
                    prev.len(),
                    span(),
                    r * 100.0
                ),
            });
        }
        return Some(Vanished {
            severity: Severity::Critical,
            title: "备份快照被全部删除",
            detail: format!("{} 个{kind}（{}）在一分钟内全部消失，勒索软件加密前常这样断你的后路；请立即检查正在运行的程序并备份重要文件", prev.len(), span()),
        });
    }
    if only_oldest {
        return None;
    }
    let severity = if gone.len() >= 2 { Severity::Critical } else { Severity::High };
    Some(Vanished {
        severity,
        title: "较新的备份快照被删除",
        detail: format!("{} 个较新的{kind}（{}）被删除，不是系统按时间轮换掉最旧的；剩余 {} 个", gone.len(), span(), cur.len()),
    })
}

pub fn attack() -> Vec<String> {
    vec!["T1490".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(t: &str) -> SnapshotItem {
        SnapshotItem { source: "apfs_local".into(), kind: "本地快照".into(), time: t.into(), detail: format!("com.apple.TimeMachine.{t}.local") }
    }

    fn list(ts: &[&str]) -> Vec<SnapshotItem> {
        ts.iter().map(|t| snap(t)).collect()
    }

    const T: [&str; 4] = ["2026-12-25-090000", "2026-12-25-100000", "2026-12-25-110000", "2026-12-25-120000"];

    #[test]
    fn all_gone_is_critical_unless_disk_is_full() {
        let prev = list(&T);
        let v = judge(&prev, &[], || Some(0.4)).unwrap();
        assert_eq!(v.severity, Severity::Critical);
        assert!(v.detail.contains("4 个本地快照"), "{}", v.detail);
        assert_eq!(judge(&prev, &[], || Some(0.05)).unwrap().severity, Severity::Medium);
        assert_eq!(judge(&prev, &[], || None).unwrap().severity, Severity::Critical);
    }

    #[test]
    fn newest_removed_is_flagged() {
        let prev = list(&T);
        assert_eq!(judge(&prev, &list(&T[..3]), || None).unwrap().severity, Severity::High);
        assert_eq!(judge(&prev, &list(&T[..2]), || None).unwrap().severity, Severity::Critical);
        // 中间一个被删也不是轮换
        assert_eq!(judge(&prev, &list(&[T[0], T[2], T[3]]), || None).unwrap().severity, Severity::High);
    }

    #[test]
    fn thinning_and_new_snapshots_are_normal() {
        let prev = list(&T);
        // 最旧的被精简、同时新建了一个
        assert!(judge(&prev, &list(&[T[1], T[2], T[3], "2026-12-25-130000"]), || None).is_none());
        assert!(judge(&prev, &list(&T[2..]), || None).is_none());
        assert!(judge(&prev, &prev, || None).is_none());
        // 只有一个快照被轮换掉：不算「全部删除」
        assert!(judge(&list(&T[..1]), &[], || None).is_none());
    }
}

//! 勒索回滚 / Roll back files encrypted by a contained ransomware process
//!
//! 行为引擎为每个主体记录了被它加密的文件（原始路径、当前路径、观察到加密的时间）。
//! 进程被冻结后，本模块为每个文件选择**早于加密时间的最新快照**，校验快照中的版本
//! 未被破坏后还原：
//! - macOS：APFS 本地快照（`tmutil listlocalsnapshots`），以 `mount_apfs -s` 只读挂载后读取（需 root）
//! - Windows：卷影副本（`Win32_ShadowCopy`），直接经 `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\` 读取（需管理员）
//!
//! 纪律：
//! - 被加密的文件不删除：改名为 `<名称>.rg-encrypted` 保留现场，便于取证与人工核对
//! - 原路径已有其它文件（用户已重建）时不覆盖，还原为 `<名称> (已还原).<后缀>`
//! - 快照中的版本同样经格式 / 熵校验，已被加密的版本不会被还原回去
//! - 没有早于加密时间的干净版本时如实列出，不做猜测
//!
//! 还原点来自 [`super::snapshot`] 的定期基线快照与首次可疑时的保护性快照；快照不可用或缺少
//! 加密前版本时，再从 [`super::clonevault`] 的 APFS 文件克隆还原（不需要 root）。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::engine::detect::file_probe::probe_file;
use crate::engine::detect::ransom_behavior::Affected;
use crate::platform::restore_points;
pub use crate::platform::restore_points::Source;

/// 被加密文件改名保留时追加的后缀
pub const QUARANTINE_EXT: &str = "rg-encrypted";
/// 还原过程中的临时文件后缀
pub const TMP_SUFFIX: &str = ".rg-restore.tmp";
/// 快照须至少早于加密时间这么久（吸收时钟与事件延迟误差）
pub(crate) const SLACK: Duration = Duration::from_secs(2);
/// 单次回滚最多使用的快照数（macOS 每个快照都要挂载）
pub const MAX_SOURCES: usize = 3;

/// 回滚自身产生的文件（行为引擎与监控须忽略，避免把回滚当成勒索）
pub fn is_rollback_artifact(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.ends_with(&format!(".{QUARANTINE_EXT}")) || s.ends_with(TMP_SUFFIX)
}


/// 统一分隔符并小写，用于前缀比较
fn norm(s: &str) -> String {
    s.replace('\\', "/").to_lowercase()
}

/// macOS 的 `/var`、`/tmp`、`/etc` 是指向 `/private/...` 的符号链接，数据卷快照中只有后者
pub(crate) fn canonical(path: &str) -> String {
    let s = path.to_string();
    for link in ["/var/", "/tmp/", "/etc/"] {
        if s.starts_with(link) {
            return format!("/private{s}");
        }
    }
    s
}

impl Source {
    /// 原始路径在该快照中的位置
    pub fn locate(&self, original: &Path) -> Option<PathBuf> {
        let full = canonical(&original.to_string_lossy());
        let strip = canonical(&self.strip);
        if !norm(&full).starts_with(&norm(&strip)) {
            return None;
        }
        let rel = full.get(strip.len()..)?.trim_start_matches(['/', '\\']);
        if rel.is_empty() {
            return None;
        }
        Some(self.root.join(rel))
    }
}

/// 回滚结果
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    /// (还原后的路径, 来源快照)
    pub restored: Vec<(PathBuf, String)>,
    /// 被加密文件改名保留后的路径
    pub quarantined: Vec<PathBuf>,
    /// 没有早于加密时间的干净版本
    pub unrecoverable: Vec<PathBuf>,
    /// (文件, 原因)
    pub failed: Vec<(PathBuf, String)>,
    /// 诱饵等无需还原的文件
    pub skipped: usize,
}

impl Report {
    pub fn summary(&self) -> String {
        format!(
            "已还原 {} 个，无可用还原点 {} 个，失败 {} 个",
            self.restored.len(),
            self.unrecoverable.len(),
            self.failed.len()
        )
    }
}

/// 在同目录下找一个不存在的路径：`base`、`base.1`、`base.2` …
fn unique(base: PathBuf) -> PathBuf {
    if !base.exists() {
        return base;
    }
    for i in 1..1000 {
        let p = PathBuf::from(format!("{}.{i}", base.display()));
        if !p.exists() {
            return p;
        }
    }
    base
}

/// `a.docx` → `a (已还原).docx`
fn restored_sibling(original: &Path) -> PathBuf {
    let stem = original.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let name = match original.extension() {
        Some(ext) => format!("{stem} (已还原).{}", ext.to_string_lossy()),
        None => format!("{stem} (已还原)"),
    };
    unique(original.with_file_name(name))
}

/// 本程序布下的诱饵文件：被加密是预期的，不需要还原
pub(crate) fn is_decoy(path: &Path) -> bool {
    path.to_string_lossy().contains(".ransomguard_canary")
}

/// 快照中的版本是否干净（存在、可读、未被加密）
pub(crate) fn clean_copy(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let p = probe_file(path);
    p.readable && !p.format_destroyed && !p.text_randomized
}

/// 还原单个文件：复制到同目录临时文件 → 被加密文件改名保留 → 临时文件就位
pub(crate) fn restore_one(item: &Affected, from: &Path) -> Result<(PathBuf, Option<PathBuf>), String> {
    let dir = item
        .original
        .parent()
        .ok_or_else(|| "原路径没有上级目录".to_string())?;
    if !dir.is_dir() {
        fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let name = item
        .original
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let tmp = unique(dir.join(format!(".{name}{TMP_SUFFIX}")));
    fs::copy(from, &tmp).map_err(|e| format!("从快照复制失败: {e}"))?;

    let mut quarantined = None;
    if item.current.exists() {
        let q = unique(PathBuf::from(format!("{}.{QUARANTINE_EXT}", item.current.display())));
        match rename_retry(&item.current, &q) {
            Ok(()) => quarantined = Some(q),
            // 被挂起的勒索进程仍打开着这个文件（Windows 上没给删除共享就不能改名）：
            // 先把被加密的内容复制出来保留，再就地覆盖写回原始内容
            Err(e) if item.current == item.original => {
                let overwrite = fs::copy(&item.current, &q).and_then(|_| fs::copy(&tmp, &item.original));
                let _ = fs::remove_file(&tmp);
                return match overwrite {
                    Ok(_) => Ok((item.original.clone(), Some(q))),
                    Err(e2) => {
                        let _ = fs::remove_file(&q);
                        Err(format!("保留被加密文件失败: {e}；就地写回也失败: {e2}"))
                    }
                };
            }
            // 被加密的文件已改名为陌生后缀：原路径空着，原始内容照常就位，加密文件留在原处
            Err(_) => {}
        }
    }
    let target = if item.original.exists() {
        restored_sibling(&item.original)
    } else {
        item.original.clone()
    };
    if let Err(e) = fs::rename(&tmp, &target) {
        // 撤销改名，保持现场原样
        if let Some(q) = &quarantined {
            let _ = fs::rename(q, &item.current);
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("还原文件就位失败: {e}"));
    }
    Ok((target, quarantined))
}

/// 改名失败时短暂重试：扫描器、索引服务等常有毫秒级的瞬时句柄
fn rename_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last = None;
    for i in 0..5 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
        if i < 4 {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    Err(last.expect("至少尝试一次"))
}

/// 用给定还原点回滚受害文件（纯文件操作，便于用普通目录模拟快照测试）
pub fn restore_all(items: &[Affected], sources: &[Source]) -> Report {
    let mut sources: Vec<&Source> = sources.iter().collect();
    sources.sort_by(|a, b| b.created.cmp(&a.created));
    let mut report = Report::default();
    for item in items {
        if is_decoy(&item.original) {
            report.skipped += 1;
            continue;
        }
        let mut done = false;
        let mut last_err = None;
        for src in sources.iter().filter(|s| s.created + SLACK <= item.at) {
            let Some(path) = src.locate(&item.original) else { continue };
            if !clean_copy(&path) {
                continue;
            }
            match restore_one(item, &path) {
                Ok((target, q)) => {
                    report.restored.push((target, src.label.clone()));
                    report.quarantined.extend(q);
                    done = true;
                }
                Err(e) => last_err = Some(e),
            }
            break;
        }
        if !done {
            match last_err {
                Some(e) => report.failed.push((item.current.clone(), e)),
                None => report.unrecoverable.push(item.original.clone()),
            }
        }
    }
    report
}

/// 选出本次回滚要用的快照：早于最晚一次加密时间的最新若干个
pub fn pick<T: Clone>(snapshots: &[(SystemTime, T)], items: &[Affected], max: usize) -> Vec<(SystemTime, T)> {
    let Some(latest) = items.iter().map(|i| i.at).max() else {
        return Vec::new();
    };
    let mut v: Vec<(SystemTime, T)> = snapshots
        .iter()
        .filter(|(t, _)| *t + SLACK <= latest)
        .cloned()
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.truncate(max);
    v
}



/// 用系统快照还原：只挂载 / 打开选中的还原点，返回前全部卸载
fn from_snapshots(items: &[Affected]) -> Result<Report, String> {
    let max = MAX_SOURCES * restore_points::VOLUME_FANOUT;
    let opened = restore_points::open(&|all| pick(all, items, max).into_iter().map(|(_, s)| s).collect())?;
    if opened.sources.is_empty() {
        return Ok(Report {
            unrecoverable: items.iter().map(|i| i.original.clone()).collect(),
            ..Default::default()
        });
    }
    let report = restore_all(items, &opened.sources);
    drop(opened);
    Ok(report)
}

/// 枚举本机还原点并回滚；macOS 挂载的快照在返回前卸载
pub fn rollback(items: &[Affected]) -> Result<Report, String> {
    if items.is_empty() {
        return Ok(Report::default());
    }
    let (mut report, err) = match from_snapshots(items) {
        Ok(r) => (r, None),
        Err(e) => {
            let (decoys, victims): (Vec<&Affected>, Vec<&Affected>) = items.iter().partition(|i| is_decoy(&i.original));
            (
                Report {
                    unrecoverable: victims.iter().map(|i| i.original.clone()).collect(),
                    skipped: decoys.len(),
                    ..Default::default()
                },
                Some(e),
            )
        }
    };
    // 快照里找不到加密前版本的文件，再用文件克隆兜底
    if !report.unrecoverable.is_empty() {
        let rest: Vec<Affected> = items.iter().filter(|i| report.unrecoverable.contains(&i.original)).cloned().collect();
        let v = super::clonevault::restore(&rest);
        report.unrecoverable = v.unrecoverable;
        report.restored.extend(v.restored);
        report.quarantined.extend(v.quarantined);
        report.failed.extend(v.failed);
    }
    match err {
        Some(e) if report.restored.is_empty() && report.failed.is_empty() => Err(e),
        _ => Ok(report),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::restore_points::{parse_shadow_list, parse_tmutil_list};
    use crate::engine::detect::file_probe::random_bytes;

    fn ago(base: SystemTime, secs: u64) -> SystemTime {
        base - Duration::from_secs(secs)
    }

    #[test]
    fn locate_maps_paths_into_snapshot_roots() {
        let mac = Source {
            label: "s".into(),
            created: SystemTime::now(),
            root: PathBuf::from("/mnt/snap"),
            strip: "/".into(),
        };
        assert_eq!(mac.locate(Path::new("/Users/a/x.docx")), Some(PathBuf::from("/mnt/snap/Users/a/x.docx")));
        // /var 是 /private/var 的符号链接，数据卷快照里只有后者
        assert_eq!(
            mac.locate(Path::new("/var/folders/t/a.csv")),
            Some(PathBuf::from("/mnt/snap/private/var/folders/t/a.csv"))
        );
        let win = Source {
            label: "HarddiskVolumeShadowCopy3".into(),
            created: SystemTime::now(),
            root: PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\"),
            strip: r"C:\".into(),
        };
        let got = win.locate(Path::new(r"c:\rg-live\int\a.csv")).unwrap();
        // 非 Windows 平台上 join 会在反斜杠根后再补一个 `/`，比较时合并重复分隔符
        let squash = |s: &str| norm(s).replace("//", "/");
        assert_eq!(squash(&got.to_string_lossy()), squash(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\rg-live\int\a.csv"));
        assert!(win.locate(Path::new(r"D:\data\a.csv")).is_none());
    }

    #[test]
    fn parses_snapshot_lists() {
        let snaps = parse_tmutil_list(
            "Snapshots for disk /System/Volumes/Data:\ncom.apple.TimeMachine.2026-12-23-171023.local\ncom.apple.os.update-ABC\n",
        );
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].1, "com.apple.TimeMachine.2026-12-23-171023.local");

        let shadows = parse_shadow_list(
            "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3|C:|2026-12-23T10:00:00Z\n\
             \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy4||2026-12-23T11:00:00Z\n\
             garbage\n",
        );
        assert_eq!(shadows.len(), 1, "没有盘符的卷影（未挂载卷）跳过");
        assert_eq!(shadows[0].strip, r"C:\");
        assert_eq!(shadows[0].label, "HarddiskVolumeShadowCopy3");
    }

    #[test]
    fn pick_uses_only_snapshots_older_than_encryption() {
        let now = SystemTime::now();
        let snaps = vec![(ago(now, 3600), "a"), (ago(now, 60), "b"), (now, "c"), (ago(now, 7200), "d")];
        let items = vec![Affected { original: "/x".into(), current: "/x".into(), at: ago(now, 30) }];
        let got: Vec<&str> = pick(&snaps, &items, 2).into_iter().map(|(_, n)| n).collect();
        assert_eq!(got, vec!["b", "a"], "加密之后的快照（c）不能用；按新到旧取前 2 个");
        assert!(pick(&snaps, &[], 3).is_empty());
    }

    /// 用普通目录模拟快照，真实执行还原
    #[test]
    fn restores_from_older_clean_snapshot_and_keeps_encrypted_copy() {
        let root = crate::util::testdir::TestDir::new("rollback");
        let _ = fs::remove_dir_all(&root);
        let live = root.join("live");
        let old_snap = root.join("snap-old");
        let new_snap = root.join("snap-new");
        for d in [&live, &old_snap, &new_snap] {
            fs::create_dir_all(d.join("docs")).unwrap();
        }
        let now = SystemTime::now();
        let text = "2026-12-23,订单,已支付\n".repeat(400);
        let docx = {
            let mut d = b"PK\x03\x04".to_vec();
            d.extend(std::iter::repeat(b'A').take(8192));
            d
        };

        // 旧快照：干净版本
        fs::write(old_snap.join("docs/ledger.csv"), &text).unwrap();
        fs::write(old_snap.join("docs/report.docx"), &docx).unwrap();
        // 新快照：ledger.csv 在快照时已被加密（加密发生在两个快照之间），report.docx 缺失
        fs::write(new_snap.join("docs/ledger.csv"), random_bytes(4096, 1)).unwrap();

        // 现场：ledger.csv 原地加密；report.docx 改名加密；ghost.pdf 没有任何快照
        fs::write(live.join("docs/ledger.csv"), random_bytes(4096, 2)).unwrap();
        fs::write(live.join("docs/report.docx.lb3x"), random_bytes(4096, 3)).unwrap();
        fs::write(live.join("docs/ghost.pdf.lb3x"), random_bytes(4096, 4)).unwrap();
        // 用户在加密后重建了同名 notes.txt：不得覆盖
        fs::write(old_snap.join("docs/notes.txt"), "旧笔记\n".repeat(100)).unwrap();
        fs::write(live.join("docs/notes.txt.lb3x"), random_bytes(4096, 5)).unwrap();
        fs::write(live.join("docs/notes.txt"), "用户新写的笔记\n").unwrap();

        let strip = format!("{}/", live.display());
        let sources = vec![
            Source { label: "old".into(), created: ago(now, 3600), root: old_snap.clone(), strip: strip.clone() },
            Source { label: "new".into(), created: ago(now, 120), root: new_snap.clone(), strip: strip.clone() },
        ];
        let at = ago(now, 60);
        let item = |orig: &str, cur: &str| Affected { original: live.join(orig), current: live.join(cur), at };
        let items = vec![
            item("docs/ledger.csv", "docs/ledger.csv"),
            item("docs/report.docx", "docs/report.docx.lb3x"),
            item("docs/ghost.pdf", "docs/ghost.pdf.lb3x"),
            item("docs/notes.txt", "docs/notes.txt.lb3x"),
            item("docs/.ransomguard_canary_1.docx", "docs/.ransomguard_canary_1.docx.lb3x"),
        ];
        let r = restore_all(&items, &sources);

        // 新快照里的 ledger.csv 已被加密 → 回退到旧快照
        assert_eq!(fs::read_to_string(live.join("docs/ledger.csv")).unwrap(), text);
        assert!(live.join("docs/ledger.csv.rg-encrypted").exists(), "被加密的版本应改名保留");
        assert_eq!(fs::read(live.join("docs/report.docx")).unwrap(), docx);
        assert!(live.join("docs/report.docx.lb3x.rg-encrypted").exists());
        assert!(!live.join("docs/report.docx.lb3x").exists());
        // 用户新写的文件原样保留，旧版本还原到旁边
        assert_eq!(fs::read_to_string(live.join("docs/notes.txt")).unwrap(), "用户新写的笔记\n");
        assert!(live.join("docs/notes (已还原).txt").exists());
        // 没有快照的文件如实列出，现场不动
        assert_eq!(r.unrecoverable, vec![live.join("docs/ghost.pdf")]);
        assert!(live.join("docs/ghost.pdf.lb3x").exists());
        assert_eq!(r.restored.len(), 3, "{r:?}");
        assert!(r.restored.iter().all(|(_, from)| from == "old"));
        assert_eq!(r.skipped, 1);
        assert!(r.failed.is_empty());
        // 不残留临时文件
        let leftovers: Vec<_> = fs::read_dir(live.join("docs"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(TMP_SUFFIX))
            .collect();
        assert!(leftovers.is_empty());
        assert!(is_rollback_artifact(&live.join("docs/ledger.csv.rg-encrypted")));
        let _ = fs::remove_dir_all(&root);
    }
}

//! 文件事件过滤与匹配 / File event filtering and matching

use std::path::{Path, PathBuf};

use notify::event::ModifyKind;
use notify::EventKind;

/// 忽略仅访问/元数据事件（Spotlight、备份扫描等），避免误报蜜罐被访问
pub fn is_noise(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Access(_) | EventKind::Modify(ModifyKind::Metadata(_))
    )
}

/// 是否为重命名事件（勒索软件批量改名/追加后缀）
pub fn is_rename_event(kind: &EventKind) -> bool {
    matches!(kind, EventKind::Modify(ModifyKind::Name(_)))
}

/// 是否为删除事件（勒索软件删除原文件/破坏数据）
pub fn is_remove_event(kind: &EventKind) -> bool {
    matches!(kind, EventKind::Remove(_))
}

/// 排除本程序自身数据目录（配置 / 审计日志 / 告警导出）中的事件
pub fn filter_own_paths(paths: Vec<PathBuf>, own_dir_lower: &str) -> Vec<PathBuf> {
    paths
        .into_iter()
        .filter(|p| {
            !p.to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(own_dir_lower)
        })
        .collect()
}

/// 规范化配置中的勒索后缀（小写、确保以 . 开头）
pub fn normalize_extensions(exts: &[String]) -> Vec<String> {
    exts.iter()
        .map(|e| {
            let e = e.trim().to_ascii_lowercase();
            if e.starts_with('.') {
                e
            } else {
                format!(".{e}")
            }
        })
        .filter(|e| e.len() > 1)
        .collect()
}

/// 路径扩展名是否命中勒索后缀，返回不带点的小写后缀用于告警去重
pub fn suspicious_extension(path: &Path, exts: &[String]) -> Option<String> {
    let ext = path.extension().and_then(|e| e.to_str())?;
    let lower = ext.to_ascii_lowercase();
    let dotted = format!(".{lower}");
    if exts.iter().any(|x| x == &dotted) {
        Some(lower)
    } else {
        None
    }
}

/// 10 分钟时间桶，用于告警去重（既避免风暴，也让后续独立事件可再次告警）
pub fn ten_min_bucket() -> String {
    let now = chrono::Local::now();
    let minutes = now.format("%M").to_string().parse::<u32>().unwrap_or(0);
    format!("{}{:02}", now.format("%Y%m%d%H"), minutes / 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_are_normalized_and_matched() {
        let exts = normalize_extensions(&[
            "SORRY1".into(),
            ".locked".into(),
            " ".into(),
            ".".into(),
        ]);
        assert_eq!(exts, vec![".sorry1", ".locked"]);
        assert_eq!(
            suspicious_extension(Path::new("/Users/a/report.LOCKED"), &exts).as_deref(),
            Some("locked")
        );
        assert!(suspicious_extension(Path::new("/Users/a/report.txt"), &exts).is_none());
        assert!(suspicious_extension(Path::new("/Users/a/noext"), &exts).is_none());
    }

    #[test]
    fn classifies_rename_and_remove_events() {
        let rename = EventKind::Modify(ModifyKind::Name(notify::event::RenameMode::Both));
        let remove = EventKind::Remove(notify::event::RemoveKind::File);
        let modify = EventKind::Modify(ModifyKind::Data(notify::event::DataChange::Content));
        assert!(is_rename_event(&rename));
        assert!(!is_remove_event(&rename));
        assert!(is_remove_event(&remove));
        assert!(!is_rename_event(&modify));
        assert!(!is_noise(&modify));
    }

    #[test]
    fn own_directory_paths_are_filtered() {
        let paths = vec![
            PathBuf::from("/Users/a/Library/Application Support/RansomGuard/audit.log"),
            PathBuf::from("/Users/a/Documents/report.docx"),
        ];
        let filtered = filter_own_paths(
            paths,
            "/users/a/library/application support/ransomguard",
        );
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].ends_with("report.docx"));
    }
}

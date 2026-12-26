//! 查杀记录：每次手动 / 定时 / 命令行查杀的时间、方式、文件数、威胁数与用时，最多保留 100 条

use std::path::PathBuf;

/// 最多保留的记录条数
const KEEP: usize = 100;

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    /// 本地时间 `YYYY-MM-DD HH:MM:SS`
    pub at: String,
    /// 快速查杀 / 全盘查杀 / 自定义查杀
    pub mode: String,
    /// 手动 / 定时 / 命令行
    pub source: String,
    pub scanned: u64,
    pub threats: usize,
    /// 已隔离或已处理的威胁数（定时查杀按设置自动处理）
    #[serde(default)]
    pub handled: usize,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub cancelled: bool,
}

impl Entry {
    pub fn new(mode: &str, source: &str, report: &super::Report) -> Self {
        Entry {
            at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            mode: mode.to_string(),
            source: source.to_string(),
            scanned: report.scanned,
            threats: report.detections.len(),
            handled: 0,
            elapsed_ms: report.elapsed.as_millis() as u64,
            cancelled: report.cancelled,
        }
    }

    /// 结果一句话：「未发现威胁」「发现 3 个威胁」「已停止」
    pub fn outcome(&self) -> String {
        match (self.cancelled, self.threats) {
            (true, 0) => "已停止".into(),
            (true, n) => format!("已停止 · 发现 {n} 个威胁"),
            (false, 0) => "未发现威胁".into(),
            (false, n) if self.handled >= n => format!("发现 {n} 个威胁 · 已处理"),
            (false, n) => format!("发现 {n} 个威胁"),
        }
    }

    /// 用时：「12 秒」「3 分 05 秒」「1 小时 02 分」
    pub fn elapsed_text(&self) -> String {
        let s = self.elapsed_ms / 1000;
        if s < 60 {
            format!("{} 秒", s.max(if self.elapsed_ms > 0 { 1 } else { 0 }))
        } else if s < 3600 {
            format!("{} 分 {:02} 秒", s / 60, s % 60)
        } else {
            format!("{} 小时 {:02} 分", s / 3600, s % 3600 / 60)
        }
    }
}

fn path() -> PathBuf {
    crate::config::config_dir().join("scan_history.json")
}

/// 全部记录，最新的在前
pub fn load() -> Vec<Entry> {
    std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn push_into(list: &mut Vec<Entry>, e: Entry) {
    list.insert(0, e);
    list.truncate(KEEP);
}

/// 追加一条记录（写失败不影响查杀本身）
pub fn record(e: Entry) {
    let mut list = load();
    push_into(&mut list, e);
    save(&list);
}

fn save(list: &[Entry]) {
    let p = path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(p, serde_json::to_string_pretty(list).unwrap_or_default());
}

/// 查杀结束后用户在结果页处理了威胁：更新对应记录的已处理数
pub fn set_handled(at: &str, handled: usize) {
    let mut list = load();
    if let Some(e) = list.iter_mut().find(|e| e.at == at) {
        e.handled = handled.min(e.threats);
        save(&list);
    }
}

/// 清空全部记录
pub fn clear() -> Result<(), String> {
    match std::fs::remove_file(path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("清空查杀记录失败: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(threats: usize, handled: usize, cancelled: bool, ms: u64) -> Entry {
        Entry { threats, handled, cancelled, elapsed_ms: ms, ..Default::default() }
    }

    #[test]
    fn outcome_text() {
        assert_eq!(entry(0, 0, false, 0).outcome(), "未发现威胁");
        assert_eq!(entry(3, 0, false, 0).outcome(), "发现 3 个威胁");
        assert_eq!(entry(3, 3, false, 0).outcome(), "发现 3 个威胁 · 已处理");
        assert_eq!(entry(0, 0, true, 0).outcome(), "已停止");
        assert_eq!(entry(2, 0, true, 0).outcome(), "已停止 · 发现 2 个威胁");
    }

    #[test]
    fn elapsed_text() {
        assert_eq!(entry(0, 0, false, 400).elapsed_text(), "1 秒");
        assert_eq!(entry(0, 0, false, 12_300).elapsed_text(), "12 秒");
        assert_eq!(entry(0, 0, false, 185_000).elapsed_text(), "3 分 05 秒");
        assert_eq!(entry(0, 0, false, 3_720_000).elapsed_text(), "1 小时 02 分");
    }

    #[test]
    fn keeps_newest_first_and_caps() {
        let mut list = Vec::new();
        for i in 0..(KEEP + 5) {
            push_into(&mut list, Entry { scanned: i as u64, ..Default::default() });
        }
        assert_eq!(list.len(), KEEP);
        assert_eq!(list[0].scanned, (KEEP + 4) as u64);
    }

    #[test]
    fn old_records_without_new_fields_parse() {
        let t = r#"[{"at":"2026-12-23 10:00:00","mode":"快速查杀","source":"手动","scanned":5,"threats":0,"elapsed_ms":10}]"#;
        let v: Vec<Entry> = serde_json::from_str(t).unwrap();
        assert_eq!(v[0].handled, 0);
        assert!(!v[0].cancelled);
    }
}

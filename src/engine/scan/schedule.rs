//! 定时查杀 / Scheduled scans
//!
//! 后台服务按设置每天或每周在指定时刻执行一次查杀（默认快速查杀），发现的威胁按「发现病毒自动隔离」处置。
//! 错过的计划（关机、休眠）会在下次运行时补上。上次执行时间记在配置目录 `scan_schedule.json`。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Datelike, Local, NaiveDateTime, TimeZone, Timelike};

use crate::domain::*;
use crate::engine::scan::{self, Progress, ScanMode};
use crate::engine::state::shared::Shared;

/// 计划频率
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frequency {
    Daily,
    Weekly,
}

impl Frequency {
    pub fn from_setting(s: &str) -> Self {
        if s == "daily" { Frequency::Daily } else { Frequency::Weekly }
    }
}

/// 不晚于 `now` 的最近一个计划时刻：每天为当天 `hour` 点，每周为最近一个周一 `hour` 点（纯函数，便于测试）
pub fn latest_slot(freq: Frequency, hour: u32, now: NaiveDateTime) -> NaiveDateTime {
    let hour = hour.min(23);
    let today = now.date().and_hms_opt(hour, 0, 0).unwrap_or(now);
    let mut slot = match freq {
        Frequency::Daily => today,
        Frequency::Weekly => today - chrono::Duration::days(now.weekday().num_days_from_monday() as i64),
    };
    if slot > now {
        slot -= match freq {
            Frequency::Daily => chrono::Duration::days(1),
            Frequency::Weekly => chrono::Duration::days(7),
        };
    }
    slot
}

/// 是否到期：上次执行早于最近一个计划时刻
pub fn is_due(freq: Frequency, hour: u32, last: Option<NaiveDateTime>, now: NaiveDateTime) -> bool {
    let slot = latest_slot(freq, hour, now);
    last.is_none_or(|l| l < slot)
}

/// 下一次计划时刻（设置页展示用）
pub fn next_slot(freq: Frequency, hour: u32, now: NaiveDateTime) -> NaiveDateTime {
    latest_slot(freq, hour, now)
        + match freq {
            Frequency::Daily => chrono::Duration::days(1),
            Frequency::Weekly => chrono::Duration::days(7),
        }
}

fn state_path() -> std::path::PathBuf {
    crate::config::config_dir().join("scan_schedule.json")
}

/// 上次计划查杀的时间与结果
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LastRun {
    /// 本地时间 `YYYY-MM-DD HH:MM:SS`
    pub at: String,
    #[serde(default)]
    pub summary: String,
}

pub fn last_run() -> Option<LastRun> {
    std::fs::read_to_string(state_path()).ok().and_then(|t| serde_json::from_str(&t).ok())
}

fn save_last(r: &LastRun) {
    let path = state_path();
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(path, serde_json::to_string_pretty(r).unwrap_or_default());
}

fn parse_local(s: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok()
}

/// 后台循环：每分钟检查一次是否到期
pub fn run_loop(shared: Arc<Mutex<Shared>>) {
    std::thread::sleep(Duration::from_secs(90));
    loop {
        tick(&shared);
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn tick(shared: &Arc<Mutex<Shared>>) {
    let (enabled, freq, hour, full, db) = {
        let s = shared.lock().unwrap();
        let st = &s.settings;
        (
            st.scheduled_scan && st.shield_enabled && !st.demo,
            Frequency::from_setting(&st.scheduled_scan_frequency),
            st.scheduled_scan_hour,
            st.scheduled_scan_full,
            s.virus.clone(),
        )
    };
    if !enabled {
        return;
    }
    let now = Local::now().naive_local();
    let last = last_run().and_then(|r| parse_local(&r.at));
    if !is_due(freq, hour, last, now) {
        return;
    }
    // 先记下开始时间：扫描期间崩溃或重启也不会反复触发
    let at = now.format("%Y-%m-%d %H:%M:%S").to_string();
    save_last(&LastRun { at: at.clone(), summary: "进行中".into() });
    let mode = if full { ScanMode::Full } else { ScanMode::Quick };
    shared.lock().unwrap().log(format!("定时查杀开始（{}）", mode.label()));
    let report = scan::scan_cached(&mode, &db, &scan::load_trusted(), &Progress::new());
    let mut entry = scan::history::Entry::new(mode.label(), "定时", &report);
    for d in &report.detections {
        if scan::handle(shared, d, scan::Source::Scheduled).starts_with("已隔离") {
            entry.handled += 1;
        }
    }
    scan::history::record(entry);
    let summary = if report.detections.is_empty() {
        format!("{}完成，检查 {} 个文件，未发现威胁", mode.label(), report.scanned)
    } else {
        format!("{}完成，检查 {} 个文件，发现 {} 个威胁", mode.label(), report.scanned, report.detections.len())
    };
    save_last(&LastRun { at, summary: summary.clone() });
    let mut s = shared.lock().unwrap();
    s.log(format!("定时查杀: {summary}"));
    if !report.detections.is_empty() {
        s.raise(
            Severity::High,
            "查杀",
            "定时查杀发现威胁",
            &format!("{summary}，详见安全事件与隔离区"),
            None,
            None,
            format!("scheduled:{}", Local::now().format("%Y%m%d%H")),
        );
    }
}

/// 设置页展示：下次执行时间
pub fn describe_next(freq: Frequency, hour: u32) -> String {
    let n = next_slot(freq, hour, Local::now().naive_local());
    let wd = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"][n.weekday().num_days_from_monday() as usize];
    match Local.from_local_datetime(&n).single() {
        Some(_) => format!("{} {wd} {:02}:00", n.format("%m-%d"), n.hour()),
        None => n.format("%m-%d %H:00").to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
    }

    #[test]
    fn daily_slot_and_due() {
        // 2026-12-24 是周四
        assert_eq!(latest_slot(Frequency::Daily, 12, t("2026-12-24 13:00")), t("2026-12-24 12:00"));
        assert_eq!(latest_slot(Frequency::Daily, 12, t("2026-12-24 09:00")), t("2026-12-23 12:00"));
        assert!(is_due(Frequency::Daily, 12, None, t("2026-12-24 09:00")));
        assert!(!is_due(Frequency::Daily, 12, Some(t("2026-12-23 12:05")), t("2026-12-24 09:00")));
        assert!(is_due(Frequency::Daily, 12, Some(t("2026-12-23 12:05")), t("2026-12-24 12:00")));
    }

    #[test]
    fn weekly_uses_monday_and_catches_up() {
        assert_eq!(latest_slot(Frequency::Weekly, 12, t("2026-12-24 13:00")), t("2026-12-21 12:00"));
        assert_eq!(latest_slot(Frequency::Weekly, 12, t("2026-12-21 08:00")), t("2026-12-14 12:00"));
        // 周一关机错过，周四开机补上
        assert!(is_due(Frequency::Weekly, 12, Some(t("2026-12-15 10:00")), t("2026-12-24 13:00")));
        assert!(!is_due(Frequency::Weekly, 12, Some(t("2026-12-22 10:00")), t("2026-12-24 13:00")));
        assert_eq!(next_slot(Frequency::Weekly, 12, t("2026-12-24 13:00")), t("2026-12-28 12:00"));
    }
}

//! 体验期与授权状态 / Trial period & entitlement
//!
//! 发布包默认带 14 天体验期：首次启动时以本机机器码绑定写入 trial.json，
//! 体验期结束后自动进入「只检测不处置」模式，并在界面上弹出激活窗口。
//! 体验记录带哈希校验，被手工修改或与机器码不一致时按体验期结束处理。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::config_dir;
use crate::services::license::{self, LicenseInfo};
use crate::domain::Settings;

/// 默认体验期天数（可用环境变量 `RANSOM_GUARD_TRIAL_DAYS` 覆盖，便于测试与定制发行）
pub const TRIAL_DAYS: i64 = 14;

/// 体验记录校验盐：仅用于防止随意手改 trial.json，不作为密码学保护
const TRIAL_SALT: &str = "ransom-guard-trial-v1";

/// 体验期剩余天数小于等于该值时，界面开始提醒续期
pub const TRIAL_WARN_DAYS: i64 = 3;

/// 体验期计算后的状态
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialStatus {
    pub total_days: i64,
    pub days_used: i64,
    pub days_left: i64,
    pub first_run: String,
    pub expires_on: String,
}

impl TrialStatus {
    /// 体验期是否已结束（到期日当天仍可使用）
    pub fn expired(&self) -> bool {
        self.days_left <= 0
    }

    /// 是否进入提醒区间（剩余 1–3 天）
    pub fn warn(&self) -> bool {
        self.days_left > 0 && self.days_left <= TRIAL_WARN_DAYS
    }

    /// 顶栏与设置页使用的短标签
    pub fn label(&self) -> String {
        if self.expired() {
            "体验期已结束".to_string()
        } else {
            format!("体验剩余 {} 天", self.days_left)
        }
    }
}

/// 授权判定结果
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// 已激活正式授权
    Licensed(LicenseInfo),
    /// 体验期内
    Trial(TrialStatus),
    /// 体验期已结束
    Expired(TrialStatus),
    /// 体验记录被篡改或与机器码不符
    Tampered(String),
}

/// 授权与体验期快照（供界面与处置策略查询）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entitlement {
    pub verdict: Verdict,
    /// 是否处于受限模式（体验期结束 / 体验记录异常 / 授权过期）
    pub restricted: bool,
    /// 本机机器码，激活授权时提供给用户
    pub machine: String,
    /// 授权码校验失败原因（已填写但无效时）
    pub license_error: Option<String>,
    /// 体验期起点（YYYY-MM-DD），调用方应回写 config.json 作为第二份备份
    pub trial_first_run: Option<String>,
}

impl Entitlement {
    /// 是否已激活正式授权
    pub fn licensed(&self) -> bool {
        matches!(self.verdict, Verdict::Licensed(_))
    }

    /// 体验期剩余天数（已授权或记录异常时为 None）
    pub fn days_left(&self) -> Option<i64> {
        match &self.verdict {
            Verdict::Trial(s) | Verdict::Expired(s) => Some(s.days_left),
            _ => None,
        }
    }

    /// 顶栏短标签；已授权返回 None
    pub fn chip_label(&self) -> Option<String> {
        match &self.verdict {
            Verdict::Licensed(_) => None,
            Verdict::Trial(s) => Some(s.label()),
            Verdict::Expired(_) => Some("体验期已结束".to_string()),
            Verdict::Tampered(_) => Some("体验期异常".to_string()),
        }
    }

    /// 激活弹窗标题
    pub fn headline(&self) -> String {
        match &self.verdict {
            Verdict::Licensed(info) => format!("已激活 · {}", info.edition_label()),
            Verdict::Trial(s) => format!("体验期剩余 {} 天", s.days_left),
            Verdict::Expired(_) => "体验期已结束".to_string(),
            Verdict::Tampered(_) => "体验期记录异常".to_string(),
        }
    }

    /// 激活弹窗说明文字
    pub fn detail(&self) -> String {
        match &self.verdict {
            Verdict::Licensed(info) => {
                format!("{} · {}", info.edition_label(), info.expires_label())
            }
            Verdict::Trial(s) => format!(
                "体验期共 {} 天，已使用 {} 天，最后可用日期 {}。体验期内全部防护与处置能力可用。",
                s.total_days, s.days_used, s.expires_on
            ),
            Verdict::Expired(s) => format!(
                "体验期已于 {} 结束（共 {} 天）。当前处于只读模式：检测、告警与取证继续工作，自动挂起 / 自动结束 / 自动封禁已暂停。",
                s.expires_on, s.total_days
            ),
            Verdict::Tampered(why) => format!(
                "{why}。为避免绕过体验期，已按体验期结束处理：检测与告警继续工作，自动处置已暂停。"
            ),
        }
    }
}

/// 体验记录文件内容
#[derive(Clone, Debug, Serialize, Deserialize)]
struct TrialFile {
    first_run: String,
    last_seen: String,
    machine: String,
    sig: String,
}

fn trial_path() -> PathBuf {
    config_dir().join("trial.json")
}

/// 是否允许开发 / 测试用环境变量覆盖（发布构建一律忽略，避免用环境变量延长体验期或伪造机器码）
pub fn dev_overrides() -> bool {
    cfg!(debug_assertions)
}

/// 体验期天数：默认 14 天；仅 debug 构建可用 `RANSOM_GUARD_TRIAL_DAYS` 覆盖
pub fn trial_days() -> i64 {
    if !dev_overrides() {
        return TRIAL_DAYS;
    }
    std::env::var("RANSOM_GUARD_TRIAL_DAYS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|d| *d > 0)
        .unwrap_or(TRIAL_DAYS)
}

/// 演示 / 巡检开关：仅 debug 构建生效，强制按体验期结束处理以便预览激活弹窗
fn force_expired() -> bool {
    if !dev_overrides() {
        return false;
    }
    std::env::var("RANSOM_GUARD_TRIAL_EXPIRED")
        .map(|v| {
            let v = v.trim();
            v == "1" || v.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn signature(machine: &str, first_run: &str, last_seen: &str) -> String {
    let raw = format!("{TRIAL_SALT}|{machine}|{first_run}|{last_seen}");
    Sha256::digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn parse_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok()
}

/// 按日期计算体验期状态；系统时间被回拨时不延长体验期
pub fn evaluate(
    first_run: NaiveDate,
    last_seen: NaiveDate,
    today: NaiveDate,
    total_days: i64,
) -> TrialStatus {
    let total = total_days.max(1);
    let seen = last_seen.max(today);
    let used = (seen - first_run).num_days().max(0);
    let left = (total - used).max(0);
    let expires = first_run + chrono::Duration::days(total - 1);
    TrialStatus {
        total_days: total,
        days_used: used,
        days_left: left,
        first_run: first_run.format("%Y-%m-%d").to_string(),
        expires_on: expires.format("%Y-%m-%d").to_string(),
    }
}

/// 从审计日志正文中提取最早的体验期起点（`trial_start=` / `trial_restore=`）
fn scan_audit_text(text: &str) -> Option<NaiveDate> {
    text.lines()
        .filter_map(|line| {
            let idx = line.find("trial_start=")?;
            let rest = &line[idx + "trial_start=".len()..];
            parse_date(rest.get(0..10).unwrap_or(""))
        })
        .min()
}

/// 读取审计日志（含轮转文件）中最古老的体验期起点，作为删除 trial.json 后的兜底
fn earliest_audit_start() -> Option<NaiveDate> {
    let path = crate::config::audit_path();
    let rotated = path.with_extension("log.1");
    [rotated, path]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .filter_map(|t| scan_audit_text(&t))
        .min()
}

fn min_date(a: Option<NaiveDate>, b: Option<NaiveDate>) -> Option<NaiveDate> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// 读取体验记录；`fallback` 来自 config.json 与审计日志，用于识别「删除 / 重置记录」
fn load_trial(machine: &str, fallback: Option<NaiveDate>) -> Result<TrialFile, String> {
    let path = trial_path();
    let today = chrono::Local::now().date_naive();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 记录被删除：有备份则沿用备份起点，避免删文件重开体验期
            let first = fallback.unwrap_or(today);
            let date = first.format("%Y-%m-%d").to_string();
            let last = today.format("%Y-%m-%d").to_string();
            let file = TrialFile {
                first_run: date.clone(),
                last_seen: last.clone(),
                machine: machine.to_string(),
                sig: signature(machine, &date, &last),
            };
            save_trial(&file)?;
            if fallback.is_some() {
                crate::services::audit::append_audit(&format!(
                    "trial_restore={date} 体验记录缺失，已按备份起点恢复（删除记录不会重开体验期）"
                ));
            } else {
                crate::services::audit::append_audit(&format!("trial_start={date}"));
            }
            return Ok(file);
        }
        Err(e) => return Err(format!("读取体验记录失败: {e}")),
    };
    let mut file: TrialFile =
        serde_json::from_str(&text).map_err(|_| "体验记录不是有效 JSON".to_string())?;
    if file.sig != signature(&file.machine, &file.first_run, &file.last_seen) {
        return Err("体验记录校验失败（文件被修改）".to_string());
    }
    if !file.machine.eq_ignore_ascii_case(machine) {
        // 更换机器后重新计时，避免拷贝数据目录复用他人体验期
        let date = today.format("%Y-%m-%d").to_string();
        file = TrialFile {
            first_run: date.clone(),
            last_seen: date.clone(),
            machine: machine.to_string(),
            sig: signature(machine, &date, &date),
        };
        save_trial(&file)?;
        crate::services::audit::append_audit(&format!("trial_start={date}"));
        return Ok(file);
    }
    // 备份（config.json / 审计日志）中有更早的起点：说明记录被改写，按更早的起点计算
    if let (Some(backup), Some(current)) = (fallback, parse_date(&file.first_run)) {
        if backup < current {
            let date = backup.format("%Y-%m-%d").to_string();
            file.first_run = date.clone();
            file.sig = signature(&file.machine, &file.first_run, &file.last_seen);
            save_trial(&file)?;
            crate::services::audit::append_audit(&format!(
                "trial_restore={date} 体验起点晚于备份记录，已按最早记录纠正"
            ));
        }
    }
    let seen = parse_date(&file.last_seen).unwrap_or(today);
    // 仅在时间前进时更新 last_seen；系统时间回拨时保持原值，避免回拨延长体验期
    if today > seen {
        file.last_seen = today.format("%Y-%m-%d").to_string();
        file.sig = signature(&file.machine, &file.first_run, &file.last_seen);
        save_trial(&file)?;
    }
    Ok(file)
}

fn save_trial(file: &TrialFile) -> Result<(), String> {
    let path = trial_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(file)
        .map_err(|e| format!("序列化体验记录失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入体验记录失败: {e}"))
}

/// 计算当前授权与体验期状态，并同步受限模式开关
pub fn refresh(settings: &Settings) -> Entitlement {
    let machine = license::current_machine_code();
    let mut license_error = None;
    let code = settings.license_code.trim();
    let licensed = if code.is_empty() {
        None
    } else {
        match license::verify_code_for_machine(code, &machine) {
            Ok(info) if !info.is_uninstall() => Some(info),
            Ok(_) => {
                license_error = Some("该授权码仅用于卸载 / 关闭自我防护".to_string());
                None
            }
            Err(e) => {
                license_error = Some(e);
                None
            }
        }
    };
    let verdict = match licensed {
        Some(info) => Verdict::Licensed(info),
        None => {
            let total = trial_days();
            // 备份起点：config.json 与审计日志（哈希链）各存一份，删除 trial.json 不会重开体验期
            let settings_first = parse_date(&settings.trial_first_run);
            let fallback = min_date(settings_first, earliest_audit_start());
            match load_trial(&machine, fallback) {
                Ok(file) => {
                    let today = chrono::Local::now().date_naive();
                    let first = parse_date(&file.first_run).unwrap_or(today);
                    let seen = parse_date(&file.last_seen).unwrap_or(first);
                    let mut status = evaluate(first, seen, today, total);
                    // 演示 / 巡检用：强制按体验期结束处理，便于预览激活弹窗
                    if force_expired() {
                        status.days_used = status.total_days;
                        status.days_left = 0;
                    }
                    if status.expired() {
                        Verdict::Expired(status)
                    } else {
                        Verdict::Trial(status)
                    }
                }
                Err(why) => Verdict::Tampered(why),
            }
        }
    };
    let restricted = !matches!(verdict, Verdict::Licensed(_) | Verdict::Trial(_));
    let trial_first_run = match &verdict {
        Verdict::Trial(s) | Verdict::Expired(s) => Some(s.first_run.clone()),
        _ => None,
    };
    let ent = Entitlement {
        verdict,
        restricted,
        machine,
        license_error,
        trial_first_run,
    };
    set_restricted(restricted);
    if let Some(slot) = SNAPSHOT.get() {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(ent.clone());
        }
    }
    ent
}

static SNAPSHOT: OnceLock<Mutex<Option<Entitlement>>> = OnceLock::new();

fn snapshot_slot() -> &'static Mutex<Option<Entitlement>> {
    SNAPSHOT.get_or_init(|| Mutex::new(None))
}

/// 最近一次计算出的授权状态（界面渲染用，避免每帧重复校验授权码）
pub fn current() -> Option<Entitlement> {
    snapshot_slot().lock().ok().and_then(|g| g.clone())
}

static RESTRICTED: AtomicBool = AtomicBool::new(false);

/// 设置受限模式：体验期结束后只检测不处置
pub fn set_restricted(value: bool) {
    RESTRICTED.store(value, Ordering::SeqCst);
}

/// 是否处于受限模式（自动处置被暂停）
pub fn restricted() -> bool {
    RESTRICTED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(s: &str) -> NaiveDate {
        parse_date(s).unwrap()
    }

    #[test]
    fn trial_counts_days_and_expires() {
        let start = date("2026-12-01");
        let s = evaluate(start, start, date("2026-12-01"), 14);
        assert_eq!(s.days_used, 0);
        assert_eq!(s.days_left, 14);
        assert_eq!(s.expires_on, "2026-12-14");
        assert!(!s.expired());
        assert!(!s.warn());

        // 12-01 为第 1 天，12-13 为第 13 天：剩余 2 天进入提醒区间
        let warn = evaluate(start, start, date("2026-12-13"), 14);
        assert_eq!(warn.days_left, 2);
        assert!(warn.warn());
        assert!(!warn.expired());

        let expired = evaluate(start, start, date("2026-12-15"), 14);
        assert_eq!(expired.days_left, 0);
        assert!(expired.expired());
        // 到期后继续使用，剩余天数不会变成负数
        let later = evaluate(start, start, date("2027-03-01"), 14);
        assert_eq!(later.days_left, 0);
        assert!(later.expired());
    }

    #[test]
    fn clock_rollback_does_not_extend_trial() {
        let start = date("2026-12-01");
        // last_seen 已经到 12-10，即使把系统时间回拨到 12-02 也按 12-10 计算
        let s = evaluate(start, date("2026-12-10"), date("2026-12-02"), 14);
        assert_eq!(s.days_used, 9);
        assert_eq!(s.days_left, 5);
    }

    #[test]
    fn signature_detects_tampering() {
        let sig = signature("AAAA-0000", "2026-12-01", "2026-12-01");
        assert_eq!(sig.len(), 64);
        assert_ne!(sig, signature("AAAA-0000", "2026-12-02", "2026-12-02"));
        assert_ne!(signature("AAAA-0000", "x", "y"), signature("BBBB-1111", "x", "y"));
    }

    #[test]
    fn audit_scan_uses_earliest_trial_start() {
        let text = "2026-12-02 10:00:00 trial_start=2026-12-02 #aa\n\
                    2026-12-05 10:00:00 trial_start=2026-12-05 #bb\n\
                    2026-12-06 10:00:00 其它日志\n";
        assert_eq!(scan_audit_text(text), Some(date("2026-12-02")));
        assert_eq!(scan_audit_text("没有任何记录"), None);
        // 删除 trial.json 后取 config.json 与审计日志中更早的起点
        assert_eq!(
            min_date(Some(date("2026-12-02")), Some(date("2026-01-01"))),
            Some(date("2026-01-01"))
        );
        assert_eq!(min_date(None, Some(date("2026-01-01"))), Some(date("2026-01-01")));
        assert_eq!(min_date(None, None), None);
    }

    #[test]
    fn restricted_flag_roundtrip() {
        set_restricted(false);
        assert!(!restricted());
        set_restricted(true);
        assert!(restricted());
        set_restricted(false);
    }
}

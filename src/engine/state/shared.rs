//! 后台线程与 UI 共享状态 / Shared runtime state

use std::collections::{HashMap, HashSet, VecDeque};

use crate::config::load_settings_with_warnings;
use crate::domain::constants::limits::{DEDUP_CAPACITY, HISTORY_INITIAL, MAX_ALERTS, MAX_AUTO_LOG};
use crate::services::audit::append_audit;
use crate::util::time::now_hms;
use crate::domain::{
    Alert, CheckItem, ConnInfo, Decision, EventInfo, FlowChain, KeyFinding, ProcActivity,
    ProcEvent, ProcInfo, ServiceInfo, Settings, Severity, SystemPosture,
};

/// 后台线程与 UI 共享的状态
/// ESF 实时事件流统计（供界面展示）
#[derive(Clone, Debug, Default)]
pub struct EsfStats {
    pub processed: u64,
    pub errors: u64,
    pub exec_events: u64,
    pub file_events: u64,
    pub auth_allowed: u64,
    pub auth_denied: u64,
    pub last_event_at: String,
}

impl EsfStats {
    pub fn touch(&mut self) {
        self.last_event_at = chrono::Local::now().format("%H:%M:%S").to_string();
    }

    pub fn summary(&self) -> String {
        if self.processed == 0 && self.errors == 0 && self.last_event_at.is_empty() {
            return "未接入事件流".into();
        }
        format!(
            "处理 {} 条 · exec {} · 文件 {} · allow {} · deny {} · 错误 {} · 最近 {}",
            self.processed,
            self.exec_events,
            self.file_events,
            self.auth_allowed,
            self.auth_denied,
            self.errors,
            if self.last_event_at.is_empty() {
                "-"
            } else {
                &self.last_event_at
            }
        )
    }
}

pub struct Shared {
    pub procs: Vec<ProcInfo>,
    /// 最近一次采集的进程活动指标（与 procs 按 PID 关联）
    pub activities: Vec<ProcActivity>,
    pub conns: Vec<ConnInfo>,
    pub services: Vec<ServiceInfo>,
    pub raw_events: Vec<EventInfo>,
    pub alerts: Vec<Alert>,
    pub danger_pids: HashSet<u32>,
    pub danger_reason: HashMap<u32, String>,
    pub risk: u8,
    pub history: Vec<u8>,
    pub last_scan: String,
    pub scan_count: u64,
    pub file_rate: usize,
    pub file_total: u64,
    pub file_suspicious: u64,
    pub last_file_hit: String,
    pub auto_log: Vec<String>,
    pub settings: Settings,
    pub collect_error: String,
    pub collect_warning: String,
    pub watcher_status: String,
    pub canary_count: usize,
    /// 已部署蜜罐诱饵列表（供界面查看与状态展示）
    pub canaries: Vec<crate::domain::CanaryInfo>,
    /// 正在使用摄像头 / 麦克风 / 录屏的程序（隐私防护维护，桌面小盾展示）
    pub sensors_active: Vec<crate::engine::detect::sensor_use::SensorUse>,
    pub checks: Vec<CheckItem>,
    pub posture: Option<SystemPosture>,
    pub posture_at: String,
    pub posture_error: String,
    pub flow_chains: Vec<FlowChain>,
    /// 带 TTL 的封禁决策（Decision / Bouncer）
    pub decisions: Vec<Decision>,
    pub next_decision_id: u64,
    /// 云端威胁情报存储（IOC 列表与 API 查询缓存）
    pub intel: crate::services::intel::IntelStore,
    /// 威胁情报状态摘要（供 UI 展示）
    pub intel_status: String,
    /// 最近一次本地中招排查报告
    pub intel_scan: Option<crate::engine::scan::intel_scan::LocalIntelReport>,
    /// 本地中招排查是否进行中
    pub intel_scan_running: bool,
    /// 补丁扫描 / 安装状态
    pub patch_status: crate::domain::PatchStatus,
    /// 上次自动打补丁尝试时间（Unix 秒，用于周期冷却）
    pub auto_patch_last_attempt: u64,
    /// SQLite 事件存储（可选，演示/关闭/打开失败时为 None）
    pub store: Option<crate::services::store::EventStore>,
    /// SQLite 事件存储状态摘要（供 UI 展示）
    pub sqlite_status: String,
    /// ESF 事件流处理统计
    pub esf_stats: EsfStats,
    /// ESF fork 事件维护的 PID → 父 PID 映射（用于告警中的进程链展示）
    pub esf_parents: HashMap<u32, u32>,
    /// 原生 ESF helper 连接与运行状态
    pub esf_native_status: String,
    /// 活动异常连续命中计数（规则:pid → 连续采样次数），用于抑制瞬时峰值误报
    pub activity_streaks: HashMap<String, u8>,
    /// ESF 最近事件环形缓冲，供「进程行为」时间线按 PID 过滤
    pub esf_events: VecDeque<ProcEvent>,
    /// 本地病毒库（哈希特征 + 文本规则 + 勒索后缀）
    pub virus: crate::domain::VirusDb,
    /// 最近一次病毒库扫描的命中记录
    pub virus_hits: Vec<crate::domain::VirusHit>,
    /// 保险箱托管业务运行状态（按服务名）
    pub vault_states: Vec<crate::domain::VaultServiceState>,
    /// 保险箱最近一次操作结果提示
    pub vault_message: String,
    /// 内存取证提取到的疑似密钥（按时间倒序，供「响应记录 / 进程行为」展示）
    pub key_findings: Vec<KeyFinding>,
    /// 最近一次密钥提取结果提示
    pub key_message: String,
    /// 用密钥试解成功的密文文件（按时间倒序）
    pub recoveries: Vec<crate::domain::RecoveryResult>,
    /// 最近一次试解结果提示
    pub recovery_message: String,
    /// 已知明文 / keystream 复用分析提示
    pub ks_message: String,
    /// keystream 复用命中的文件
    pub ks_hits: Vec<crate::domain::ReuseHit>,
    /// ECB 重复块线索
    pub ks_ecb_hits: Vec<crate::domain::EcbHit>,
    /// 首块（IV）复用线索
    pub ks_iv_hits: Vec<crate::domain::IvHit>,
    /// 勒索家族识别提示
    pub family_message: String,
    /// 候选勒索家族（按得分降序）
    pub family_candidates: Vec<crate::domain::FamilyCandidate>,
    /// 备份与快照检查提示
    pub backup_message: String,
    /// 可用本地快照
    pub backup_items: Vec<crate::domain::SnapshotItem>,
    /// 云同步目录提示
    pub backup_clouds: Vec<crate::domain::CloudHint>,
    /// DLL 劫持 / proxy DLL 检测提示
    pub dllhijack_message: String,
    /// DLL 劫持命中的文件（按时间倒序）
    pub dllhijack_findings: Vec<crate::domain::DllFinding>,
    /// 最近一次静态扫描解析的 DLL 数
    pub dllhijack_scanned: usize,
    seen: HashSet<String>,
    next_id: u64,
}

impl Shared {
    /// 测试用：演示模式（不写真实数据目录），防护开、通知关、不自动挂起 / 结束进程，告警与日志清空
    #[cfg(test)]
    pub fn armed_for_test() -> std::sync::Arc<std::sync::Mutex<Shared>> {
        let mut s = Shared::new(true);
        s.settings.shield_enabled = true;
        s.settings.notify_enabled = false;
        s.settings.auto_suspend = false;
        s.settings.auto_kill = false;
        s.alerts.clear();
        s.auto_log.clear();
        std::sync::Arc::new(std::sync::Mutex::new(s))
    }

    pub fn new(demo: bool) -> Self {
        let (mut settings, mut warnings) = load_settings_with_warnings();
        if demo {
            settings.demo = true;
        }
        let intel = crate::services::intel::load_store();
        let intel_status = intel.summary();
        // SQLite 事件存储：关闭、演示模式不落盘；打开失败回退内存并记录状态
        let store_path = crate::services::store::events_db_path();
        let (store, sqlite_status, restored_alerts) = if demo || !settings.sqlite_enabled {
            (
                None,
                if demo {
                    "演示模式不写入数据库".to_string()
                } else {
                    "已关闭".to_string()
                },
                Vec::new(),
            )
        } else {
            match crate::services::store::EventStore::open(&store_path, settings.event_retention_days) {
                Ok(st) => {
                    let alerts = st.load_recent(MAX_ALERTS).unwrap_or_default();
                    let status = format!(
                        "已启用 · {} 条历史告警 · {}",
                        alerts.len(),
                        store_path.display()
                    );
                    (Some(st), status, alerts)
                }
                Err(e) => (
                    None,
                    format!("SQLite 不可用，已回退内存：{e}"),
                    Vec::new(),
                ),
            }
        };
        let next_id = restored_alerts.iter().map(|a| a.id).max().unwrap_or(0);
        let mut s = Self {
            procs: Vec::new(),
            activities: Vec::new(),
            conns: Vec::new(),
            services: Vec::new(),
            raw_events: Vec::new(),
            alerts: restored_alerts,
            danger_pids: HashSet::new(),
            danger_reason: HashMap::new(),
            risk: 0,
            history: vec![0; HISTORY_INITIAL],
            last_scan: String::new(),
            scan_count: 0,
            file_rate: 0,
            file_total: 0,
            file_suspicious: 0,
            last_file_hit: String::new(),
            auto_log: Vec::new(),
            settings,
            collect_error: String::new(),
            collect_warning: String::new(),
            watcher_status: String::new(),
            canary_count: 0,
            canaries: Vec::new(),
            sensors_active: Vec::new(),
            checks: Vec::new(),
            posture: None,
            posture_at: String::new(),
            posture_error: String::new(),
            flow_chains: Vec::new(),
            decisions: Vec::new(),
            next_decision_id: 0,
            intel,
            intel_status,
            intel_scan: None,
            intel_scan_running: false,
            patch_status: crate::domain::PatchStatus::idle(),
            auto_patch_last_attempt: 0,
            store,
            sqlite_status,
            esf_stats: EsfStats::default(),
            esf_parents: HashMap::new(),
            esf_native_status: String::new(),
            activity_streaks: HashMap::new(),
            esf_events: VecDeque::new(),
            virus: crate::engine::scan::virusdb::load(),
            virus_hits: Vec::new(),
            vault_states: Vec::new(),
            vault_message: String::new(),
            key_findings: Vec::new(),
            key_message: String::new(),
            recoveries: Vec::new(),
            recovery_message: String::new(),
            ks_message: String::new(),
            ks_hits: Vec::new(),
            ks_ecb_hits: Vec::new(),
            ks_iv_hits: Vec::new(),
            family_message: String::new(),
            family_candidates: Vec::new(),
            backup_message: String::new(),
            backup_items: Vec::new(),
            backup_clouds: Vec::new(),
            dllhijack_message: String::new(),
            dllhijack_findings: Vec::new(),
            dllhijack_scanned: 0,
            seen: HashSet::new(),
            next_id,
        };
        for w in warnings.drain(..) {
            s.log(format!("配置校验: {w}"));
        }
        crate::domain::refresh_risk(&mut s);
        s
    }

    /// 写入一条告警（同 dedup_key 只告警一次）
    #[allow(clippy::too_many_arguments)]
    pub fn raise(
        &mut self,
        severity: Severity,
        category: &str,
        title: &str,
        detail: &str,
        pid: Option<u32>,
        ip: Option<String>,
        dedup: String,
    ) -> Option<u64> {
        self.raise_tagged(severity, category, title, detail, pid, ip, dedup, Vec::new())
    }

    /// 写入一条带 MITRE ATT&CK 技术标签的告警（同 dedup_key 只告警一次）
    #[allow(clippy::too_many_arguments)]
    /// 该去重键是否已告警过（需要在告警前执行处置的场景用，避免重复处置）
    pub fn already_raised(&self, dedup: &str) -> bool {
        self.seen.contains(dedup)
    }

    /// 写入告警，新增时顺带刷新风险分：检测循环之外的传感器上报都用它
    /// （防护关闭、去重命中时返回 None，不必在调用前另行检查）
    #[allow(clippy::too_many_arguments)]
    pub fn raise_scored(
        &mut self,
        severity: Severity,
        category: &str,
        title: &str,
        detail: &str,
        pid: Option<u32>,
        ip: Option<String>,
        dedup: String,
        attack: Vec<String>,
    ) -> Option<u64> {
        let id = self.raise_tagged(severity, category, title, detail, pid, ip, dedup, attack)?;
        crate::domain::refresh_risk(self);
        Some(id)
    }

    pub fn raise_tagged(
        &mut self,
        severity: Severity,
        category: &str,
        title: &str,
        detail: &str,
        pid: Option<u32>,
        ip: Option<String>,
        dedup: String,
        attack: Vec<String>,
    ) -> Option<u64> {
        if !self.settings.shield_enabled {
            return None;
        }
        if self.seen.contains(&dedup) {
            return None;
        }
        // 去重集合不跨重启：同级别、同标题、同详情的告警尚未处理时不再重复写入（如每次自检都发现的同一问题）
        if self
            .alerts
            .iter()
            .any(|a| !a.acknowledged && a.severity == severity && a.title == title && a.detail == detail)
        {
            self.seen.insert(dedup);
            return None;
        }
        // 限制去重集合容量，避免长期运行内存无限增长
        if self.seen.len() > DEDUP_CAPACITY {
            self.seen.clear();
        }
        self.seen.insert(dedup);
        self.next_id += 1;
        let id = self.next_id;
        let alert = Alert {
            id,
            time: now_hms(),
            severity,
            category: category.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
            pid,
            ip,
            auto_action: String::new(),
            acknowledged: false,
            attack,
        };
        let notify_settings = if self.settings.notify_enabled {
            Some(self.settings.clone())
        } else {
            None
        };
        self.alerts.insert(0, alert.clone());
        if self.alerts.len() > MAX_ALERTS {
            self.alerts.truncate(MAX_ALERTS);
        }
        let mut store_err: Option<String> = None;
        if let Some(st) = &self.store {
            if let Err(e) = st.insert_alert(&alert) {
                store_err = Some(e);
            }
        }
        if let Some(e) = store_err {
            self.sqlite_status = format!("写入失败，已保留内存态：{e}");
            self.log(format!("SQLite 事件写入失败: {e}"));
        } else if let Some(st) = &self.store {
            let n = st.count_alerts().unwrap_or(0);
            self.sqlite_status = format!("已启用 · {n} 条告警 · {}", st.path().display());
        }
        self.log(format!("[{}] {} - {}", severity.label(), title, detail));
        if let Some(st) = notify_settings {
            crate::services::notify::maybe_notify(&st, &alert);
        }
        Some(id)
    }

    /// 清空全部安全事件（内存与 SQLite），返回清掉的条数；告警编号继续递增不复用
    pub fn clear_alerts(&mut self) -> usize {
        let n = self.alerts.len();
        self.alerts.clear();
        self.seen.clear();
        if let Some(st) = &self.store {
            match st.clear_alerts() {
                Ok(_) => self.sqlite_status = format!("已启用 · 0 条告警 · {}", st.path().display()),
                Err(e) => self.sqlite_status = format!("清空失败：{e}"),
            }
        }
        crate::domain::refresh_risk(self);
        self.log(format!("已清空全部安全事件（{n} 条）"));
        n
    }

    /// 更新告警确认状态并同步 SQLite
    pub fn set_alert_ack(&mut self, id: u64, ack: bool) {
        if let Some(a) = self.alerts.iter_mut().find(|x| x.id == id) {
            a.acknowledged = ack;
        }
        let mut err = None;
        if let Some(st) = &self.store {
            if let Err(e) = st.set_ack(id, ack) {
                err = Some(e);
            }
        }
        if let Some(e) = err {
            self.sqlite_status = format!("状态同步失败：{e}");
        }
    }

    /// 更新告警自动处置结果并同步 SQLite
    pub fn set_alert_auto_action(&mut self, id: u64, action: &str) {
        if let Some(a) = self.alerts.iter_mut().find(|x| x.id == id) {
            a.auto_action = action.to_string();
        }
        let mut err = None;
        if let Some(st) = &self.store {
            if let Err(e) = st.set_auto_action(id, action) {
                err = Some(e);
            }
        }
        if let Some(e) = err {
            self.sqlite_status = format!("处置结果同步失败：{e}");
        }
    }

    /// 立即按配置保留天数清理 SQLite 过期事件，返回 (删除条数, 当前告警数)
    pub fn prune_event_store(&mut self) -> Result<(usize, u64), String> {
        let days = self.settings.event_retention_days;
        let st = self.store.as_ref().ok_or_else(|| "SQLite 事件存储未启用".to_string())?;
        let removed = st.prune(days)?;
        let count = st.count_alerts()?;
        self.sqlite_status = format!("已启用 · {count} 条告警 · {}", st.path().display());
        Ok((removed, count))
    }

    pub fn log(&mut self, msg: String) {
        let entry = format!("{} {}", now_hms(), msg);
        // 演示模式不写审计日志，避免演示数据污染真实取证记录（append_audit 自带完整时间戳）
        if !self.settings.demo {
            append_audit(&msg);
        }
        self.auto_log.push(entry);
        if self.auto_log.len() > MAX_AUTO_LOG {
            let overflow = self.auto_log.len() - MAX_AUTO_LOG;
            self.auto_log.drain(0..overflow);
        }
    }

    /// 追加内存密钥提取结果（最新在前，按算法 + 密钥去重，最多保留 64 条）
    pub fn push_key_findings(&mut self, mut items: Vec<KeyFinding>) {
        items.reverse();
        for f in items {
            if self
                .key_findings
                .iter()
                .any(|x| x.algorithm == f.algorithm && x.key_hex == f.key_hex && x.pid == f.pid)
            {
                continue;
            }
            self.key_findings.insert(0, f);
        }
        if self.key_findings.len() > 64 {
            self.key_findings.truncate(64);
        }
    }

    /// 追加密钥试解结果（最新在前，按密文路径 + 解密链去重，最多保留 32 条）
    pub fn push_recoveries(&mut self, mut items: Vec<crate::domain::RecoveryResult>) {
        items.reverse();
        for r in items {
            let dup = self
                .recoveries
                .iter()
                .any(|x| x.path == r.path && x.chain() == r.chain());
            if !dup {
                self.recoveries.insert(0, r);
            }
        }
        if self.recoveries.len() > 32 {
            self.recoveries.truncate(32);
        }
    }

    /// 写入已知明文分析结果（覆盖式：界面只展示最近一次）
    pub fn set_keystream_analysis(&mut self, analysis: &crate::domain::KnownPlainAnalysis) {
        self.ks_message = analysis.message.clone();
        self.ks_hits = analysis.hits.clone();
        self.ks_ecb_hits = analysis.ecb_hits.clone();
        self.ks_iv_hits = analysis.iv_hits.clone();
    }

    /// 写入家族识别结果（覆盖式：界面只展示最近一次）
    pub fn set_family_report(&mut self, report: &crate::domain::FamilyReport) {
        self.family_message = report.message.clone();
        self.family_candidates = report.candidates.clone();
    }

    /// 写入备份与快照检查结果（覆盖式）
    pub fn set_backup_report(&mut self, report: &crate::domain::BackupReport) {
        self.backup_message = report.message.clone();
        self.backup_items = report.items.clone();
        self.backup_clouds = report.clouds.clone();
    }

}

#[cfg(test)]
mod dedup_tests {
    use super::*;

    #[test]
    fn clear_alerts_empties_and_allows_new_alerts() {
        let mut s = Shared::new(true);
        s.settings.shield_enabled = true;
        s.settings.notify_enabled = false;
        s.alerts.clear();
        let a = s.raise(Severity::High, "测试", "事件一", "详情", None, None, "k1".into()).unwrap();
        s.raise(Severity::Critical, "测试", "事件二", "详情", None, None, "k2".into());
        assert_eq!(s.clear_alerts(), 2);
        assert!(s.alerts.is_empty());
        // 清空后同一问题再次出现会重新告警，编号不复用
        let b = s.raise(Severity::High, "测试", "事件一", "详情", None, None, "k1".into()).unwrap();
        assert!(b > a);
    }

    /// 去重集合不跨重启：未处理的同一告警（同级别、标题、详情）不再重复写入；处理后再出现会重新告警
    #[test]
    fn unacknowledged_identical_alert_is_not_raised_twice() {
        let mut s = Shared::new(true);
        s.settings.shield_enabled = true;
        s.alerts.clear();
        let first = s.raise(Severity::High, "安全自检", "防火墙未启用", "socketfilterfw 显示未开启", None, None, "run1".into());
        assert!(first.is_some());
        // 模拟重启：去重键不同
        let again = s.raise(Severity::High, "安全自检", "防火墙未启用", "socketfilterfw 显示未开启", None, None, "run2".into());
        assert!(again.is_none(), "未处理的同一告警不应重复写入");
        assert_eq!(s.alerts.iter().filter(|a| a.title == "防火墙未启用").count(), 1);
        // 详情不同（如不同进程）照常告警
        assert!(s
            .raise(Severity::High, "安全自检", "防火墙未启用", "另一台卷", None, None, "run3".into())
            .is_some());
        // 已处理后再次出现：重新告警
        for a in s.alerts.iter_mut() {
            a.acknowledged = true;
        }
        assert!(s
            .raise(Severity::High, "安全自检", "防火墙未启用", "socketfilterfw 显示未开启", None, None, "run4".into())
            .is_some());
    }
}

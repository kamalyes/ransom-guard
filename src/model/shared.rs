//! 后台线程与 UI 共享状态 / Shared runtime state

use std::collections::{HashMap, HashSet, VecDeque};

use crate::config::load_settings_with_warnings;
use crate::constants::limits::{DEDUP_CAPACITY, HISTORY_INITIAL, MAX_ALERTS, MAX_AUTO_LOG};
use crate::core::audit::append_audit;
use crate::core::util::time::now_hms;
use crate::model::{
    Alert, CheckItem, ConnInfo, Decision, EventInfo, FlowChain, KeyFinding, ProcActivity,
    ProcBehavior, ProcEvent, ProcInfo, ServiceInfo, Settings, Severity, SystemPosture,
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
    pub canaries: Vec<crate::model::CanaryInfo>,
    pub checks: Vec<CheckItem>,
    pub posture: Option<SystemPosture>,
    pub posture_at: String,
    pub posture_error: String,
    pub flow_chains: Vec<FlowChain>,
    /// 带 TTL 的封禁决策（Decision / Bouncer）
    pub decisions: Vec<Decision>,
    pub next_decision_id: u64,
    /// 云端威胁情报存储（IOC 列表与 API 查询缓存）
    pub intel: crate::core::intel::IntelStore,
    /// 威胁情报状态摘要（供 UI 展示）
    pub intel_status: String,
    /// 最近一次本地中招排查报告
    pub intel_scan: Option<crate::core::intel_scan::LocalIntelReport>,
    /// 本地中招排查是否进行中
    pub intel_scan_running: bool,
    /// 补丁扫描 / 安装状态
    pub patch_status: crate::model::PatchStatus,
    /// 上次自动打补丁尝试时间（Unix 秒，用于周期冷却）
    pub auto_patch_last_attempt: u64,
    /// SQLite 事件存储（可选，演示/关闭/打开失败时为 None）
    pub store: Option<crate::core::store::EventStore>,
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
    /// 进程行为画像（「进程行为」页签按需采集结果）
    pub behavior: Option<ProcBehavior>,
    /// 进程行为采集是否进行中
    pub behavior_running: bool,
    /// ESF 最近事件环形缓冲，供「进程行为」时间线按 PID 过滤
    pub esf_events: VecDeque<ProcEvent>,
    /// 本地病毒库（哈希特征 + 文本规则 + 勒索后缀）
    pub virus: crate::model::VirusDb,
    /// 最近一次病毒库扫描的命中记录
    pub virus_hits: Vec<crate::model::VirusHit>,
    /// 病毒库扫描是否进行中
    pub virus_scanning: bool,
    /// 病毒库最近一次操作结果提示
    pub virus_message: String,
    /// 保险箱托管业务运行状态（按服务名）
    pub vault_states: Vec<crate::model::VaultServiceState>,
    /// 保险箱最近一次操作结果提示
    pub vault_message: String,
    /// 内存取证提取到的疑似密钥（按时间倒序，供「响应记录 / 进程行为」展示）
    pub key_findings: Vec<KeyFinding>,
    /// 最近一次密钥提取结果提示
    pub key_message: String,
    /// 用密钥试解成功的密文文件（按时间倒序）
    pub recoveries: Vec<crate::model::RecoveryResult>,
    /// 最近一次试解结果提示
    pub recovery_message: String,
    /// 已知明文 / keystream 复用分析提示
    pub ks_message: String,
    /// keystream 复用命中的文件
    pub ks_hits: Vec<crate::model::ReuseHit>,
    /// ECB 重复块线索
    pub ks_ecb_hits: Vec<crate::model::EcbHit>,
    /// 首块（IV）复用线索
    pub ks_iv_hits: Vec<crate::model::IvHit>,
    /// 勒索家族识别提示
    pub family_message: String,
    /// 候选勒索家族（按得分降序）
    pub family_candidates: Vec<crate::model::FamilyCandidate>,
    /// 备份与快照检查提示
    pub backup_message: String,
    /// 可用本地快照
    pub backup_items: Vec<crate::model::SnapshotItem>,
    /// 云同步目录提示
    pub backup_clouds: Vec<crate::model::CloudHint>,
    /// DLL 劫持 / proxy DLL 检测提示
    pub dllhijack_message: String,
    /// DLL 劫持命中的文件（按时间倒序）
    pub dllhijack_findings: Vec<crate::model::DllFinding>,
    /// 最近一次静态扫描解析的 DLL 数
    pub dllhijack_scanned: usize,
    /// 最近一次系统安全审计（登录 / 开机 / 失败登录）
    pub sysaudit: Option<crate::model::SysAuditReport>,
    /// 安全审计状态提示
    pub sysaudit_message: String,
    /// 安全审计是否进行中
    pub sysaudit_running: bool,
    /// C3RB3R 应急恢复提示
    pub rescue_message: String,
    /// 最近一次 588 字节尾部布局检查结果
    pub rescue_footer: Option<crate::model::RescueFooterReport>,
    /// 最近一次严格副本解密结果
    pub rescue_decrypt: Option<crate::model::RescueDecryptReport>,
    /// 最近一次内存 / 转储密钥候选扫描结果
    pub rescue_scan: Option<crate::model::RescueKeyScanReport>,
    /// 最近一次证据封存结果
    pub seal_report: Option<crate::model::SealReport>,
    /// 最近一次证据封存校验结果
    pub seal_verify: Option<crate::model::SealVerifyReport>,
    /// 最近一次固定指示器扫描结果
    pub indicator_report: Option<crate::model::IndicatorReport>,
    seen: HashSet<String>,
    next_id: u64,
}

impl Shared {
    pub fn new(demo: bool) -> Self {
        let (mut settings, mut warnings) = load_settings_with_warnings();
        if demo {
            settings.demo = true;
        }
        let intel = crate::core::intel::load_store();
        let intel_status = intel.summary();
        // SQLite 事件存储：关闭、演示模式不落盘；打开失败回退内存并记录状态
        let store_path = crate::core::store::events_db_path();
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
            match crate::core::store::EventStore::open(&store_path, settings.event_retention_days) {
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
            patch_status: crate::model::PatchStatus::idle(),
            auto_patch_last_attempt: 0,
            store,
            sqlite_status,
            esf_stats: EsfStats::default(),
            esf_parents: HashMap::new(),
            esf_native_status: String::new(),
            activity_streaks: HashMap::new(),
            behavior: None,
            behavior_running: false,
            esf_events: VecDeque::new(),
            virus: crate::core::virusdb::load(),
            virus_hits: Vec::new(),
            virus_scanning: false,
            virus_message: String::new(),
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
            sysaudit: None,
            sysaudit_message: String::new(),
            sysaudit_running: false,
            rescue_message: String::new(),
            rescue_footer: None,
            rescue_decrypt: None,
            rescue_scan: None,
            seal_report: None,
            seal_verify: None,
            indicator_report: None,
            seen: HashSet::new(),
            next_id,
        };
        for w in warnings.drain(..) {
            s.log(format!("配置校验: {w}"));
        }
        crate::model::refresh_risk(&mut s);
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
            crate::core::notify::maybe_notify(&st, &alert);
        }
        Some(id)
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
    pub fn push_recoveries(&mut self, mut items: Vec<crate::model::RecoveryResult>) {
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
    pub fn set_keystream_analysis(&mut self, analysis: &crate::model::KnownPlainAnalysis) {
        self.ks_message = analysis.message.clone();
        self.ks_hits = analysis.hits.clone();
        self.ks_ecb_hits = analysis.ecb_hits.clone();
        self.ks_iv_hits = analysis.iv_hits.clone();
    }

    /// 写入家族识别结果（覆盖式：界面只展示最近一次）
    pub fn set_family_report(&mut self, report: &crate::model::FamilyReport) {
        self.family_message = report.message.clone();
        self.family_candidates = report.candidates.clone();
    }

    /// 写入备份与快照检查结果（覆盖式）
    pub fn set_backup_report(&mut self, report: &crate::model::BackupReport) {
        self.backup_message = report.message.clone();
        self.backup_items = report.items.clone();
        self.backup_clouds = report.clouds.clone();
    }

    /// 写入 C3RB3R 尾部布局检查结果
    pub fn set_rescue_footer(&mut self, report: &crate::model::RescueFooterReport) {
        self.rescue_message = format!("布局检查完成：{}", report.summary());
        self.rescue_footer = Some(report.clone());
    }

    /// 写入 C3RB3R 严格副本解密结果
    pub fn set_rescue_decrypt(&mut self, report: &crate::model::RescueDecryptReport) {
        self.rescue_message = format!("副本解密完成：{}", report.summary());
        self.rescue_decrypt = Some(report.clone());
    }

    /// 写入 C3RB3R 内存密钥候选扫描结果
    pub fn set_rescue_scan(&mut self, report: &crate::model::RescueKeyScanReport) {
        self.rescue_message = report.message.clone();
        self.rescue_scan = Some(report.clone());
    }

    /// 写入证据封存结果
    pub fn set_seal_report(&mut self, report: &crate::model::SealReport) {
        self.rescue_message = report.message.clone();
        self.seal_report = Some(report.clone());
    }

    /// 写入证据封存校验结果
    pub fn set_seal_verify(&mut self, report: &crate::model::SealVerifyReport) {
        self.rescue_message = report.message.clone();
        self.seal_verify = Some(report.clone());
    }

    /// 写入固定指示器扫描结果
    pub fn set_indicator_report(&mut self, report: &crate::model::IndicatorReport) {
        let hits = report.hits.len();
        let path = report
            .report_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.rescue_message = format!(
            "固定指示器扫描 {}：命中 {hits} 条{}",
            report.file.display(),
            if path.is_empty() {
                String::new()
            } else {
                format!(" · 报告 {path}")
            }
        );
        self.indicator_report = Some(report.clone());
    }
}

//! 界面后台任务状态 / UI background task state
//!
//! 病毒库更新、进程行为采集、安全审计、应急恢复与证据封存都是界面发起的后台任务，
//! 它们的进度与结果只给界面看，不属于引擎状态，因此不放在 [`Shared`](crate::engine::state::Shared)。
//!
//! 加锁顺序约定：需要同时持有时先 `Shared` 后 `UiTasks`，避免死锁。

use crate::domain::ProcBehavior;

#[derive(Default)]
pub struct UiTasks {
    /// 进程行为采集是否进行中
    pub behavior_running: bool,
    /// 进程行为画像（「进程行为」页签按需采集结果）
    pub behavior: Option<ProcBehavior>,
    /// 病毒库最近一次操作结果提示
    pub virus_message: String,
    /// 安全审计状态提示
    pub sysaudit_message: String,
    /// 安全审计是否进行中
    pub sysaudit_running: bool,
    /// 最近一次系统安全审计（登录 / 开机 / 失败登录）
    pub sysaudit: Option<crate::domain::SysAuditReport>,
    /// C3RB3R 应急恢复提示
    pub rescue_message: String,
    /// 最近一次 588 字节尾部布局检查结果
    pub rescue_footer: Option<crate::domain::RescueFooterReport>,
    /// 最近一次严格副本解密结果
    pub rescue_decrypt: Option<crate::domain::RescueDecryptReport>,
    /// 最近一次内存 / 转储密钥候选扫描结果
    pub rescue_scan: Option<crate::domain::RescueKeyScanReport>,
    /// 最近一次证据封存结果
    pub seal_report: Option<crate::domain::SealReport>,
    /// 最近一次证据封存校验结果
    pub seal_verify: Option<crate::domain::SealVerifyReport>,
    /// 最近一次固定指示器扫描结果
    pub indicator_report: Option<crate::domain::IndicatorReport>,
    /// 文件粉碎是否进行中、进度（文件数, 字节）与最近结果
    pub shred_running: bool,
    pub shred_progress: (usize, u64),
    pub shred_report: Option<crate::engine::respond::shred::ShredReport>,
    /// 启动项管理：当前启动项（None 表示尚未读取）、禁用记录、读取中
    pub startup_items: Option<Vec<crate::engine::detect::startup_watch::StartupItem>>,
    pub startup_disabled: Vec<crate::engine::respond::startup::Disabled>,
    pub startup_loading: bool,
    /// 隐私权限：最近一次读取结果（None 表示尚未读取）、读取中
    pub privacy_report: Option<crate::platform::tcc::Report>,
    pub privacy_loading: bool,
}

impl UiTasks {
    /// 写入 C3RB3R 尾部布局检查结果
    pub fn set_rescue_footer(&mut self, report: &crate::domain::RescueFooterReport) {
        self.rescue_message = format!("布局检查完成：{}", report.summary());
        self.rescue_footer = Some(report.clone());
    }

    /// 写入 C3RB3R 严格副本解密结果
    pub fn set_rescue_decrypt(&mut self, report: &crate::domain::RescueDecryptReport) {
        self.rescue_message = format!("副本解密完成：{}", report.summary());
        self.rescue_decrypt = Some(report.clone());
    }

    /// 写入 C3RB3R 内存密钥候选扫描结果
    pub fn set_rescue_scan(&mut self, report: &crate::domain::RescueKeyScanReport) {
        self.rescue_message = report.message.clone();
        self.rescue_scan = Some(report.clone());
    }

    /// 写入证据封存结果
    pub fn set_seal_report(&mut self, report: &crate::domain::SealReport) {
        self.rescue_message = report.message.clone();
        self.seal_report = Some(report.clone());
    }

    /// 写入证据封存校验结果
    pub fn set_seal_verify(&mut self, report: &crate::domain::SealVerifyReport) {
        self.rescue_message = report.message.clone();
        self.seal_verify = Some(report.clone());
    }

    /// 写入固定指示器扫描结果
    pub fn set_indicator_report(&mut self, report: &crate::domain::IndicatorReport) {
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

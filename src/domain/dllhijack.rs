//! DLL 劫持 / proxy DLL（转发导出）检测结果 / DLL hijack detection
//!
//! 判定只依赖可复核的静态事实：文件名、所在目录、PE 导出表里的函数数与转发表数、
//! 转发目标 DLL、以及（可选）Authenticode 签名状态
//!
//! 纪律：
//! - 签名未校验时 signed 为 None 并写明原因，不猜「已签名 / 未签名」
//! - 只报「同名系统 DLL 但不在系统目录」与「导出以转发为主」两类确定命中的迹象，
//!   其余只要有一条证据不足就不出结论，避免把正常的 shim / 兼容层 DLL 全部报警

use std::path::PathBuf;

use crate::domain::Severity;

/// 一个可疑 DLL 的判定结果
#[derive(Clone, Debug, PartialEq)]
pub struct DllFinding {
    /// 文件路径
    pub path: PathBuf,
    /// 文件名（小写，便于与系统 DLL 名比对）
    pub name: String,
    /// 所在目录（小写）
    pub dir: String,
    /// 判定类型标识：shadow_system_dll / proxy_forwarder / shadow_proxy
    pub kind: String,
    /// 判定类型的中文展示名
    pub label: String,
    pub severity: Severity,
    /// 证据列表（人类可读，可逐条复核）
    pub evidence: Vec<String>,
    /// 导出函数总数
    pub exports: usize,
    /// 其中转发（forwarder）函数数
    pub forwarders: usize,
    /// 转发目标 DLL 名（去重，最多 5 个）
    pub targets: Vec<String>,
    /// Authenticode 签名：None 表示未校验
    pub signed: Option<bool>,
    /// 补充说明（如「实时事件不做签名校验」「PE 解析失败原因」）
    pub note: String,
}

impl Default for DllFinding {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            name: String::new(),
            dir: String::new(),
            kind: String::new(),
            label: String::new(),
            severity: Severity::Medium,
            evidence: Vec::new(),
            exports: 0,
            forwarders: 0,
            targets: Vec::new(),
            signed: None,
            note: String::new(),
        }
    }
}

impl DllFinding {
    /// 转发函数占比（四舍五入为百分比）
    pub fn forward_ratio(&self) -> usize {
        if self.exports == 0 {
            return 0;
        }
        self.forwarders * 100 / self.exports
    }

    pub fn signature_label(&self) -> String {
        match self.signed {
            Some(true) => "签名有效".to_string(),
            Some(false) => "签名无效或缺失".to_string(),
            None => "未校验签名".to_string(),
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "[{}] {} · {} · 导出 {} / 转发 {}（{}%）· {}",
            self.severity.label(),
            self.label,
            self.name,
            self.exports,
            self.forwarders,
            self.forward_ratio(),
            self.signature_label()
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.path.display().to_string(),
            "name": self.name,
            "dir": self.dir,
            "kind": self.kind,
            "label": self.label,
            "severity": self.severity.label(),
            "severity_weight": self.severity.weight(),
            "evidence": self.evidence,
            "exports": self.exports,
            "forwarders": self.forwarders,
            "forward_ratio": self.forward_ratio(),
            "targets": self.targets,
            "signed": self.signed,
            "note": self.note,
        })
    }
}

/// 一次静态扫描结果
#[derive(Clone, Debug, Default)]
pub struct DllHijackReport {
    /// 实际扫描的目录
    pub dirs: Vec<String>,
    /// 已解析的 DLL 文件数
    pub scanned: usize,
    /// 跳过数（非 PE / 无导出 / 读取失败）
    pub skipped: usize,
    /// 命中（按级别降序）
    pub findings: Vec<DllFinding>,
    pub report: Option<PathBuf>,
    pub message: String,
}

impl DllHijackReport {
    /// 高危及以上命中数
    pub fn high_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
            .count()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "dll_hijack_proxy_check",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": crate::platform::platform_name(),
            "dirs": self.dirs,
            "scanned": self.scanned,
            "skipped": self.skipped,
            "finding_count": self.findings.len(),
            "high_count": self.high_count(),
            "findings": self.findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
            "message": self.message,
            "notice": "判定基于文件名、目录与 PE 导出表；signed 为 null 表示未校验签名，最终以文件签名与加载链人工复核为准",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_summary_and_json() {
        let f = DllFinding {
            path: PathBuf::from("/tmp/version.dll"),
            name: "version.dll".into(),
            dir: "/tmp".into(),
            kind: "proxy_forwarder".into(),
            label: "proxy DLL（转发导出）".into(),
            severity: Severity::High,
            evidence: vec!["导出 5 个函数，其中 5 个为转发".into()],
            exports: 5,
            forwarders: 5,
            targets: vec!["kernel32.dll".into()],
            signed: None,
            note: "实时事件未做签名校验".into(),
        };
        assert_eq!(f.forward_ratio(), 100);
        assert!(f.summary().contains("[高危]"));
        assert!(f.summary().contains("未校验签名"));
        let v = f.to_json();
        assert_eq!(v["kind"], "proxy_forwarder");
        assert_eq!(v["forward_ratio"], 100);
        assert!(v["signed"].is_null());
    }

    #[test]
    fn report_counts_high_findings() {
        let r = DllHijackReport {
            dirs: vec!["C:/Temp".into()],
            scanned: 12,
            findings: vec![
                DllFinding {
                    severity: Severity::High,
                    ..Default::default()
                },
                DllFinding {
                    severity: Severity::Medium,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(r.high_count(), 1);
        let v = r.to_json();
        assert_eq!(v["kind"], "dll_hijack_proxy_check");
        assert_eq!(v["finding_count"], 2);
        assert_eq!(v["high_count"], 1);
    }

    #[test]
    fn ratio_handles_zero_exports() {
        let f = DllFinding::default();
        assert_eq!(f.forward_ratio(), 0);
        assert_eq!(f.signature_label(), "未校验签名");
    }
}

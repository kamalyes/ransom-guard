//! 命令行 / 外联检测的统一命中结果 / Shared verdict for rule-style detectors
//!
//! 各检测模块只回答「命中什么、多严重、对应哪些 ATT&CK 技术」，告警怎么写由调用方统一处理。

use crate::domain::Severity;

#[derive(Debug, Clone, Copy)]
pub struct Hit {
    pub severity: Severity,
    pub title: &'static str,
    pub attack: &'static [&'static str],
}

impl Hit {
    pub fn attack_tags(&self) -> Vec<String> {
        self.attack.iter().map(|t| t.to_string()).collect()
    }
}

/// 构造命中（检测函数里 `return hit(...)` 的简写）
pub fn hit(severity: Severity, title: &'static str, attack: &'static [&'static str]) -> Option<Hit> {
    Some(Hit { severity, title, attack })
}

/// 命令行检测器：（已转小写的命令行，小写进程名）→ 命中
pub type CommandCheck = fn(&str, &str) -> Option<Hit>;

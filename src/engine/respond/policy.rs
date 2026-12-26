//! 处置策略 / Response policy

use crate::domain::{Settings, Severity};

/// 检测产生的候选处置动作
#[derive(Clone, Debug)]
pub struct Action {
    pub id: u64,
    pub pid: Option<u32>,
    pub ip: Option<String>,
    pub sev: Severity,
    /// 检测时刻记录的进程镜像路径，用于处置前校验，防止 PID 复用误杀
    pub expected_exe: Option<String>,
}

/// 是否允许自动处置：演示模式 / 暂停防护时跳过，仅严重告警自动处置
pub fn should_auto_respond(settings: &Settings, action: &Action) -> bool {
    !settings.demo && settings.shield_enabled && action.sev == Severity::Critical
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(sev: Severity) -> Action {
        Action {
            id: 1,
            pid: Some(932),
            ip: None,
            sev,
            expected_exe: None,
        }
    }

    #[test]
    fn only_critical_alerts_auto_respond_when_enabled() {
        let mut settings = Settings::default();
        assert!(should_auto_respond(&settings, &action(Severity::Critical)));
        assert!(!should_auto_respond(&settings, &action(Severity::High)));
        assert!(!should_auto_respond(&settings, &action(Severity::Medium)));

        settings.demo = true;
        assert!(!should_auto_respond(&settings, &action(Severity::Critical)));

        settings.demo = false;
        settings.shield_enabled = false;
        assert!(!should_auto_respond(&settings, &action(Severity::Critical)));
    }
}

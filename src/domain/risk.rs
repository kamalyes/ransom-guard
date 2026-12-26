//! 综合风险分 / Composite risk score

use crate::domain::constants::limits::HISTORY_CAPACITY;
use crate::domain::constants::severities::RISK_MAX;
use crate::engine::state::Shared;

/// 根据未确认告警重算综合风险分并记录历史曲线
pub fn refresh_risk(s: &mut Shared) {
    let mut score: u32 = 0;
    for a in &s.alerts {
        if !a.acknowledged {
            score += a.severity.weight();
        }
    }
    s.risk = score.min(RISK_MAX) as u8;
    s.history.push(s.risk);
    if s.history.len() > HISTORY_CAPACITY {
        s.history.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Alert, Severity};

    fn alert(severity: Severity, acknowledged: bool) -> Alert {
        Alert {
            id: 1,
            time: String::new(),
            severity,
            category: String::new(),
            title: String::new(),
            detail: String::new(),
            pid: None,
            ip: None,
            auto_action: String::new(),
            acknowledged,
            attack: Vec::new(),
        }
    }

    #[test]
    fn risk_sums_unacknowledged_alerts() {
        let mut s = Shared::new(true);
        s.alerts.clear();
        s.history.clear();
        s.alerts.push(alert(Severity::Critical, false));
        s.alerts.push(alert(Severity::High, false));
        s.alerts.push(alert(Severity::Critical, true));
        refresh_risk(&mut s);
        assert_eq!(s.risk, 70);
        assert_eq!(s.history.len(), 1);
    }
}

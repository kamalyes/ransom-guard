//! 系统安全审计（登录与开机）/ Host security audit
//!
//! 回答「谁在什么时间登录过这台机器、机器什么时候启动的、有没有失败登录」，
//! 数据全部来自系统事实源（`last` / `who` / `sysctl kern.boottime` / 安全日志），
//! 命令失败或权限不足时写进 `probe_note`，不猜测、不补零

use std::path::PathBuf;

/// 一条登录 / 开关机会话
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditSession {
    /// 用户名（reboot / shutdown 表示开关机记录）
    pub user: String,
    /// 终端（ttys000 / console / 网络来源等）
    pub tty: String,
    /// 原始时间与时长描述（保留系统格式，便于人工核对）
    pub time: String,
    /// 状态：在线 / 已退出 / 重启 / 关机
    pub status: String,
}

impl AuditSession {
    pub fn summary(&self) -> String {
        format!("{} {} · {} · {}", self.user, self.tty, self.time, self.status)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "user": self.user,
            "tty": self.tty,
            "time": self.time,
            "status": self.status,
        })
    }
}

/// 一次系统安全审计结果
#[derive(Clone, Debug, Default)]
pub struct SysAuditReport {
    pub platform: String,
    /// 开机时间（本地可读格式）
    pub boot: Option<String>,
    /// 开机时间（Unix 秒，便于排序与比对）
    pub boot_epoch: Option<i64>,
    /// 已运行时长
    pub uptime: String,
    /// 当前在线用户（user@tty）
    pub current_users: Vec<String>,
    /// 最近的登录 / 开关机会话（新→旧）
    pub sessions: Vec<AuditSession>,
    /// 时间窗口内失败登录次数（None 表示未取到）
    pub failures: Option<usize>,
    /// 失败登录统计窗口（如「最近 24 小时」）
    pub failure_window: String,
    /// 采集过程中的权限 / 命令失败说明
    pub probe_note: String,
    pub report: Option<PathBuf>,
    pub message: String,
}

impl SysAuditReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "host_security_audit",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": self.platform,
            "boot": self.boot,
            "boot_epoch": self.boot_epoch,
            "uptime": self.uptime,
            "current_users": self.current_users,
            "session_count": self.sessions.len(),
            "sessions": self.sessions.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
            "failures": self.failures,
            "failure_window": self.failure_window,
            "probe_note": self.probe_note,
            "report": self.report.as_ref().map(|p| p.display().to_string()),
            "message": self.message,
            "notice": "登录记录来自系统 wtmp / 安全日志；失败登录可能因隐私设置或权限不足不可见，此时 failures 为 null",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_summary_and_json() {
        let s = AuditSession {
            user: "kamalyes".into(),
            tty: "ttys000".into(),
            time: "日 12月/20 16:30 still logged in".into(),
            status: "在线".into(),
        };
        assert!(s.summary().contains("kamalyes"));
        let v = s.to_json();
        assert_eq!(v["user"], "kamalyes");
        assert_eq!(v["status"], "在线");
    }

    #[test]
    fn report_json_keeps_failures_null_when_unknown() {
        let r = SysAuditReport {
            platform: "macos".into(),
            boot: Some("2026-12-20 09:00:00".into()),
            failures: None,
            failure_window: "最近 24 小时".into(),
            ..Default::default()
        };
        let v = r.to_json();
        assert_eq!(v["kind"], "host_security_audit");
        assert!(v["failures"].is_null());
        assert_eq!(v["session_count"], 0);
    }
}

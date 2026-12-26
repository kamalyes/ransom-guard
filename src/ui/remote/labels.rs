//! 远程面板 · 状态文案

#[allow(unused_imports)]
use super::*;

pub(super) fn hunt_status_label(value: i32) -> &'static str {
    match HuntStatus::try_from(value).unwrap_or(HuntStatus::Unspecified) {
        HuntStatus::Pending => "等待",
        HuntStatus::Running => "执行中",
        HuntStatus::Completed => "已完成",
        HuntStatus::Partial => "部分完成",
        HuntStatus::Failed => "失败",
        HuntStatus::Expired => "已过期",
        HuntStatus::Unspecified => "未知",
    }
}

pub(super) fn command_status_label(value: i32) -> &'static str {
    match CommandStatus::try_from(value).unwrap_or(CommandStatus::Unspecified) {
        CommandStatus::PendingApproval => "待审批",
        CommandStatus::Approved => "已批准",
        CommandStatus::Sent => "已下发",
        CommandStatus::Succeeded => "成功",
        CommandStatus::Failed => "失败",
        CommandStatus::Rejected => "已拒绝",
        CommandStatus::Expired => "已过期",
        CommandStatus::Unspecified => "未知",
    }
}

pub(super) fn command_kind_label(value: i32) -> &'static str {
    match CommandKind::try_from(value).unwrap_or(CommandKind::Unspecified) {
        CommandKind::KillProcess => "结束进程",
        CommandKind::BlockIp => "封禁 IP",
        CommandKind::CollectForensics => "采集取证",
        CommandKind::RunScript => "自定义脚本",
        CommandKind::CollectDeviceInfo => "采集设备信息",
        CommandKind::Unspecified => "未知",
    }
}

pub(super) fn sync_state_label(value: i32) -> &'static str {
    match PolicySyncState::try_from(value).unwrap_or(PolicySyncState::Unspecified) {
        PolicySyncState::InSync => "已同步",
        PolicySyncState::Pending => "等待",
        PolicySyncState::Failed => "失败",
        PolicySyncState::Unspecified => "未知",
    }
}

pub(super) fn severity_label(value: i32) -> &'static str {
    match Severity::try_from(value).unwrap_or(Severity::Unspecified) {
        Severity::Critical => "严重",
        Severity::High => "高危",
        Severity::Medium => "中危",
        Severity::Info => "提示",
        Severity::Unspecified => "未知",
    }
}

pub(super) fn remote_status_label(value: i32) -> &'static str {
    match RemoteSessionStatus::try_from(value).unwrap_or(RemoteSessionStatus::Unspecified) {
        RemoteSessionStatus::PendingApproval => "待审批",
        RemoteSessionStatus::Active => "活跃",
        RemoteSessionStatus::Rejected => "已拒绝",
        RemoteSessionStatus::Ended => "已结束",
        RemoteSessionStatus::Expired => "已过期",
        RemoteSessionStatus::Failed => "失败",
        RemoteSessionStatus::Unspecified => "未知",
    }
}

pub(super) fn agent_status_label(value: i32) -> &'static str {
    match AgentStatus::try_from(value).unwrap_or(AgentStatus::Unspecified) {
        AgentStatus::Online => "在线",
        AgentStatus::Offline => "离线",
        AgentStatus::Unspecified => "未知",
    }
}

pub(super) fn alert_status_label(value: i32) -> &'static str {
    match AlertStatus::try_from(value).unwrap_or(AlertStatus::Unspecified) {
        AlertStatus::Open => "未确认",
        AlertStatus::Acknowledged => "已确认",
        AlertStatus::Unspecified => "未知",
    }
}

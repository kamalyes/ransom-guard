//! 告警外发通知 / Alert notifications via DingTalk & WeCom webhooks

use crate::core::http;
use crate::core::update;
use crate::model::*;

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// 钉钉自定义机器人 Markdown 文本模板（发送与预览共用）
pub fn render_dingtalk(alert: &Alert) -> String {
    let detail = truncate_chars(&alert.detail, 1500);
    format!(
        "### RansomGuard 告警 · {}\n\n- **级别**: {}\n- **类别**: {}\n- **标题**: {}\n- **主机**: {}\n- **时间**: {}\n\n**详情**\n\n{}\n\n> 来自 RansomGuard 轻量 EDR 实时推送",
        alert.severity.label(),
        alert.severity.label(),
        alert.category,
        alert.title,
        hostname(),
        alert.time,
        detail
    )
}

/// 企业微信群机器人 Markdown 文本模板（发送与预览共用）
pub fn render_wecom(alert: &Alert) -> String {
    let detail = truncate_chars(&alert.detail, 1500);
    format!(
        "**RansomGuard 告警 · {}**\n> 级别：{}\n> 类别：{}\n> 标题：{}\n> 主机：{}\n> 时间：{}\n\n**详情**\n{}",
        alert.severity.label(),
        alert.severity.label(),
        alert.category,
        alert.title,
        hostname(),
        alert.time,
        detail
    )
}

/// 发送钉钉自定义机器人 Markdown 消息
pub fn send_dingtalk(webhook: &str, alert: &Alert) -> Result<String, String> {
    let url = webhook.trim();
    if url.is_empty() {
        return Err("钉钉 webhook 为空".into());
    }
    let text = render_dingtalk(alert);
    let body = serde_json::json!({
        "msgtype": "markdown",
        "markdown": { "title": "RansomGuard 告警", "text": text }
    });
    let resp = http::post_json(url, &[], &body, 256 * 1024).map_err(|e| format!("钉钉{e}"))?;
    let status = resp.status;
    let resp_text = resp.text();
    if (200..300).contains(&status) && resp_text.contains("\"errcode\":0") {
        Ok("钉钉推送成功".into())
    } else if (200..300).contains(&status) {
        Err(format!("钉钉返回异常: HTTP {status} {resp_text}"))
    } else {
        Err(format!("钉钉 HTTP {status}: {resp_text}"))
    }
}

/// 发送企业微信群机器人 Markdown 消息
pub fn send_wecom(webhook: &str, alert: &Alert) -> Result<String, String> {
    let url = webhook.trim();
    if url.is_empty() {
        return Err("企业微信 webhook 为空".into());
    }
    let content = render_wecom(alert);
    let body = serde_json::json!({
        "msgtype": "markdown",
        "markdown": { "content": content }
    });
    let resp = http::post_json(url, &[], &body, 256 * 1024).map_err(|e| format!("企业微信{e}"))?;
    let status = resp.status;
    let resp_text = resp.text();
    if (200..300).contains(&status) && resp_text.contains("\"errcode\":0") {
        Ok("企业微信推送成功".into())
    } else if (200..300).contains(&status) {
        Err(format!("企业微信返回异常: HTTP {status} {resp_text}"))
    } else {
        Err(format!("企业微信 HTTP {status}: {resp_text}"))
    }
}

/// 同类通知节流：同一分类 + 标题 120 秒内只推送一次，避免批量事件刷屏
fn throttled(alert: &Alert) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const WINDOW: Duration = Duration::from_secs(120);
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let map = LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{}:{}", alert.category, alert.title);
    let now = Instant::now();
    let mut guard = map.lock().unwrap();
    match guard.get(&key) {
        Some(last) if now.duration_since(*last) < WINDOW => true,
        _ => {
            guard.insert(key, now);
            if guard.len() > 256 {
                guard.retain(|_, t| now.duration_since(*t) < WINDOW);
            }
            false
        }
    }
}

/// 新告警产生时按配置异步推送（仅高危/严重，演示模式不发送）
pub fn maybe_notify(settings: &Settings, alert: &Alert) {
    if !settings.notify_enabled || settings.demo {
        return;
    }
    if alert.severity.weight() < Severity::High.weight() {
        return;
    }
    if throttled(alert) {
        return;
    }
    let ding = settings.dingtalk_webhook.trim().to_string();
    let wecom = settings.wecom_webhook.trim().to_string();
    if ding.is_empty() && wecom.is_empty() {
        return;
    }
    let alert = alert.clone();
    std::thread::spawn(move || {
        if !ding.is_empty() {
            if let Err(e) = send_dingtalk(&ding, &alert) {
                crate::core::audit::append_audit(&format!("notify: 钉钉推送失败: {e}"));
            }
        }
        if !wecom.is_empty() {
            if let Err(e) = send_wecom(&wecom, &alert) {
                crate::core::audit::append_audit(&format!("notify: 企业微信推送失败: {e}"));
            }
        }
    });
}

/// 设置页模板预览使用的示例告警（固定时间，避免界面逐帧刷新）
pub fn preview_alert() -> Alert {
    Alert {
        id: 0,
        time: "12:34:56".into(),
        severity: Severity::Critical,
        category: "文件".into(),
        title: "检测到勒索加密后缀文件".into(),
        detail: "文件: /Users/demo/Documents/report.docx.locked | 熵值 7.86/8.0（高熵，疑似已加密）".into(),
        pid: Some(4321),
        ip: None,
        auto_action: "已结束进程".into(),
        acknowledged: false,
        attack: vec!["T1486".into()],
    }
}

/// 升级事件通知正文（钉钉 Markdown）
pub fn render_update_dingtalk(event: &str, info: &update::UpdateInfo, machine: &str) -> String {
    format!(
        "### RansomGuard 版本更新 · v{}\n\n- **事件**: {}\n- **当前版本**: v{}\n- **最新版本**: v{}\n- **升级策略**: {}\n- **主机**: {}\n- **机器码**: {}\n\n**更新摘要**\n\n{}\n\n> 下载页：{}",
        info.latest,
        event,
        info.current,
        info.latest,
        if info.required { "强制升级" } else { "可选升级" },
        hostname(),
        machine,
        update_notes(info),
        info.page_url
    )
}

/// 升级事件通知正文（企业微信 Markdown）
pub fn render_update_wecom(event: &str, info: &update::UpdateInfo, machine: &str) -> String {
    format!(
        "**RansomGuard 版本更新 · v{}**\n> 事件：{}\n> 当前版本：v{}\n> 最新版本：v{}\n> 升级策略：{}\n> 主机：{}\n> 机器码：{}\n\n**更新摘要**\n{}\n\n> 下载页：{}",
        info.latest,
        event,
        info.current,
        info.latest,
        if info.required { "强制升级" } else { "可选升级" },
        hostname(),
        machine,
        update_notes(info),
        info.page_url
    )
}

fn update_notes(info: &update::UpdateInfo) -> String {
    let notes = info.notes.trim();
    if notes.is_empty() {
        "（无更新说明）".to_string()
    } else {
        truncate_chars(notes, 800)
    }
}

/// 发送钉钉升级通知
pub fn send_update_dingtalk(
    webhook: &str,
    event: &str,
    info: &update::UpdateInfo,
    machine: &str,
) -> Result<String, String> {
    let url = webhook.trim();
    if url.is_empty() {
        return Err("钉钉 webhook 为空".into());
    }
    let text = render_update_dingtalk(event, info, machine);
    let body = serde_json::json!({
        "msgtype": "markdown",
        "markdown": { "title": "RansomGuard 版本更新", "text": text }
    });
    let resp = http::post_json(url, &[], &body, 256 * 1024).map_err(|e| format!("钉钉{e}"))?;
    let status = resp.status;
    let resp_text = resp.text();
    if (200..300).contains(&status) && resp_text.contains("\"errcode\":0") {
        Ok("钉钉升级通知成功".into())
    } else {
        Err(format!("钉钉返回异常: HTTP {status} {resp_text}"))
    }
}

/// 发送企业微信升级通知
pub fn send_update_wecom(
    webhook: &str,
    event: &str,
    info: &update::UpdateInfo,
    machine: &str,
) -> Result<String, String> {
    let url = webhook.trim();
    if url.is_empty() {
        return Err("企业微信 webhook 为空".into());
    }
    let content = render_update_wecom(event, info, machine);
    let body = serde_json::json!({
        "msgtype": "markdown",
        "markdown": { "content": content }
    });
    let resp = http::post_json(url, &[], &body, 256 * 1024).map_err(|e| format!("企业微信{e}"))?;
    let status = resp.status;
    let resp_text = resp.text();
    if (200..300).contains(&status) && resp_text.contains("\"errcode\":0") {
        Ok("企业微信升级通知成功".into())
    } else {
        Err(format!("企业微信返回异常: HTTP {status} {resp_text}"))
    }
}

/// 升级事件（发现新版本 / 开始自动升级 / 升级完成）按配置异步推送
pub fn maybe_notify_update(settings: &Settings, event: &str, info: &update::UpdateInfo) {
    if !settings.notify_enabled || !settings.update_notify || settings.demo {
        return;
    }
    let ding = settings.dingtalk_webhook.trim().to_string();
    let wecom = settings.wecom_webhook.trim().to_string();
    if ding.is_empty() && wecom.is_empty() {
        return;
    }
    let info = info.clone();
    let event = event.to_string();
    let machine = crate::core::license::current_machine_code();
    std::thread::spawn(move || {
        if !ding.is_empty() {
            if let Err(e) = send_update_dingtalk(&ding, &event, &info, &machine) {
                crate::core::audit::append_audit(&format!("notify: 钉钉升级通知失败: {e}"));
            }
        }
        if !wecom.is_empty() {
            if let Err(e) = send_update_wecom(&wecom, &event, &info, &machine) {
                crate::core::audit::append_audit(&format!("notify: 企业微信升级通知失败: {e}"));
            }
        }
    });
}

/// 设置页“发送测试”使用：向指定通道发送一条测试消息
pub fn send_test(settings: &Settings, which: &str) -> Result<String, String> {    let alert = Alert {
        id: 0,
        time: chrono::Local::now().format("%H:%M:%S").to_string(),
        severity: Severity::High,
        category: "通知测试".into(),
        title: "RansomGuard 通知连通性测试".into(),
        detail: "如果你收到这条消息，说明 RansomGuard 告警推送配置正确".into(),
        pid: None,
        ip: None,
        auto_action: String::new(),
        acknowledged: false,
        attack: Vec::new(),
    };
    match which {
        "dingtalk" => send_dingtalk(&settings.dingtalk_webhook, &alert),
        "wecom" => send_wecom(&settings.wecom_webhook, &alert),
        _ => Err("未知通知通道".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_templates_render_versions_and_strategy() {
        let info = update::UpdateInfo {
            current: "0.2.0".into(),
            latest: "0.3.0".into(),
            published_at: "2026-12-20T00:00:00Z".into(),
            notes: "修复若干问题".into(),
            page_url: update::RELEASES_PAGE.into(),
            asset: None,
            required: true,
            sha256: String::new(),
            signed: true,
        };
        let ding = render_update_dingtalk("发现新版本", &info, "C6A4-EAB9");
        assert!(ding.contains("v0.3.0"));
        assert!(ding.contains("发现新版本"));
        assert!(ding.contains("强制升级"));
        assert!(ding.contains("C6A4-EAB9"));
        assert!(ding.contains("修复若干问题"));
        let wecom = render_update_wecom("升级完成", &info, "C6A4-EAB9");
        assert!(wecom.contains("升级完成"));
        assert!(wecom.contains("最新版本：v0.3.0"));
        assert!(wecom.contains("机器码：C6A4-EAB9"));
    }

    #[test]
    fn preview_templates_render_alert_fields() {
        let alert = preview_alert();
        assert_eq!(alert.severity, Severity::Critical);
        assert!(alert.attack.contains(&"T1486".to_string()));

        let ding = render_dingtalk(&alert);
        assert!(ding.starts_with("### RansomGuard 告警 · 严重"));
        assert!(ding.contains("- **类别**: 文件"));
        assert!(ding.contains("- **标题**: 检测到勒索加密后缀文件"));
        assert!(ding.contains("- **时间**: 12:34:56"));
        assert!(ding.contains("**详情**"));
        assert!(ding.contains("熵值 7.86/8.0"));
        assert!(ding.contains("> 来自 RansomGuard 轻量 EDR 实时推送"));

        let wecom = render_wecom(&alert);
        assert!(wecom.starts_with("**RansomGuard 告警 · 严重**"));
        assert!(wecom.contains("> 级别：严重"));
        assert!(wecom.contains("> 类别：文件"));
        assert!(wecom.contains("> 标题：检测到勒索加密后缀文件"));
        assert!(wecom.contains("> 时间：12:34:56"));
        assert!(wecom.contains("**详情**"));
        assert!(wecom.contains("熵值 7.86/8.0"));
    }
}

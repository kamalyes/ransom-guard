//! 告警外发通知 / Alert notifications via DingTalk & WeCom webhooks

use crate::core::http;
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

/// 新告警产生时按配置异步推送（仅高危/严重，演示模式不发送）
pub fn maybe_notify(settings: &Settings, alert: &Alert) {
    if !settings.notify_enabled || settings.demo {
        return;
    }
    if alert.severity.weight() < Severity::High.weight() {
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

/// 设置页“发送测试”使用：向指定通道发送一条测试消息
pub fn send_test(settings: &Settings, which: &str) -> Result<String, String> {
    let alert = Alert {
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

//! 告警外发通知 / Alert notifications via DingTalk & WeCom webhooks

use crate::services::http;
use crate::services::update;
use crate::domain::*;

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

/// 推送通道
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    DingTalk,
    WeCom,
    Feishu,
}

impl ChannelKind {
    pub fn label(self) -> &'static str {
        match self {
            ChannelKind::DingTalk => "钉钉",
            ChannelKind::WeCom => "企业微信",
            ChannelKind::Feishu => "飞书",
        }
    }
}

/// 一个已配置的推送目标
#[derive(Clone, Debug)]
pub struct Channel {
    pub kind: ChannelKind,
    pub url: String,
    pub secret: String,
}

/// 按设置列出已填写地址的通道
pub fn channels(settings: &Settings) -> Vec<Channel> {
    let mut out = Vec::new();
    let mut push = |kind, url: &str, secret: &str| {
        if !url.trim().is_empty() {
            out.push(Channel { kind, url: url.trim().to_string(), secret: secret.trim().to_string() });
        }
    };
    push(ChannelKind::DingTalk, &settings.dingtalk_webhook, &settings.dingtalk_secret);
    push(ChannelKind::WeCom, &settings.wecom_webhook, "");
    push(ChannelKind::Feishu, &settings.feishu_webhook, &settings.feishu_secret);
    out
}

/// 与通道无关的消息：标题、字段、正文与可选落款，由各通道各自排版
pub struct Message {
    pub title: String,
    pub fields: Vec<(&'static str, String)>,
    pub body_title: &'static str,
    pub body: String,
    pub footer: Option<String>,
}

fn alert_message(alert: &Alert) -> Message {
    Message {
        title: format!("RansomGuard 告警 · {}", alert.severity.label()),
        fields: vec![
            ("级别", alert.severity.label().to_string()),
            ("类别", alert.category.clone()),
            ("标题", alert.title.clone()),
            ("主机", hostname()),
            ("时间", alert.time.clone()),
        ],
        body_title: "详情",
        body: truncate_chars(&alert.detail, 1500),
        footer: None,
    }
}

fn update_message(event: &str, info: &update::UpdateInfo, machine: &str) -> Message {
    Message {
        title: format!("RansomGuard 版本更新 · v{}", info.latest),
        fields: vec![
            ("事件", event.to_string()),
            ("当前版本", format!("v{}", info.current)),
            ("最新版本", format!("v{}", info.latest)),
            ("升级策略", if info.required { "强制升级" } else { "可选升级" }.to_string()),
            ("主机", hostname()),
            ("机器码", machine.to_string()),
        ],
        body_title: "更新摘要",
        body: update_notes(info),
        footer: Some(format!("下载页：{}", info.page_url)),
    }
}

/// 按通道排版：钉钉 / 企业微信为 Markdown，飞书为纯文本
pub fn render(kind: ChannelKind, m: &Message) -> String {
    match kind {
        ChannelKind::DingTalk => {
            let mut s = format!("### {}\n\n", m.title);
            for (k, v) in &m.fields {
                s.push_str(&format!("- **{k}**: {v}\n"));
            }
            s.push_str(&format!("\n**{}**\n\n{}", m.body_title, m.body));
            match &m.footer {
                Some(f) => s.push_str(&format!("\n\n> {f}")),
                None => s.push_str("\n\n> 来自 RansomGuard 轻量 EDR 实时推送"),
            }
            s
        }
        ChannelKind::WeCom => {
            let mut s = format!("**{}**\n", m.title);
            for (k, v) in &m.fields {
                s.push_str(&format!("> {k}：{v}\n"));
            }
            s.push_str(&format!("\n**{}**\n{}", m.body_title, m.body));
            if let Some(f) = &m.footer {
                s.push_str(&format!("\n\n> {f}"));
            }
            s
        }
        ChannelKind::Feishu => {
            let mut s = format!("【{}】\n", m.title);
            for (k, v) in &m.fields {
                s.push_str(&format!("{k}：{v}\n"));
            }
            s.push_str(&format!("\n{}：\n{}", m.body_title, m.body));
            if let Some(f) = &m.footer {
                s.push_str(&format!("\n\n{f}"));
            }
            s
        }
    }
}

/// 钉钉 Markdown 文本模板（发送与预览共用）
pub fn render_dingtalk(alert: &Alert) -> String {
    render(ChannelKind::DingTalk, &alert_message(alert))
}

/// 企业微信 Markdown 文本模板（发送与预览共用）
pub fn render_wecom(alert: &Alert) -> String {
    render(ChannelKind::WeCom, &alert_message(alert))
}

/// 飞书文本模板（发送与预览共用）
pub fn render_feishu(alert: &Alert) -> String {
    render(ChannelKind::Feishu, &alert_message(alert))
}

/// HMAC-SHA256（RFC 2104），用于钉钉加签与飞书签名校验
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// 钉钉加签：HMAC(secret, "时间戳毫秒\nsecret")，结果 Base64 后做 URL 编码
pub fn dingtalk_sign(secret: &str, ts_ms: i64) -> String {
    let sig = b64(&hmac_sha256(secret.as_bytes(), format!("{ts_ms}\n{secret}").as_bytes()));
    sig.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
}

/// 飞书签名：以 "时间戳秒\nsecret" 为密钥对空串做 HMAC，结果 Base64
pub fn feishu_sign(secret: &str, ts: i64) -> String {
    b64(&hmac_sha256(format!("{ts}\n{secret}").as_bytes(), b""))
}

/// 通过指定通道发送一条消息
pub fn send(ch: &Channel, title: &str, m: &Message) -> Result<String, String> {
    let name = ch.kind.label();
    if ch.url.is_empty() {
        return Err(format!("{name}机器人地址为空"));
    }
    let text = render(ch.kind, m);
    let mut url = ch.url.clone();
    let body = match ch.kind {
        ChannelKind::DingTalk => {
            if !ch.secret.is_empty() {
                let ts = chrono::Utc::now().timestamp_millis();
                let sep = if url.contains('?') { '&' } else { '?' };
                url = format!("{url}{sep}timestamp={ts}&sign={}", dingtalk_sign(&ch.secret, ts));
            }
            serde_json::json!({ "msgtype": "markdown", "markdown": { "title": title, "text": text } })
        }
        ChannelKind::WeCom => serde_json::json!({ "msgtype": "markdown", "markdown": { "content": text } }),
        ChannelKind::Feishu => {
            let mut v = serde_json::json!({ "msg_type": "text", "content": { "text": text } });
            if !ch.secret.is_empty() {
                let ts = chrono::Utc::now().timestamp();
                v["timestamp"] = serde_json::json!(ts.to_string());
                v["sign"] = serde_json::json!(feishu_sign(&ch.secret, ts));
            }
            v
        }
    };
    let resp = http::post_json(&url, &[], &body, 256 * 1024).map_err(|e| format!("{name}{e}"))?;
    let status = resp.status;
    let resp_text = resp.text();
    let ok_body = match ch.kind {
        ChannelKind::Feishu => {
            resp_text.contains("\"code\":0") || resp_text.contains("\"StatusCode\":0")
        }
        _ => resp_text.contains("\"errcode\":0"),
    };
    if (200..300).contains(&status) && ok_body {
        Ok(format!("{name}推送成功"))
    } else {
        Err(format!("{name}返回异常: HTTP {status} {}", truncate_chars(&resp_text, 200)))
    }
}

/// 最近一次推送结果，供设置页展示
#[derive(Clone, Debug)]
pub struct PushResult {
    pub time: String,
    pub ok: bool,
    pub message: String,
}

fn last_slot() -> &'static std::sync::Mutex<Option<PushResult>> {
    static LAST: std::sync::OnceLock<std::sync::Mutex<Option<PushResult>>> = std::sync::OnceLock::new();
    LAST.get_or_init(|| std::sync::Mutex::new(None))
}

pub fn last_result() -> Option<PushResult> {
    last_slot().lock().ok().and_then(|g| g.clone())
}

fn record(result: &Result<String, String>) {
    let r = PushResult {
        time: chrono::Local::now().format("%m-%d %H:%M:%S").to_string(),
        ok: result.is_ok(),
        message: match result {
            Ok(m) => m.clone(),
            Err(e) => e.clone(),
        },
    };
    if !r.ok {
        crate::services::audit::append_audit(&format!("notify: {}", r.message));
    }
    if let Ok(mut g) = last_slot().lock() {
        *g = Some(r);
    }
}

/// 后台向所有已配置通道发送
fn broadcast(chans: Vec<Channel>, title: &'static str, m: Message) {
    if chans.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        for ch in &chans {
            record(&send(ch, title, &m));
        }
    });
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

/// 新告警产生时按配置异步推送（默认高危及以上，可设为仅严重；演示模式不发送）
pub fn maybe_notify(settings: &Settings, alert: &Alert) {
    if !settings.notify_enabled || settings.demo {
        return;
    }
    let min = if settings.notify_critical_only { Severity::Critical } else { Severity::High };
    if alert.severity.weight() < min.weight() {
        return;
    }
    let chans = channels(settings);
    if chans.is_empty() || throttled(alert) {
        return;
    }
    broadcast(chans, "RansomGuard 告警", alert_message(alert));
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
    render(ChannelKind::DingTalk, &update_message(event, info, machine))
}

/// 升级事件通知正文（企业微信 Markdown）
pub fn render_update_wecom(event: &str, info: &update::UpdateInfo, machine: &str) -> String {
    render(ChannelKind::WeCom, &update_message(event, info, machine))
}

fn update_notes(info: &update::UpdateInfo) -> String {
    let notes = info.notes.trim();
    if notes.is_empty() {
        "（无更新说明）".to_string()
    } else {
        truncate_chars(notes, 800)
    }
}

/// 升级事件（发现新版本 / 开始自动升级 / 升级完成）按配置异步推送
pub fn maybe_notify_update(settings: &Settings, event: &str, info: &update::UpdateInfo) {
    if !settings.notify_enabled || !settings.update_notify || settings.demo {
        return;
    }
    let machine = crate::services::license::current_machine_code();
    broadcast(channels(settings), "RansomGuard 版本更新", update_message(event, info, &machine));
}

/// 设置页「发送测试」：向指定通道同步发送一条测试消息（读取当前输入框内容）
pub fn send_test(settings: &Settings, kind: ChannelKind) -> Result<String, String> {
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
    let (url, secret) = match kind {
        ChannelKind::DingTalk => (&settings.dingtalk_webhook, &settings.dingtalk_secret),
        ChannelKind::WeCom => (&settings.wecom_webhook, &String::new()),
        ChannelKind::Feishu => (&settings.feishu_webhook, &settings.feishu_secret),
    };
    let ch = Channel { kind, url: url.trim().to_string(), secret: secret.trim().to_string() };
    let r = send(&ch, "RansomGuard 告警", &alert_message(&alert));
    record(&r);
    r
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

    #[test]
    fn hmac_matches_rfc4231() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn signatures_are_stable_and_url_safe() {
        let d = dingtalk_sign("SECabc", 1_700_000_000_000);
        assert!(!d.contains('+') && !d.contains('/') && !d.contains('='));
        assert_eq!(d, dingtalk_sign("SECabc", 1_700_000_000_000));
        assert_ne!(d, dingtalk_sign("SECabc", 1_700_000_000_001));
        assert_eq!(feishu_sign("s", 1).len(), 44);
    }

    #[test]
    fn feishu_and_channels_follow_settings() {
        let alert = preview_alert();
        let f = render_feishu(&alert);
        assert!(f.starts_with("【RansomGuard 告警 · 严重】"));
        assert!(f.contains("标题：检测到勒索加密后缀文件"));
        let mut s = Settings::default();
        assert!(channels(&s).is_empty());
        s.feishu_webhook = " https://open.feishu.cn/x ".into();
        s.dingtalk_webhook = "https://oapi.dingtalk.com/x".into();
        let c = channels(&s);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].kind, ChannelKind::DingTalk);
        assert_eq!(c[1].url, "https://open.feishu.cn/x");
    }
}

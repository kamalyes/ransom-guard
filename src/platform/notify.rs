//! 系统桌面通知 / Native desktop notifications
//!
//! 窗口不在前台时，严重事件也要让用户第一时间看到：
//! - macOS：`osascript` 投递到通知中心
//! - Windows：PowerShell 调用 WinRT ToastNotificationManager（Win10+）
//! - 其它平台：`notify-send`（存在时）
//!
//! 一律异步派生子进程，不阻塞界面；标题与正文经过转义，事件文本里的引号 / 尖括号不会破坏脚本

use std::process::{Command, Stdio};

/// 投递一条桌面通知；失败静默（通知是锦上添花，不能影响主流程）
pub fn desktop(title: &str, body: &str) {
    let title = clip(title, 60);
    let body = clip(body, 180);
    let Some(mut cmd) = command(&title, &body) else {
        return;
    };
    super::no_console_window(&mut cmd);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn() {
        // 回收子进程，避免僵尸进程
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

#[cfg(target_os = "macos")]
fn command(title: &str, body: &str) -> Option<Command> {
    let script = format!(
        "display notification {} with title {} sound name \"Basso\"",
        applescript_quote(body),
        applescript_quote(title)
    );
    let mut c = Command::new("osascript");
    c.arg("-e").arg(script);
    Some(c)
}

#[cfg(target_os = "windows")]
fn command(title: &str, body: &str) -> Option<Command> {
    let xml = format!(
        "<toast><visual><binding template='ToastGeneric'><text>{}</text><text>{}</text></binding></visual></toast>",
        xml_escape(title),
        xml_escape(body)
    );
    // 单引号字符串里只需把 ' 写成 ''
    let ps = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;\
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null;\
         $x = New-Object Windows.Data.Xml.Dom.XmlDocument; $x.LoadXml('{}');\
         $t = New-Object Windows.UI.Notifications.ToastNotification $x;\
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Ransom Guard').Show($t)",
        xml.replace('\'', "''")
    );
    let mut c = Command::new("powershell");
    c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps]);
    Some(c)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn command(title: &str, body: &str) -> Option<Command> {
    let mut c = Command::new("notify-send");
    c.args(["--urgency=critical", title, body]);
    Some(c)
}

/// AppleScript 字符串字面量：反斜杠与双引号转义，换行压成空格
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn applescript_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// XML 文本转义（Windows toast 模板）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn xml_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&apos;".to_string(),
            '\n' | '\r' | '\t' => " ".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// 按字符截断（不切断多字节字符）
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applescript_quote_escapes_injection() {
        let q = applescript_quote("a\" & do shell script \"rm -rf ~\" & \"\\");
        assert_eq!(q, "\"a\\\" & do shell script \\\"rm -rf ~\\\" & \\\"\\\\\"");
        assert!(!applescript_quote("x\ny").contains('\n'));
    }

    #[test]
    fn xml_escape_handles_markup_and_quotes() {
        assert_eq!(xml_escape("<a href='x'>&</a>"), "&lt;a href=&apos;x&apos;&gt;&amp;&lt;/a&gt;");
    }

    #[test]
    fn clip_keeps_multibyte_boundaries() {
        assert_eq!(clip("勒索防护", 10), "勒索防护");
        assert_eq!(clip("勒索防护拦截到威胁", 5), "勒索防护…");
    }
}

//! 摄像头 / 麦克风 / 录屏防护（对标火绒摄像头保护、卡巴斯基网络摄像头保护、Objective-See OverSight）
//! / Camera, microphone and screen-capture watch
//!
//! 数据源只给出「谁正在用」，本模块负责解析、跟踪「刚开始用」的程序并分级：
//! - 常见会议 / 浏览器 / 截图软件：只记日志，不打扰；
//! - 没有签名标识（macOS 包名缺失或是未替换的模板）、从临时 / 下载 / 公共目录运行（Windows）：高危；
//! - 远程控制软件在录屏：中危，单独说明（勒索团伙常借远控软件入场）；
//! - 其他未知程序：中危。

use std::collections::BTreeSet;

use crate::domain::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SensorKind {
    Camera,
    Microphone,
    Screen,
}

impl SensorKind {
    pub fn label(self) -> &'static str {
        match self {
            SensorKind::Camera => "摄像头",
            SensorKind::Microphone => "麦克风",
            SensorKind::Screen => "屏幕录制",
        }
    }
}

/// 一个正在使用传感器的程序
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorUse {
    pub kind: SensorKind,
    /// 显示名
    pub app: String,
    /// macOS 包名；Windows 程序完整路径或商店应用包名
    pub id: String,
}

impl SensorUse {
    /// 加入信任区用的标识：有包名 / 路径用它，否则用显示名
    pub fn trust_key(&self) -> &str {
        if self.id.is_empty() { &self.app } else { &self.id }
    }
}

/// 告警详情开头的「程序名（标识）」；[`trust_key_from_detail`] 按同一格式取回标识
fn who(u: &SensorUse) -> String {
    if u.id.is_empty() || u.id == u.app { u.app.clone() } else { format!("{}（{}）", u.app, u.id) }
}

/// 从隐私告警详情取回程序的信任标识（与 [`SensorUse::trust_key`] 一致）
pub fn trust_key_from_detail(detail: &str) -> Option<String> {
    let head = detail.split(" | ").next()?.trim();
    if head.is_empty() {
        return None;
    }
    match (head.rfind('（'), head.strip_suffix('）')) {
        (Some(i), Some(body)) => Some(body[i + '（'.len_utf8()..].to_string()),
        _ => Some(head.to_string()),
    }
}

/// 分级结果；`None` 表示可信程序，只记日志
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// 常见可信程序（包名 / 路径小写子串）
const KNOWN: &[&str] = &[
    "com.apple.", "com.google.chrome", "com.microsoft.edgemac", "org.mozilla.firefox", "com.brave.browser",
    "us.zoom.", "com.microsoft.teams", "com.tencent.meeting", "com.tencent.xinwechat", "com.tencent.qq",
    "com.bytedance.", "com.electron.lark", "com.alibaba.dingtalk", "com.tinyspeck.slackmacgap", "com.hnc.discord",
    "com.skype.", "cisco-systems.spark", "com.webex.", "com.obsproject.", "com.loom.", "com.snipaste",
    "cc.ffitch.shottr", "com.cleanshot", "com.pixelmatorteam", "com.feishu",
    // Windows
    "microsoft.windowscamera_", "microsoft.windows.cortana", "microsoftteams", "microsoft.skypeapp",
    "\\zoom\\bin\\", "\\google\\chrome\\application\\", "\\microsoft\\edge\\application\\", "\\mozilla firefox\\",
    "\\tencent\\", "\\wemeet", "\\dingtalk", "\\feishu\\", "\\lark\\", "\\obs-studio\\", "\\discord\\", "\\slack\\",
    "\\microsoft\\teams\\", "\\snipaste",
];

/// 远程控制 / 远程协助软件
const REMOTE: &[&str] = &[
    "awesun", "sunlogin", "oray", "todesk", "teamviewer", "anydesk", "rustdesk", "realvnc", "tightvnc", "ultravnc",
    "splashtop", "parsec", "screenconnect", "connectwise", "logmein", "gotoassist", "rdpwrap", "meshagent",
];

/// Windows 上不该有正规摄像头 / 麦克风软件的运行位置
const SUSPICIOUS_DIRS: &[&str] = &[
    "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\",
    "\\$recycle.bin\\", "\\appdata\\roaming\\",
];

pub fn classify(u: &SensorUse) -> Option<Verdict> {
    let id = u.id.to_ascii_lowercase();
    let name = u.app.to_ascii_lowercase();
    let what = u.kind.label();
    let who = who(u);
    if REMOTE.iter().any(|r| id.contains(r) || name.contains(r)) {
        let action = if u.kind == SensorKind::Screen { "正在查看 / 录制屏幕" } else { "正在使用" };
        return Some(Verdict {
            severity: Severity::Medium,
            title: format!("远程控制软件{action}{}", if u.kind == SensorKind::Screen { "" } else { what }),
            detail: format!(
                "{who} | 若不是你本人或信任的同事正在远程协助，立即断开并卸载该软件、修改密码：勒索团伙常借远控软件入场"
            ),
        });
    }
    let unsigned_mac = !id.contains('\\') && (id.is_empty() || id.contains("$(") || id.starts_with('/'));
    let odd_dir = id.contains('\\') && SUSPICIOUS_DIRS.iter().any(|d| id.contains(d));
    if unsigned_mac || odd_dir {
        let why = if odd_dir { "从临时 / 下载 / 公共目录运行" } else { "没有有效的程序签名标识" };
        return Some(Verdict {
            severity: Severity::High,
            title: format!("可疑程序正在使用{what}"),
            detail: format!("{who} | {why}，正规软件很少这样 | 若不认识该程序，结束它并做一次全盘查杀"),
        });
    }
    if KNOWN.iter().any(|k| id.contains(k)) {
        return None;
    }
    Some(Verdict {
        severity: Severity::Medium,
        title: format!("陌生程序正在使用{what}"),
        detail: format!("{who} | 不是常见的会议 / 浏览器 / 截图软件；若不是你主动打开的，请结束它"),
    })
}

/// 跟踪状态变化，返回刚开始使用的项
#[derive(Debug, Default)]
pub struct Tracker {
    active: BTreeSet<SensorUse>,
}

impl Tracker {
    pub fn update(&mut self, now: Vec<SensorUse>) -> Vec<SensorUse> {
        let now: BTreeSet<SensorUse> = now.into_iter().collect();
        let started = now.difference(&self.active).cloned().collect();
        self.active = now;
        started
    }
}

/// 解析 macOS 控制中心日志里的一行
/// `Sorted active attributions from SystemStatus update: [[cam] FaceTime (com.apple.FaceTime), [scr] X ($(PRODUCT_BUNDLE_IDENTIFIER))]`；
/// 不是该类行返回 `None`，空列表返回 `Some(vec![])`
pub fn parse_macos_line(line: &str) -> Option<Vec<SensorUse>> {
    const MARK: &str = "Sorted active attributions from SystemStatus update: ";
    let rest = &line[line.find(MARK)? + MARK.len()..];
    let body = rest.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    // 逐项：`[kind] 名称 (包名)`，名称里可能有括号与逗号，以下一个「, [xxx] 」作分隔
    let starts: Vec<usize> = body.match_indices('[').map(|(i, _)| i).filter(|&i| item_kind(&body[i..]).is_some()).collect();
    for (n, &s) in starts.iter().enumerate() {
        let end = starts.get(n + 1).copied().unwrap_or(body.len());
        let item = body[s..end].trim().trim_end_matches(',').trim();
        let (kind, after) = item_kind(item)?;
        let after = after.trim();
        let (app, id) = match (after.rfind(" ("), after.ends_with(')')) {
            (Some(p), true) => (after[..p].trim(), &after[p + 2..after.len() - 1]),
            _ => (after, ""),
        };
        out.push(SensorUse { kind, app: app.to_string(), id: id.trim().to_string() });
    }
    Some(out)
}

fn item_kind(s: &str) -> Option<(SensorKind, &str)> {
    for (tag, kind) in [("[cam] ", SensorKind::Camera), ("[mic] ", SensorKind::Microphone), ("[scr] ", SensorKind::Screen)] {
        if let Some(rest) = s.strip_prefix(tag) {
            return Some((kind, rest));
        }
    }
    None
}

/// 解析 `reg query <ConsentStore\webcam|microphone> /s /v LastUsedTimeStop` 的输出：
/// 值为 0 的键即「正在使用」。非商店程序键名是把 `\` 换成 `#` 的完整路径
pub fn parse_reg_query(kind: SensorKind, text: &str) -> Vec<SensorUse> {
    let mut out = Vec::new();
    let mut key: Option<&str> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("HKEY_") {
            key = Some(t);
            continue;
        }
        let mut cols = t.split_whitespace();
        if cols.next() != Some("LastUsedTimeStop") {
            continue;
        }
        let in_use = cols.nth(1).map(|v| v == "0x0" || v == "0").unwrap_or(false);
        let Some(k) = key.filter(|_| in_use) else { continue };
        let leaf = k.rsplit('\\').next().unwrap_or(k);
        let id = if k.contains("\\NonPackaged\\") { leaf.replace('#', "\\") } else { leaf.to_string() };
        let app = id.rsplit('\\').next().unwrap_or(&id).split('_').next().unwrap_or(&id).to_string();
        out.push(SensorUse { kind, app, id });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_sensor_indicator_lines() {
        let l = "2026-12-24 22:57:19.479 Df ControlCenter[693:5b000e] [com.apple.controlcenter:sensor-indicators] Sorted active attributions from SystemStatus update: [[scr] AweSun_Desktop ($(PRODUCT_BUNDLE_IDENTIFIER)), [cam] Zoom (Work, 2) (us.zoom.xos), [mic] rec]";
        let v = parse_macos_line(l).unwrap();
        assert_eq!(v.len(), 3, "{v:?}");
        assert_eq!(v[0], SensorUse { kind: SensorKind::Screen, app: "AweSun_Desktop".into(), id: "$(PRODUCT_BUNDLE_IDENTIFIER)".into() });
        assert_eq!(v[1], SensorUse { kind: SensorKind::Camera, app: "Zoom (Work, 2)".into(), id: "us.zoom.xos".into() });
        assert_eq!(v[2], SensorUse { kind: SensorKind::Microphone, app: "rec".into(), id: String::new() });
        assert_eq!(parse_macos_line("... Sorted active attributions from SystemStatus update: []"), Some(vec![]));
        assert_eq!(parse_macos_line("Active activity attributions changed to []"), None);
    }

    #[test]
    fn parses_windows_consent_store() {
        let text = "\r\nHKEY_USERS\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam\\Microsoft.WindowsCamera_8wekyb3d8bbwe\r\n    LastUsedTimeStop    REG_QWORD    0x1d9a\r\n\r\n\
HKEY_USERS\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam\\NonPackaged\\C:#Users#bob#AppData#Local#Temp#svc.exe\r\n    LastUsedTimeStop    REG_QWORD    0x0\r\n\r\nEnd of search: 2 match(es) found.\r\n";
        let v = parse_reg_query(SensorKind::Camera, text);
        assert_eq!(v, vec![SensorUse { kind: SensorKind::Camera, app: "svc.exe".into(), id: r"C:\Users\bob\AppData\Local\Temp\svc.exe".into() }]);
        assert_eq!(classify(&v[0]).unwrap().severity, Severity::High);
    }

    #[test]
    fn classification_tiers() {
        let u = |kind, app: &str, id: &str| SensorUse { kind, app: app.into(), id: id.into() };
        assert_eq!(classify(&u(SensorKind::Camera, "FaceTime", "com.apple.FaceTime")), None);
        assert_eq!(classify(&u(SensorKind::Microphone, "Zoom", "us.zoom.xos")), None);
        assert_eq!(classify(&u(SensorKind::Camera, "Zoom.exe", r"C:\Program Files\Zoom\bin\Zoom.exe")), None);
        let r = classify(&u(SensorKind::Screen, "AweSun_Desktop", "$(PRODUCT_BUNDLE_IDENTIFIER)")).unwrap();
        assert_eq!(r.severity, Severity::Medium);
        assert!(r.title.contains("远程控制软件正在查看"), "{}", r.title);
        let r = classify(&u(SensorKind::Microphone, "rec", "")).unwrap();
        assert_eq!(r.severity, Severity::High);
        assert!(r.title.contains("麦克风"));
        let r = classify(&u(SensorKind::Camera, "Helper", "com.unknown.helper")).unwrap();
        assert_eq!(r.severity, Severity::Medium);
        assert!(r.title.contains("陌生程序"));
    }

    #[test]
    fn tracker_reports_only_new_usage() {
        let a = SensorUse { kind: SensorKind::Camera, app: "A".into(), id: "a".into() };
        let b = SensorUse { kind: SensorKind::Microphone, app: "B".into(), id: "b".into() };
        let mut t = Tracker::default();
        assert_eq!(t.update(vec![a.clone()]), vec![a.clone()]);
        assert_eq!(t.update(vec![a.clone(), b.clone()]), vec![b.clone()]);
        assert!(t.update(vec![a.clone(), b.clone()]).is_empty());
        assert!(t.update(vec![]).is_empty());
        assert_eq!(t.update(vec![a.clone()]), vec![a], "停用后再次使用要重新提示");
    }

    #[test]
    fn trust_key_round_trips_through_alert_detail() {
        for u in [
            SensorUse { kind: SensorKind::Screen, app: "AweSun_Desktop".into(), id: "com.oray.awesun.desktop".into() },
            SensorUse { kind: SensorKind::Camera, app: "rec（测试）".into(), id: "C:\\Tools\\rec.exe".into() },
            SensorUse { kind: SensorKind::Microphone, app: "helper".into(), id: String::new() },
        ] {
            let v = classify(&u).expect("应告警");
            assert_eq!(trust_key_from_detail(&v.detail).as_deref(), Some(u.trust_key()), "{}", v.detail);
        }
    }
}

//! 隐私权限审计（对标 Objective-See、Jamf Protect 的 TCC 授权监控、CleanMyMac「应用权限」）/ Privacy permission audit
//!
//! 列出哪些程序拿到了完全磁盘访问、屏幕录制、辅助功能、输入监控、摄像头、麦克风等权限，并标出可疑授权：
//! - 程序在临时 / 下载 / 隐藏目录里却拿到权限：高危（木马常见的落脚点，正常软件不会从这里申请权限）；
//! - 脚本解释器（bash、python、osascript…）拿到高危权限：中危，之后任何脚本都能借用这份权限；
//! - 程序已经删掉、授权还留着：提示，建议撤销（新程序冒用同一路径就直接继承权限）。
//!
//! macOS 读 TCC.db（需要「完全磁盘访问」）；Windows 读「隐私」设置背后的 CapabilityAccessManager。

use serde::{Deserialize, Serialize};

use crate::domain::Severity;

/// 一条授权记录
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// 系统里的权限标识：macOS 为 kTCCService*，Windows 为 webcam / microphone / location
    pub service: String,
    /// 被授权的程序：包名 / 应用包标识，或可执行文件完整路径
    pub client: String,
    /// client 是否为文件路径
    pub is_path: bool,
    /// 授权范围：当前用户 / 所有用户
    pub scope: String,
    pub allowed: bool,
    /// 应用显示名（按包标识查到的 .app 名 / 商店应用名），查不到为空
    #[serde(default)]
    pub name: String,
}

/// 权限显示名与是否属于高危权限（能读全部文件、看屏幕、控制键鼠）
const SERVICES: &[(&str, &str, bool)] = &[
    ("kTCCServiceSystemPolicyAllFiles", "完全磁盘访问", true),
    ("kTCCServiceScreenCapture", "屏幕录制", true),
    ("kTCCServiceAccessibility", "辅助功能", true),
    ("kTCCServiceListenEvent", "输入监控", true),
    ("kTCCServicePostEvent", "模拟键盘鼠标", true),
    ("kTCCServiceCamera", "摄像头", false),
    ("kTCCServiceMicrophone", "麦克风", false),
    ("kTCCServiceAppleEvents", "控制其他应用", false),
    ("kTCCServiceSystemPolicyDesktopFolder", "桌面文件夹", false),
    ("kTCCServiceSystemPolicyDocumentsFolder", "文稿文件夹", false),
    ("kTCCServiceSystemPolicyDownloadsFolder", "下载文件夹", false),
    ("kTCCServiceSystemPolicyNetworkVolumes", "网络磁盘", false),
    ("kTCCServiceSystemPolicyRemovableVolumes", "移动磁盘", false),
    ("kTCCServiceAddressBook", "通讯录", false),
    ("kTCCServicePhotos", "照片", false),
    ("kTCCServiceCalendar", "日历", false),
    ("webcam", "摄像头", false),
    ("microphone", "麦克风", false),
    ("location", "位置", false),
];

/// 拿到高危权限就等于给了所有脚本的解释器
const INTERPRETERS: &[&str] = &[
    "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ksh", "/usr/bin/osascript", "/usr/bin/python3",
    "/usr/bin/python", "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/env", "/usr/local/bin/python3",
    "/opt/homebrew/bin/python3", "/usr/local/bin/node", "/opt/homebrew/bin/node",
    "\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe", "\\mshta.exe", "\\python.exe",
];

impl Grant {
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.scope, self.service, self.client, self.allowed)
    }

    /// 我们认识的权限才展示；不认识的内部权限（开发者工具、快捷指令…）跳过
    pub fn known(&self) -> bool {
        SERVICES.iter().any(|(id, _, _)| *id == self.service)
    }

    pub fn label(&self) -> &'static str {
        SERVICES.iter().find(|(id, _, _)| *id == self.service).map(|(_, l, _)| *l).unwrap_or("其他权限")
    }

    pub fn high_power(&self) -> bool {
        SERVICES.iter().any(|(id, _, hp)| *id == self.service && *hp)
    }

    /// 界面上的程序名：路径取文件名（.app 取包名），包标识原样
    pub fn display_name(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        if !self.is_path {
            return self.client.clone();
        }
        let norm = self.client.replace('\\', "/");
        if let Some(i) = norm.find(".app/") {
            let head = &norm[..i];
            return head.rsplit('/').next().unwrap_or(head).to_string();
        }
        norm.rsplit('/').next().unwrap_or(&norm).to_string()
    }

    pub fn is_self(&self) -> bool {
        let low = self.client.to_ascii_lowercase();
        low.contains("ransom-guard") || low.contains("ransom guard") || low.contains("ransomguard")
    }

    /// 可疑授权的级别与原因；正常授权返回 None
    pub fn risk(&self) -> Option<(Severity, String)> {
        if !self.allowed || !self.is_path || self.is_self() {
            return None;
        }
        let low = self.client.to_ascii_lowercase();
        let label = self.label();
        if crate::util::file::shady_location(&low) {
            return Some((Severity::High, format!("程序位于临时 / 下载 / 隐藏目录，却拿到了「{label}」权限")));
        }
        if self.high_power() && INTERPRETERS.iter().any(|i| low == *i || (i.starts_with('\\') && low.ends_with(i))) {
            return Some((Severity::Medium, format!("脚本解释器拿到「{label}」权限后，任何脚本都能借用它")));
        }
        if !std::path::Path::new(&self.client).exists() {
            return Some((Severity::Info, "程序已经删除，授权还留着；别的程序放到同一路径就会直接继承权限".into()));
        }
        None
    }
}

impl super::baseline::Keyed for Grant {
    fn key(&self) -> String {
        Grant::key(self)
    }
}

/// 新增授权的告警标题
pub fn title(g: &Grant) -> String {
    format!("新授予「{}」权限：{}", g.label(), g.display_name())
}

pub fn detail(g: &Grant, why: &str) -> String {
    format!("{} | {} | 范围：{} | {}；不认识的话在「安全工具 → 隐私权限」撤销", g.label(), g.client, g.scope, why)
}

pub fn attack(g: &Grant) -> Vec<String> {
    let t = match g.service.as_str() {
        "kTCCServiceScreenCapture" => "T1113",
        "kTCCServiceListenEvent" | "kTCCServicePostEvent" | "kTCCServiceAccessibility" => "T1056.001",
        "kTCCServiceCamera" | "webcam" => "T1125",
        "kTCCServiceMicrophone" | "microphone" => "T1123",
        _ => "T1548",
    };
    vec![t.into()]
}

/// 解析 `reg query <ConsentStore\cap> /s /v Value` 的输出（纯函数便于测试）
///
/// 子键为 `NonPackaged\C:#Program Files#app.exe`（路径里的 `\` 写成 `#`）或商店应用的包族名
pub fn parse_consent_store(cap: &str, scope: &str, text: &str) -> Vec<Grant> {
    let mut out = Vec::new();
    let mut current: Option<(String, bool)> = None;
    let marker = format!("\\consentstore\\{}\\", cap.to_ascii_lowercase());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("HKEY_") {
            current = None;
            let low = trimmed.to_ascii_lowercase();
            let Some(i) = low.find(&marker) else { continue };
            let rest = &trimmed[i + marker.len()..];
            current = match rest.split_once('\\') {
                Some((group, leaf)) if group.eq_ignore_ascii_case("NonPackaged") && !leaf.contains('\\') => {
                    Some((leaf.replace('#', "\\"), true))
                }
                None if !rest.is_empty() && !rest.eq_ignore_ascii_case("NonPackaged") => Some((rest.to_string(), false)),
                _ => None,
            };
            continue;
        }
        let Some((client, is_path)) = current.clone() else { continue };
        let mut cols = trimmed.split_whitespace();
        if cols.next() == Some("Value") && cols.next() == Some("REG_SZ") {
            let value = cols.next().unwrap_or_default();
            out.push(Grant { service: cap.into(), client, is_path, scope: scope.into(), allowed: value.eq_ignore_ascii_case("Allow"), name: String::new() });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(service: &str, client: &str) -> Grant {
        Grant { service: service.into(), client: client.into(), is_path: client.contains('/') || client.contains('\\'), scope: "所有用户".into(), allowed: true, name: String::new() }
    }

    #[test]
    fn flags_shady_locations_interpreters_and_stale_grants() {
        let (sev, why) = g("kTCCServiceScreenCapture", "/private/tmp/.x/agent").risk().unwrap();
        assert_eq!(sev, Severity::High);
        assert!(why.contains("屏幕录制"));
        assert_eq!(g("kTCCServiceSystemPolicyAllFiles", "/Users/a/.local/bin/sync").risk().unwrap().0, Severity::High);
        assert_eq!(g("kTCCServiceAccessibility", "/usr/bin/osascript").risk().unwrap().0, Severity::Medium);
        // 解释器拿普通权限不报
        assert!(g("kTCCServiceMicrophone", "/usr/bin/python3").risk().map(|r| r.0) != Some(Severity::Medium));
        assert_eq!(g("kTCCServiceCamera", "/Applications/NoSuch-RG-Test.app/Contents/MacOS/x").risk().unwrap().0, Severity::Info);
        assert_eq!(g("webcam", "C:\\Users\\a\\AppData\\Local\\Temp\\cam.exe").risk().unwrap().0, Severity::High);
        // 解释器拿麦克风不算高危权限（在 macOS 上跑测试时该路径不存在，最多是「已删除」提示）
        assert!(!matches!(
            g("microphone", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe").risk(),
            Some((Severity::High | Severity::Medium, _))
        ));
    }

    #[test]
    fn normal_apps_bundle_ids_denied_and_self_are_quiet() {
        assert!(g("kTCCServiceScreenCapture", "com.tencent.meeting").risk().is_none());
        // 用测试程序自身的路径：各平台都存在、也不在临时目录
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        assert!(g("kTCCServiceSystemPolicyAllFiles", &me).risk().is_none(), "{me}");
        let mut denied = g("kTCCServiceScreenCapture", "/tmp/x");
        denied.allowed = false;
        assert!(denied.risk().is_none());
        assert!(g("kTCCServiceSystemPolicyAllFiles", "/tmp/rg/Ransom Guard.app/Contents/MacOS/ransom-guard").risk().is_none());
    }

    #[test]
    fn display_names() {
        assert_eq!(g("kTCCServiceCamera", "/Applications/Zoom.app/Contents/MacOS/zoom.us").display_name(), "Zoom");
        assert_eq!(g("webcam", "C:\\Program Files\\Obs\\obs64.exe").display_name(), "obs64.exe");
        assert_eq!(g("kTCCServiceCamera", "us.zoom.xos").display_name(), "us.zoom.xos");
        assert_eq!(g("kTCCServiceCamera", "x").label(), "摄像头");
        assert!(!g("kTCCServiceDeveloperTool", "x").known());
    }

    #[test]
    fn parses_consent_store() {
        let text = r"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam
    Value    REG_SZ    Allow

HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\Microsoft.WindowsCamera_8wekyb3d8bbwe
    Value    REG_SZ    Allow

HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged
    Value    REG_SZ    Allow

HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Users#a#AppData#Local#Temp#cam.exe
    LastUsedTimeStart    REG_QWORD    0x1
    Value    REG_SZ    Allow

HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Program Files#Obs#obs64.exe
    Value    REG_SZ    Deny
";
        let v = parse_consent_store("webcam", "当前用户", text);
        assert_eq!(v.len(), 3, "{v:?}");
        assert_eq!(v[0].client, "Microsoft.WindowsCamera_8wekyb3d8bbwe");
        assert!(!v[0].is_path);
        assert_eq!(v[1].client, "C:\\Users\\a\\AppData\\Local\\Temp\\cam.exe");
        assert!(v[1].is_path && v[1].allowed);
        assert!(!v[2].allowed);
    }
}

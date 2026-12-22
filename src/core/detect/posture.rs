//! 安全自检 / Security posture self-check
//!
//! 基于低频缓存的主机基线（补丁、SMBv1、RDP、WinRM、防火墙、Defender、IIS、监听端口、
//! 残留 IOC）与进程/服务快照，按外置 `rules/posture/*.yaml` 策略（Wazuh SCA 风格）
//! 生成 CVE 与暴露面风险提示；高危/严重项同时进入告警中心并携带 ATT&CK 标签

use crate::core::util::time::now_hms;
use crate::model::*;

use super::posture_policy::{self, PostureRule};

/// 生成自检项（纯函数，使用当前加载的策略，便于单元测试）
pub(crate) fn build_checks(posture: &SystemPosture, snap: &Snapshot) -> Vec<CheckItem> {
    let policy = posture_policy::policy();
    build_checks_with_policy(posture, snap, policy.as_ref())
}

/// 按指定策略生成自检项
pub(crate) fn build_checks_with_policy(
    posture: &SystemPosture,
    snap: &Snapshot,
    policy: &[PostureRule],
) -> Vec<CheckItem> {
    let mut checks = Vec::new();
    let is_windows = is_windows_posture(posture);
    for rule in policy {
        if !rule.enabled {
            continue;
        }
        match rule.platform.as_str() {
            "windows" if !is_windows => continue,
            "macos" if is_windows => continue,
            _ => {}
        }
        if let Some((detail, sev_override)) = eval_condition(&rule.condition, posture, snap, is_windows) {
            checks.push(CheckItem {
                id: rule.id.clone(),
                category: rule.category.clone(),
                title: rule.title.clone(),
                severity: sev_override.unwrap_or(rule.severity),
                detail,
                advice: rule.advice.clone(),
                attack: rule.attack.clone(),
            });
        }
    }
    checks
}

fn is_windows_posture(posture: &SystemPosture) -> bool {
    let os_name_l = posture.os_name.to_ascii_lowercase();
    os_name_l.contains("windows")
        || (!posture.os_build.is_empty()
            && posture.os_build.chars().all(|c| c.is_ascii_digit()))
}

/// 按条件名判定并生成告警详情；返回 `(detail, 可选严重级别覆盖)`
fn eval_condition(
    condition: &str,
    posture: &SystemPosture,
    snap: &Snapshot,
    is_windows: bool,
) -> Option<(String, Option<Severity>)> {
    let listening = &posture.listening_ports;
    let has_port = |p: u16| listening.contains(&p);
    match condition {
        "ioc_remnants" => {
            if posture.ioc_paths.is_empty() {
                None
            } else {
                Some((
                    format!("命中路径: {}", posture.ioc_paths.join("；")),
                    None,
                ))
            }
        }
        "patch_stale" => {
            if !is_windows || posture.os_build.is_empty() {
                return None;
            }
            let patch_age = chrono::NaiveDate::parse_from_str(&posture.last_hotfix_date, "%Y-%m-%d")
                .ok()
                .map(|d| (chrono::Local::now().date_naive() - d).num_days().max(0));
            let iis_exposed = posture.iis_installed == Some(true) && (has_port(80) || has_port(443));
            let patch_stale = posture.last_hotfix_date.is_empty()
                || patch_age.map(|d| d > 60).unwrap_or(true)
                || posture.hotfix_recent_90d == 0;
            if !patch_stale {
                return None;
            }
            let age_text = patch_age
                .map(|d| format!("{d} 天前"))
                .unwrap_or_else(|| "未知".to_string());
            let detail = format!(
                "系统: {} {}（Build {}）｜最近补丁: {} {}（{}）｜近 90 天补丁数: {}｜IIS 暴露: {}",
                posture.os_name,
                posture.os_version,
                posture.os_build,
                if posture.last_hotfix_id.is_empty() { "-" } else { &posture.last_hotfix_id },
                if posture.last_hotfix_date.is_empty() { "-" } else { &posture.last_hotfix_date },
                age_text,
                posture.hotfix_recent_90d,
                if iis_exposed { "是（80/443）" } else { "否" }
            );
            let sev = if iis_exposed && patch_age.map(|d| d > 60).unwrap_or(true) {
                Some(Severity::Critical)
            } else {
                None
            };
            Some((detail, sev))
        }
        "os_outdated" => {
            let build = posture.os_build.parse::<u32>().ok()?;
            if build > 0 && build < 17763 {
                Some((
                    format!(
                        "{}（{}，Build {}）",
                        posture.os_name, posture.os_version, posture.os_build
                    ),
                    None,
                ))
            } else {
                None
            }
        }
        "smb1_enabled" => (posture.smb1_enabled == Some(true)).then(|| {
            (
                "SMBv1 存在 CVE-2017-0144 等已知远程代码执行漏洞，且易被横向移动利用".into(),
                None,
            )
        }),
        "rdp_enabled" => (posture.rdp_enabled == Some(true) || has_port(3389)).then(|| {
            (
                "RDP 已开启或被监听，存在弱口令爆破、凭证窃取与历史 RDP RCE 风险".into(),
                None,
            )
        }),
        "winrm_enabled" => (posture.winrm_running == Some(true) || has_port(5985)).then(|| {
            (
                "WinRM 可用于远程执行命令/脚本，常被攻击者用于横向移动与载荷执行".into(),
                None,
            )
        }),
        "risky_ports" => {
            let risky_ports: Vec<String> = listening
                .iter()
                .filter_map(|p| match p {
                    445 => Some("445(SMB)".to_string()),
                    135 => Some("135(RPC)".to_string()),
                    139 => Some("139(NetBIOS)".to_string()),
                    3389 => Some("3389(RDP)".to_string()),
                    5985 => Some("5985(WinRM)".to_string()),
                    _ => None,
                })
                .collect();
            (!risky_ports.is_empty())
                .then(|| (format!("监听端口: {}", risky_ports.join("、")), None))
        }
        "firewall_off" => (posture.firewall_enabled == Some(false)).then(|| {
            let detail = if is_windows {
                "至少一个网络配置文件的防火墙处于关闭状态"
            } else {
                "socketfilterfw 显示应用防火墙未开启"
            };
            (format!("{detail}｜系统: {}", posture.os_name), None)
        }),
        "defender_off" => (posture.defender_running == Some(false))
            .then(|| ("WinDefend 服务未处于运行状态".into(), None)),
        "remote_tools" => {
            let mut tools: Vec<&str> = Vec::new();
            let mut note_tool = |name: &str| {
                let n = name.to_ascii_lowercase();
                let pairs: [(&str, &str); 8] = [
                    ("todesk", "ToDesk"),
                    ("awesun", "AweSun 向日葵"),
                    ("sunlogin", "向日葵"),
                    ("phtunnel", "花生壳 phtunnel"),
                    ("hsk", "花生壳 HskService"),
                    ("anydesk", "AnyDesk"),
                    ("teamviewer", "TeamViewer"),
                    ("rustdesk", "RustDesk"),
                ];
                for (pat, label) in pairs {
                    if n.contains(pat) && !tools.contains(&label) {
                        tools.push(label);
                    }
                }
            };
            for p in &snap.procs {
                note_tool(&p.name);
            }
            for svc in &snap.svc {
                note_tool(&svc.name);
                note_tool(&svc.display_name);
                if let Some(path) = &svc.path_name {
                    note_tool(path);
                }
            }
            (!tools.is_empty()).then(|| (format!("发现: {}", tools.join("、")), None))
        }
        "mac_sip_off" => (posture.sip_enabled == Some(false)).then(|| {
            (
                "csrutil 显示 SIP 未启用，系统关键目录与内核扩展缺乏保护".into(),
                None,
            )
        }),
        "mac_filevault_off" => (posture.filevault_enabled == Some(false)).then(|| {
            (
                "fdesetup 显示 FileVault 未开启，设备丢失时磁盘数据可被直接读取".into(),
                None,
            )
        }),
        "mac_gatekeeper_off" => (posture.gatekeeper_enabled == Some(false)).then(|| {
            (
                "spctl 显示应用来源校验未开启，未签名应用可无提示运行".into(),
                None,
            )
        }),
        _ => None,
    }
}

/// 评估主机基线并写入共享状态；高危/严重项进入告警中心
pub(super) fn evaluate(s: &mut Shared, snap: &Snapshot) {
    let checks = build_checks(&snap.posture, snap);
    for c in &checks {
        if matches!(c.severity, Severity::Critical | Severity::High) {
            s.raise_tagged(
                c.severity,
                "安全自检",
                &c.title,
                &c.detail,
                None,
                None,
                format!("posture:{}", c.id),
                c.attack.clone(),
            );
        }
    }
    let has_posture = !snap.posture.os_name.is_empty() || !snap.posture.os_build.is_empty();
    if has_posture {
        s.posture = Some(snap.posture.clone());
        s.posture_at = now_hms();
        s.posture_error.clear();
    } else {
        s.posture_error = snap
            .warnings
            .iter()
            .find(|w| w.contains("安全自检"))
            .cloned()
            .unwrap_or_else(|| "尚未获取到主机安全基线".to_string());
    }
    s.checks = checks;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risky_posture() -> SystemPosture {
        SystemPosture {
            os_name: "Microsoft Windows Server 2016 Standard".into(),
            os_version: "10.0.14393".into(),
            os_build: "14393".into(),
            last_hotfix_id: "KB5000000".into(),
            last_hotfix_date: "2020-01-01".into(),
            hotfix_recent_90d: 0,
            smb1_enabled: Some(true),
            rdp_enabled: Some(true),
            winrm_running: Some(true),
            firewall_enabled: Some(false),
            defender_running: Some(false),
            iis_installed: Some(true),
            listening_ports: vec![80, 135, 139, 445, 3389, 5985],
            ioc_paths: vec![r"C:\Windows\Temp\Chrome-Helper.exe".into()],
            ..Default::default()
        }
    }

    #[test]
    fn detects_cve_patch_and_exposure_risks() {
        let snap = Snapshot {
            posture: risky_posture(),
            procs: vec![ProcInfo {
                process_id: 100,
                parent_process_id: 1,
                name: "ToDesk.exe".into(),
                executable_path: Some(r"C:\Program Files\ToDesk\ToDesk.exe".into()),
                command_line: None,
            }],
            ..Default::default()
        };
        let checks = build_checks(&snap.posture, &snap);
        let ids: Vec<&str> = checks.iter().map(|c| c.id.as_str()).collect();
        for expected in [
            "ioc_remnants",
            "patch_stale",
            "os_outdated",
            "smb1_enabled",
            "rdp_enabled",
            "winrm_enabled",
            "risky_ports",
            "firewall_off",
            "defender_off",
            "remote_tools",
        ] {
            assert!(ids.contains(&expected), "missing check {expected}: {ids:?}");
        }
        let patch = checks.iter().find(|c| c.id == "patch_stale").unwrap();
        assert_eq!(patch.severity, Severity::Critical);
        assert!(patch.title.contains("补丁长期未更新"));
        assert_eq!(patch.attack, vec!["T1190"]);
        let rdp = checks.iter().find(|c| c.id == "rdp_enabled").unwrap();
        assert_eq!(rdp.attack, vec!["T1021.001"]);
    }

    #[test]
    fn clean_posture_has_no_high_checks() {
        let posture = SystemPosture {
            os_name: "Windows Server 2022".into(),
            os_version: "10.0.20348".into(),
            os_build: "20348".into(),
            last_hotfix_id: "KB5099999".into(),
            last_hotfix_date: chrono::Local::now().date_naive().format("%Y-%m-%d").to_string(),
            hotfix_recent_90d: 3,
            smb1_enabled: Some(false),
            rdp_enabled: Some(false),
            winrm_running: Some(false),
            firewall_enabled: Some(true),
            defender_running: Some(true),
            iis_installed: Some(false),
            listening_ports: vec![443],
            ..Default::default()
        };
        let snap = Snapshot {
            posture: posture.clone(),
            ..Default::default()
        };
        let checks = build_checks(&posture, &snap);
        assert!(checks.is_empty(), "unexpected checks: {checks:?}");
    }

    #[test]
    fn external_policy_can_disable_or_override_checks() {
        let doc = r#"
version: 1
checks:
  - id: firewall_off
    condition: firewall_off
    platform: any
    category: 防护状态
    severity: medium
    title: 自定义防火墙检查
    advice: 自定义建议
    attack: ["T1562.004"]
    enabled: false
  - id: smb1_enabled
    condition: smb1_enabled
    platform: windows
    category: 暴露面
    severity: medium
    title: 自定义 SMB 检查
    advice: 自定义建议
"#;
        let policy = posture_policy::parse_policy_document(doc).unwrap();
        let snap = Snapshot {
            posture: risky_posture(),
            ..Default::default()
        };
        let checks = build_checks_with_policy(&snap.posture, &snap, &policy);
        assert!(!checks.iter().any(|c| c.id == "firewall_off"));
        let smb = checks.iter().find(|c| c.id == "smb1_enabled").unwrap();
        assert_eq!(smb.severity, Severity::Medium);
        assert_eq!(smb.title, "自定义 SMB 检查");
    }
}

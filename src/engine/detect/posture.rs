//! 安全自检 / Security posture self-check
//!
//! 基于低频缓存的主机基线（补丁、SMBv1、RDP、WinRM、防火墙、Defender、IIS、监听端口、
//! 残留 IOC）与进程/服务快照，按外置 `rules/posture/*.yaml` 策略（Wazuh SCA 风格）
//! 生成 CVE 与暴露面风险提示；高危/严重项同时进入告警中心并携带 ATT&CK 标签

use crate::util::time::now_hms;
use crate::domain::*;

use super::posture_policy::{self, PostureRule};
use crate::engine::state::Shared;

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

/// XProtect 超过这么多天没更新算过期（苹果通常每一两周推送一次）
const XPROTECT_STALE_DAYS: u32 = 60;

/// 策略可用的全部条件名：新增检查项在这里登记，并在 [`eval_condition`] 里加同名分支（测试保证两边一致）
pub const CONDITIONS: &[&str] = &[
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
    "mac_sip_off",
    "mac_filevault_off",
    "mac_gatekeeper_off",
    "mac_keylogger",
    "hosts_security_tampered",
    "win_wdigest_plaintext",
    "win_autorun_hijack",
    "unix_sudo_nopasswd",
    "proxy_hijack",
    "defender_excluded",
    "win_autostart_suspicious",
    "win_wmi_persistence",
    "defender_realtime_off",
    "defender_tamper_off",
    "autologon_plaintext",
    "auto_login",
    "guest_enabled",
    "mac_sharing_on",
    "mac_config_profiles",
    "mac_xprotect_stale",
    "mac_security_updates_off",
    "dns_unknown",
    "trusted_root_added",
    "browser_ext_risky",
    "browser_start_hijack",
    "browser_ext_forced",
    "wifi_insecure",
    "unix_ssh_root_keys",
    "unix_ssh_forced_command",
    "win_office_macros",
    "win_lsa_unprotected",
    "win_rdp_nla_off",
    "win_ps_logging_off",
    "hosts_pharming",
    "hosts_update_blocked",
    "mac_keyboard_taps",
];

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
                "系统防火墙处于关闭状态，其它设备可以直接连入本机的服务"
            };
            (detail.to_string(), None)
        }),
        "defender_off" => (posture.defender_running == Some(false))
            .then(|| ("Windows Defender 杀毒服务没有运行".into(), None)),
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
                "系统完整性保护（SIP）已关闭，系统关键文件可能被恶意程序改动".into(),
                None,
            )
        }),
        "mac_filevault_off" => (posture.filevault_enabled == Some(false)).then(|| {
            (
                "磁盘没有加密，电脑丢失时里面的数据可以被直接读取".into(),
                None,
            )
        }),
        "mac_gatekeeper_off" => (posture.gatekeeper_enabled == Some(false)).then(|| {
            (
                "已关闭应用来源检查，来历不明的程序可以不经提示直接运行".into(),
                None,
            )
        }),
        "win_autostart_suspicious" => summarize(
            posture
                .autostart_entries
                .iter()
                .filter_map(|e| {
                    let (crit, why) = super::autostart::command_risk(e.split_once("=>").map(|x| x.1).unwrap_or(e))?;
                    Some((crit, format!("{}（{why}）", e.replace("=>", " → "))))
                })
                .collect(),
            Severity::Critical,
            |n, list| format!("{n} 个开机 / 定时自动运行的命令可疑：{list}"),
        ),
        "win_wmi_persistence" => (!posture.wmi_consumers.is_empty()).then(|| {
            let critical = posture.wmi_consumers.iter().any(|e| super::autostart::command_risk(e.split_once("=>").map(|x| x.1).unwrap_or(e)).is_some());
            (
                format!("WMI 永久事件订阅中有 {} 个命令 / 脚本消费者：{}", posture.wmi_consumers.len(), list_some(&posture.wmi_consumers.iter().map(|e| e.replace("=>", " → ")).collect::<Vec<_>>())),
                critical.then_some(Severity::Critical),
            )
        }),
        "defender_excluded" => {
            let bad = crate::engine::detect::av_tamper::dangerous_exclusions(&posture.defender_exclusions);
            (!bad.is_empty()).then(|| (format!("Defender 排除了 {}，这些位置的病毒不会被查杀", list_some(&bad)), None))
        }
        "defender_realtime_off" => (posture.defender_realtime == Some(false)).then(|| {
            ("Defender 实时防护已关闭，新落地的病毒不会被拦截".to_string(), None)
        }),
        "defender_tamper_off" => (posture.defender_realtime == Some(true) && posture.defender_tamper_protection == Some(false)).then(|| {
            ("Defender 防篡改保护未开启，木马可用一条命令关闭杀软或添加排除项".to_string(), None)
        }),
        "autologon_plaintext" => posture.autologon_plaintext_password.then(|| {
            (format!("账户「{}」开机自动登录，密码以明文存放在注册表 Winlogon，任何本机程序都能读到", posture.auto_login_user), None)
        }),
        "auto_login" => (!posture.auto_login_user.is_empty() && !posture.autologon_plaintext_password).then(|| {
            (format!("账户「{}」开机自动登录，拿到电脑的人无需密码即可进入系统", posture.auto_login_user), None)
        }),
        "guest_enabled" => (posture.guest_enabled == Some(true)).then(|| ("访客账户已启用，任何人都能无密码登录本机".to_string(), None)),
        "mac_xprotect_stale" => posture.xprotect_age_days.filter(|d| *d > XPROTECT_STALE_DAYS).map(|d| {
            (format!("系统内置病毒库 XProtect（版本 {}）已 {d} 天未更新，新出现的 Mac 木马查不出来", posture.xprotect_version), None)
        }),
        "mac_security_updates_off" => (!posture.security_updates_off.is_empty()).then(|| {
            (format!("已关闭自动安装：{}；苹果推送的木马查杀特征到不了这台电脑，木马常这样做以躲避查杀", posture.security_updates_off.join("、")), None)
        }),
        "mac_config_profiles" => {
            let items = super::profiles::risky(&posture.config_profiles);
            (!items.is_empty()).then(|| (format!("{} 个配置描述文件改了系统关键设置：{}", items.len(), list_some(&items)), None))
        }
        "mac_sharing_on" => (!posture.sharing_services.is_empty()).then(|| {
            (format!("已开启：{}", posture.sharing_services.join("、")), None)
        }),
        "proxy_hijack" => {
            let bad = crate::engine::detect::netconf::external_proxies(&posture.proxy_settings);
            (!bad.is_empty()).then(|| (format!("系统代理把网页流量转到外部服务器：{}", list_some(&bad)), None))
        }
        "dns_unknown" => {
            let bad = crate::engine::detect::netconf::unknown_dns(&posture.dns_servers);
            (!bad.is_empty()).then(|| (format!("DNS 服务器不在常见公共 DNS 之列：{}", list_some(&bad)), None))
        }
        "trusted_root_added" => (!posture.trusted_roots.is_empty()).then(|| {
            (format!("手动信任了 {} 个根证书：{}", posture.trusted_roots.len(), list_some(&posture.trusted_roots)), None)
        }),
        "browser_ext_risky" => summarize(
            posture.browser_extensions.iter().filter_map(super::browser_ext::risk).collect(),
            Severity::High,
            |n, list| format!("{n} 个非商店扩展可读写所有网站：{list}"),
        ),
        "browser_ext_forced" => summarize(
            posture.browser_forced_extensions.iter().filter_map(|e| super::browser_ext::forced_risk(e)).collect(),
            Severity::High,
            |n, list| format!("{n} 个扩展被组策略强制安装：{list}"),
        ),
        "browser_start_hijack" => summarize(
            posture.browser_start_pages.iter().filter_map(super::browser_hijack::risk).collect(),
            Severity::High,
            |_, list| format!("浏览器起始设置被改：{list}"),
        ),
        "wifi_insecure" => posture
            .wifi_security
            .as_deref()
            .and_then(crate::engine::detect::wifi::risk)
            .map(|(sev, why)| (why.to_string(), (sev == Severity::High).then_some(Severity::High))),
        "unix_sudo_nopasswd" => (!posture.sudo_risky.is_empty()).then(|| {
            (format!("sudoers 允许免密执行任意命令：{}", list_some(&posture.sudo_risky)), None)
        }),
        "unix_ssh_root_keys" => (posture.ssh_root_keys > 0).then(|| {
            (format!("root 账号配置了 {} 把 SSH 登录公钥，持有私钥的人可直接以 root 远程登录", posture.ssh_root_keys), None)
        }),
        "unix_ssh_forced_command" => (!posture.ssh_evil_commands.is_empty()).then(|| {
            (format!("SSH 公钥带下载执行 / 反弹 shell 的强制命令：{}", list_some(&posture.ssh_evil_commands)), None)
        }),
        "win_autorun_hijack" => {
            let mut risks: Vec<(bool, String)> = posture.ifeo_debuggers.iter().filter_map(|e| super::autoruns::ifeo_risk(e)).collect();
            if super::autoruns::shell_tampered(&posture.winlogon_shell) {
                risks.push((true, format!("Winlogon Shell 被改为 {}（登录即运行）", posture.winlogon_shell)));
            }
            if super::autoruns::userinit_tampered(&posture.winlogon_userinit) {
                risks.push((true, format!("Winlogon Userinit 被追加程序：{}", posture.winlogon_userinit)));
            }
            if !posture.appinit_dlls.is_empty() {
                risks.push((false, format!("AppInit_DLLs 已启用并注入 {}", posture.appinit_dlls)));
            }
            risks.extend(posture.silent_exit_monitors.iter().map(|m| (false, format!("程序退出时拉起：{}", m.replace("=>", " → ")))));
            risks.extend(posture.autorun_extras.iter().filter_map(|e| super::autoruns::extra_risk(e)));
            summarize(risks, Severity::Critical, |_, list| list.to_string())
        }
        "win_office_macros" => (!posture.office_macros_enabled.is_empty()).then(|| {
            (format!("{} 被设置为「启用所有宏」，打开带宏病毒的文档会直接运行", posture.office_macros_enabled.join("、")), None)
        }),
        "win_wdigest_plaintext" => (posture.wdigest_plaintext == Some(true)).then(|| {
            ("WDigest 被设置为在内存中缓存明文密码（UseLogonCredential=1），mimikatz 一类工具可直接读出登录密码；这通常是攻击者为盗取凭据而改的".into(), None)
        }),
        "win_lsa_unprotected" => (posture.lsa_protection == Some(false)).then(|| {
            ("LSA 保护（RunAsPPL）未开启，恶意程序可读取 lsass 进程内存盗取登录凭据".into(), None)
        }),
        "win_rdp_nla_off" => (posture.rdp_enabled == Some(true) && posture.rdp_nla == Some(false)).then(|| {
            ("远程桌面已开启但未要求网络级身份验证（NLA），登录前就暴露登录界面，易被暴力破解与漏洞利用".into(), None)
        }),
        "win_ps_logging_off" => (posture.ps_scriptblock_logging == Some(false)).then(|| {
            ("PowerShell 脚本块日志未开启，无文件攻击执行过的脚本事后无法追溯".into(), None)
        }),
        "hosts_security_tampered" => {
            let v = super::hosts::security_tampered(&posture.hosts_entries);
            (!v.is_empty()).then(|| (format!("hosts 文件改写了安全软件 / 安全更新域名：{}", list_some(&v)), None))
        }
        "hosts_pharming" => {
            let v = super::hosts::pharming(&posture.hosts_entries);
            (!v.is_empty()).then(|| (format!("银行 / 支付 / 账号登录域名被 hosts 指向陌生公网地址：{}", list_some(&v)), None))
        }
        "hosts_update_blocked" => {
            let v = super::hosts::update_blocked(&posture.hosts_entries);
            (!v.is_empty()).then(|| (format!("系统更新域名被 hosts 屏蔽：{}", list_some(&v)), None))
        }
        "mac_keylogger" => {
            let bad: Vec<String> = posture
                .keyboard_taps
                .iter()
                .filter(|t| keylogger_suspect(t))
                .map(|t| format!("{}（PID {}，{}{}）", tap_name(t), t.pid, t.signer, if t.listen_only { "，只旁听" } else { "" }))
                .collect();
            (!bad.is_empty()).then(|| (format!("以下程序正在监听键盘按键：{}", bad.join("；")), None))
        }
        "mac_keyboard_taps" => {
            let ok: Vec<String> = posture
                .keyboard_taps
                .iter()
                // 系统自带服务（辅助功能等）不列，只给用户看第三方程序
                .filter(|t| !keylogger_suspect(t) && t.signer != "Apple")
                .map(|t| format!("{}（{}）", tap_name(t), t.signer))
                .collect();
            (!ok.is_empty()).then(|| (format!("{} 个已签名的第三方程序在监听键盘：{}", ok.len(), ok.join("、")), None))
        }
        _ => None,
    }
}

/// 疑似键盘记录器：没有可信签名，或程序藏在临时 / 共享 / 下载目录、是隐藏文件
fn keylogger_suspect(t: &crate::domain::KeyboardTap) -> bool {
    let hidden = t.path.rsplit('/').next().is_some_and(|n| n.starts_with('.'));
    let odd_place = crate::engine::sensors::watch::persistence::suspicious_target(&t.path)
        .is_some_and(|w| matches!(w, "临时目录" | "共享目录" | "下载目录" | "缓存目录"));
    !t.trusted || hidden || odd_place
}

/// 最多列 6 条，其余汇总
/// 一批「(是否升级, 说明)」汇总成检查结果：没有命中为 None；任一条需升级时把级别覆盖为 `escalate`
fn summarize(
    risks: Vec<(bool, String)>,
    escalate: Severity,
    detail: impl FnOnce(usize, &str) -> String,
) -> Option<(String, Option<Severity>)> {
    if risks.is_empty() {
        return None;
    }
    let up = risks.iter().any(|r| r.0);
    let texts: Vec<String> = risks.into_iter().map(|r| r.1).collect();
    Some((detail(texts.len(), &list_some(&texts)), up.then_some(escalate)))
}

fn list_some(v: &[String]) -> String {
    if v.len() <= 6 {
        v.join("；")
    } else {
        format!("{}；等共 {} 条", v[..6].join("；"), v.len())
    }
}

fn tap_name(t: &crate::domain::KeyboardTap) -> String {
    if t.path.is_empty() {
        format!("PID {}", t.pid)
    } else {
        t.path.rsplit('/').next().unwrap_or(&t.path).to_string()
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

    /// 一台 macOS 15.2 的空白基线
    fn mac_posture() -> SystemPosture {
        SystemPosture { os_name: "macOS".into(), os_version: "15.2".into(), os_build: "24C101".into(), ..Default::default() }
    }

    /// 判定分支与 CONDITIONS 一一对应：漏登记会让策略加载失败，漏分支会让检查项永不触发
    #[test]
    fn conditions_match_eval_arms() {
        // Windows 检出可能是 CRLF，先统一换行再按 "\n}\n" 找函数结尾
        let src = include_str!("posture.rs").replace("\r\n", "\n");
        let start = src.find("fn eval_condition(").unwrap();
        let end = start + src[start..].find("\n}\n").unwrap();
        let mut arms: Vec<&str> = Vec::new();
        for line in src[start..end].lines() {
            let l = line.trim_start().trim_start_matches("| ");
            if let Some(rest) = l.strip_prefix('"') {
                if let Some((name, tail)) = rest.split_once('"') {
                    if tail.trim_start().starts_with("=>") || tail.trim_start().starts_with('|') {
                        arms.push(name);
                    }
                }
            }
        }
        for c in CONDITIONS {
            assert!(arms.contains(c), "条件 {c} 已登记但 eval_condition 没有分支");
        }
        for a in &arms {
            assert!(CONDITIONS.contains(a), "eval_condition 分支 {a} 未登记到 CONDITIONS");
        }
    }

    #[test]
    fn windows_autorun_hijack_and_macro_checks() {
        let base = SystemPosture {
            os_name: "Microsoft Windows 11 Pro".into(),
            os_version: "10.0.22631".into(),
            os_build: "22631".into(),
            winlogon_shell: "explorer.exe".into(),
            winlogon_userinit: "C:\\Windows\\system32\\userinit.exe,".into(),
            ifeo_debuggers: vec!["taskmgr.exe=>C:\\Tools\\procexp64.exe".into()],
            ..Default::default()
        };
        let ids = |p: &SystemPosture| build_checks(p, &Snapshot::default()).into_iter().map(|c| (c.id, c.severity)).collect::<Vec<_>>();
        assert!(!ids(&base).iter().any(|(i, _)| i == "win_autorun_hijack" || i == "win_office_macros"));
        let hijacked = SystemPosture {
            ifeo_debuggers: vec!["sethc.exe=>C:\\Windows\\System32\\cmd.exe".into()],
            office_macros_enabled: vec!["Word".into()],
            ..base.clone()
        };
        let got = ids(&hijacked);
        assert!(got.contains(&("win_autorun_hijack".to_string(), Severity::Critical)), "{got:?}");
        assert!(got.contains(&("win_office_macros".to_string(), Severity::High)), "{got:?}");
        // 只有 AppInit 注入：按策略默认的高危
        let appinit = SystemPosture { appinit_dlls: "C:\\ProgramData\\x.dll".into(), ..base };
        assert!(ids(&appinit).contains(&("win_autorun_hijack".to_string(), Severity::High)));
    }

    #[test]
    fn windows_credential_hardening_checks() {
        let weak = SystemPosture {
            os_name: "Microsoft Windows 11 Pro".into(),
            os_version: "10.0.22631".into(),
            os_build: "22631".into(),
            rdp_enabled: Some(true),
            rdp_nla: Some(false),
            lsa_protection: Some(false),
            wdigest_plaintext: Some(true),
            ps_scriptblock_logging: Some(false),
            ..Default::default()
        };
        let checks = build_checks(&weak, &Snapshot::default());
        let sev = |id: &str| checks.iter().find(|c| c.id == id).map(|c| c.severity);
        assert_eq!(sev("win_wdigest_plaintext"), Some(Severity::Critical));
        assert_eq!(sev("win_lsa_unprotected"), Some(Severity::Medium));
        assert_eq!(sev("win_rdp_nla_off"), Some(Severity::High));
        assert_eq!(sev("win_ps_logging_off"), Some(Severity::Info));
        let hardened = SystemPosture {
            rdp_nla: Some(true),
            lsa_protection: Some(true),
            wdigest_plaintext: Some(false),
            ps_scriptblock_logging: Some(true),
            ..weak
        };
        let ids: Vec<String> = build_checks(&hardened, &Snapshot::default()).into_iter().map(|c| c.id).collect();
        assert!(!ids.iter().any(|i| i.starts_with("win_")), "{ids:?}");
    }

    #[test]
    fn xprotect_stale_and_updates_off() {
        let posture = SystemPosture {
            xprotect_version: "5280".into(),
            xprotect_age_days: Some(120),
            security_updates_off: vec!["安全响应与系统数据文件（含 XProtect 特征）".into()],
            ..mac_posture()
        };
        let checks = build_checks(&posture, &Snapshot::default());
        let get = |id: &str| checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("缺少 {id}: {checks:?}"));
        assert!(get("mac_xprotect_stale").detail.contains("120 天"));
        assert_eq!(get("mac_security_updates_off").severity, Severity::High);
        let fresh = SystemPosture { xprotect_age_days: Some(11), security_updates_off: Vec::new(), ..posture };
        assert!(!build_checks(&fresh, &Snapshot::default()).iter().any(|c| c.id == "mac_xprotect_stale" || c.id == "mac_security_updates_off"));
    }

    #[test]
    fn hosts_tampering_becomes_checks() {
        let posture = SystemPosture {
            hosts_entries: crate::engine::detect::hosts::parse(
                "127.0.0.1 localhost\n0.0.0.0 update.huorong.cn\n45.9.1.2 www.alipay.com\n127.0.0.1 mesu.apple.com\n",
            ),
            ..mac_posture()
        };
        let checks = build_checks(&posture, &Snapshot::default());
        let get = |id: &str| checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("缺少 {id}: {checks:?}"));
        assert_eq!(get("hosts_security_tampered").severity, Severity::High);
        assert!(get("hosts_pharming").detail.contains("www.alipay.com 被指向 45.9.1.2"));
        assert_eq!(get("hosts_update_blocked").severity, Severity::Medium);
        let clean = SystemPosture { hosts_entries: crate::engine::detect::hosts::parse("127.0.0.1 localhost\n"), ..posture };
        assert!(!build_checks(&clean, &Snapshot::default()).iter().any(|c| c.id.starts_with("hosts_")));
    }

    #[test]
    fn keyboard_taps_split_into_keylogger_and_trusted_list() {
        use crate::domain::KeyboardTap;
        let tap = |path: &str, signer: &str, trusted: bool| KeyboardTap {
            pid: 100,
            path: path.into(),
            signer: signer.into(),
            trusted,
            listen_only: true,
            enabled: true,
        };
        let posture = SystemPosture {
            keyboard_taps: vec![
                tap("/Applications/Karabiner-Elements.app/Contents/MacOS/karabiner_grabber", "开发者 G43BCU2T37", true),
                tap("/Users/demo/Library/Application Support/.kl/agent", "未签名", false),
                tap("/private/tmp/x/helper", "开发者 ABCDE12345", true),
            ],
            ..mac_posture()
        };
        let checks = build_checks(&posture, &Snapshot::default());
        let kl = checks.iter().find(|c| c.id == "mac_keylogger").expect("应报疑似键盘记录器");
        assert_eq!(kl.severity, Severity::High);
        assert!(kl.detail.contains("agent") && kl.detail.contains("helper"), "{}", kl.detail);
        assert!(!kl.detail.contains("karabiner"), "{}", kl.detail);
        let list = checks.iter().find(|c| c.id == "mac_keyboard_taps").expect("应列出已签名监听程序");
        assert!(list.detail.contains("karabiner_grabber"), "{}", list.detail);
        // 没有监听程序时两项都不出现
        let clean = build_checks(&SystemPosture { keyboard_taps: vec![], ..posture }, &Snapshot::default());
        assert!(!clean.iter().any(|c| c.id.starts_with("mac_key")));
    }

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

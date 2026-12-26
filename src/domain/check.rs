//! 安全自检模型 / Security posture & self-check models

use serde::{Deserialize, Serialize};

use crate::domain::Severity;

/// 主机安全基线快照（用于 CVE / 补丁 / 暴露面 / 防护状态自检）
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPosture {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub last_hotfix_id: String,
    pub last_hotfix_date: String,
    pub hotfix_recent_90d: u32,
    pub smb1_enabled: Option<bool>,
    pub rdp_enabled: Option<bool>,
    pub winrm_running: Option<bool>,
    pub firewall_enabled: Option<bool>,
    pub defender_running: Option<bool>,
    pub iis_installed: Option<bool>,
    pub filevault_enabled: Option<bool>,
    pub sip_enabled: Option<bool>,
    pub gatekeeper_enabled: Option<bool>,
    /// LSA 保护（RunAsPPL），阻止读取 lsass 内存盗取凭据（Windows）
    pub lsa_protection: Option<bool>,
    /// WDigest 缓存明文密码（UseLogonCredential=1）（Windows）
    pub wdigest_plaintext: Option<bool>,
    /// PowerShell 脚本块日志（Windows）
    pub ps_scriptblock_logging: Option<bool>,
    /// 远程桌面网络级身份验证 NLA（Windows；未配置为 None）
    pub rdp_nla: Option<bool>,
    /// 镜像劫持（IFEO Debugger），每条为「目标程序=>调试器命令」（Windows）
    pub ifeo_debuggers: Vec<String>,
    /// Winlogon Shell / Userinit（Windows）
    pub winlogon_shell: String,
    pub winlogon_userinit: String,
    /// 已启用的 AppInit_DLLs（Windows；未启用为空）
    pub appinit_dlls: String,
    /// SilentProcessExit 监控程序，每条为「目标程序=>监控命令」（Windows）
    pub silent_exit_monitors: Vec<String>,
    /// 其它 Autoruns 驻留点，每条为「类别=>值」：lsa_auth / lsa_notify / lsa_security（LSA 认证、通知、安全包）、
    /// netsh（Netsh 帮助 DLL）、appcert（AppCertDlls）、bootexec（BootExecute）、printmon（打印监视器）、screensaver（屏保程序）、
    /// officetest（Office Test 键）、outlook_home（Outlook 文件夹主页）（Windows）
    pub autorun_extras: Vec<String>,
    /// 被设为「启用所有宏」的 Office 组件（Windows）
    pub office_macros_enabled: Vec<String>,
    /// sudoers 中免密全权限 / 关闭身份验证的规则（macOS，需 root 采集）
    pub sudo_risky: Vec<String>,
    /// root 账号的 SSH 登录公钥条数（macOS，需 root 采集）
    pub ssh_root_keys: usize,
    /// authorized_keys 中可疑的强制命令，每条为「用户: 命令」（macOS）
    pub ssh_evil_commands: Vec<String>,
    pub listening_ports: Vec<u16>,
    pub ioc_paths: Vec<String>,
    /// 正在监听键盘的程序（仅 macOS 采集）
    pub keyboard_taps: Vec<KeyboardTap>,
    /// hosts 文件条目（全平台采集）
    pub hosts_entries: Vec<HostsEntry>,
    /// 系统代理设置，每条为「类型=目标」（http / https / socks / pac）
    pub proxy_settings: Vec<String>,
    /// 系统默认 DNS 服务器
    pub dns_servers: Vec<String>,
    /// 用户或管理员手动信任的根证书名（macOS）
    pub trusted_roots: Vec<String>,
    /// Chromium 系浏览器扩展（全平台采集）
    pub browser_extensions: Vec<BrowserExtension>,
    /// 组策略强制安装的浏览器扩展，每条为「浏览器=>扩展ID;更新地址」（Windows：本机与各用户的 ExtensionInstallForcelist）
    pub browser_forced_extensions: Vec<String>,
    /// Chromium 系浏览器的主页 / 启动页 / 默认搜索（全平台采集）
    pub browser_start_pages: Vec<BrowserStartPage>,
    /// 当前连接的 Wi-Fi 加密方式（open / wep / wpa / wpa2 / wpa3 / enterprise / owe）；未连 Wi-Fi 为 None
    pub wifi_security: Option<String>,
    /// Defender 排除项，每条为「类型:值」（path / process / ext）（Windows，需管理员）
    pub defender_exclusions: Vec<String>,
    /// Defender 实时防护（Windows；取不到为 None）
    pub defender_realtime: Option<bool>,
    /// Defender 防篡改保护（Windows；取不到为 None）
    pub defender_tamper_protection: Option<bool>,
    /// 开机自动登录的账户名（空为未开启）
    pub auto_login_user: String,
    /// 自动登录密码以明文保存在注册表 Winlogon\DefaultPassword（Windows）
    pub autologon_plaintext_password: bool,
    /// 访客账户已启用
    pub guest_enabled: Option<bool>,
    /// 计划任务与 Run / RunOnce 启动项，每条为「位置=>命令」（Windows）
    pub autostart_entries: Vec<String>,
    /// WMI 永久事件订阅中的命令行 / 脚本消费者，每条为「名称=>命令或脚本」（Windows，需管理员）
    pub wmi_consumers: Vec<String>,
    /// 已开启的远程访问共享服务（macOS：远程登录 / 屏幕共享 / 文件共享 / 远程 Apple 事件）
    pub sharing_services: Vec<String>,
    /// 已安装的配置描述文件，每条为「名称（组织 · 范围）=>载荷类型,…」（macOS；全机范围需 root 采集）
    pub config_profiles: Vec<String>,
    /// 系统内置病毒库 XProtect 的版本与距上次更新的天数（macOS；读不到为空 / None）
    pub xprotect_version: String,
    pub xprotect_age_days: Option<u32>,
    /// 被关闭的自动安全更新项（macOS：ConfigDataInstall / CriticalUpdateInstall 显式设为 0）
    pub security_updates_off: Vec<String>,
}

/// 浏览器配置里的一条起始设置
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserStartPage {
    pub browser: String,
    /// homepage / startup / search
    pub kind: String,
    pub url: String,
}

/// 一个浏览器扩展
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserExtension {
    pub browser: String,
    pub id: String,
    pub name: String,
    /// 从 Chrome / Edge 官方商店安装
    pub from_store: bool,
    /// 权限与可访问的网站
    pub permissions: Vec<String>,
}

/// hosts 文件中的一条映射
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostsEntry {
    pub ip: String,
    pub domain: String,
}

/// 监听键盘按键的程序（系统事件监听，对标 ReiKey）
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyboardTap {
    pub pid: u32,
    pub path: String,
    /// 签名者说明：Apple / 开发者 TeamID / 临时签名 / 未签名
    pub signer: String,
    /// Apple 或带开发者身份签名
    pub trusted: bool,
    /// 只旁听不拦截（键盘记录器的典型用法）
    pub listen_only: bool,
    pub enabled: bool,
}

/// 单项自检/风险提示
#[derive(Clone, Debug, PartialEq)]
pub struct CheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: Severity,
    pub detail: String,
    pub advice: String,
    /// MITRE ATT&CK 技术编号（来自安全自检策略）
    pub attack: Vec<String>,
}

//! 用户配置模型 / User settings model

use serde::{Deserialize, Serialize};

use super::vault::VaultService;
use crate::domain::constants::extensions::DEFAULT_WATCH_EXTS;
use crate::domain::constants::limits::{BLOCK_TTL_DEFAULT, BURST_THRESHOLD_DEFAULT};
use crate::domain::constants::network::DEFAULT_BLACKLIST;
use crate::domain::constants::paths::default_watch_dirs;

/// 用户可调设置（持久化到 config.json）
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub shield_enabled: bool,
    /// 严重告警优先挂起进程（SIGSTOP，冻结后仍可恢复，与自动结束互斥）
    pub auto_suspend: bool,
    pub auto_kill: bool,
    pub auto_block_ip: bool,
    /// 严重告警触发自动现场取证（进程内存转储 + 快照），默认开启
    pub auto_forensics: bool,
    /// 勒索进程被冻结后，自动从「加密前」的快照还原受害文件（被加密文件改名保留为 .rg-encrypted）
    pub auto_rollback: bool,
    /// 基线快照间隔（分钟，0 关闭）：定期打卷快照，为回滚准备加密前的还原点
    pub baseline_snapshot_minutes: u64,
    /// 实时查杀：监控目录中新落地 / 被修改的可执行文件、脚本与小文件即时扫描
    pub realtime_scan: bool,
    /// 查杀命中后自动隔离（隔离区可恢复）
    pub auto_quarantine: bool,
    /// 定时查杀：后台服务按计划自动查杀
    pub scheduled_scan: bool,
    /// U 盘 / 移动硬盘 / 磁盘映像接入时自动查杀
    pub removable_scan: bool,
    /// 窗口不在前台时，严重 / 高危事件弹系统桌面通知
    pub desktop_notify: bool,
    /// 桌面小盾：常驻桌面的悬浮宠物，显示防护状态与摄像头 / 麦克风 / 录屏占用
    pub desktop_pet: bool,
    /// 诱捕端口：在空闲的数据库 / 远程控制端口上监听，局域网有设备连接即告警（默认关，开启后系统防火墙可能询问一次）
    pub honeyport: bool,
    /// 定时查杀频率：daily / weekly（每周一）
    pub scheduled_scan_frequency: String,
    /// 定时查杀时刻（0–23 点）
    pub scheduled_scan_hour: u32,
    /// 定时查杀使用全盘扫描（默认快速查杀）
    pub scheduled_scan_full: bool,
    pub demo: bool,
    /// 首次启动引导是否已完成（完成或跳过后不再自动弹出）
    pub onboarded: bool,
    pub blacklist: Vec<String>,
    pub watch_dirs: Vec<String>,
    pub watch_exts: Vec<String>,
    pub burst_threshold: usize,
    /// 出站 IP 封禁决策 TTL（秒），到期自动解除封禁
    pub block_ttl_secs: u64,
    /// 高危/严重告警外发通知（钉钉 / 企业微信机器人）
    pub notify_enabled: bool,
    pub dingtalk_webhook: String,
    /// 钉钉机器人「加签」密钥（SEC 开头），留空则按关键词校验
    pub dingtalk_secret: String,
    pub wecom_webhook: String,
    /// 飞书群机器人 Webhook
    pub feishu_webhook: String,
    /// 飞书机器人「签名校验」密钥，留空则不签名
    pub feishu_secret: String,
    /// 只推送严重事件（默认高危及以上都推送）
    pub notify_critical_only: bool,
    /// 威胁情报同步发现新增 IOC 时推送摘要（与告警推送共用通道）
    pub notify_intel_sync: bool,
    /// 自我防护：禁止其它应用删除/卸载/篡改程序与自启配置（关闭与卸载需授权码）
    pub self_protect: bool,
    /// 安全密码（加盐多轮哈希，空表示未设置）：关闭防护、改设置、恢复隔离文件前需要输入
    pub admin_password: String,
    /// 本机授权码（离线 Ed25519 签名，绑定机器码与有效期）
    pub license_code: String,
    /// 体验期起点（YYYY-MM-DD）：与 trial.json、审计日志互为备份，防止删除记录重开体验期
    pub trial_first_run: String,
    /// 界面主题配色：cloud（云白）/ graphite（石墨）
    pub theme: String,
    /// SQLite 事件存储：告警与关键事件落盘到 events.db，重启后恢复
    pub sqlite_enabled: bool,
    /// SQLite 事件保留天数（1–365）
    pub event_retention_days: u64,
    /// 云端威胁情报：启用 IOC 订阅同步与在线信誉查询
    pub intel_enabled: bool,
    /// abuse.ch 统一 Auth-Key（MalwareBazaar / ThreatFox / URLhaus 共用）
    pub abusech_auth_key: String,
    /// 内置情报源开关：MalwareBazaar（需 abuse.ch Auth-Key）
    pub intel_source_malwarebazaar: bool,
    /// 内置情报源开关：ThreatFox（需 abuse.ch Auth-Key）
    pub intel_source_threatfox: bool,
    /// 内置情报源开关：URLhaus（需 abuse.ch Auth-Key）
    pub intel_source_urlhaus: bool,
    /// 内置情报源开关：TweetFeed（免 Key）
    pub intel_source_tweetfeed: bool,
    /// 内置情报源开关：ThreatFeeds.io 免费源聚合（免 Key）
    pub intel_source_threatfeeds: bool,
    /// 情报订阅自动刷新间隔（小时）
    pub intel_refresh_hours: u64,
    /// 自定义 IOC 订阅源：HTTP(S) URL、本地文件路径或 file:// URI
    pub intel_feed_url: String,
    /// VirusTotal API Key（可选，用于 IP / 文件哈希信誉查询）
    pub virustotal_api_key: String,
    /// AbuseIPDB API Key（可选，用于 IP 信誉查询）
    pub abuseipdb_api_key: String,
    /// 进程内存扫描：命中黑名单/情报 IP、勒索标记字符串时告警
    pub memscan_enabled: bool,
    /// ESF AUTH 双向拦截：对诱饵与勒索后缀的写入/改名/删除返回 deny
    pub file_guard_enabled: bool,
    /// ESF AUTH_EXEC 执行拦截：按代码签名策略返回 allow / deny
    pub exec_guard_enabled: bool,
    /// 原生 ESF 客户端（macOS）：helper 在内核态直接拒绝未授权写入 / 改名 / 删除
    pub esf_native_enabled: bool,
    /// 活动监视与异常占用检测：按进程采集 CPU / 内存 / 线程 / 磁盘 / 网络 / 能耗 / GPU
    pub activity_monitor_enabled: bool,
    /// 持续高 CPU 阈值（单核百分比，多核可超过 100）
    pub activity_cpu_threshold: u32,
    /// 单进程物理内存占用告警阈值（MB）
    pub activity_memory_mb: u64,
    /// 持续磁盘写入速率告警阈值（MB/s，勒索批量加密特征）
    pub activity_disk_write_mbps: u64,
    /// 持续网络外发速率告警阈值（MB/s，数据外泄特征）
    pub activity_net_tx_mbps: u64,
    /// 持续高 GPU 占用阈值（百分比，best effort）
    pub activity_gpu_threshold: u32,
    /// 自动打补丁：安全基线显示补丁滞后或周期到期时自动安装系统更新（需管理员 / root 权限）
    pub auto_patch_enabled: bool,
    /// 自动打补丁检查并安装周期（小时，1–168）
    pub auto_patch_interval_hours: u64,
    /// 启动时自动检查新版本（GitHub Releases / 签名升级清单）
    pub update_check_enabled: bool,
    /// 升级通道：stable / beta（beta 才会收到 beta 清单）
    pub update_channel: String,
    /// 签名升级清单地址（RGUP1，留空则回退 GitHub Releases API）
    pub update_manifest_url: String,
    /// 升级前 hook：本地脚本绝对路径（留空跳过），用于备份数据 / 停止业务
    pub update_pre_hook: String,
    /// 升级后 hook：本地脚本绝对路径（留空跳过），用于迁移配置 / 验证服务
    pub update_post_hook: String,
    /// 发现验签过的更新时自动下载并安装（断点续传 + SHA256 校验）
    pub update_auto_install: bool,
    /// 安装完成后自动重启（配合自动安装可实现全程无人值守升级）
    pub update_auto_relaunch: bool,
    /// 发现新版本 / 开始自动升级 / 升级完成时推送钉钉 / 企业微信（复用通知通道）
    pub update_notify: bool,
    /// 登录后自动打开界面（后台守护由安装脚本注册，始终开机自启）
    pub launch_ui_at_login: bool,
    /// 保险箱：启用受保护业务目录（需授权版 vault 插件）
    pub vault_enabled: bool,
    /// 保险箱受保护目录：只有白名单进程可写入
    pub vault_dirs: Vec<String>,
    /// 允许写入保险箱目录的进程名白名单（不区分大小写）
    pub vault_allowed_processes: Vec<String>,
    /// 托管业务：由本程序拉起并监控的业务进程（金蝶云 / Redis 等）
    pub vault_services: Vec<VaultService>,
    /// 病毒库自动更新开关
    pub virus_auto_update: bool,
    /// 病毒库在线地址（可多个，逗号分隔；支持 RGUP1 签名包）
    pub virus_update_url: String,
    /// 病毒库自动更新间隔（小时）
    pub virus_update_hours: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            shield_enabled: true,
            auto_suspend: false,
            auto_kill: true,
            auto_block_ip: true,
            auto_forensics: true,
            auto_rollback: true,
            realtime_scan: true,
            auto_quarantine: true,
            scheduled_scan: false,
            removable_scan: true,
            desktop_notify: true,
            desktop_pet: true,
            honeyport: false,
            scheduled_scan_frequency: "weekly".to_string(),
            scheduled_scan_hour: 12,
            scheduled_scan_full: false,
            // APFS 快照写时复制、可被系统回收，成本极低；卷影副本占用差异空间，间隔放宽
            baseline_snapshot_minutes: if cfg!(target_os = "macos") {
                60
            } else if cfg!(target_os = "windows") {
                240
            } else {
                0
            },
            demo: false,
            onboarded: false,
            blacklist: DEFAULT_BLACKLIST.iter().map(|s| (*s).to_string()).collect(),
            watch_dirs: default_watch_dirs(),
            watch_exts: DEFAULT_WATCH_EXTS.iter().map(|s| (*s).to_string()).collect(),
            burst_threshold: BURST_THRESHOLD_DEFAULT,
            block_ttl_secs: BLOCK_TTL_DEFAULT,
            notify_enabled: false,
            dingtalk_webhook: String::new(),
            dingtalk_secret: String::new(),
            wecom_webhook: String::new(),
            feishu_webhook: String::new(),
            feishu_secret: String::new(),
            notify_critical_only: false,
            notify_intel_sync: false,
            self_protect: true,
            admin_password: String::new(),
            license_code: String::new(),
            trial_first_run: String::new(),
            theme: "cloud".to_string(),
            sqlite_enabled: true,
            event_retention_days: 30,
            intel_enabled: true,
            abusech_auth_key: String::new(),
            intel_source_malwarebazaar: true,
            intel_source_threatfox: true,
            intel_source_urlhaus: true,
            intel_source_tweetfeed: true,
            intel_source_threatfeeds: true,
            intel_refresh_hours: 6,
            intel_feed_url: String::new(),
            virustotal_api_key: String::new(),
            abuseipdb_api_key: String::new(),
            memscan_enabled: true,
            file_guard_enabled: true,
            exec_guard_enabled: true,
            esf_native_enabled: false,
            activity_monitor_enabled: true,
            activity_cpu_threshold: 90,
            activity_memory_mb: 2048,
            activity_disk_write_mbps: 20,
            activity_net_tx_mbps: 2,
            activity_gpu_threshold: 85,
            auto_patch_enabled: false,
            auto_patch_interval_hours: 24,
            update_check_enabled: true,
            update_channel: "stable".to_string(),
            update_manifest_url: String::new(),
            update_pre_hook: String::new(),
            update_post_hook: String::new(),
            update_auto_install: false,
            update_auto_relaunch: false,
            update_notify: true,
            launch_ui_at_login: true,
            vault_enabled: false,
            vault_dirs: Vec::new(),
            vault_allowed_processes: Vec::new(),
            vault_services: Vec::new(),
            virus_auto_update: false,
            virus_update_url: String::new(),
            virus_update_hours: 24,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_are_safe() {
        let s = Settings::default();
        assert!(s.shield_enabled);
        assert!(s.auto_kill);
        assert!(!s.auto_suspend);
        assert!(s.auto_block_ip);
        assert!(s.auto_forensics);
        assert!(s.auto_rollback);
        assert!(!s.demo);
        assert!(!s.onboarded);
        assert_eq!(s.burst_threshold, BURST_THRESHOLD_DEFAULT);
        assert!(!s.blacklist.is_empty());
        assert!(!s.watch_exts.is_empty());
        assert!(!s.auto_patch_enabled);
        assert_eq!(s.auto_patch_interval_hours, 24);
    }
}

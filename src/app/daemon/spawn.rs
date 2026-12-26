//! 后台线程编排 / Background threads

#[allow(unused_imports)]
use super::*;

/// 启动全部后台线程：采集检测、规则热加载、文件监控、ESF / minifilter / ETW、情报与病毒库自动更新
pub(crate) fn spawn_background(ctx: &Ctx) {
    let shared = &ctx.shared;
    let demo = ctx.flags.demo.clone();
    let esf_feed = ctx.flags.esf_feed.clone();
    let esf_response = ctx.flags.esf_response.clone();
    // 后台采集 + 检测线程
    {
        let s2 = shared.clone();
        thread::spawn(move || {
            // 启动错峰：让窗口先完成首帧绘制与字体加载，再开始首轮采集与检测
            if !demo {
                thread::sleep(Duration::from_millis(1500));
            }
            loop {
            let settings = { s2.lock().unwrap().settings.clone() };
            match collect::collect_snapshot(&settings) {
                Ok(snap) => {
                    {
                        let mut s = s2.lock().unwrap();
                        s.collect_error.clear();
                    }
                    detect::evaluate(&s2, &snap);
                    // 自动打补丁：开启配置后按周期在后台安装系统更新
                    patch::maybe_auto_patch(&s2);
                }
                Err(e) => {
                    let mut s = s2.lock().unwrap();
                    if s.collect_error != e {
                        s.log(format!("采集异常: {e}"));
                    }
                    s.collect_error = e;
                }
            }
            // 到期封禁决策自动解除（Decision TTL）
            bouncer::purge_expired(&s2);
            // 保险箱托管业务状态同步与自动拉起
            vault::refresh(&s2);
            // 定期基线快照：为勒索回滚准备「加密之前」的还原点
            crate::engine::respond::snapshot::maybe_baseline(&s2);
            crate::engine::respond::clonevault::maybe_refresh(&s2);
            thread::sleep(Duration::from_secs(2));
            }
        });
    }

    // 外置规则热加载：每 15 秒检查 rules/ 文件变化，成功或失败都写入运行日志
    {
        let s2 = shared.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(15));
            if let Some(reload) = detect::reload_rules_if_changed() {
                let mut s = s2.lock().unwrap();
                let summary = format!(
                    "命令 {} 条 / 自检 {} 条 / 签名 {} 条",
                    reload.command_rules, reload.posture_rules, reload.signature_rules
                );
                if reload.errors.is_empty() {
                    s.log(format!("规则热加载完成: {summary}"));
                } else {
                    s.log(format!(
                        "规则热加载完成: {summary}（{} 条警告: {}）",
                        reload.errors.len(),
                        reload.errors.join("；")
                    ));
                }
            }
        });
    }

    // 文件系统实时监控（Windows / macOS 且非演示模式）
    if !demo && platform::supported() {
        watch::start(shared.clone());
        // 远程桌面 / SSH / SMB 登录爆破防护
        crate::engine::sensors::logon_guard::start(shared.clone());
        // DGA 域名生成 / DNS 隧道
        crate::engine::sensors::dns_guard::start(shared.clone());
        // 摄像头 / 麦克风 / 录屏
        crate::engine::sensors::privacy_guard::start(shared.clone());
        // 局域网 ARP 欺骗（冒充网关）
        crate::engine::sensors::arp_guard::start(shared.clone());
        // BadUSB：伪装成键盘的设备插入后自动敲命令
        crate::engine::sensors::badusb_guard::start(shared.clone());
        // 诱捕端口：局域网扫描 / 横向渗透（设置开启后才监听）
        crate::engine::sensors::honeyport_guard::start(shared.clone());
        // 漏洞驱动（BYOVD）：勒索团伙加载合法签名的漏洞驱动关闭杀毒软件
        crate::engine::sensors::driver_guard::start(shared.clone());
        // 反弹 Shell：Shell 的标准输入输出接在外部 TCP 连接上（macOS）
        crate::engine::sensors::revshell_guard::start(shared.clone());
        // 冷门驻留点：登录钩子 / emond 规则 / 旧式启动项（macOS，需 root 读 loginwindow 偏好）
        crate::engine::sensors::startup_guard::start_root_items(shared.clone());
        // 备份快照被删：不管用 vssadmin、WMI 还是改名工具，快照数量异常减少即告警
        crate::engine::sensors::snapshot_guard::start(shared.clone());
        // 事件日志被清空：无论用 wevtutil、PowerShell 还是 API 清，系统都会留下 1102 / 104 事件（Windows）
        crate::engine::sensors::log_clear_guard::start(shared.clone());
        // 实时进程启动：Windows 读进程创建审核（4688），短命命令不再错过轮询；macOS 由 ESF exec 事件提供
        crate::engine::sensors::spawn_audit::start(shared.clone());
    }

    // ESF 实时事件：接入外部 JSONL 事件流；未接入时记录 entitlement 状态
    if !demo && platform::supported() {
        match esf_feed.clone() {
            Some(feed) => {
                let resp = esf_response.clone().unwrap_or_else(|| "-".to_string());
                {
                    let mut s = shared.lock().unwrap();
                    s.log(format!("ESF 事件流接入: {feed}（AUTH 响应输出: {resp}）"));
                    s.esf_native_status = format!("已由外部事件流接管: {feed}");
                }
                esf::start_feed_with_response(shared.clone(), feed, Some(resp));
            }
            None if platform::signature_supported() => {
                let status = platform::esf_status();
                let mut s = shared.lock().unwrap();
                s.log(format!("ESF 状态: {status}"));
            }
            None => {}
        }
    }

    // 原生 ESF helper：由随包分发的 RansomGuardESF 在内核态直接拒绝未授权写入
    if !demo && cfg!(target_os = "macos") && esf_feed.is_none() {
        let enabled = shared.lock().unwrap().settings.esf_native_enabled;
        if enabled {
            match esf_native::start(shared) {
                Ok(m) => {
                    let mut s = shared.lock().unwrap();
                    s.log(m);
                }
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    s.esf_native_status = format!("启动失败：{e}");
                    s.log(format!("ESF 内核拦截未启动: {e}"));
                }
            }
        }
    }

    // Windows minifilter：安装后由 SCM 加载，启动时检测状态并接入内核拦截事件通道
    if !demo && cfg!(target_os = "windows") {
        let status = platform::minifilter_status();
        {
            let mut s = shared.lock().unwrap();
            s.esf_native_status = status.clone();
            s.log(format!("Windows minifilter: {status}"));
        }
        platform::start_minifilter_events(shared.clone());
    }

    // Windows ETW 内核文件事件：免驱动获取带 PID 的文件操作，供进程级勒索行为评分
    #[cfg(target_os = "windows")]
    if !demo {
        let msg = match crate::engine::sensors::etw::start(&shared) {
            Ok(m) => m,
            Err(e) => format!("ETW 内核文件事件未接入（回退到磁盘写入归因）: {e}"),
        };
        shared.lock().unwrap().log(msg);
    }

    // 启动时与运行期间按配置间隔自动同步云端威胁情报（多源订阅 + 命中告警通知）
    if !demo {
        let s2 = shared.clone();
        thread::spawn(move || {
            // 启动缓冲：安装后首次启动优先保证界面流畅，情报同步稍后在后台慢速进行
            thread::sleep(Duration::from_secs(12));
            let mut last: Option<std::time::Instant> = None;
            loop {
                let (enabled, refresh_secs) = {
                    let s = s2.lock().unwrap();
                    let on = s.settings.intel_enabled
                        && intel::has_configured_sources(&s.settings);
                    let hours = s.settings.intel_refresh_hours.clamp(1, 72);
                    (on, hours * 3600)
                };
                if !enabled {
                    last = None;
                } else {
                    let due = last
                        .map(|t| t.elapsed() >= Duration::from_secs(refresh_secs))
                        .unwrap_or(true);
                    if due {
                        last = Some(std::time::Instant::now());
                        match intel::sync_and_report(&s2) {
                            Ok(_) => {}
                            Err(e) => {
                                if let Ok(mut s) = s2.lock() {
                                    s.log(format!("同步威胁情报失败: {e}"));
                                }
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(30));
            }
        });
    }

    // 病毒库自动更新：按配置间隔拉取在线库（支持 RGUP1 签名包）并合并落盘
    // 定时查杀：按计划在后台自动查杀，错过的计划下次运行时补上
    if !demo {
        let s2 = shared.clone();
        thread::Builder::new()
            .name("rg-scan-schedule".into())
            .spawn(move || crate::engine::scan::schedule::run_loop(s2))
            .ok();
    }
    if !demo {
        let s2 = shared.clone();
        thread::Builder::new()
            .name("rg-removable".into())
            .spawn(move || crate::engine::scan::removable::run_loop(s2))
            .ok();
    }
    if !demo {
        let s2 = shared.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(20));
            let mut last: Option<std::time::Instant> = None;
            loop {
                let (enabled, urls, hours) = {
                    let s = s2.lock().unwrap();
                    let urls: Vec<String> = s
                        .settings
                        .virus_update_url
                        .split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect();
                    (
                        s.settings.virus_auto_update && !urls.is_empty(),
                        urls,
                        s.settings.virus_update_hours.clamp(1, 168),
                    )
                };
                if !enabled {
                    last = None;
                } else {
                    let due = last
                        .map(|t| t.elapsed() >= Duration::from_secs(hours * 3600))
                        .unwrap_or(true);
                    if due {
                        last = Some(std::time::Instant::now());
                        match virusdb::fetch_urls(&urls) {
                            Ok((incoming, ok)) => {
                                let mut s = s2.lock().unwrap();
                                let added = s.virus.merge(incoming);
                                s.virus.version =
                                    format!("online-{}", crate::util::time::now_str());
                                s.virus.updated_at = crate::util::time::now_str();
                                s.virus.source = format!("自动更新 {}", ok.join(", "));
                                let db = s.virus.clone();
                                let _ = virusdb::save(&db);
                                s.log(format!(
                                    "病毒库自动更新完成：新增 {added} 条，来源 {} 个",
                                    ok.len()
                                ));
                            }
                            Err(e) => {
                                if let Ok(mut s) = s2.lock() {
                                    s.log(format!("病毒库自动更新失败: {e}"));
                                }
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(60));
            }
        });
    }
}

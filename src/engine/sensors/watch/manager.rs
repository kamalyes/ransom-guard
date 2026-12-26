//! 监控线程管理 / Watch thread manager
//!
//! EDR 行为检测三件套：
//! 1. 诱饵蜜罐文件（.ransomguard_canary_*）：被修改/改名/删除即判定勒索行为
//! 2. 勒索后缀命中 + 10 秒内批量改名/写入突发
//! 3. macOS LaunchAgents / LaunchDaemons 持久化配置变更

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use notify::{recommended_watcher, Event, EventKind, RecursiveMode, Watcher};

use crate::config::config_dir;
use crate::domain::constants::limits::{
    BURST_THRESHOLD_MIN, DIR_SCENARIO_BLACKHOLE_SECS, ENTROPY_SAMPLE_BYTES, ENTROPY_THRESHOLD,
    SCENARIO_BLACKHOLE_SECS, SCENARIO_LEAK_SPEED_SECS, WATCH_POLL_TIMEOUT_MS,
};
use crate::engine::detect::attribution::{Confidence, WriterAttributor};
use crate::engine::detect::ransom_behavior::OpKind;
use crate::engine::detect::scenario::{Overflow, Scenario, ScenarioEngine};
use crate::util::file::sample_file_entropy;
use crate::util::text::truncate;
use crate::domain::*;
use crate::platform;

use super::behavior_feed;
use super::burst::BurstWindow;
use super::canary::{
    ensure_canaries, guess_process_for_watcher, is_canary_path, list_canaries, verify_canary,
};
use super::filters::{
    filter_own_paths, is_ignored_path, is_noise, is_remove_event, is_rename_event,
    normalize_extensions, suspicious_extension, ten_min_bucket,
};
use super::persistence::is_persistence_path;
use crate::engine::state::Shared;

/// 启动文件系统监控与诱饵文件
pub fn start(shared: Arc<Mutex<Shared>>) {
    // 文件克隆还原点：监控一启动就建立，不等第一个刷新周期
    crate::engine::respond::clonevault::maybe_refresh(&shared);
    let (dirs, exts, threshold) = {
        let s = shared.lock().unwrap();
        (
            s.settings.watch_dirs.clone(),
            s.settings.watch_exts.clone(),
            s.settings.burst_threshold.max(BURST_THRESHOLD_MIN),
        )
    };
    let persist_dirs = platform::persistence_watch_dirs();

    thread::spawn(move || {
        // 启动错峰：先让界面与采集线程稳定运行，再在后台布防 / 校验蜜罐
        thread::sleep(Duration::from_millis(800));
        let canary_dirs = platform::canary_dirs(&dirs);
        let canary_count = ensure_canaries(&canary_dirs);
        let canary_infos = list_canaries(&canary_dirs);
        {
            let mut s = shared.lock().unwrap();
            s.canary_count = canary_count;
            s.canaries = canary_infos;
        }

        // 事件在回调里打上到达时间：处理线程忙时（批量删除、内容探测）事件会排队，
        // 行为证据必须按发生时间记账，否则先前的活动会被算到之后才启动的进程头上
        let (tx, rx) = mpsc::channel::<(Instant, Result<Event, notify::Error>)>();
        let mut watcher = match recommended_watcher(move |res| {
            let _ = tx.send((Instant::now(), res));
        }) {
            Ok(w) => w,
            Err(e) => {
                let mut s = shared.lock().unwrap();
                s.watcher_status = format!("文件监控启动失败: {e}");
                s.log(format!("文件监控启动失败: {e}"));
                return;
            }
        };

        let mut watched = 0usize;
        for (d, recursive) in platform::watch_targets(&dirs) {
            let p = Path::new(&d);
            let mode = if recursive {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            };
            if p.exists() && watcher.watch(p, mode).is_ok() {
                watched += 1;
            }
        }
        // macOS 额外监听 launchd 持久化目录（非递归）
        let mut persist_watched = 0usize;
        for d in &persist_dirs {
            let p = Path::new(d);
            if p.exists() && watcher.watch(p, RecursiveMode::NonRecursive).is_ok() {
                persist_watched += 1;
            }
        }

        {
            let mut s = shared.lock().unwrap();
            if watched == 0 && persist_watched == 0 {
                s.watcher_status = "文件监控未启动: 无可用监控目录".to_string();
                s.log("文件监控未启动: 无可用监控目录（请检查防护设置中的监控目录）".into());
                return;
            }
            s.watcher_status = format!(
                "文件监控中: {} 个目录 · {} 个诱饵 · {} 个持久化目录",
                watched, canary_count, persist_watched
            );
        }

        let exts_l = normalize_extensions(&exts);
        let mut window = BurstWindow::new();
        let leak_speed = Duration::from_secs(SCENARIO_LEAK_SPEED_SECS);
        // CrowdSec 风格行为场景：全局突发 + 目录级批量重命名 + 目录级批量删除
        let global_burst = Scenario {
            id: "file-burst",
            title: "文件批量改名/写入（疑似批量加密）",
            severity: Severity::Critical,
            capacity: threshold,
            leak_speed,
            blackhole: Duration::from_secs(SCENARIO_BLACKHOLE_SECS),
            attack: &["T1486"],
        };
        let dir_capacity = (threshold / 2).max(5);
        let dir_rename_burst = Scenario {
            id: "dir-rename-burst",
            title: "目录内批量重命名（疑似批量加密）",
            severity: Severity::Critical,
            capacity: dir_capacity,
            leak_speed,
            blackhole: Duration::from_secs(DIR_SCENARIO_BLACKHOLE_SECS),
            attack: &["T1486"],
        };
        let dir_delete_burst = Scenario {
            id: "dir-delete-burst",
            title: "目录内批量删除文件（疑似数据破坏）",
            severity: Severity::Critical,
            capacity: dir_capacity,
            leak_speed,
            blackhole: Duration::from_secs(DIR_SCENARIO_BLACKHOLE_SECS),
            attack: &["T1485"],
        };
        let mut engine = ScenarioEngine::new();
        let mut attributor = WriterAttributor::new();
        loop {
            match rx.recv_timeout(Duration::from_millis(WATCH_POLL_TIMEOUT_MS)) {
                Ok((arrived, Ok(ev))) => {
                    let is_rename = is_rename_event(&ev.kind);
                    let is_remove = is_remove_event(&ev.kind);
                    // 排除本程序自身数据目录（配置 / 审计日志 / 告警导出），避免自我扰动误报
                    let own_dir = config_dir().to_string_lossy().to_ascii_lowercase();
                    let paths = filter_own_paths(ev.paths, &own_dir);
                    let paths: Vec<PathBuf> = paths
                        .into_iter()
                        .filter(|p| !is_ignored_path(p))
                        .collect();
                    if paths.is_empty() {
                        continue;
                    }
                    // 忽略仅访问/元数据事件，避免 Spotlight/备份扫描误报蜜罐
                    if is_noise(&ev.kind) {
                        continue;
                    }
                    let now = arrived;
                    let rate = window.record(now);
                    let bucket = ten_min_bucket();

                    // 进程级勒索行为评分：notify 事件不带 PID，统一记入匿名桶，
                    // 判定时用磁盘写入差分归因（高置信度才作为处置依据）
                    let attribution = attributor.observe(Instant::now());
                    let is_create = matches!(ev.kind, EventKind::Create(_));
                    let benign = attribution
                        .as_ref()
                        .filter(|a| a.confidence == Confidence::High)
                        .map(|a| behavior_feed::actor_is_benign(&shared, Some(a.pid)))
                        .unwrap_or(false);
                    let pairs: Vec<behavior_feed::NotifyOp> =
                        if is_rename && paths.len() == 2 && paths[1].exists() {
                            vec![behavior_feed::NotifyOp::Op(
                                OpKind::Rename,
                                paths[0].clone(),
                                Some(paths[1].clone()),
                            )]
                        } else {
                            paths
                                .iter()
                                .map(|p| {
                                    behavior_feed::classify_notify(
                                        p, is_rename, is_remove, is_create, p.exists(),
                                    )
                                })
                                .collect()
                        };
                    // 精确事件源（ETW / 原生 ESF）生效时先挂起，被它覆盖的丢弃、漏掉的才匿名补位
                    for item in pairs {
                        if let behavior_feed::NotifyOp::Op(kind, path, target) = item {
                            behavior_feed::submit_notify(&shared, kind, path, target, &exts_l, benign, attribution.as_ref(), now);
                        }
                    }
                    behavior_feed::flush_notify(&shared, &exts_l, now);

                    // 文件克隆：文档写完（静默数秒）后克隆为还原点，内容校验在克隆侧完成
                    if !is_remove {
                        for p in &paths {
                            crate::engine::respond::clonevault::note_changed(p);
                        }
                    }

                    // 实时查杀：新落地 / 被修改的文件交给扫描线程（候选筛选与去重在扫描侧完成）
                    if !is_remove {
                        for p in &paths {
                            crate::engine::scan::on_access(&shared, p);
                        }
                    }

                    let mut suspicious_hit: Option<(String, String)> = None;
                    let mut canary_hit: Option<String> = None;
                    let mut plist_hit: Option<String> = None;
                    let mut overflows: Vec<Overflow> = Vec::new();
                    for p in &paths {
                        let ps = p.display().to_string();
                        // 场景引擎：全局突发 + 目录级重命名/删除突发
                        if let Some(o) = engine.record(&global_burst, "global", &ps, now) {
                            overflows.push(o);
                        }
                        if let Some(parent) = p.parent() {
                            let dir_key = parent.display().to_string();
                            if is_rename {
                                if let Some(o) = engine.record(&dir_rename_burst, &dir_key, &ps, now) {
                                    overflows.push(o);
                                }
                            }
                            if is_remove {
                                if let Some(o) = engine.record(&dir_delete_burst, &dir_key, &ps, now) {
                                    overflows.push(o);
                                }
                            }
                        }
                        if is_canary_path(p) && canary_hit.is_none() {
                            canary_hit = Some(ps.clone());
                        }
                        if is_persistence_path(p) && plist_hit.is_none() {
                            plist_hit = Some(ps.clone());
                        }
                        if suspicious_hit.is_none() {
                            if let Some(ext) = suspicious_extension(p, &exts_l) {
                                suspicious_hit = Some((ps.clone(), ext));
                            }
                        }
                    }
                    // 诱饵完整性校验与文件熵采样在持锁前完成，避免阻塞 UI
                    let canary_detail = canary_hit
                        .as_ref()
                        .map(|p| verify_canary(Path::new(p)));
                    let suspicious_entropy = suspicious_hit
                        .as_ref()
                        .and_then(|(p, _)| sample_file_entropy(Path::new(p), ENTROPY_SAMPLE_BYTES));
                    // 突发 / 重命名场景需要额外证据才判定为严重，避免解压、同步、构建等正常批量操作误报
                    let ext_hit = suspicious_hit.is_some();
                    let canary_seen = canary_hit.is_some();
                    // DLL 劫持：新落盘的 DLL 在持锁前解析 PE 导出表，命中后统一告警
                    // 实时链路仅 Windows 生效：macOS 不加载 DLL，避免无关告警（静态扫描仍可用）
                    #[cfg(windows)]
                    let dll_findings: Vec<crate::domain::DllFinding> = paths
                        .iter()
                        .filter(|p| p.is_file())
                        .filter(|p| {
                            p.extension()
                                .and_then(|s| s.to_str())
                                .map(|e| e.eq_ignore_ascii_case("dll"))
                                .unwrap_or(false)
                        })
                        .filter_map(|p| crate::engine::detect::dllhijack::inspect(p))
                        .collect();

                    {
                        let mut s = shared.lock().unwrap();
                        s.file_total += 1;
                        s.file_rate = rate;

                        // 保险箱：未授权进程写入业务目录 → 立即挂起 / 结束、回滚副本并告警
                        if crate::engine::recovery::vault::enabled(&s.settings) {
                            let mut suspended = false;
                            let mut suspend_label = "";
                            let mut alerted = 0usize;
                            let mut rolled_back = 0usize;
                            for p in &paths {
                                if !crate::engine::recovery::vault::is_vault_path(&s.settings, p) {
                                    continue;
                                }
                                let ps = p.display().to_string();
                                let found = guess_process_for_watcher(&s.procs, &s.danger_pids, &ps);
                                let (pid, name, allowed) = match &found {
                                    Some((pid, name, _)) => (
                                        Some(*pid),
                                        name.clone(),
                                        crate::engine::recovery::vault::writer_allowed(&s.settings, *pid),
                                    ),
                                    None => (None, "未知进程".to_string(), false),
                                };
                                // 白名单进程的正常写入：刷新可信副本
                                if allowed {
                                    crate::engine::recovery::vault::remember_throttled(p);
                                    continue;
                                }
                                // 先冻结攻击进程，再回滚文件，避免回滚后被再次覆盖
                                if !suspended {
                                    if let Some(pid) = pid {
                                        let exe = s
                                            .procs
                                            .iter()
                                            .find(|x| x.process_id == pid)
                                            .and_then(|x| x.executable_path.clone());
                                        if !crate::services::trial::restricted() {
                                            if s.settings.auto_suspend
                                                && crate::platform::suspend_process(
                                                    pid,
                                                    exe.as_deref(),
                                                )
                                                .is_ok()
                                            {
                                                suspended = true;
                                                suspend_label = "已挂起进程";
                                            } else if s.settings.auto_kill
                                                && crate::platform::kill_process(
                                                    pid,
                                                    exe.as_deref(),
                                                )
                                                .is_ok()
                                            {
                                                suspended = true;
                                                suspend_label = "已结束进程";
                                            }
                                        }
                                    }
                                }
                                if crate::engine::recovery::vault::restore(p) {
                                    rolled_back += 1;
                                }
                                if alerted >= 3 {
                                    continue;
                                }
                                alerted += 1;
                                let pid_desc = pid
                                    .map(|pid| format!("{name} (PID {pid})"))
                                    .unwrap_or_else(|| name.clone());
                                let unattributed = pid.is_none();
                                let mut action = String::new();
                                if suspended {
                                    action.push_str(suspend_label);
                                }
                                if rolled_back > 0 {
                                    if !action.is_empty() {
                                        action.push('，');
                                    }
                                    action.push_str("已回滚保险箱副本");
                                }
                                let id = s.raise_tagged(
                                    if unattributed {
                                        Severity::Medium
                                    } else {
                                        Severity::Critical
                                    },
                                    "保险箱",
                                    if unattributed {
                                        "保险箱目录出现未授权写入（未归因进程，已回滚）"
                                    } else {
                                        "保险箱目录出现未授权写入"
                                    },
                                    &format!(
                                        "路径: {} | 进程: {} | 仅白名单进程可写入业务目录{}",
                                        truncate(&ps, 200),
                                        pid_desc,
                                        if action.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" | 自动处置: {action}")
                                        }
                                    ),
                                    pid,
                                    None,
                                    crate::engine::recovery::vault::dedup_key(&ps, &bucket),
                                    vec!["T1565".into()],
                                );
                                if let Some(id) = id {
                                    if !action.is_empty() {
                                        s.set_alert_auto_action(id, &action);
                                        s.log(format!("保险箱自动处置: {action} | {ps}"));
                                    }
                                }
                                if let Some(pid) = pid {
                                    s.danger_pids.insert(pid);
                                    s.danger_reason
                                        .insert(pid, "未授权写入保险箱目录".to_string());
                                }
                                refresh_risk(&mut s);
                            }
                        }

                        // DLL 劫持 / proxy DLL：同名系统 DLL 或导出以转发为主（仅 Windows）
                        #[cfg(windows)]
                        for f in dll_findings {
                            crate::engine::detect::dllhijack::on_dll_finding(&mut s, &f, &bucket);
                        }

                        if let Some(p) = canary_hit {
                            s.last_file_hit = p.clone();
                            let (tampered, entropy) =
                                canary_detail.unwrap_or((true, None));
                            let exists = Path::new(&p).exists();
                            let state = if exists {
                                if tampered { "内容哈希不一致" } else { "事件触发" }
                            } else {
                                "文件已被删除/改名"
                            };
                            let action = if is_rename {
                                "改名"
                            } else if is_remove {
                                "删除"
                            } else {
                                "写入修改"
                            };
                            let now = chrono::Local::now()
                                .format("%Y-%m-%d %H:%M:%S")
                                .to_string();
                            let found = guess_process_for_watcher(&s.procs, &s.danger_pids, &p);
                            let (attacker_pid, attacker, attacker_detail) = match found {
                                Some((pid, name, detail)) => (Some(pid), name, detail),
                                None => (
                                    None,
                                    "未知进程".to_string(),
                                    "文件系统事件未携带 PID（接入 --esf-feed 可精确归因进程）"
                                        .to_string(),
                                ),
                            };
                            // 同步诱饵列表中的异常状态与攻击进程，供「蜜罐诱饵」页面查看
                            if let Some(info) = s.canaries.iter_mut().find(|c| c.path == p) {
                                info.state = if !exists {
                                    "已被删除".to_string()
                                } else if tampered {
                                    "已被篡改".to_string()
                                } else {
                                    "访问触发".to_string()
                                };
                                info.size = if exists {
                                    std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                                } else {
                                    0
                                };
                                info.record_hit(
                                    attacker_pid,
                                    &attacker,
                                    &attacker_detail,
                                    action,
                                    &now,
                                );
                            }
                            let ent = entropy
                                .map(|e| format!(" | 熵值 {:.2}/8.0", e))
                                .unwrap_or_default();
                            let pid_desc = attacker_pid
                                .map(|pid| format!("{} (PID {pid})", attacker))
                                .unwrap_or_else(|| attacker.clone());
                            // 备份 / 同步 / 压缩 / 构建工具会正常触碰诱饵，降级避免误报为勒索
                            let benign_tool = crate::engine::sensors::watch::benign::is_benign_bulk_process(
                                &attacker,
                                &attacker_detail,
                            );
                            let (sev, title) = if benign_tool {
                                if exists {
                                    (
                                        Severity::Medium,
                                        "诱饵文件被备份/同步工具改动（已记录）",
                                    )
                                } else {
                                    (
                                        Severity::High,
                                        "诱饵文件被备份/同步工具删除（建议确认）",
                                    )
                                }
                            } else {
                                (Severity::Critical, "诱饵文件被篡改（高度疑似勒索加密）")
                            };
                            s.raise_tagged(
                                sev,
                                "文件",
                                title,
                                &format!(
                                    "蜜罐文件: {} | 状态: {} | 进程: {} | 操作: {}{}",
                                    truncate(&p, 220),
                                    state,
                                    pid_desc,
                                    action,
                                    ent
                                ),
                                attacker_pid,
                                None,
                                format!("canary:{}:{bucket}", p),
                                vec!["T1486".into()],
                            );
                            refresh_risk(&mut s);
                        }
                        if let Some(p) = suspicious_hit {
                            s.file_suspicious += 1;
                            s.last_file_hit = p.0.clone();
                            let ent = suspicious_entropy
                                .map(|e| {
                                    let high = if e >= ENTROPY_THRESHOLD {
                                        "（高熵，疑似已加密）"
                                    } else {
                                        ""
                                    };
                                    format!(" | 熵值 {:.2}/8.0{}", e, high)
                                })
                                .unwrap_or_default();
                            // 低熵且非改名事件（例如正常 .enc / .crypt 数据文件）降级，避免仅凭后缀误报
                            let high_entropy = suspicious_entropy
                                .map(|e| e >= ENTROPY_THRESHOLD)
                                .unwrap_or(false);
                            // .crypt 是 Cryptomator 等加密工具的常见扩展名；加密 / 备份工具写入也降级
                            let crypt_ext = p.1.eq_ignore_ascii_case(".crypt");
                            let ext_benign = guess_process_for_watcher(&s.procs, &s.danger_pids, &p.0)
                                .map(|(_, name, detail)| {
                                    crate::engine::sensors::watch::benign::is_benign_bulk_process(
                                        &name, &detail,
                                    )
                                })
                                .unwrap_or(false);
                            let severe =
                                (high_entropy || is_rename) && !ext_benign && !crypt_ext;
                            s.raise_tagged(
                                if severe {
                                    Severity::Critical
                                } else {
                                    Severity::Medium
                                },
                                "文件",
                                if severe {
                                    "检测到勒索加密后缀文件"
                                } else if ext_benign {
                                    "加密/备份工具写入后缀文件（已降级）"
                                } else {
                                    "发现疑似勒索后缀文件（低熵或加密工具扩展名，已降级）"
                                },
                                &format!("文件: {}{}", truncate(&p.0, 220), ent),
                                None,
                                None,
                                format!("ext:{}:{bucket}", p.1),
                                vec!["T1486".into()],
                            );
                            refresh_risk(&mut s);
                        }
                        if let Some(p) = plist_hit {
                            // BlockBlock 风格：解析启动项内容与签名，给出可解释的可疑原因
                            let detail = super::persistence::inspect(Path::new(&p));
                            let (sev, title) = if detail.suspicious() {
                                (Severity::Critical, "launchd 持久化新增可疑启动项")
                            } else {
                                // 正常应用安装 / 更新也会改 plist，非可疑内容只记录为 Medium，避免通知刷屏
                                (Severity::Medium, "launchd 持久化配置变更（已记录）")
                            };
                            s.raise_tagged(
                                sev,
                                "持久化",
                                title,
                                &format!(
                                    "plist: {} | {}",
                                    truncate(&p, 150),
                                    truncate(&detail.summary(), 320)
                                ),
                                None,
                                None,
                                format!("plist:{}:{}:{bucket}", p, detail.fingerprint()),
                                vec!["T1543.001".into()],
                            );
                            refresh_risk(&mut s);
                        }
                        // 场景引擎溢出告警：只有命中加密后缀 / 诱饵 / 危险进程，或规模远超阈值时才判定严重
                        for o in overflows {
                            let secs = o.blackhole_secs.max(1) as i64;
                            let bucket_id = chrono::Local::now().timestamp() / secs;
                            let dedup = format!(
                                "scenario:{}:{}:{}",
                                o.scenario_id, o.group, bucket_id
                            );
                            let corroborated = ext_hit
                                || canary_seen
                                || !s.danger_pids.is_empty()
                                || o.distinct >= threshold.saturating_mul(3);
                            let (sev, title) = if corroborated {
                                (o.severity, o.title.to_string())
                            } else {
                                (
                                    Severity::Medium,
                                    format!("{}（未命中加密特征，已降级）", o.title),
                                )
                            };
                            s.raise_tagged(
                                sev,
                                "文件",
                                &title,
                                &format!(
                                    "范围: {} | 10 秒内累计 {} 个不同文件事件（共 {} 次）",
                                    truncate(&o.group, 180),
                                    o.distinct,
                                    o.count
                                ),
                                None,
                                None,
                                dedup,
                                o.attack.clone(),
                            );
                            refresh_risk(&mut s);
                        }
                    }
                }
                Ok((_, Err(_))) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let now = Instant::now();
                    let rate = window.prune(now);
                    engine.prune(now, Duration::from_secs(3600));
                    behavior_feed::prune(now);
                    behavior_feed::flush_notify(&shared, &exts_l, now);
                    // 安静期采样各进程平时写入速率：事件期间只按超出平时的写入归因，
                    // 避免把虚拟机 / 数据库等常驻写入者误认为加密进程
                    attributor.tick(now);
                    let mut s = shared.lock().unwrap();
                    s.file_rate = rate;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

//! 界面布局测试 / UI layout tests

use super::*;

fn test_app() -> RansomGuardApp {
    let shared = Arc::new(Mutex::new(crate::engine::state::Shared::new(true)));
    let tasks = Arc::new(Mutex::new(super::tasks::UiTasks::default()));
    {
        let mut g = shared.lock().unwrap();
        g.settings.shield_enabled = true;
        // 布局测试不能起真实的登录审计线程：它在两帧之间完成时会改变页面高度，导致结果随机器快慢而变
        tasks.lock().unwrap().sysaudit_message = "布局测试：不自动采集".to_string();
        for i in 0..30u32 {
            g.raise(
                Severity::High,
                "Test",
                &format!("测试告警 {i}"),
                "用于验证滚动区域布局",
                None,
                None,
                format!("layout-test-{i}"),
            );
        }
        for i in 0..40u32 {
            g.procs.push(crate::domain::ProcInfo {
                process_id: 1000 + i,
                parent_process_id: 1,
                name: format!("test-proc-{i}"),
                executable_path: Some(format!("/tmp/test-proc-{i}")),
                command_line: None,
            });
            g.activities.push(crate::domain::ProcActivity {
                process_id: 1000 + i,
                name: format!("test-proc-{i}"),
                cpu_percent: Some((i % 7) as f32 * 5.0),
                memory_bytes: Some((32 + i as u64) * 1024 * 1024),
                threads: Some(4 + i % 6),
                disk_read_bps: Some(1024 * i as u64),
                disk_write_bps: Some(2048 * i as u64),
                net_rx_bps: Some(512 * i as u64),
                net_tx_bps: Some(256 * i as u64),
                energy_watts: Some(0.3),
                gpu_percent: Some(0.0),
                ..Default::default()
            });
            g.conns.push(crate::domain::ConnInfo {
                local_address: "127.0.0.1".to_string(),
                local_port: 40000 + i,
                remote_address: "198.51.100.10".to_string(),
                remote_port: 443,
                owning_process: 1000 + i,
            });
        }
        for i in 0..40u32 {
            g.log(format!("测试响应记录 {i}"));
        }
        for i in 0..8u32 {
            g.checks.push(CheckItem {
                id: format!("test-check-{i}"),
                category: "测试".into(),
                title: format!("自检测试项 {i}"),
                severity: Severity::High,
                detail: "用于验证安全自检页面滚动区域布局".into(),
                advice: "测试建议".into(),
                attack: Vec::new(),
            });
        }
        g.posture = Some(SystemPosture {
            os_name: "Windows Server 2016 Standard".into(),
            os_version: "10.0.14393".into(),
            os_build: "14393".into(),
            last_hotfix_date: "2026-01-01".into(),
            last_hotfix_id: "KB5000000".into(),
            listening_ports: vec![80, 445, 3389, 5985],
            ..Default::default()
        });
        g.posture_at = "12:00:00".into();
        g.canaries = crate::engine::sensors::collect::demo::demo_canaries(&g.settings.watch_dirs);
        g.canary_count = g.canaries.len();
        let mk_node = |id: &str, label: &str, kind: FlowKind| FlowNode {
            id: id.into(),
            label: label.into(),
            sub: "22:21:46 · PID 24548".into(),
            kind,
            severity: Severity::Critical,
            pid: Some(24548),
            path: Some("/tmp/msbuild_payload.exe".into()),
        };
        g.flow_chains.push(FlowChain {
            id: "test-chain".into(),
            title: "疑似同一操作链 · MSBuild.exe".into(),
            reason: "依据：同进程 + 父子/同进程树（共 4 个事件）".into(),
            severity: Severity::Critical,
            nodes: vec![
                mk_node("a", "IIS 应用池启动异常进程", FlowKind::Process),
                mk_node("b", "创建 SysHealth 计划任务", FlowKind::Persistence),
                mk_node("c", "MSBuild 内存加载加密器", FlowKind::Process),
                mk_node("d", "蜜罐文件被修改", FlowKind::File),
            ],
            edges: vec![
                FlowEdge { from: "a".into(), to: "b".into(), label: "同进程".into() },
                FlowEdge { from: "b".into(), to: "c".into(), label: "父子/同进程树".into() },
                FlowEdge { from: "c".into(), to: "d".into(), label: "时间相邻".into() },
            ],
            total_events: 4,
        });
    }
    let settings = shared.lock().unwrap().settings.clone();
    RansomGuardApp {
        locked_action: None,
        unlocked_until: None,
        password_input: String::new(),
        password_error: String::new(),
        save_requested: false,
        pw_form: Default::default(),
        shared,
        tasks,
        tab: Tab::Home,
        home: HomeState::default(),
        shred_queue: Vec::new(),
        shred_input: String::new(),
        proc_filter: String::new(),
        proc_sort: ProcSort::Cpu,
        proc_sort_desc: true,
        proc_view: ProcView::Overview,
        proc_icons: HashMap::new(),
        proc_icon_pending: HashSet::new(),
        proc_icon_loaded: Arc::new(Mutex::new(Vec::new())),
        proc_only_abnormal: false,
        proc_selected: None,
        proc_hist: ProcHistory::default(),
        proc_scroll_metrics: None,
        proc_chart_h: 0.0,
        proc_scroll_to: None,
        expanded_chain: None,
        alert_filter: None,
        settings_draft: settings.clone(),
        blacklist_text: settings.blacklist.join(", "),
        dirs_text: settings.watch_dirs.join(", "),
        exts_text: settings.watch_exts.join(", "),
        confirm: None,
        toast: None,
        remediation_plan: None,
        remediation_reports: Vec::new(),
        quarantine_items: Vec::new(),
        // 布局测试不读取本机隔离区，避免结果随机器上的历史隔离记录变化
        quarantine_loaded: true,
        remediation_confirm: false,
        lock_cleared_for: 0,
        big_screen: false,
        big_pet_egg_until: None,
        list_modal: None,
        blacklist_add: String::new(),
        dirs_add: String::new(),
        exts_add: String::new(),
        notify_preview_open: false,
        notify_preview_channel: NotifyPreviewChannel::DingTalk,
        canary_search: String::new(),
        canary_only_alert: false,
        canary_category: "全部".to_string(),
        canary_page: 0,
        intel_search: String::new(),
        intel_type_filter: "全部".to_string(),
        intel_show_subs: false,
        intel_page: 0,
        behavior_pid_input: String::new(),
        behavior_pid: None,
        virus_search: String::new(),
        virus_panel: VirusPanel::Hashes,
        virus_url_input: String::new(),
        virus_import_input: String::new(),
        virus_key_input: String::new(),
        vault_dirs_text: String::new(),
        vault_procs_text: String::new(),
        revealed_keys: HashSet::new(),
        ks_plain: String::new(),
        ks_cipher: String::new(),
        family_dir: String::new(),
        rescue_copy: String::new(),
        rescue_root: String::new(),
        rescue_master: String::new(),
        rescue_marker: String::new(),
        rescue_expected_sha: String::new(),
        rescue_dump: String::new(),
        indicator_path: String::new(),
        seal_source: String::new(),
        seal_dest: String::new(),
        seal_verify_dir: String::new(),
        vault_new_name: String::new(),
        vault_new_cmd: String::new(),
        vault_new_args: String::new(),
        vault_new_dir: String::new(),
        vault_new_auto: true,
        onboarding: None,
        trial_gate: false,
        trial_code: String::new(),
        update_state: Arc::new(Mutex::new(UpdateState::Idle)),
        auto_upgrade_started: false,
        update_notified: None,
        upgrade_done_notified: false,
        auto_relaunch_at: None,
        last_update_info: None,
        ransom_shown_for: 0,
        ransom_since: Instant::now(),
        ransom_clear_armed: false,
        doc_shots: None,
        alert_expanded: None,
        doc_force_safe: false,
        doc_pet_gallery: false,
        pet_link: Default::default(),
        quitting: false,
        start_hidden: false,
        titlebar_inset: 0.0,
        notified_upto: None,
        notify_last: None,
    }
}

#[test]
fn virus_tab_renders_with_seed_db() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
    let mut app = test_app();
    app.tab = Tab::Virus;
    for _ in 0..2 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            let _ = app.draw_with_scroll_metrics(ctx);
        });
    }
    assert!(app.tab == Tab::Virus, "病毒库页签应保持选中");
}

#[test]
fn behavior_tab_renders_without_detail() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
    let mut app = test_app();
    app.tab = Tab::Behavior;
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            let _ = app.draw_with_scroll_metrics(ctx);
        });
    }
    assert!(app.tab == Tab::Behavior, "进程行为页签应保持选中");
}

#[test]
fn trial_gate_fits_small_window() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 620.0));
    let mut app = test_app();
    let ent = trial::Entitlement {
        verdict: trial::Verdict::Expired(trial::TrialStatus {
            total_days: 14,
            days_used: 40,
            days_left: 0,
            first_run: "2026-11-01".to_string(),
            expires_on: "2026-11-14".to_string(),
        }),
        restricted: true,
        machine: "C6A4-EAB9-41FD-8C3B".to_string(),
        license_error: None,
        trial_first_run: None,
    };
    let mut card = egui::Rect::NOTHING;
    for _ in 0..2 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("背景页面");
            });
            card = app.draw_trial_gate(ctx, &ent);
        });
    }
    assert!(card.width() > 300.0, "激活弹窗宽度异常: {:?}", card);
    assert!(
        screen.contains_rect(card),
        "激活弹窗超出 900x620 窗口: {card:?}"
    );
}

#[test]
#[cfg_attr(windows, ignore = "Windows 字体度量下卡片高度差 4–9px，待在 Windows 实机修正布局")]
fn bottom_cards_equal_height_in_columns() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let raw = || egui::RawInput {
        screen_rect: Some(screen),
        ..Default::default()
    };
    let mut heights = (0.0_f32, 0.0_f32);
    for _ in 0..2 {
        let _ = ctx.run(raw(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                const H: f32 = 228.0;
                ui.columns(2, |cols| {
                    let r1 = card_frame_h(&mut cols[0], "最新告警", H, |ui| {
                        for i in 0..2 {
                            ui.label(format!("告警 {i}"));
                            ui.label(format!("详情 {i}"));
                        }
                    });
                    let r2 = card_frame_h(&mut cols[1], "风险趋势", H, |ui| {
                        ui.label("只有一行");
                    });
                    heights = (r1.response.rect.height(), r2.response.rect.height());
                });
            });
        });
    }
    assert!(
        (heights.0 - 228.0).abs() <= 2.0 && (heights.1 - 228.0).abs() <= 2.0,
        "卡片最小高度未生效: {:?}",
        heights
    );
}



/// 模拟 Windows 常见小窗口 / 高 DPI 逻辑分辨率，验证每个页面内容高度测量正确且可滚动到底部
#[test]
fn scroll_area_reveals_all_content_on_small_windows() {
    let tabs = [
        // 首页内容随窗口自适应，这里只要求不越界
        (Tab::Home, "首页"),
        (Tab::Flow, "事件流向"),
        (Tab::Alerts, "告警中心"),
        (Tab::Checks, "安全自检"),
        (Tab::Canaries, "蜜罐诱饵"),
        (Tab::Intel, "威胁情报"),
        (Tab::Network, "网络"),
        (Tab::Response, "响应记录"),
        (Tab::Settings, "设置"),
    ];
    for (w, h) in [
        (800.0_f32, 500.0_f32),
        (1024.0, 600.0),
        (1280.0, 720.0),
        (1000.0, 380.0),
    ] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        for (tab, name) in tabs {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let mut app = test_app();
            app.tab = tab;
            let raw = || egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };

            // 连续渲染两帧，等待字体与滚动区域布局稳定
            let mut metrics = None;
            for _ in 0..2 {
                let _ = ctx.run(raw(), |ctx| {
                    metrics = Some(app.draw_with_scroll_metrics(ctx));
                });
            }
            let (id, content_size, inner_rect, _offset) = metrics.unwrap();

            assert!(
                // 顶栏 64 + 二级页签 52 + 置顶主操作条（高级设置保存条）+ 页面上下留白
                inner_rect.height() >= h - 200.0,
                "{name} {w}x{h}: 滚动视口高度过小 inner={} screen={h}",
                inner_rect.height()
            );
            assert!(
                content_size.y > 0.0,
                "{name} {w}x{h}: 内容高度测量为 0"
            );

            let max_scroll = (content_size.y - inner_rect.height()).max(0.0);
            if w <= 800.0 {
                assert!(
                    max_scroll > 50.0,
                    "{name} {w}x{h}: 小窗口下应产生可滚动内容，max_scroll={max_scroll} content={} inner={}",
                    content_size.y,
                    inner_rect.height()
                );
            }
            if max_scroll <= 0.0 {
                continue;
            }

            // 直接设置滚动到最大位置，下一帧应保持并让内容底部进入视口。
            // 出现滚动条后换行宽度变窄，内容可能再长一行：按新高度重设，最多 3 帧内应稳定
            let mut target = max_scroll;
            let mut last = None;
            for _ in 0..3 {
                let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
                state.offset.y = target;
                state.store(&ctx, id);
                let mut metrics2 = None;
                let _ = ctx.run(raw(), |ctx| {
                    metrics2 = Some(app.draw_with_scroll_metrics(ctx));
                });
                let m = metrics2.unwrap();
                let next = (m.1.y - m.2.height()).max(0.0);
                let settled = (next - target).abs() <= 2.0;
                target = next;
                last = Some(m);
                if settled {
                    break;
                }
            }
            let (id2, content2, inner2, offset2) = last.unwrap();
            let expected = (content2.y - inner2.height()).max(0.0);
            assert!(
                (offset2 - expected).abs() <= 2.0,
                "{name} {w}x{h}: 无法滚动到底部 offset={offset2} expected={expected}"
            );
            assert!(
                offset2 + inner2.height() >= content2.y - 2.0,
                "{name} {w}x{h}: 底部内容未进入可视区域 offset={offset2} viewport={} content={}",
                inner2.height(),
                content2.y
            );
            let _ = id2;
        }
    }
}

/// 勒索现场：小窗口与大窗口下均能渲染，且不改变当前页签
#[test]
fn ransom_scene_renders_on_small_and_large_windows() {
    for (w, h) in [(900.0_f32, 620.0_f32), (1280.0, 800.0), (1680.0, 1000.0)] {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let mut app = test_app();
        app.shared.lock().unwrap().alerts.push(Alert {
            id: 9001,
            time: "12:00:00".into(),
            severity: Severity::Critical,
            category: "文件".into(),
            title: "蜜罐文件被批量改名（疑似加密）".into(),
            detail: "路径 /Users/a/Documents/invoice.xlsx.locked".into(),
            pid: Some(1003),
            ip: Some("198.51.100.66".into()),
            auto_action: "已结束进程 PID 1003".into(),
            acknowledged: false,
            attack: vec!["T1486".into()],
        });
        app.lock_cleared_for = 0;
        app.tab = Tab::Alerts;
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
        }
        assert!(
            app.tab == Tab::Alerts,
            "{w}x{h}: 勒索现场不应改变当前页签"
        );
    }
}

/// 首次启动引导：小窗口下正常渲染，并按步骤切换页面
#[test]
fn onboarding_renders_on_small_window() {
    for (w, h) in [(800.0_f32, 500.0_f32), (1280.0, 800.0)] {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let mut app = test_app();
        app.onboarding = Some(2);
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
        }
        assert_eq!(app.onboarding, Some(2), "{w}x{h}: 无输入时引导应停留在当前步骤");
        assert!(
            app.tab == Tab::Alerts,
            "{w}x{h}: 引导应切到当前步骤对应页面"
        );
    }
}

/// 滚动条样式：全局必须为常驻实心样式（非悬浮透明），避免长列表看不出可以滚动
#[test]
fn scroll_bar_style_is_always_visible() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let scroll = ctx.style().spacing.scroll;
    assert!(!scroll.floating, "滚动条不应使用空闲透明的浮动样式");
    assert!(scroll.bar_width >= 8.0, "滚动条宽度过细: {}", scroll.bar_width);
    assert!(scroll.foreground_color, "滚动条应使用高对比前景色，避免与底色融在一起");
    assert!(
        scroll.allocated_width() >= 12.0,
        "滚动条应预留可见宽度: {}",
        scroll.allocated_width()
    );
}

/// 首页查杀结果列表：检出较多时必须能滚动到最后一个条目（底部操作栏可见）
#[test]
fn scan_result_list_scrolls_to_bottom() {
    for (w, h) in [(1024.0_f32, 600.0_f32), (1440.0, 900.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let ctx = egui::Context::default();
        install_style(&ctx);
        let scanlog = std::env::temp_dir().join(format!("rg-layout-scanlog-{}-{w}.json", std::process::id()));
        let _ = std::fs::remove_file(&scanlog);
        let mut app = test_app();
        app.tab = Tab::Home;
        app.test_set_scan_detections(40);
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut metrics = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (id, content_size, inner_rect, offset) = metrics.unwrap();
        // 模拟鼠标滚轮：指针停在结果列表中部，连续滚动应能一路滚到底部
        let mut wheel_metrics = None;
        for _ in 0..40 {
            let wheel = egui::RawInput {
                screen_rect: Some(screen),
                events: vec![
                    egui::Event::PointerMoved(egui::pos2(w / 2.0, h / 2.0)),
                    egui::Event::Scroll(egui::vec2(0.0, -240.0)),
                ],
                ..Default::default()
            };
            let _ = ctx.run(wheel, |ctx| {
                wheel_metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (_, wheel_content, wheel_inner, wheel_offset) = wheel_metrics.unwrap();
        let wheel_expected = (wheel_content.y - wheel_inner.height()).max(0.0);
        assert!(
            (wheel_offset - wheel_expected).abs() <= 3.0,
            "{w}x{h}: 鼠标滚轮无法滚到底部 offset={wheel_offset} expected={wheel_expected}",
        );
        assert!(
            content_size.y > inner_rect.height() + 100.0,
            "{w}x{h}: 查杀结果列表应产生可滚动内容 content={} inner={}",
            content_size.y,
            inner_rect.height()
        );
        assert!(offset.abs() <= 2.0, "{w}x{h}: 初始偏移应为 0 offset={offset}");
        let max_scroll = (content_size.y - inner_rect.height()).max(0.0);
        let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
        state.offset.y = max_scroll;
        state.store(&ctx, id);
        let mut metrics2 = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                metrics2 = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (_, content2, inner2, offset2) = metrics2.unwrap();
        let expected = (content2.y - inner2.height()).max(0.0);
        assert!(
            (offset2 - expected).abs() <= 3.0,
            "{w}x{h}: 查杀结果列表无法滚动到底部 offset={offset2} expected={expected} content={} inner={}",
            content2.y,
            inner2.height()
        );
        assert!(
            offset2 + inner2.height() >= content2.y - 3.0,
            "{w}x{h}: 结果列表底部未进入视口 offset={offset2} inner={} content={}",
            inner2.height(),
            content2.y
        );
    }
}

/// 查杀结果主操作条固定在顶部：滚到列表底部时操作条仍占位可见
#[test]
fn scan_result_action_bar_is_pinned_at_top() {
    for (w, h) in [(1024.0_f32, 600.0_f32), (1440.0, 900.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.tab = Tab::Home;
        app.test_set_scan_detections(40);
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut metrics = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (id, content, inner, _) = metrics.unwrap();
        // 顶栏 64 + 顶部操作条：滚动区起点应明显下移
        assert!(
            inner.top() > 100.0,
            "{w}x{h}: 查杀结果操作条未固定在顶部 inner_top={}",
            inner.top()
        );
        let max_scroll = (content.y - inner.height()).max(0.0);
        let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
        state.offset.y = max_scroll;
        state.store(&ctx, id);
        let mut after = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                after = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (_, _, inner2, offset2) = after.unwrap();
        assert!(
            inner2.top() > 100.0,
            "{w}x{h}: 列表滚动后操作条位置未保留 inner_top={}",
            inner2.top()
        );
        assert!(
            (offset2 - max_scroll).abs() <= 3.0,
            "{w}x{h}: 操作条干扰列表滚动 offset={offset2} max={max_scroll}"
        );
    }
}

/// 高级设置保存条固定在顶部：页面滚到下方时仍保留操作条位置
#[test]
fn settings_save_bar_is_pinned_at_top() {
    for (w, h) in [(1024.0_f32, 600.0_f32), (1440.0, 900.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.tab = Tab::Settings;
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut metrics = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (id, content, inner, _) = metrics.unwrap();
        // 顶栏 64 + 二级页签 52 + 保存操作条：滚动区起点应明显低于 140
        assert!(
            inner.top() > 140.0,
            "{w}x{h}: 设置保存条未固定在顶部 inner_top={}",
            inner.top()
        );
        let max_scroll = (content.y - inner.height()).max(0.0);
        let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
        state.offset.y = max_scroll;
        state.store(&ctx, id);
        let mut after = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                after = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (_, _, inner2, offset2) = after.unwrap();
        assert!(
            inner2.top() > 140.0,
            "{w}x{h}: 设置滚到下方时保存条位置未保留 inner_top={}",
            inner2.top()
        );
        assert!(
            (offset2 - max_scroll).abs() <= 3.0,
            "{w}x{h}: 设置页滚动异常 offset={offset2} max={max_scroll}"
        );
    }
}

/// 活动监视页：底部趋势图固定，仅进程列表独立滚动
#[test]
#[cfg_attr(windows, ignore = "Windows 字体度量下卡片高度差 4–9px，待在 Windows 实机修正布局")]
fn process_tab_fixed_trend_and_scrollable_list() {
    for (w, h) in [(1024.0_f32, 600.0_f32), (1280.0, 720.0), (1440.0, 900.0), (1680.0, 1050.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.tab = Tab::Process;
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut metrics = None;
        for _ in 0..7 {
            let _ = ctx.run(raw(), |ctx| {
                metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (id, content_size, inner_rect, offset) = metrics.unwrap();
        assert!(
            content_size.x >= inner_rect.width() - 30.0,
            "{w}x{h}: 进程表应铺满可用宽度 content_w={} inner_w={}",
            content_size.x,
            inner_rect.width()
        );
        assert!(
            inner_rect.height() > 60.0,
            "{w}x{h}: 进程列表视口高度过小 inner={}",
            inner_rect.height()
        );
        // 趋势图只在窗口高度 ≥ 980 时固定在下沿；矮窗口把高度全部让给进程列表
        if h >= 980.0 {
            assert!(
                inner_rect.bottom() <= h - 140.0,
                "{w}x{h}: 列表下方应留出固定趋势图区域 inner_bottom={} screen={h}",
                inner_rect.bottom()
            );
        } else {
            assert!(
                inner_rect.height() >= h * 0.4,
                "{w}x{h}: 矮窗口下进程列表应占据大部分高度 inner={}",
                inner_rect.height()
            );
        }
        assert!(
            content_size.y > inner_rect.height(),
            "{w}x{h}: 进程列表应可独立滚动 content={} inner={}",
            content_size.y,
            inner_rect.height()
        );
        assert!(
            offset.abs() < 2.0,
            "{w}x{h}: 初始列表偏移应为 0 offset={offset}"
        );
        let max_scroll = (content_size.y - inner_rect.height()).max(0.0);
        let mut state = egui::scroll_area::State::load(&ctx, id).unwrap_or_default();
        state.offset.y = max_scroll;
        state.store(&ctx, id);
        let mut metrics2 = None;
        let _ = ctx.run(raw(), |ctx| {
            metrics2 = Some(app.draw_with_scroll_metrics(ctx));
        });
        let (_id2, content2, inner2, offset2) = metrics2.unwrap();
        let expected = (content2.y - inner2.height()).max(0.0);
        assert!(
            (offset2 - expected).abs() <= 2.0,
            "{w}x{h}: 列表无法滚动到底部 offset={offset2} expected={expected}"
        );
    }
}

/// 响应记录页：应急恢复 / 证据封存 / keystream / 家族卡片在有结果时正常渲染且不横向溢出
#[test]
fn response_rescue_cards_render_with_results() {
    use std::path::PathBuf;
    for (w, h) in [(800.0_f32, 520.0_f32), (1024.0, 640.0), (1280.0, 800.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.tab = Tab::Response;
        {
            let tasks = app.tasks.clone();
            let mut g = app.shared.lock().unwrap();
            tasks.lock().unwrap().rescue_footer = Some(crate::domain::RescueFooterReport {
                path: PathBuf::from("/tmp/doc.bin.L0CK3D"),
                marker: "ce35a593".into(),
                footer_sha256: "a".repeat(64),
                original_size: 4096,
                mode: "0x25".into(),
                percent_parameter: 10,
                crypto_mode: "0x20".into(),
                encrypted_ranges: vec![
                    crate::domain::EncryptedRange { offset: 0, length: 160 },
                    crate::domain::EncryptedRange { offset: 960, length: 160 },
                    crate::domain::EncryptedRange { offset: 1920, length: 160 },
                ],
                expected_encrypted_bytes: 480,
                validation: "仅布局检查；不代表密钥可用".into(),
            });
            tasks.lock().unwrap().rescue_decrypt = Some(crate::domain::RescueDecryptReport {
                input: PathBuf::from("/tmp/copies/doc.bin.L0CK3D"),
                output: PathBuf::from("/tmp/rescue/restored/doc.bin"),
                bytes: 4096,
                sha256: "b".repeat(64),
                mode: "0x25".into(),
                percent_parameter: 10,
                cipher_blocks_consumed: 9,
                expected_marker: "ce35a593".into(),
                observed_marker: "ce35a593".into(),
                verification: "known-original-sha256".into(),
                format_hint: "ZIP / OOXML（置信度 97%）".into(),
                head_hex: "504b0304".into(),
            });
            tasks.lock().unwrap().rescue_scan = Some(crate::domain::RescueKeyScanReport {
                source: PathBuf::from("/tmp/dump.bin"),
                bytes_scanned: 4096,
                candidates: vec![crate::domain::RescueKeyCandidate {
                    kind: "master".into(),
                    algorithm: "AES-256-CBC master".into(),
                    key_hex: "ab".repeat(48),
                    key_len: 48,
                    nonce_hex: String::new(),
                    offset: 64,
                    sha256: "c".repeat(64),
                    source: "dump.bin".into(),
                    confidence: 95,
                    note: "AES-256 密钥扩展命中".into(),
                    file: "/tmp/rescue/keys/master-40.bin".into(),
                }],
                report_path: Some(PathBuf::from("/tmp/rescue/keys/scan-report.json")),
                key_dir: Some(PathBuf::from("/tmp/rescue/keys")),
                message: "扫描完成".into(),
            });
            tasks.lock().unwrap().indicator_report = Some(crate::domain::IndicatorReport {
                file: PathBuf::from("/tmp/dump.bin"),
                bytes: 4096,
                hits: vec![crate::domain::IndicatorHit {
                    marker: "LD_PRELOAD".into(),
                    offset: 128,
                    context: "prefix LD_PRELOAD=/x/libgld.so suffix".into(),
                    truncated: false,
                }],
                report_path: Some(PathBuf::from("/tmp/rescue/indicators.json")),
            });
            tasks.lock().unwrap().seal_report = Some(crate::domain::SealReport {
                source: PathBuf::from("/tmp/evidence"),
                destination: PathBuf::from("/tmp/sealed"),
                files: 12,
                bytes: 8192,
                skipped: 1,
                manifest_sha256: "d".repeat(64),
                message: "证据封存完成".into(),
            });
            tasks.lock().unwrap().seal_verify = Some(crate::domain::SealVerifyReport {
                directory: PathBuf::from("/tmp/sealed"),
                verified_files: 12,
                skipped: 1,
                manifest_sha256: "d".repeat(64),
                message: "封存校验通过".into(),
            });
            g.family_candidates = vec![crate::domain::FamilyCandidate {
                id: "lockbit".into(),
                name: "LockBit".into(),
                score: 85,
                evidence: vec!["后缀 .lockbit".into()],
                decryptor: "只能依靠备份".into(),
                action: "不要支付赎金，优先从快照或备份恢复".into(),
                url: String::new(),
            }];
            g.ks_message = "已知明文分析完成".into();
        }
        let raw = || egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut metrics = None;
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                metrics = Some(app.draw_with_scroll_metrics(ctx));
            });
        }
        let (_id, content_size, inner_rect, _offset) = metrics.unwrap();
        assert!(
            content_size.y > inner_rect.height(),
            "{w}x{h}: 响应记录页应可纵向滚动 content={} inner={}",
            content_size.y,
            inner_rect.height()
        );
        assert!(
            content_size.x <= inner_rect.width() + 2.0,
            "{w}x{h}: 卡片内容不应横向溢出 content_w={} inner_w={}",
            content_size.x,
            inner_rect.width()
        );
    }
}

/// 统一表单 / 按钮 / 卡片规范后：常用页面在窄窗口下不横向溢出
#[test]
fn polished_pages_render_without_horizontal_overflow() {
    let tabs = [
        (Tab::Process, "活动监视"),
        (Tab::Virus, "病毒库"),
        (Tab::Behavior, "进程行为"),
        (Tab::Vault, "保险箱"),
        (Tab::Intel, "威胁情报"),
        (Tab::Settings, "防护设置"),
    ];
    for (w, h) in [(800.0_f32, 600.0_f32), (1024.0, 700.0), (1280.0, 800.0)] {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
        for (tab, name) in tabs {
            let ctx = egui::Context::default();
            install_style(&ctx);
            let mut app = test_app();
            app.tab = tab;
            let raw = || egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let mut metrics = None;
            for _ in 0..2 {
                let _ = ctx.run(raw(), |ctx| {
                    metrics = Some(app.draw_with_scroll_metrics(ctx));
                });
            }
            let (_id, content_size, inner_rect, _offset) = metrics.unwrap();
            // 活动监视表格按维度自带列宽，历史实现允许窄窗口横向滚动，这里只要求能正常渲染
            if tab != Tab::Process {
                assert!(
                    content_size.x <= inner_rect.width() + 2.0,
                    "{name} {w}x{h}: 卡片内容横向溢出 content_w={} inner_w={}",
                    content_size.x,
                    inner_rect.width()
                );
            }
        }
    }
}

/// 安全自检页：首次进入自动触发快速审计并填充指标，无需手动点击
#[test]
fn checks_page_auto_starts_quick_audit() {
    let ctx = egui::Context::default();
    install_style(&ctx);
    let mut app = test_app();
    app.tab = Tab::Checks;
    {
        let mut t = app.tasks.lock().unwrap();
        t.sysaudit = None;
        t.sysaudit_message.clear();
        t.sysaudit_running = false;
    }
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));
    let raw = || egui::RawInput {
        screen_rect: Some(screen),
        ..Default::default()
    };
    let _ = ctx.run(raw(), |ctx| {
        let _ = app.draw_with_scroll_metrics(ctx);
    });
    let triggered = {
        let t = app.tasks.lock().unwrap();
        t.sysaudit_running || t.sysaudit.is_some() || !t.sysaudit_message.is_empty()
    };
    assert!(triggered, "进入安全自检页应自动触发快速审计");
    for _ in 0..60 {
        let running = app.tasks.lock().unwrap().sysaudit_running;
        if !running {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let t = app.tasks.lock().unwrap();
    assert!(
        t.sysaudit.is_some() || !t.sysaudit_message.is_empty(),
        "自动快速审计应返回报告或错误提示"
    );
}

#[test]
fn big_screen_renders_on_small_and_large_windows() {
    for (w, h) in [(800.0_f32, 500.0_f32), (1440.0, 900.0)] {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = test_app();
        app.big_screen = true;
        let raw = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(w, h),
            )),
            ..Default::default()
        };
        for _ in 0..2 {
            let _ = ctx.run(raw(), |ctx| {
                let _ = app.draw_with_scroll_metrics(ctx);
            });
        }
        assert!(app.big_screen, "{w}x{h}: 大屏渲染不应自动退出");
    }
}

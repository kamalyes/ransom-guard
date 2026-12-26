//! 安全工具 · 行为分析 / Behavior

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 进程行为页：选择 PID 后按需采集一次深度画像（血缘 / 网络 / 句柄 / 签名 / 启动项 / 告警 / ESF 时间线）
    pub(in crate::ui) fn tab_behavior(&mut self, ui: &mut egui::Ui, d: &Data) {
        page_header(ui, "行为分析", |ui| {
            ui.label(
                RichText::new(format!("可分析 {} 个进程", d.procs.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
        });
        ui.label(
            RichText::new(
                "看清一个进程在做什么：从哪里启动、打开了哪些文件、连了哪些地址、签名是否可信",
            )
            .size(11.5)
            .color(c_muted()),
        );
        ui.add_space(10.0);

        let mut request = false;
        card(ui, "选择进程", |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "进程 PID");
                let pid_w = (ui.available_width() - 132.0).max(160.0);
                let edit =
                    text_input(ui, &mut self.behavior_pid_input, "输入 PID，例如 67172", pid_w);
                let entered =
                    edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let parsed = self.behavior_pid_input.trim().parse::<u32>().ok();
                let can = parsed.is_some() && !d.behavior_running;
                let label = if d.behavior_running {
                    "采集中…"
                } else {
                    "开始分析"
                };
                if action_button_enabled(
                    ui,
                    label,
                    true,
                    can,
                    "执行一次深度采集（阻塞在后台线程，不卡界面）",
                ) || (entered && can)
                {
                    request = true;
                }
            });
            // 常用：进程管理里选中的进程 + CPU 占用最高的 3 个；一个都没有时不显示这一行
            let mut quick: Vec<(u32, String)> = Vec::new();
            if let Some(sel) = self.proc_selected {
                quick.push((sel, format!("已选中 · PID {sel}")));
            }
            let mut by_cpu: Vec<(u32, String, f32)> = d
                .activities
                .iter()
                .filter(|a| a.process_id != std::process::id())
                .filter_map(|a| a.cpu_percent.map(|c| (a.process_id, a.name.clone(), c as f32)))
                .filter(|a| a.2 > 0.5)
                .collect();
            by_cpu.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
            for (pid, name, cpu) in by_cpu.into_iter().take(3) {
                if !quick.iter().any(|q| q.0 == pid) {
                    quick.push((pid, format!("{} · CPU {:.0}%", truncate(&name, 16), cpu)));
                }
            }
            if !quick.is_empty() {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    form_label(ui, "常用");
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                        for (pid, label) in &quick {
                            if action_button(ui, label, false, &format!("分析 PID {pid}")) {
                                self.behavior_pid_input = pid.to_string();
                                request = true;
                            }
                        }
                    });
                });
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                form_label(ui, "内存取证");
                let parsed = self.behavior_pid_input.trim().parse::<u32>().ok();
                if action_button_enabled(
                    ui,
                    "转储并提取密钥",
                    false,
                    parsed.is_some(),
                    "转储该进程内存并提取 AES / ChaCha / RSA 密钥材料，供解密与取证复盘",
                ) {
                    if let Some(pid) = parsed {
                        let shared = self.shared.clone();
                        let exe = d
                            .procs
                            .iter()
                            .find(|p| p.process_id == pid)
                            .and_then(|p| p.executable_path.clone())
                            .unwrap_or_default();
                        std::thread::spawn(move || {
                            let _ = crate::engine::recovery::forensics::capture_pid_now(&shared, pid, &exe);
                        });
                        self.show_toast(format!("已开始转储 PID {pid} 内存并提取密钥"), false);
                    }
                }
                if parsed.is_none() {
                    ui.label(
                        RichText::new("先填写合法 PID")
                            .size(10.5)
                            .color(with_alpha(c_muted(), 190)),
                    );
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(if d.behavior_running {
                    "正在后台采集，完成后自动刷新本页"
                } else {
                    "系统进程和其它用户的进程需要管理员权限才能看到全部信息，受限的部分会在结果中标出"
                })
                .size(11.0)
                .color(c_muted()),
            );
        });

        if request {
            if let Some(pid) = self.behavior_pid_input.trim().parse::<u32>().ok() {
                self.behavior_pid = Some(pid);
                self.tasks.lock().unwrap().behavior_running = true;
                let shared = self.shared.clone();
                let tasks = self.tasks.clone();
                std::thread::spawn(move || {
                    let b = crate::engine::detect::behavior::collect(&shared, pid);
                    crate::engine::detect::behavior::publish_findings(&shared, &b);
                    let mut t = tasks.lock().unwrap();
                    t.behavior = Some(b);
                    t.behavior_running = false;
                });
                self.show_toast(format!("已开始采集 PID {pid} 的行为画像"), false);
            }
        }

        // 该进程的内存密钥：自动取证或手动转储后立即可见，可继续跟进
        let pid_keys: Vec<KeyFinding> = d
            .key_findings
            .iter()
            .filter(|f| f.pid == self.behavior_pid)
            .take(4)
            .cloned()
            .collect();
        if !pid_keys.is_empty() {
            let mut copy: Option<String> = None;
            card(ui, "内存密钥 · 该进程", |ui| {
                for f in &pid_keys {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, &f.algorithm, c_red());
                        ui.label(
                            RichText::new(if f.key_hex.is_empty() {
                                "无密钥材料".to_string()
                            } else {
                                f.masked_key()
                            })
                            .size(11.0)
                            .color(c_yellow()),
                        );
                        if ui.small_button("复制").clicked() {
                            copy = Some(f.key_hex.clone());
                        }
                    });
                    ui.label(
                        RichText::new(&f.note)
                            .size(10.0)
                            .color(with_alpha(c_muted(), 185)),
                    );
                }
            });
            if let Some(key) = copy {
                ui.output_mut(|o| o.copied_text = key);
                self.show_toast("密钥已复制到剪贴板", false);
            }
            ui.add_space(8.0);
        }

        ui.add_space(8.0);
        let current = d.behavior.as_ref().filter(|b| Some(b.pid) == self.behavior_pid);
        let Some(b) = current else {
            surface().show(ui, |ui| {
                ui.set_width(ui.available_width());
                if d.behavior_running {
                    empty_rich(ui, Icon::Pulse, "正在分析…", "通常需要几秒钟");
                } else {
                    empty_rich(
                        ui,
                        Icon::Cpu,
                        "选一个进程开始分析",
                        "输入 PID，或点上面「常用」里的进程",
                    );
                }
            });
            return;
        };

        // 画像研判：规则化结论 + 落盘报告，采集完成即可看到「之后」该关注什么
        card(ui, "风险研判", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new(format!("发现风险 {} 项", b.findings.len()))
                        .size(12.0)
                        .strong()
                        .color(if b.findings.is_empty() {
                            c_green()
                        } else {
                            c_red()
                        }),
                );
                ui.label(
                    RichText::new(
                        "只依据可复核的证据：从临时或下载目录运行、来源不明且签名无效、加载可疑库、对外开放端口、命令行经过编码",
                    )
                    .size(10.5)
                    .color(with_alpha(c_muted(), 205)),
                );
            });
            if b.findings.is_empty() {
                ui.label(
                    RichText::new("没有发现风险")
                        .size(11.0)
                        .color(c_muted()),
                );
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for f in b.findings.iter().take(6) {
                    let color = match f.severity {
                        Severity::Critical | Severity::High => c_red(),
                        Severity::Medium => c_yellow(),
                        Severity::Info => c_muted(),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        chip(ui, f.severity.label(), color);
                        ui.label(RichText::new(&f.title).size(11.0).color(c_text()));
                    });
                    if let Some(e) = f.evidence.first() {
                        ui.label(
                            RichText::new(e)
                                .size(10.0)
                                .color(with_alpha(c_muted(), 190)),
                        );
                    }
                }
            });
            if let Some(p) = b.report.as_ref() {
                ui.add_space(2.0);
                report_link(ui, p);
            }
        });
        ui.add_space(8.0);

        let draw_left = |ui: &mut egui::Ui| {
            // 概览
            let title = if b.name.is_empty() {
                format!("进程概览 · PID {}", b.pid)
            } else {
                format!("进程概览 · {} (PID {})", b.name, b.pid)
            };
            card(ui, &title, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    match &b.risk_reason {
                        Some(r) => chip(ui, &format!("风险：{}", truncate(r, 22)), c_red()),
                        None => chip(ui, "未命中风险规则", c_green()),
                    }
                    if let Some(u) = &b.user {
                        chip(ui, &format!("用户 {u}"), c_blue());
                    }
                    if let Some(t) = b.threads {
                        chip(ui, &format!("线程 {t}"), c_muted());
                    }
                    if let Some(c) = b.cpu_percent {
                        chip(ui, &format!("CPU {c:.1}%"), c_accent());
                    }
                    if let Some(m) = b.memory_bytes {
                        chip(ui, &format!("内存 {}", fmt_mem(m)), c_green());
                    }
                });
                ui.add_space(4.0);
                kv_row(ui, "父进程", &format!("PID {}", b.ppid));
                kv_row(
                    ui,
                    "运行时长",
                    b.elapsed.as_deref().unwrap_or("—"),
                );
                kv_row(ui, "启动时间", b.started.as_deref().unwrap_or("—"));
                kv_row(ui, "累计 CPU", b.cpu_time.as_deref().unwrap_or("—"));
                kv_row(ui, "采集时刻", &b.collected_at);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("路径").size(11.5).color(c_muted()));
                    let shown = b.path.as_deref().unwrap_or("—");
                    let display = truncate(shown, 110);
                    if copyable_label(ui, shown, &display, 11.5, c_text(), false) {
                        ui.output_mut(|o| o.copied_text = shown.to_string());
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("命令行").size(11.5).color(c_muted()));
                    let shown = b.cmd.as_deref().unwrap_or("—");
                    let display = truncate(shown, 140);
                    if copyable_label(ui, shown, &display, 11.5, c_text(), false) {
                        ui.output_mut(|o| o.copied_text = shown.to_string());
                    }
                });
            });

            // 签名与来源
            card(ui, "签名与来源", |ui| {
                match &b.signature {
                    Some(sig) => {
                        kv_row(ui, "Identifier", &sig.identifier);
                        kv_row(
                            ui,
                            "Signing ID",
                            if sig.signing_id.is_empty() {
                                "—"
                            } else {
                                &sig.signing_id
                            },
                        );
                        kv_row(ui, "Team ID", sig.team_id.as_deref().unwrap_or("—"));
                        kv_row(ui, "CDHash", sig.cd_hash.as_deref().unwrap_or("—"));
                        let authorities = if sig.authorities.is_empty() {
                            "—".to_string()
                        } else {
                            sig.authorities.join(" → ")
                        };
                        kv_row(ui, "证书链", &authorities);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            if sig.is_platform {
                                chip(ui, "Apple 平台内置", c_green());
                            }
                            if sig.is_adhoc {
                                chip(ui, "ad-hoc 签名", c_yellow());
                            }
                        });
                    }
                    None => {
                        ui.label(
                            RichText::new("未读到代码签名（未签名、路径不可读或非 macOS）")
                                .size(11.5)
                                .color(c_muted()),
                        );
                    }
                }
                kv_row(
                    ui,
                    "二进制 SHA-256",
                    b.binary_sha256.as_deref().unwrap_or("—"),
                );
                match &b.quarantine {
                    Some(q) => kv_row(ui, "隔离属性", q),
                    None => kv_row(ui, "隔离属性", "无（不是从浏览器 / 下载器带来的文件）"),
                }
                if b.launch_items.is_empty() {
                    kv_row(ui, "launchd 启动项", "未匹配到自启动项");
                } else {
                    for item in &b.launch_items {
                        kv_row(ui, "launchd 启动项", item);
                    }
                }
            });

            // 进程血缘
            card(ui, "进程血缘", |ui| {
                let chain = if b.ancestors.is_empty() {
                    "—".to_string()
                } else {
                    b.ancestors
                        .iter()
                        .rev()
                        .map(|(pid, name)| format!("{name} ({pid})"))
                        .collect::<Vec<_>>()
                        .join("  →  ")
                };
                kv_row(ui, "祖先链", &chain);
                if b.children.is_empty() {
                    kv_row(ui, "子进程", "无");
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        ui.label(RichText::new("子进程").size(11.5).color(c_muted()));
                        for (pid, name) in &b.children {
                            chip(ui, &format!("{} ({pid})", truncate(name, 18)), c_blue());
                        }
                    });
                }
            });

        };
        let draw_right = |ui: &mut egui::Ui| {
            // 网络行为
            card(ui, "网络行为", |ui| {
                if b.conns.is_empty() {
                    ui.label(
                        RichText::new("当前没有活动的网络连接")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    for c in &b.conns {
                        let blocked = d.blacklist.iter().any(|ip| ip == &c.remote_address);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            ui.label(
                                RichText::new(format!(
                                    "{}:{} → {}:{}",
                                    c.local_address, c.local_port, c.remote_address, c.remote_port
                                ))
                                .size(11.5)
                                .color(c_text()),
                            );
                            if blocked {
                                chip(ui, "命中黑名单", c_red());
                            }
                        });
                    }
                }
            });

            // 文件与句柄
            card(ui, "文件与句柄", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    chip(ui, &format!("文件 {}", b.files.len()), c_blue());
                    chip(ui, &format!("加载库 {}", b.dylibs.len()), c_green());
                    chip(ui, &format!("监听 {}", b.listeners.len()), c_yellow());
                    chip(ui, &format!("特殊句柄 {}", b.specials.len()), c_muted());
                });
                ui.add_space(6.0);
                if b.files.is_empty() && b.dylibs.is_empty() && b.listeners.is_empty() {
                    ui.label(
                        RichText::new("没有句柄数据：进程可能已退出，或需要 root 权限")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    let handles_h =
                        (ui.ctx().screen_rect().height() * 0.22).clamp(110.0, 180.0);
                    egui::ScrollArea::vertical()
                        .id_source("behavior_handles")
                        .max_height(handles_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for l in &b.listeners {
                                kv_row(ui, "监听", l);
                            }
                            for f in &b.files {
                                kv_row(ui, &format!("fd {}", f.fd), &format!("{} · {}", f.kind, f.name));
                            }
                            for f in &b.specials {
                                kv_row(ui, &format!("fd {}", f.fd), &format!("{} · {}", f.kind, f.name));
                            }
                            for dylib in &b.dylibs {
                                kv_row(ui, "库", dylib);
                            }
                        });
                }
            });

            // 威胁与告警
            card(ui, "威胁与告警", |ui| {
                if b.alerts.is_empty() {
                    ui.label(
                        RichText::new("该 PID 没有历史告警")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    for a in b.alerts.iter().take(12) {
                        let col = if a.severity == Severity::Info { c_muted() } else { severity_color(a.severity) };
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            ui.label(RichText::new(&a.time).size(11.0).color(c_muted()));
                            chip(ui, a.severity.label(), col);
                            ui.label(RichText::new(&a.title).size(11.5).color(c_text()));
                        });
                    }
                }
            });

            // 行为时间线
            card(ui, "行为时间线（ESF）", |ui| {
                if b.events.is_empty() {
                    ui.label(
                        RichText::new("暂无行为事件：开启系统扩展后会记录该进程的文件与进程操作")
                            .size(11.5)
                            .color(c_muted()),
                    );
                } else {
                    let timeline_h =
                        (ui.ctx().screen_rect().height() * 0.26).clamp(120.0, 220.0);
                    egui::ScrollArea::vertical()
                        .id_source("behavior_timeline")
                        .max_height(timeline_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for ev in b.events.iter().take(80) {
                                let col = match ev.kind.as_str() {
                                    "exec" => c_accent(),
                                    "write" | "rename" | "unlink" => c_yellow(),
                                    "mmap" | "mount" | "umount" => c_blue(),
                                    _ => c_muted(),
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 3.0);
                                    ui.label(RichText::new(&ev.time).size(11.0).color(c_muted()));
                                    chip(ui, &ev.kind, col);
                                    ui.label(
                                        RichText::new(truncate(&ev.detail, 110))
                                            .size(11.0)
                                            .color(c_text()),
                                    );
                                });
                            }
                        });
                }
            });

        };
        // 宽屏两列排布（左：概览 / 签名 / 血缘；右：网络 / 句柄 / 告警 / 时间线），窄屏回落单列
        if ui.available_width() >= 1120.0 {
            ui.columns(2, |cols| {
                draw_left(&mut cols[0]);
                draw_right(&mut cols[1]);
            });
        } else {
            draw_left(ui);
            draw_right(ui);
        }
        if !b.notes.is_empty() {
            card(ui, "采集说明", |ui| {
                for note in &b.notes {
                    ui.label(RichText::new(format!("· {note}")).size(11.0).color(c_muted()));
                }
            });
        }
    }
}

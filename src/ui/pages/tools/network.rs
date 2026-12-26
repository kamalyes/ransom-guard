//! 安全工具 · 网络连接 / Network

#[allow(unused_imports)]
use crate::ui::*;

#[derive(Default)]
pub(in crate::ui) struct NetSummary {
    pub(in crate::ui) total: usize,
    pub(in crate::ui) external: usize,
    pub(in crate::ui) internal: usize,
    pub(in crate::ui) blacklist_hits: usize,
    pub(in crate::ui) risk_conns: usize,
    pub(in crate::ui) external_procs: usize,
    pub(in crate::ui) ports: Vec<(u32, usize)>,
    pub(in crate::ui) procs: Vec<(String, u32, usize)>,
    pub(in crate::ui) endpoints: Vec<(String, usize)>,
    pub(in crate::ui) risky: Vec<(String, u32, String, bool)>,
}

pub(in crate::ui) fn is_unspecified_addr(ip: &str) -> bool {
    matches!(ip, "" | "*" | "0.0.0.0" | "::")
}

pub(in crate::ui) fn port_service_label(port: u32) -> &'static str {
    match port {
        443 => "HTTPS",
        80 => "HTTP",
        8080 | 8443 => "Web",
        53 => "DNS",
        22 => "SSH",
        445 => "SMB",
        139 => "NetBIOS",
        3389 => "RDP",
        3306 => "MySQL",
        5432 => "PG",
        6379 => "Redis",
        27017 => "Mongo",
        25 | 465 | 587 => "SMTP",
        110 | 995 => "POP3",
        143 | 993 => "IMAP",
        123 => "NTP",
        1883 => "MQTT",
        _ => "TCP",
    }
}

pub(in crate::ui) fn build_net_summary(d: &Data, procs: &HashMap<u32, &ProcInfo>) -> NetSummary {
    let total = d.conns.len();
    let mut external = 0usize;
    let mut blacklist_hits = 0usize;
    let mut risk_conns = 0usize;
    let mut ext_pids: HashSet<u32> = HashSet::new();
    let mut port_counts: HashMap<u32, usize> = HashMap::new();
    let mut proc_counts: HashMap<u32, usize> = HashMap::new();
    let mut endpoint_counts: HashMap<String, usize> = HashMap::new();
    let mut risky: Vec<(String, u32, String, bool)> = Vec::new();

    for c in &d.conns {
        let blocked = d.blacklist.iter().any(|b| b == &c.remote_address);
        let risk_pid = d.danger.contains_key(&c.owning_process);
        let ext = !crate::util::net::is_internal_ip(&c.remote_address);
        if ext {
            external += 1;
            ext_pids.insert(c.owning_process);
        }
        if blocked {
            blacklist_hits += 1;
        }
        if blocked || risk_pid {
            risk_conns += 1;
            let pname = procs
                .get(&c.owning_process)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未知进程".into());
            risky.push((
                c.remote_address.clone(),
                c.remote_port,
                format!("{} (PID {})", pname, c.owning_process),
                blocked,
            ));
        }
        if c.remote_port > 0 {
            *port_counts.entry(c.remote_port).or_insert(0) += 1;
        }
        *proc_counts.entry(c.owning_process).or_insert(0) += 1;
        if !is_unspecified_addr(&c.remote_address) {
            *endpoint_counts
                .entry(c.remote_address.clone())
                .or_insert(0) += 1;
        }
    }

    let mut ports: Vec<(u32, usize)> = port_counts.into_iter().collect();
    ports.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ports.truncate(5);

    let mut proc_list: Vec<(String, u32, usize)> = proc_counts
        .into_iter()
        .map(|(pid, count)| {
            let name = procs
                .get(&pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未知进程".into());
            (name, pid, count)
        })
        .collect();
    proc_list.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.cmp(&b.1)));
    proc_list.truncate(5);

    let mut endpoints: Vec<(String, usize)> = endpoint_counts.into_iter().collect();
    endpoints.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    endpoints.truncate(5);

    risky.sort_by(|a, b| b.3.cmp(&a.3));
    risky.truncate(5);

    NetSummary {
        total,
        external,
        internal: total.saturating_sub(external),
        blacklist_hits,
        risk_conns,
        external_procs: ext_pids.len(),
        ports,
        procs: proc_list,
        endpoints,
        risky,
    }
}

pub(in crate::ui) fn network_conn_table(
    ui: &mut egui::Ui,
    d: &Data,
    procs: &HashMap<u32, &ProcInfo>,
    confirm: &mut Option<ConfirmAction>,
    copied_item: &mut Option<String>,
) {
    if d.conns.is_empty() {
        empty_rich(ui, Icon::Globe, "当前没有网络连接", "有程序联网时，会在这里列出它连接的地址和端口");
        return;
    }
    let mut shown_count = 0usize;
    // 窄窗口隐藏「本地地址」列，避免 5 列把表格撑出容器
    let narrow = ui.available_width() < 640.0;
    egui::Grid::new("net_grid")
        .num_columns(if narrow { 4 } else { 5 })
        .spacing(egui::vec2(12.0, 6.0))
        .show(ui, |ui| {
            let heads: &[&str] = if narrow {
                &["远程地址", "端口", "进程", "操作"]
            } else {
                &["本地地址", "远程地址", "端口", "进程", "操作"]
            };
            for head in heads {
                ui.label(RichText::new(*head).size(12.0).strong().color(c_muted()));
            }
            ui.end_row();
            let mut sorted: Vec<&ConnInfo> = d.conns.iter().collect();
            sorted.sort_by_key(|c| {
                if d.blacklist.iter().any(|b| b == &c.remote_address) {
                    0
                } else {
                    1
                }
            });
            let mut count = 0;
            for c in sorted {
                let blocked = d.blacklist.iter().any(|b| b == &c.remote_address);
                let col = if blocked { c_red() } else { c_text() };
                let pname = procs
                    .get(&c.owning_process)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "?".into());
                if !narrow {
                    let local_txt = format!("{}:{}", c.local_address, c.local_port);
                    let local_show = truncate(&local_txt, 26);
                    if copyable_label(ui, &local_txt, &local_show, 12.0, c_muted(), false) {
                        *copied_item = Some(local_txt);
                    }
                }
                let remote_show = if blocked {
                    format!("{} · 黑名单", truncate(&c.remote_address, 20))
                } else {
                    truncate(&c.remote_address, 24).to_string()
                };
                if copyable_label(ui, &c.remote_address, &remote_show, 12.0, col, false) {
                    *copied_item = Some(c.remote_address.clone());
                }
                ui.label(
                    RichText::new(format!("{}", c.remote_port))
                        .size(12.0)
                        .color(col),
                );
                let proc_txt = format!("{} (PID {})", pname, c.owning_process);
                let proc_show = format!("{} (PID {})", truncate(&pname, 14), c.owning_process);
                if copyable_label(
                    ui,
                    &proc_txt,
                    &proc_show,
                    12.0,
                    if blocked { c_red() } else { c_text() },
                    false,
                ) {
                    *copied_item = Some(proc_txt);
                }
                if validate_ip(&c.remote_address).is_ok() {
                    if action_button_enabled(ui, "封禁出站", false, true, "阻断该 IP 的出站连接（需管理员 / root 权限）")
                    {
                        *confirm = Some(ConfirmAction::Block {
                            ip: c.remote_address.clone(),
                        });
                    }
                } else {
                    ui.label(RichText::new("—").size(11.0).color(c_muted()));
                }
                ui.end_row();
                count += 1;
                shown_count += 1;
                if count >= 200 {
                    break;
                }
            }
        });
    if shown_count == 0 {
        ui.add_space(10.0);
        ui.label(
            RichText::new("当前没有活跃网络连接")
                .size(13.0)
                .color(c_muted()),
        );
    }
}

pub(in crate::ui) fn network_metric_tile(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    value: String,
    color: Color32,
    sub: String,
) {
    egui::Frame::none()
        .fill(c_card2())
        .rounding(Rounding::same(9.0))
        .stroke(Stroke::new(1.0_f32, with_alpha(c_border(), 180)))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.set_width((width - 20.0).max(40.0));
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                ui.label(RichText::new(label).size(10.5).color(c_muted()));
                let color = if color == c_red() { color } else { c_text() };
                ui.label(RichText::new(value).size(19.0).strong().color(color));
                ui.label(RichText::new(sub).size(9.5).color(c_muted()));
            });
        });
}

pub(in crate::ui) fn network_insights(ui: &mut egui::Ui, d: &Data, s: &NetSummary) {
    card(ui, "外联态势", |ui| {
        let w = ui.available_width();
        let gap = 8.0;
        let tile_w = ((w - gap) / 2.0).max(80.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            network_metric_tile(
                ui,
                tile_w,
                "活跃连接",
                format!("{}", s.total),
                c_accent(),
                "当前联网连接".into(),
            );
            network_metric_tile(
                ui,
                tile_w,
                "外部连接",
                format!("{}", s.external),
                if s.external > 0 { c_yellow() } else { c_green() },
                if s.external > 0 {
                    format!("来自 {} 个程序", s.external_procs)
                } else {
                    "都在本机或局域网".into()
                },
            );
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            network_metric_tile(
                ui,
                tile_w,
                "恶意地址",
                format!("{}", s.blacklist_hits),
                if s.blacklist_hits > 0 { c_red() } else { c_green() },
                if s.blacklist_hits > 0 {
                    "连向已知恶意地址".into()
                } else {
                    "没有发现".into()
                },
            );
            network_metric_tile(
                ui,
                tile_w,
                "可疑程序连接",
                format!("{}", s.risk_conns),
                if s.risk_conns > 0 { c_red() } else { c_green() },
                if s.risk_conns > 0 {
                    "来自可疑程序".into()
                } else {
                    "没有发现".into()
                },
            );
        });
        ui.add_space(10.0);
        let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(w, 8.0), egui::Sense::hover());
        let p = ui.painter();
        if s.total > 0 {
            p.rect_filled(bar_rect, Rounding::same(4.0), with_alpha(c_blue(), 180));
            if s.external > 0 {
                let frac = (s.external as f32 / s.total as f32).clamp(0.0, 1.0);
                let ext_col = if s.blacklist_hits > 0 { c_red() } else { c_yellow() };
                p.rect_filled(
                    egui::Rect::from_min_size(
                        bar_rect.min,
                        egui::vec2((bar_rect.width() * frac).max(2.0), bar_rect.height()),
                    ),
                    Rounding::same(4.0),
                    ext_col,
                );
            }
        } else {
            p.rect_filled(bar_rect, Rounding::same(4.0), with_alpha(c_border(), 100));
        }
        ui.add_space(5.0);
        let ext_col = if s.blacklist_hits > 0 { c_red() } else { c_yellow() };
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
            ui.painter().circle_filled(dot.center(), 3.0, c_blue());
            ui.label(RichText::new(format!("本机/局域网 {}", s.internal)).size(10.5).color(c_muted()));
            ui.add_space(6.0);
            let (dot2, _) = ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
            ui.painter().circle_filled(dot2.center(), 3.0, ext_col);
            ui.label(RichText::new(format!("外部 {}", s.external)).size(10.5).color(c_muted()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let pct = if s.total > 0 {
                    s.external as f32 * 100.0 / s.total as f32
                } else {
                    0.0
                };
                ui.label(
                    RichText::new(format!("外联 {:.0}%", pct))
                        .size(10.5)
                        .strong()
                        .color(if s.blacklist_hits > 0 { ext_col } else { c_muted() }),
                );
            });
        });
        ui.add_space(8.0);
        let (advice, advice_col) = if s.blacklist_hits > 0 {
            (
                format!(
                    "有 {} 条连接通向已知恶意地址，建议立即断开并检查对应程序",
                    s.blacklist_hits
                ),
                c_red(),
            )
        } else if s.risk_conns > 0 {
            (
                format!(
                    "{} 条连接来自可疑程序，建议核对它在连接什么",
                    s.risk_conns
                ),
                c_yellow(),
            )
        } else if s.external > 0 {
            (
                format!(
                    "{} 条对外连接（{} 个程序），没有发现恶意地址",
                    s.external, s.external_procs
                ),
                c_green(),
            )
        } else {
            ("当前连接都在本机或局域网，没有发现恶意地址".to_string(), c_green())
        };
        egui::Frame::none()
            .fill(with_alpha(advice_col, 18))
            .rounding(Rounding::same(8.0))
            .stroke(Stroke::new(1.0_f32, with_alpha(advice_col, 80)))
            .inner_margin(egui::Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 14.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, advice_col);
                    ui.add(
                        egui::Label::new(RichText::new(advice).size(11.0).color(c_text()))
                            .wrap(true),
                    );
                });
            });
    });
    ui.add_space(10.0);
    // 没有任何连接时，下面的排行卡片都是空的，不再显示
    if s.total == 0 {
        return;
    }

    card(ui, "常用端口", |ui| {
        if s.ports.is_empty() {
            ui.label(RichText::new("暂无端口数据").size(12.0).color(c_muted()));
        } else {
            let max = s.ports[0].1.max(1) as f32;
            for (port, count) in &s.ports {
                let label = format!("{} · {}", port, port_service_label(*port));
                bar_row(
                    ui,
                    &label,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_accent(),
                );
            }
        }
    });
    ui.add_space(10.0);

    card(ui, "联网最多的程序", |ui| {
        if s.procs.is_empty() {
            ui.label(RichText::new("暂无进程连接").size(12.0).color(c_muted()));
        } else {
            let max = s.procs[0].2.max(1) as f32;
            for (name, pid, count) in &s.procs {
                let label = format!("{} · PID {}", name, pid);
                bar_row(
                    ui,
                    &label,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_blue(),
                );
            }
        }
    });
    ui.add_space(10.0);

    if !s.risky.is_empty() {
        card(ui, "风险连接", |ui| {
            for (ip, port, proc_name, blocked) in &s.risky {
                let col = if *blocked { c_red() } else { c_yellow() };
                ui.horizontal_wrapped(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, col);
                    ui.label(
                        RichText::new(format!("{}:{}", truncate(ip, 20), port))
                            .size(11.5)
                            .color(col),
                    );
                    ui.label(
                        RichText::new(if *blocked { "黑名单" } else { "风险进程" })
                            .size(9.5)
                            .strong()
                            .color(col),
                    );
                });
                ui.label(
                    RichText::new(format!("进程 {}", truncate(proc_name, 22)))
                        .size(10.5)
                        .color(c_muted()),
                );
                ui.add_space(5.0);
            }
        });
        ui.add_space(10.0);
    }

    card(ui, "最常访问的地址", |ui| {
        if s.endpoints.is_empty() {
            ui.label(RichText::new("暂无活跃端点").size(12.0).color(c_muted()));
        } else {
            let max = s.endpoints[0].1.max(1) as f32;
            for (ip, count) in &s.endpoints {
                bar_row(
                    ui,
                    ip,
                    format!("{} 条", count),
                    *count as f32 / max,
                    c_blue(),
                );
            }
        }
    });

    let net_alerts: Vec<&Alert> = d
        .alerts
        .iter()
        .filter(|a| {
            a.ip.is_some()
                || a.category.contains("网络")
                || a.title.contains("网络")
                || a.title.contains("外联")
                || a.title.contains("C2")
                || a.title.contains("连接")
                || a.title.contains("端口")
        })
        .take(5)
        .collect();
    if !net_alerts.is_empty() {
        ui.add_space(10.0);
        card(ui, "网络相关告警", |ui| {
            for a in net_alerts {
                let col = severity_color(a.severity);
                ui.horizontal_wrapped(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.0, col);
                    ui.label(
                        RichText::new(truncate(&a.title, 20))
                            .size(11.0)
                            .color(c_text()),
                    );
                    ui.label(RichText::new(a.severity.label()).size(9.5).color(col));
                });
                ui.label(
                    RichText::new(format!("{} · {}", a.time, truncate(&a.category, 12)))
                        .size(10.0)
                        .color(c_muted()),
                );
                ui.add_space(5.0);
            }
        });
    }
}

pub(in crate::ui) fn network_compact_insights(ui: &mut egui::Ui, s: &NetSummary) {
    card(ui, "外联态势", |ui| {
        let danger = |n: usize| if n > 0 { c_red() } else { c_text() };
        metric_row(
            ui,
            &[
                ("活跃连接", s.total.to_string(), c_text()),
                ("外部连接", s.external.to_string(), c_text()),
                ("恶意地址", s.blacklist_hits.to_string(), danger(s.blacklist_hits)),
                ("可疑程序连接", s.risk_conns.to_string(), danger(s.risk_conns)),
            ],
        );
    });
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_network(&mut self, ui: &mut egui::Ui, d: &Data) {
        let confirm = &mut self.confirm;
        page_header(ui, "网络连接", |ui| {
            ui.label(
                RichText::new(format!("{} 条活跃连接", d.conns.len()))
                    .size(12.0)
                    .color(c_muted()),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("连向恶意地址或来自可疑程序的连接排在最前面")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);
        let procs: HashMap<u32, &ProcInfo> = d.procs.iter().map(|p| (p.process_id, p)).collect();
        let summary = build_net_summary(d, &procs);
        let mut copied_item: Option<String> = None;
        let avail = ui.available_width();
        let wide = avail >= 760.0;
        if wide {
            let gap = 14.0;
            let side_w = (avail * 0.36).clamp(270.0, 350.0);
            let main_w = (avail - side_w - gap).max(360.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(main_w);
                    card(ui, "连接明细", |ui| {
                        network_conn_table(ui, d, &procs, confirm, &mut copied_item);
                    });
                });
                ui.vertical(|ui| {
                    ui.set_width(side_w);
                    network_insights(ui, d, &summary);
                });
            });
        } else {
            network_compact_insights(ui, &summary);
            ui.add_space(10.0);
            card(ui, "连接明细", |ui| {
                network_conn_table(ui, d, &procs, confirm, &mut copied_item);
            });
        }
        if let Some(t) = copied_item {
            self.show_toast(format!("已复制：{}", truncate(&t, 52)), false);
        }
    }
}

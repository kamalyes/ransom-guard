//! 安全日志 · 攻击链路 / Attack chain

#[allow(unused_imports)]
use crate::ui::*;

/// 绘制单条事件流向链：从左到右分层节点 + 贝塞尔连线 + 流动光点
pub(in crate::ui) fn draw_flow_chain(ui: &mut egui::Ui, ctx: &egui::Context, chain: &FlowChain) {
    let avail_w = ui.available_width().max(200.0);
    // 卡片外框已统一留内边距，这里只保留 1px 防止节点描边被裁剪
    let pad = 1.0_f32;
    let usable_w = (avail_w - pad * 2.0).max(120.0);
    let node_h = 74.0_f32;
    let headroom = 36.0_f32;
    let gap_x = 92.0_f32;
    let n = chain.nodes.len().max(1);
    let mut node_w = 176.0_f32;
    let mut cols = ((usable_w + gap_x) / (node_w + gap_x)).floor() as usize;
    if cols == 0 {
        // 极窄窗口：单列且缩窄节点宽度，保证内容始终在卡片内
        node_w = usable_w;
        cols = 1;
    } else if n <= 6 {
        // 恰好能在一行放下时适当缩窄节点，避免不必要的换行
        let needed = n as f32 * node_w + n.saturating_sub(1) as f32 * gap_x;
        if needed > usable_w {
            let shrink =
                ((usable_w - n.saturating_sub(1) as f32 * gap_x) / n as f32).floor();
            if shrink >= 132.0 {
                node_w = shrink;
                cols = n;
            }
        }
    }
    cols = cols.max(1);
    let rows = n.div_ceil(cols);
    let row_stride = headroom + node_h;
    let wrap_gap = 48.0_f32;
    let total_h = rows as f32 * row_stride
        + rows.saturating_sub(1) as f32 * wrap_gap
        + 10.0;
    // 不再使用横向滚动：节点按可用宽度自动换行，避免向右溢出
    let (rect, _) = ui.allocate_exact_size(egui::vec2(avail_w, total_h), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let t = ctx.input(|i| i.time) as f32;
    let node_rect = |i: usize| -> egui::Rect {
        let row = i / cols;
        let col = i % cols;
        let x = rect.min.x + pad + col as f32 * (node_w + gap_x);
        let y = rect.min.y + row as f32 * (row_stride + wrap_gap) + headroom;
        egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(node_w, node_h))
    };

    // 连线与流动光点
    for (i, edge) in chain.edges.iter().enumerate() {
        if i + 1 >= chain.nodes.len() {
            break;
        }
        let a = node_rect(i);
        let b = node_rect(i + 1);
        let col = severity_color(chain.severity);
        let same_row = i / cols == (i + 1) / cols;
        let pts: Vec<egui::Pos2>;
        let label_pos: egui::Pos2;
        let label_max_w: f32;
        if same_row {
            let start = egui::pos2(a.right(), a.center().y);
            let end = egui::pos2(b.left() - 10.0, b.center().y);
            let ctrl = egui::pos2((start.x + end.x) * 0.5, a.top() - 15.0);
            pts = (0..=20)
                .map(|k| {
                    let u = k as f32 / 20.0;
                    egui::pos2(
                        (1.0 - u) * (1.0 - u) * start.x
                            + 2.0 * (1.0 - u) * u * ctrl.x
                            + u * u * end.x,
                        (1.0 - u) * (1.0 - u) * start.y
                            + 2.0 * (1.0 - u) * u * ctrl.y
                            + u * u * end.y,
                    )
                })
                .collect();
            label_pos = egui::pos2((start.x + end.x) * 0.5, ctrl.y - 11.0);
            label_max_w = gap_x - 16.0;
        } else {
            // 跨行：从上一行末尾节点底部沿行间空白走圆角折线到下一行首节点顶部，避免压住节点标签
            let s = egui::pos2(a.center().x, a.bottom());
            let e = egui::pos2(b.center().x, b.top() - 3.0);
            let y = a.bottom() + 24.0;
            let r = 10.0_f32.min(((s.x - e.x).abs() * 0.4).max(2.0));
            let mut path: Vec<egui::Pos2> = Vec::new();
            path.push(s);
            path.push(egui::pos2(s.x, y - r));
            // 第一个圆角：向下 → 向左
            for k in 1..=6 {
                let u = k as f32 / 6.0;
                let v = 1.0 - u;
                path.push(egui::pos2(
                    v * v * s.x + 2.0 * v * u * s.x + u * u * (s.x - r),
                    v * v * (y - r) + 2.0 * v * u * y + u * u * y,
                ));
            }
            // 第二个圆角：向左 → 向下
            for k in 0..=6 {
                let u = k as f32 / 6.0;
                let v = 1.0 - u;
                path.push(egui::pos2(
                    v * v * (e.x + r) + 2.0 * v * u * e.x + u * u * e.x,
                    v * v * y + 2.0 * v * u * y + u * u * (y + r),
                ));
            }
            path.push(e);
            pts = path;
            label_pos = egui::pos2((s.x + e.x) * 0.5, y - 10.0);
            label_max_w = ((s.x - e.x).abs() * 0.8).max(80.0);
        }
        p.add(egui::Shape::line(
            pts.clone(),
            Stroke::new(1.8_f32, with_alpha(col, 190)),
        ));
        // 箭头
        if pts.len() >= 2 {
            let tip = *pts.last().unwrap();
            let prev = pts[pts.len() - 2];
            let dir = (tip - prev).normalized();
            let normal = egui::vec2(-dir.y, dir.x);
            p.add(egui::Shape::convex_polygon(
                vec![
                    tip,
                    tip - dir * 9.0 + normal * 4.0,
                    tip - dir * 9.0 - normal * 4.0,
                ],
                col,
                Stroke::NONE,
            ));
        }
        // 流动光点
        let u = (t * 0.35 + i as f32 * 0.27).fract();
        let k = ((u * (pts.len() - 1) as f32).round() as usize).min(pts.len() - 1);
        let dot = pts[k];
        p.circle_filled(dot, 3.0, Color32::WHITE);
        p.circle_filled(dot, 1.6, col);
        // 关系标签：放在节点上方空白区，避免压住节点边框
        p.text(
            label_pos,
            Align2::CENTER_CENTER,
            fit_text_width(&edge.label, label_max_w, 10.5),
            FontId::proportional(10.5),
            c_muted(),
        );
    }

    // 节点卡片
    for (i, node) in chain.nodes.iter().enumerate() {
        let r = node_rect(i);
        let col = severity_color(node.severity);
        // 卡片底色跟随主题：浅色主题下硬编码深蓝会让深色标题几乎看不清
        p.rect_filled(r, Rounding::same(9.0), c_card());
        p.rect_stroke(
            r,
            Rounding::same(9.0),
            Stroke::new(1.3_f32, with_alpha(col, 190)),
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 13.0),
            Align2::LEFT_CENTER,
            format!("[{}]", node.kind.label()),
            FontId::proportional(10.0),
            col,
        );
        p.text(
            egui::pos2(r.right() - 8.0, r.top() + 13.0),
            Align2::RIGHT_CENTER,
            node.severity.label(),
            FontId::proportional(9.5),
            col,
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 38.0),
            Align2::LEFT_CENTER,
            fit_text_width(&node.label, node_w - 20.0, 12.0),
            FontId::proportional(12.0),
            c_text(),
        );
        p.text(
            egui::pos2(r.left() + 10.0, r.top() + 58.0),
            Align2::LEFT_CENTER,
            fit_text_width(&node.sub, node_w - 20.0, 10.0),
            FontId::proportional(10.0),
            c_muted(),
        );
    }
}

impl RansomGuardApp {
    pub(in crate::ui) fn tab_flow(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, d: &Data) {
        page_header(ui, "攻击链路", |ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new("事件 A → 事件 B → 事件 C 关联流水线（同进程 / 父子进程树 / 同源 IP / 时间相邻）")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(8.0);

        let suspicious = d
            .flow_chains
            .iter()
            .filter(|c| c.severity.weight() >= Severity::High.weight())
            .count();
        card(ui, "关联分析概览", |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("疑似同一操作链 {} 条", d.flow_chains.len()))
                        .size(14.0)
                        .strong()
                        .color(if suspicious > 0 { c_red() } else { c_blue() }),
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new(format!(
                        "其中高危/严重 {} 条 · 最近告警 {} 条",
                        suspicious,
                        d.alerts.len()
                    ))
                    .size(12.0)
                    .color(c_muted()),
                );
            });
            ui.label(
                RichText::new("关联规则：同 PID（2 小时内）、父子/同进程树（1 小时内）、同源 IP（30 分钟内）、无 PID 文件事件 60 秒内自动串联")
                    .size(11.5)
                    .color(c_muted()),
            );
        });
        ui.add_space(10.0);

        if d.flow_chains.is_empty() {
            card(ui, "流向图", |ui| {
                ui.label(
                    RichText::new("暂未发现可关联的多事件操作链；当告警在进程、持久化、网络、文件中连续出现时会自动成链")
                        .size(13.0)
                        .color(c_muted()),
                );
            });
            return;
        }

        for chain in &d.flow_chains {
            let col = severity_color(chain.severity);
            let pid = chain.primary_pid();
            let path = chain.primary_path();
            let is_expanded = self.expanded_chain.as_deref() == Some(chain.id.as_str());
            let mut toggle_expand = false;
            let mut focus_pid = false;
            let mut kill_req = false;
            let mut unshare_req = false;
            let mut reveal_req = false;
            egui::Frame::none()
                .fill(c_card())
                .rounding(Rounding::same(12.0))
                .stroke(Stroke::new(1.0_f32, with_alpha(col, 130)))
                .inner_margin(egui::Margin::symmetric(14.0, 12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.label(
                            RichText::new(chain.severity.label())
                                .size(11.5)
                                .strong()
                                .color(col),
                        );
                        ui.label(
                            RichText::new(&chain.title)
                                .size(13.5)
                                .strong()
                                .color(c_text()),
                        );
                        ui.label(
                            RichText::new(format!("{} 个事件", chain.total_events))
                                .size(11.0)
                                .color(c_muted()),
                        );
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(&chain.reason)
                            .size(11.0)
                            .color(c_muted()),
                    );
                    // 快捷操作单独成行并右对齐，外框内边距已保证两侧不贴边
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 26.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let mut qbtn = |label: &str, tip: &str| {
                                action_button_enabled(ui, label, false, true, tip)
                            };
                            if path.is_some()
                                && qbtn("打开位置", "在系统文件管理器中定位事件关联文件")
                            {
                                reveal_req = true;
                            }
                            if path.is_some()
                                && qbtn(
                                    "取消共享",
                                    "移除与该路径关联的网络共享；无匹配时停止 SMB 文件共享服务（需管理员 / root 权限）",
                                )
                            {
                                unshare_req = true;
                            }
                            if pid.is_some()
                                && qbtn("结束进程", "结束链路主进程（需二次确认）")
                            {
                                kill_req = true;
                            }
                            if pid.is_some()
                                && qbtn("定位进程", "切换到活动监视并选中该 PID")
                            {
                                focus_pid = true;
                            }
                            if qbtn(
                                if is_expanded {
                                    "收起详情"
                                } else {
                                    "展开详情"
                                },
                                "展开链路全部节点、PID 与关联路径详情",
                            ) {
                                toggle_expand = true;
                            }
                        },
                    );
                    if is_expanded {
                        ui.add_space(10.0);
                        let (sep, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 1.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            sep,
                            Rounding::same(0.0),
                            with_alpha(c_border(), 160),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "链路详情 · 主进程 PID {} · {} 个节点",
                                pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                                chain.nodes.len()
                            ))
                            .size(11.5)
                            .strong()
                            .color(c_accent()),
                        );
                        if let Some(p) = &path {
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(format!("主路径 {}", truncate(p, 140)))
                                    .size(10.5)
                                    .color(c_muted()),
                            );
                        }
                        ui.add_space(8.0);
                        egui::Frame::none()
                            .fill(c_card2())
                            .rounding(Rounding::same(8.0))
                            .stroke(Stroke::new(1.0_f32, c_border()))
                            .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for (i, n) in chain.nodes.iter().enumerate() {
                                    if i > 0 {
                                        ui.add_space(9.0);
                                        let (line, _) = ui.allocate_exact_size(
                                            egui::vec2(ui.available_width(), 1.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(
                                            line,
                                            Rounding::same(0.0),
                                            with_alpha(c_border(), 120),
                                        );
                                        ui.add_space(9.0);
                                    }
                                    let ncol = severity_color(n.severity);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        ui.label(
                                            RichText::new(format!("{}.", i + 1))
                                                .size(11.0)
                                                .color(c_muted()),
                                        );
                                        ui.label(
                                            RichText::new(n.severity.label())
                                                .size(10.5)
                                                .strong()
                                                .color(ncol),
                                        );
                                        ui.label(
                                            RichText::new(n.kind.label())
                                                .size(10.5)
                                                .color(c_muted()),
                                        );
                                        ui.label(
                                            RichText::new(&n.label)
                                                .size(11.5)
                                                .strong()
                                                .color(c_text()),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        ui.add_space(18.0);
                                        ui.label(
                                            RichText::new(&n.sub)
                                                .size(10.5)
                                                .color(c_muted()),
                                        );
                                        if let Some(p) = &n.path {
                                            ui.label(
                                                RichText::new(format!(
                                                    "路径 {}",
                                                    truncate(p, 84)
                                                ))
                                                .size(10.5)
                                                .color(c_muted()),
                                            );
                                        }
                                    });
                                }
                            });
                        ui.add_space(8.0);
                    } else {
                        ui.add_space(4.0);
                    }
                    draw_flow_chain(ui, ctx, chain);
                    ui.add_space(2.0);
                });
            if toggle_expand {
                self.expanded_chain = if is_expanded {
                    None
                } else {
                    Some(chain.id.clone())
                };
            }
            if focus_pid {
                if let Some(p) = pid {
                    self.tab = Tab::Process;
                    self.proc_filter.clear();
                    self.proc_only_abnormal = false;
                    self.proc_selected = Some(p);
                    self.proc_scroll_to = Some(p);
                    self.show_toast(format!("已定位并选中活动监视进程 PID {p}"), false);
                }
            }
            if kill_req {
                if let Some(p) = pid {
                    let name = d
                        .procs
                        .iter()
                        .find(|x| x.process_id == p)
                        .map(|x| x.name.clone())
                        .unwrap_or_else(|| format!("链路进程 PID {p}"));
                    self.confirm = Some(ConfirmAction::Kill { pid: p, name });
                }
            }
            if unshare_req {
                if let Some(p) = path.clone() {
                    self.confirm = Some(ConfirmAction::Unshare { path: p });
                }
            }
            if reveal_req {
                if let Some(p) = path {
                    let (msg, err) = if d.demo {
                        (
                            format!("演示模式已跳过打开位置：{}", truncate(&p, 48)),
                            false,
                        )
                    } else {
                        match platform::reveal_path(&p) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("打开位置失败: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
            }
            ui.add_space(10.0);
        }

        card(ui, "如何看流向图", |ui| {
            for line in [
                "节点颜色表示严重级别：红=严重，黄=高危，蓝=中危，灰=提示；标签为事件类型（进程/持久化/网络/文件/自检）",
                "箭头标签表示关联依据：同进程、父子/同进程树、同源 IP、时间相邻；流动光点表示事件推进方向与实时态势",
                "典型勒索链：Web 进程异常 → 创建计划任务/服务持久化 → 内存加载加密器 → 蜜罐/业务文件被修改或外联 C2",
                "建议按链从右向左排查：先处理最右侧落地行为，再回溯入口进程与持久化项，并导出告警与取证包",
            ] {
                ui.label(RichText::new(format!("• {line}")).size(11.5).color(c_muted()));
            }
        });
    }
}

//! 高级设置 · 告警通知推送

#[allow(unused_imports)]
use crate::ui::*;
use crate::services::notify::ChannelKind;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum NotifyPreviewChannel {
    DingTalk,
    WeCom,
    Feishu,
}

/// 机器人消息模板的轻量 Markdown 预览渲染（标题 / 列表 / 引用 / 加粗）
pub(in crate::ui) fn notify_markdown_preview(ui: &mut egui::Ui, markdown: &str) {
    for raw in markdown.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            ui.add_space(4.0);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            notify_markdown_line(ui, rest, 15.0, c_accent(), true);
        } else if let Some(rest) = trimmed.strip_prefix("- ") {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("•").size(12.5).color(c_accent()));
                notify_markdown_line(ui, rest, 12.5, c_text(), false);
            });
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            ui.horizontal(|ui| {
                let (r, _) =
                    ui.allocate_exact_size(egui::vec2(3.0, 14.0), egui::Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(1.5), c_accent());
                ui.add_space(2.0);
                notify_markdown_line(ui, rest, 11.5, c_muted(), false);
            });
        } else if trimmed.starts_with("**")
            && trimmed.ends_with("**")
            && trimmed.matches("**").count() == 2
        {
            notify_markdown_line(ui, &trimmed[2..trimmed.len() - 2], 15.0, c_accent(), true);
        } else {
            notify_markdown_line(ui, trimmed, 12.5, c_text(), false);
        }
    }
}

/// 渲染一行含 `**加粗**` 标记的 Markdown 文本
pub(in crate::ui) fn notify_markdown_line(
    ui: &mut egui::Ui,
    text: &str,
    size: f32,
    color: Color32,
    heading: bool,
) {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(80.0);
    let mut bold = heading;
    for part in text.split("**") {
        if !part.is_empty() {
            job.append(
                part,
                0.0,
                egui::TextFormat {
                    font_id: FontId::proportional(if bold { size + 0.5 } else { size }),
                    color: if bold { c_accent() } else { color },
                    ..Default::default()
                },
            );
        }
        bold = !bold;
    }
    ui.label(job);
}

impl RansomGuardApp {
    /// 告警通知推送
    pub(in crate::ui) fn settings_notify(&mut self, ui: &mut egui::Ui) {
        let mut notify_toast: Option<(String, bool)> = None;
        card(ui, "告警推送", |ui| {
            switch_row(
                ui,
                "启用告警推送",
                "发生高危或严重事件时，推送到下面填写的群机器人；同类事件 2 分钟内只推送一次",
                &mut self.settings_draft.notify_enabled,
            );
            divider(ui);
            switch_row(
                ui,
                "只推送严重事件",
                "开启后高危事件只在本机提醒，不再推送到群里",
                &mut self.settings_draft.notify_critical_only,
            );
            divider(ui);
            switch_row(
                ui,
                "推送情报更新摘要",
                "威胁情报同步到新数据时推送一条摘要；命中情报的告警不受此开关影响，始终推送",
                &mut self.settings_draft.notify_intel_sync,
            );
            ui.add_space(10.0);
            let rows: [(ChannelKind, &str, &str, Option<&str>); 3] = [
                (
                    ChannelKind::DingTalk,
                    "钉钉机器人",
                    "https://oapi.dingtalk.com/robot/send?access_token=...",
                    Some("加签密钥（SEC 开头，可选；不填需在机器人里设置关键词 RansomGuard）"),
                ),
                (
                    ChannelKind::WeCom,
                    "企业微信机器人",
                    "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
                    None,
                ),
                (
                    ChannelKind::Feishu,
                    "飞书机器人",
                    "https://open.feishu.cn/open-apis/bot/v2/hook/...",
                    Some("签名校验密钥（可选）"),
                ),
            ];
            for (kind, name, url_hint, secret_hint) in rows {
                ui.label(RichText::new(name).size(12.0).strong().color(c_text()));
                ui.add_space(4.0);
                let btn_w = button_width(ui, "发送测试");
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let input_w = (ui.available_width() - btn_w - 8.0).max(200.0);
                    let url = match kind {
                        ChannelKind::DingTalk => &mut self.settings_draft.dingtalk_webhook,
                        ChannelKind::WeCom => &mut self.settings_draft.wecom_webhook,
                        ChannelKind::Feishu => &mut self.settings_draft.feishu_webhook,
                    };
                    text_input(ui, url, url_hint, input_w);
                    let filled = !url.trim().is_empty();
                    if action_button_enabled(ui, "发送测试", false, filled, "用当前填写的内容发送一条测试消息")
                    {
                        match notify::send_test(&self.settings_draft, kind) {
                            Ok(m) => notify_toast = Some((m, false)),
                            Err(e) => notify_toast = Some((format!("{}测试失败：{e}", kind.label()), true)),
                        }
                    }
                });
                if let Some(h) = secret_hint {
                    ui.add_space(6.0);
                    let secret = match kind {
                        ChannelKind::DingTalk => &mut self.settings_draft.dingtalk_secret,
                        _ => &mut self.settings_draft.feishu_secret,
                    };
                    text_input(ui, secret, h, (ui.available_width() - btn_w - 8.0).max(200.0));
                }
                ui.add_space(12.0);
            }
            match notify::last_result() {
                Some(r) => ui.label(
                    RichText::new(format!("上次推送 {} · {}", r.time, r.message))
                        .size(11.0)
                        .color(if r.ok { c_muted() } else { c_red() }),
                ),
                None => ui.label(
                    RichText::new("填写地址后点「发送测试」确认能收到；改动需保存设置后生效")
                        .size(11.0)
                        .color(c_muted()),
                ),
            };
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if action_button_enabled(ui, if self.notify_preview_open {
                                "收起消息预览"
                            } else {
                                "预览消息样式"
                            }, false, true, "按当前消息模板与示例告警渲染，仅本地预览不发送网络请求")
                {
                    self.notify_preview_open = !self.notify_preview_open;
                }
                ui.label(
                    RichText::new("用示例告警查看群里收到的样子，不会真的发送")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
            if self.notify_preview_open {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    for (ch, label) in [
                        (NotifyPreviewChannel::DingTalk, "钉钉"),
                        (NotifyPreviewChannel::WeCom, "企业微信"),
                        (NotifyPreviewChannel::Feishu, "飞书"),
                    ] {
                        let active = self.notify_preview_channel == ch;
                        if seg_tab(ui, active, label) && !active {
                            self.notify_preview_channel = ch;
                        }
                    }
                });
                let alert = notify::preview_alert();
                let (channel_name, markdown) = match self.notify_preview_channel {
                    NotifyPreviewChannel::DingTalk => {
                        ("钉钉 Markdown 消息", notify::render_dingtalk(&alert))
                    }
                    NotifyPreviewChannel::WeCom => {
                        ("企业微信 Markdown 消息", notify::render_wecom(&alert))
                    }
                    NotifyPreviewChannel::Feishu => ("飞书文本消息", notify::render_feishu(&alert)),
                };
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("消息预览 · {channel_name}"))
                        .size(11.5)
                        .strong()
                        .color(c_muted()),
                );
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(c_panel())
                    .rounding(Rounding::same(10.0))
                    .stroke(Stroke::new(1.0_f32, c_border()))
                    .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                    .show(ui, |ui| {
                        let w = ui.available_width();
                        ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                            ui.set_width(w);
                            notify_markdown_preview(ui, &markdown);
                        });
                    });
            }
        });
        if let Some((msg, err)) = notify_toast {
            self.show_toast(msg, err);
        }
    }
}

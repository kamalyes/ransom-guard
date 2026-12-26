//! 高级设置 · 事件存储

#[allow(unused_imports)]
use crate::ui::*;

impl RansomGuardApp {
    /// 事件存储（SQLite）
    pub(in crate::ui) fn settings_store(&mut self, ui: &mut egui::Ui) {
        let (sqlite_now, sqlite_path) = {
            let g = self.shared.lock().unwrap();
            (g.sqlite_status.clone(), crate::services::store::events_db_path())
        };
        let mut store_toast: Option<(String, bool)> = None;
        card(ui, "事件存储（SQLite）", |ui| {
            setting_switch(ui,
                &mut self.settings_draft.sqlite_enabled,
                "启用 SQLite 事件存储（告警与自动处置结果写入 events.db，重启后恢复最近告警）",
            );
            ui.horizontal(|ui| {
                ui.label(RichText::new("当前状态").size(11.5).color(c_muted()));
                let col = if sqlite_now.starts_with("已启用") {
                    c_green()
                } else if sqlite_now.contains("失败") || sqlite_now.contains("不可用") {
                    c_red()
                } else {
                    c_muted()
                };
                ui.label(RichText::new(&sqlite_now).size(11.5).color(col));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("数据库文件").size(11.5).color(c_muted()));
                let path_text = sqlite_path.display().to_string();
                if copyable_label(ui, &path_text, &path_text, 11.5, c_text(), false) {
                    store_toast = Some((format!("已复制数据库路径：{path_text}"), false));
                }
            });
            number_row(ui, "事件保留天数（1–365，启动与手动清理时删除过期告警）", egui::DragValue::new(&mut self.settings_draft.event_retention_days)
                        .clamp_range(1..=365)
                        .speed(1.0));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if action_button_enabled(ui, "立即清理过期事件", false, true, "")
                {
                    let res = self.shared.lock().unwrap().prune_event_store();
                    match res {
                        Ok((removed, count)) => {
                            store_toast = Some((
                                format!("已清理 {removed} 条过期事件，当前保留 {count} 条告警"),
                                false,
                            ))
                        }
                        Err(e) => store_toast = Some((format!("清理失败：{e}"), true)),
                    }
                }
                ui.label(
                    RichText::new("启用/关闭数据库需重启程序生效；保存配置后按新保留天数在下次启动清理")
                        .size(11.0)
                        .color(c_muted()),
                );
            });
        });
        if let Some((msg, err)) = store_toast {
            self.show_toast(msg, err);
        }
    }
}

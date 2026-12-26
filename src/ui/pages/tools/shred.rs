//! 安全工具 · 文件粉碎 / File shredder

#[allow(unused_imports)]
use crate::ui::*;

use std::path::{Path, PathBuf};

use crate::engine::respond::shred;

/// 待粉碎项：路径、文件数、总大小
#[derive(Clone, Debug)]
pub(in crate::ui) struct ShredItem {
    pub(in crate::ui) path: PathBuf,
    pub(in crate::ui) files: usize,
    pub(in crate::ui) bytes: u64,
}

fn measure(path: &Path) -> (usize, u64) {
    let (mut files, mut bytes) = (0usize, 0u64);
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        if m.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        } else {
            files += 1;
            bytes += m.len();
        }
        if files >= 100_000 {
            break;
        }
    }
    (files, bytes)
}

impl RansomGuardApp {
    /// 加入待粉碎列表；不允许的位置给出原因
    fn shred_add(&mut self, path: PathBuf) {
        if self.shred_queue.iter().any(|i| i.path == path) {
            return;
        }
        match shred::check_target(&path) {
            Ok(()) => {
                let (files, bytes) = measure(&path);
                self.shred_queue.push(ShredItem { path, files, bytes });
            }
            Err(e) => self.show_toast(format!("{}：{e}", path.display()), true),
        }
    }

    pub(in crate::ui) fn tab_shred(&mut self, ui: &mut egui::Ui, d: &Data) {
        let (running, progress, report) = {
            let t = self.tasks.lock().unwrap();
            (t.shred_running, t.shred_progress, t.shred_report.clone())
        };
        if !running {
            let dropped: Vec<PathBuf> = ui.ctx().input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
            for p in dropped {
                self.shred_add(p);
            }
        }
        page_header(ui, "文件粉碎", |ui| {
            ui.label(RichText::new("彻底删除隐私文件，回收站和数据恢复软件都找不回").size(12.0).color(c_muted()));
        });
        ui.add_space(8.0);

        let total_files: usize = self.shred_queue.iter().map(|i| i.files).sum();
        let total_bytes: u64 = self.shred_queue.iter().map(|i| i.bytes).sum();
        let mut remove: Option<usize> = None;
        let mut start = false;
        card(ui, "待粉碎的文件", |ui| {
            if self.shred_queue.is_empty() {
                empty_rich(ui, Icon::Folder, "把文件或文件夹拖进窗口", "也可以在下方输入路径添加，粉碎前会再确认一次");
            } else {
                for (i, item) in self.shred_queue.iter().enumerate() {
                    list_row(ui, 44.0, |ui| {
                        // 名称 / 位置自适应，大小列与「移除」固定宽度靠右
                        const SIZE_W: f32 = 170.0;
                        const ACT_W: f32 = 56.0;
                        let w = ui.available_width();
                        let name_w = (w * 0.26).max(120.0);
                        let path_w = (w - name_w - SIZE_W - ACT_W - 30.0).max(80.0);
                        let name = item.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| item.path.display().to_string());
                        cell(ui, name_w, &name, bold(13.0), c_text());
                        cell(ui, path_w, &item.path.display().to_string(), FontId::proportional(12.0), c_muted());
                        cell(ui, SIZE_W, &format!("{} 个文件 · {}", fmt_count(item.files as u64), fmt_size(item.bytes)), FontId::proportional(12.0), c_muted());
                        if !running && button(ui, "移除", Btn::Text, egui::vec2(56.0, 28.0), 12.5).clicked() {
                            remove = Some(i);
                        }
                    });
                }
            }
            ui.add_space(10.0);
            form_row(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let w = (ui.available_width() - ROW_ACTION_W - 10.0).max(160.0);
                let resp = text_input(ui, &mut self.shred_input, "输入文件或文件夹路径，例如 ~/Desktop/旧合同", w);
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (action_button_w(ui, "添加", false, !running && !self.shred_input.trim().is_empty(), "", ROW_ACTION_W) || enter)
                    && !self.shred_input.trim().is_empty()
                {
                    let raw = self.shred_input.trim().to_string();
                    let path = match raw.strip_prefix("~/") {
                        Some(rest) => crate::platform::paths::home_dir().join(rest),
                        None => PathBuf::from(&raw),
                    };
                    self.shred_input.clear();
                    self.shred_add(path);
                }
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let label = if self.shred_queue.is_empty() {
                    "粉碎".to_string()
                } else {
                    format!("粉碎 {} 个文件（{}）", total_files, fmt_size(total_bytes))
                };
                let w = button_width(ui, &label).max(140.0);
                ui.add_enabled_ui(!running && !self.shred_queue.is_empty(), |ui| {
                    if button(ui, &label, Btn::Solid(c_red()), egui::vec2(w, 36.0), 13.5).clicked() {
                        start = true;
                    }
                });
                if !self.shred_queue.is_empty() && !running && button(ui, "清空列表", Btn::Ghost, egui::vec2(96.0, 36.0), 13.0).clicked() {
                    self.shred_queue.clear();
                }
            });
        });
        if let Some(i) = remove {
            self.shred_queue.remove(i);
        }
        if start {
            self.confirm = Some(ConfirmAction::Shred { files: total_files, bytes: total_bytes });
        }

        if running || report.is_some() {
            ui.add_space(12.0);
            card(ui, if running { "正在粉碎" } else { "粉碎结果" }, |ui| {
                if running {
                    hint(ui, format!("已处理 {} 个文件 · 覆盖 {}，请勿关闭程序", progress.0, fmt_size(progress.1)));
                } else if let Some(r) = &report {
                    let color = if r.failed.is_empty() { c_green() } else { c_yellow() };
                    ui.label(RichText::new(r.summary()).font(bold(14.0)).color(color));
                    ui.label(RichText::new(format!("共覆盖 {}", fmt_size(r.bytes))).size(12.0).color(c_muted()));
                    for f in r.failed.iter().take(6) {
                        ui.label(RichText::new(truncate(f, 120)).size(12.0).color(c_red()));
                    }
                    if r.failed.len() > 6 {
                        hint(ui, format!("另有 {} 项失败", r.failed.len() - 6));
                    }
                }
            });
        }
        ui.add_space(12.0);
        hint(ui, "说明：固态硬盘会把新数据写到别处，旧数据要等系统回收才会消失；想要万无一失，请同时开启 FileVault / BitLocker 磁盘加密。");
        if d.demo {
            hint(ui, "当前为演示模式，确认后不会真实删除文件");
        }
    }

    /// 确认后在后台粉碎当前列表
    pub(in crate::ui) fn start_shred(&mut self) {
        let paths: Vec<PathBuf> = self.shred_queue.drain(..).map(|i| i.path).collect();
        if paths.is_empty() {
            return;
        }
        if self.shared.lock().unwrap().settings.demo {
            self.show_toast(format!("演示模式已跳过粉碎 {} 项", paths.len()), false);
            return;
        }
        {
            let mut t = self.tasks.lock().unwrap();
            t.shred_running = true;
            t.shred_progress = (0, 0);
            t.shred_report = None;
        }
        let tasks = self.tasks.clone();
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let t2 = tasks.clone();
            let report = shred::shred(&paths, &mut |n, b| t2.lock().unwrap().shred_progress = (n, b));
            shared.lock().unwrap().log(format!("文件粉碎：{}（{}）", report.summary(), paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("、")));
            let mut t = tasks.lock().unwrap();
            t.shred_running = false;
            t.shred_report = Some(report);
        });
    }
}

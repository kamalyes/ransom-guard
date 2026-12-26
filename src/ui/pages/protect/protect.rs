//! 防护中心 · 防护设置 / Protection switches

#[allow(unused_imports)]
use crate::ui::*;

/// 防护开关：名称、说明、读取、写入
pub(in crate::ui) type Toggle = (&'static str, &'static str, fn(&Settings) -> bool, fn(&mut Settings, bool));

impl RansomGuardApp {
    pub(in crate::ui) fn tab_protect(&mut self, ui: &mut egui::Ui, _d: &Data) {
        let s = self.shared.lock().unwrap().settings.clone();
        page_title(ui, "防护设置", "所有改动立即生效；监控目录、后缀与白名单等细项在「高级设置」页");

        // 总开关
        surface().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.set_min_height(64.0);
                let (rect, _) = ui.allocate_exact_size(egui::vec2(56.0, 56.0), Sense::hover());
                let col = if s.shield_enabled { c_accent() } else { c_yellow() };
                ui.painter().circle_filled(rect.center(), 26.0, with_alpha(col, 30));
                icon(ui.painter(), Icon::ShieldCheck, rect.center(), 30.0, col);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new("实时防护").font(bold(18.0)).color(c_text()));
                    hint(
                        ui,
                        if s.shield_enabled { "正在保护：勒索行为监测、文件实时查杀、诱饵监测与自动处置" } else { "已暂停：电脑不受保护，建议立即开启" },
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut v = s.shield_enabled;
                    if switch(ui, &mut v).changed() {
                        self.apply_quick(move |x| x.shield_enabled = v);
                        self.show_toast(if v { "实时防护已开启" } else { "实时防护已暂停" }, !v);
                    }
                });
            });
        });
        ui.add_space(20.0);

        let groups: [(&str, bool, Vec<Toggle>); 3] = [
            (
                "勒索防护",
                true,
                vec![
                    (
                        "勒索行为拦截",
                        "识别批量加密文件的进程，第一时间冻结它和它的子进程",
                        |s| s.auto_suspend || s.auto_kill,
                        |s, v| {
                            s.auto_suspend = v;
                            if !v {
                                s.auto_kill = false;
                            }
                        },
                    ),
                    ("被加密文件自动还原", "拦截后用卷快照或文件克隆把已被加密的文件还原回来", |s| s.auto_rollback, |s, v| s.auto_rollback = v),
                    ("恶意连接拦截", "阻断与已知恶意 IP 的通信，切断远控与数据外传", |s| s.auto_block_ip, |s, v| s.auto_block_ip = v),
                    ("诱捕端口", "监听空闲的数据库与远程控制端口，局域网有设备连接即告警，发现扫描与横向渗透", |s| s.honeyport, |s, v| s.honeyport = v),
                    ("自动取证", "严重事件发生时保存进程现场，便于事后追溯", |s| s.auto_forensics, |s, v| s.auto_forensics = v),
                ],
            ),
            (
                "病毒防护",
                true,
                vec![
                    ("文件实时监控", "新下载、新落地的程序与脚本立即扫描", |s| s.realtime_scan, |s, v| s.realtime_scan = v),
                    ("发现病毒自动隔离", "检出后直接移入隔离区，不打扰你；可随时恢复", |s| s.auto_quarantine, |s, v| s.auto_quarantine = v),
                    ("病毒库自动更新", "定期获取最新病毒特征", |s| s.virus_auto_update, |s, v| s.virus_auto_update = v),
                    ("U 盘防护", "接入 U 盘、移动硬盘或打开磁盘映像时自动查杀，拦截 autorun 和「文件夹变快捷方式」蠕虫", |s| s.removable_scan, |s, v| s.removable_scan = v),
                    ("定时查杀", "默认每周一 12 点自动快速查杀，错过会补上；频率和时间在高级设置里调整", |s| s.scheduled_scan, |s, v| s.scheduled_scan = v),
                    ("内存扫描", "扫描可疑进程的内存，发现无文件攻击", |s| s.memscan_enabled, |s, v| s.memscan_enabled = v),
                ],
            ),
            (
                "通知与更新",
                false,
                vec![
                    ("桌面通知", "窗口不在前台时，拦截到严重或高危威胁立即弹出系统通知；短时间内的多条事件合并为一条", |s| s.desktop_notify, |s, v| s.desktop_notify = v),
                    ("桌面小盾", "桌面角落常驻一个小盾牌，表情随防护状态变化，摄像头 / 麦克风 / 录屏被占用时亮灯；单击打开主界面，可拖动", |s| s.desktop_pet, |s, v| s.desktop_pet = v),
                    ("自动检查更新", "有新版本时提醒你", |s| s.update_check_enabled, |s, v| s.update_check_enabled = v),
                ],
            ),
        ];
        let [first, second, rest] = groups;
        if ui.available_width() >= 1100.0 {
            let gap = 16.0;
            let half = (ui.available_width() - gap) / 2.0;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for g in [first, second] {
                    ui.allocate_ui_with_layout(egui::vec2(half, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.set_width(half);
                        self.protect_group(ui, &s, g);
                    });
                }
            });
        } else {
            self.protect_group(ui, &s, first);
            self.protect_group(ui, &s, second);
        }
        // 「高级设置」已是同模块的二级页签，这里不再放重复入口
        self.protect_group(ui, &s, rest);
    }

    pub(in crate::ui) fn protect_group(&mut self, ui: &mut egui::Ui, s: &Settings, (title, needs_shield, rows): (&str, bool, Vec<Toggle>)) {
        ui.label(RichText::new(title).size(13.0).color(c_muted()));
        ui.add_space(8.0);
        surface().inner_margin(egui::Margin::symmetric(20.0, 6.0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_enabled_ui(s.shield_enabled || !needs_shield, |ui| {
                for (i, (name, desc, get, set)) in rows.iter().enumerate() {
                    if i > 0 {
                        divider(ui);
                    }
                    let mut v = get(s);
                    if switch_row(ui, name, desc, &mut v) {
                        let set = *set;
                        self.apply_quick(move |x| set(x, v));
                    }
                }
            });
        });
        ui.add_space(20.0);
    }
}

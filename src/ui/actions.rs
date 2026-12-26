//! 界面动作：界面 → 引擎的唯一出口 / UI actions

#[allow(unused_imports)]
use crate::ui::*;

pub(in crate::ui) enum UiAction {
    Ack(u64),
    Unack(u64),
    Kill(u32),
    Suspend(u32),
    Resume(u32),
    Block(String),
    Unblock(u64),
    FocusPid(u32),
    Unshare(String),
    TrustApp(String),
    PatchInstall,
    Shred,
    DisableStartup(crate::engine::detect::startup_watch::StartupItem),
    RevokePrivacy(crate::engine::detect::tcc::Grant),
    ClearAlerts,
    ClearQuarantine,
}

#[derive(Clone, Debug)]
pub(in crate::ui) enum ConfirmAction {
    Kill { pid: u32, name: String },
    Block { ip: String },
    Unblock { id: u64, target: String },
    Unshare { path: String },
    InstallPatches,
    Shred { files: usize, bytes: u64 },
    DisableStartup { item: crate::engine::detect::startup_watch::StartupItem },
    RevokePrivacy { grant: crate::engine::detect::tcc::Grant },
    ClearAlerts { count: usize },
    ClearQuarantine { count: usize },
}

impl RansomGuardApp {
    pub(in crate::ui) fn apply_actions(&mut self, actions: Vec<UiAction>) {
        for act in actions {
            match act {
                UiAction::Ack(id) => {
                    let mut g = self.shared.lock().unwrap();
                    let title = g
                        .alerts
                        .iter()
                        .find(|x| x.id == id)
                        .map(|a| a.title.clone())
                        .unwrap_or_default();
                    g.set_alert_ack(id, true);
                    refresh_risk(&mut g);
                    drop(g);
                    self.show_toast(format!("已标记为已处理：{}", truncate(&title, 28)), false);
                }
                UiAction::TrustApp(id) => {
                    // 信任区变动会放过告警：设置了安全密码时需要先验证
                    self.guard(move |app| {
                        let label = id.rsplit(['/', '\\']).next().unwrap_or(&id).to_string();
                        if let Err(e) = crate::engine::scan::trust::trust_app(&id, &label) {
                            app.show_toast(e, true);
                            return;
                        }
                        let mut g = app.shared.lock().unwrap();
                        let same: Vec<u64> = g
                            .alerts
                            .iter()
                            .filter(|a| a.category == "隐私" && !a.acknowledged)
                            .filter(|a| crate::engine::detect::sensor_use::trust_key_from_detail(&a.detail).as_deref() == Some(id.as_str()))
                            .map(|a| a.id)
                            .collect();
                        for x in same {
                            g.set_alert_ack(x, true);
                        }
                        refresh_risk(&mut g);
                        drop(g);
                        app.show_toast(format!("已信任 {}，以后只记日志", truncate(&label, 28)), false);
                    });
                }
                UiAction::Unack(id) => {
                    let mut g = self.shared.lock().unwrap();
                    g.set_alert_ack(id, false);
                    refresh_risk(&mut g);
                    drop(g);
                    self.show_toast("已恢复为待处理状态", false);
                }
                UiAction::Kill(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (
                            format!("演示模式已跳过结束进程 PID {pid}"),
                            false,
                        )
                    } else {
                        match platform::kill_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("结束进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Suspend(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (format!("演示模式已跳过挂起进程 PID {pid}"), false)
                    } else {
                        match platform::suspend_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("挂起进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Resume(pid) => {
                    let (demo, expected) = {
                        let g = self.shared.lock().unwrap();
                        (
                            g.settings.demo,
                            g.procs
                                .iter()
                                .find(|p| p.process_id == pid)
                                .and_then(|p| p.executable_path.clone()),
                        )
                    };
                    let (msg, err) = if demo {
                        (format!("演示模式已跳过恢复进程 PID {pid}"), false)
                    } else {
                        match platform::resume_process(pid, expected.as_deref()) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("恢复进程失败 PID {pid}: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Block(ip) => {
                    let settings = self.shared.lock().unwrap().settings.clone();
                    let (msg, err) = if settings.demo {
                        let msg = format!("演示模式已跳过封禁 IP {ip}");
                        self.shared.lock().unwrap().log(msg.clone());
                        (msg, false)
                    } else {
                        match bouncer::enforce_block(&self.shared, &settings, &ip, "手动封禁", None) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => {
                                let msg = format!("封禁 IP {ip} 失败: {e}");
                                self.shared.lock().unwrap().log(msg.clone());
                                (msg, true)
                            }
                        }
                    };
                    self.show_toast(msg, err);
                }
                UiAction::Unblock(id) => {
                    let settings = self.shared.lock().unwrap().settings.clone();
                    let (msg, err) = match bouncer::revoke(&self.shared, &settings, id) {
                        Ok(m) => (format!("已解除封禁: {m}"), false),
                        Err(e) => {
                            let msg = format!("解除封禁失败: {e}");
                            self.shared.lock().unwrap().log(msg.clone());
                            (msg, true)
                        }
                    };
                    self.show_toast(msg, err);
                }
                UiAction::FocusPid(pid) => {
                    self.tab = Tab::Process;
                    self.proc_filter.clear();
                    self.proc_only_abnormal = false;
                    self.proc_selected = Some(pid);
                    self.proc_scroll_to = Some(pid);
                    self.show_toast(format!("已定位并选中活动监视进程 PID {pid}"), false);
                }
                UiAction::Unshare(path) => {
                    let demo = self.shared.lock().unwrap().settings.demo;
                    let (msg, err) = if demo {
                        (
                            format!("演示模式已跳过取消共享：{}", truncate(&path, 48)),
                            false,
                        )
                    } else {
                        match platform::unshare_path(&path) {
                            Ok(m) => (format!("手动处置: {m}"), false),
                            Err(e) => (format!("取消共享失败: {e}"), true),
                        }
                    };
                    self.shared.lock().unwrap().log(msg.clone());
                    self.show_toast(msg, err);
                }
                UiAction::Shred => self.start_shred(),
                UiAction::DisableStartup(item) => self.startup_disable(item),
                UiAction::RevokePrivacy(grant) => self.privacy_revoke(grant),
                UiAction::ClearAlerts => {
                    // 清空会抹掉入侵痕迹：设置了安全密码时需要先验证
                    self.guard(|app| {
                        let n = app.shared.lock().unwrap().clear_alerts();
                        app.show_toast(format!("已清空 {n} 条安全事件"), false);
                    });
                }
                UiAction::ClearQuarantine => {
                    self.guard(|app| {
                        let (ok, failed) = remediate::clear_quarantine();
                        app.quarantine_items = remediate::list_quarantine();
                        app.shared.lock().unwrap().log(format!("已清空隔离区：删除 {ok} 个文件，失败 {} 个", failed.len()));
                        if failed.is_empty() {
                            app.show_toast(format!("已彻底删除 {ok} 个隔离文件"), false);
                        } else {
                            app.show_toast(format!("删除 {ok} 个，{} 个失败：{}", failed.len(), truncate(&failed[0], 60)), true);
                        }
                    });
                }
                UiAction::PatchInstall => {
                    match crate::services::patch::start_install(&self.shared, true) {
                        Ok(()) => self.show_toast(
                            "已开始安装系统更新，完成后在安全自检页查看结果",
                            false,
                        ),
                        Err(e) => self.show_toast(e, true),
                    }
                }
            }
        }
    }
}

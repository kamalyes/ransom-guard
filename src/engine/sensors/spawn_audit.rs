//! 实时进程启动（Windows 进程创建审核）/ Real-time process starts on Windows
//!
//! 每 2 秒按记录号增量读取安全日志 4688，把每个新进程交给进程规则（[`evaluate_spawn`]）。
//! 进程快照轮询间隔长、靠 CIM 拉取，几十毫秒就结束的侦察 / 删卷影命令会被错过；4688 落在日志里，不会漏。
//! macOS 的同类数据来自 ESF exec 事件，见 `esf_native`。
//!
//! [`evaluate_spawn`]: crate::engine::detect::evaluate_spawn

use std::sync::{Arc, Mutex};

use crate::domain::ProcInfo;
use crate::engine::state::Shared;
use crate::platform::proc_audit::Spawn;

/// 挑出要评估的进程：跳过本程序自己拉起的（读日志的 wevtutil 等），返回新的记录号
pub fn select(spawns: Vec<Spawn>, last: u64, own_pid: u32) -> (Vec<ProcInfo>, u64) {
    let mut next = last;
    let mut out = Vec::new();
    for sp in spawns {
        next = next.max(sp.record);
        if sp.record <= last || sp.ppid == own_pid {
            continue;
        }
        out.push(ProcInfo::spawned(sp.pid, sp.ppid, &sp.exe, &sp.cmd));
    }
    (out, next)
}

/// 启动后台线程（仅 Windows）
#[cfg(target_os = "windows")]
pub fn start(shared: Arc<Mutex<Shared>>) {
    use crate::platform::proc_audit;
    std::thread::Builder::new()
        .name("spawn-audit".into())
        .spawn(move || {
            match proc_audit::enable() {
                Ok(true) => shared.lock().unwrap().log("已开启系统「进程创建审核」（含命令行），短命进程实时检测生效".to_string()),
                Ok(false) => {}
                Err(e) => {
                    shared.lock().unwrap().log(format!("进程创建审核开启失败，实时进程检测不可用：{e}"));
                    return;
                }
            }
            let own = std::process::id();
            let mut last = proc_audit::latest_record().unwrap_or(0);
            let mut rounds: u32 = 0;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                rounds = rounds.wrapping_add(1);
                // 安全日志被清空后记录号从头开始：每分钟核对一次，回绕就从最新处接着读
                if rounds % 30 == 0 {
                    if let Ok(latest) = proc_audit::latest_record() {
                        if latest < last {
                            last = latest;
                        }
                    }
                }
                let Ok(spawns) = proc_audit::read_since(last) else { continue };
                let (procs, next) = select(spawns, last, own);
                last = next;
                for p in procs {
                    crate::engine::detect::evaluate_spawn(&shared, p);
                }
            }
        })
        .ok();
}

#[cfg(not(target_os = "windows"))]
pub fn start(_shared: Arc<Mutex<Shared>>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(record: u64, pid: u32, ppid: u32, cmd: &str) -> Spawn {
        Spawn { record, pid, ppid, exe: r"C:\Windows\System32\net.exe".into(), cmd: cmd.into() }
    }

    #[test]
    fn skips_own_children_and_old_records() {
        let (procs, next) = select(vec![sp(9, 1, 2, "old"), sp(11, 3, 77, "wevtutil qe"), sp(12, 5, 6, "net view")], 10, 77);
        assert_eq!(next, 12);
        assert_eq!(procs.len(), 1);
        assert_eq!((procs[0].process_id, procs[0].name.as_str()), (5, "net.exe"));
    }

    /// 进程启动事件直接走进程规则：一条外传命令即使早已退出也会告警
    #[test]
    fn spawn_event_reaches_process_rules() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.scan_count = 2;
        }
        let p = ProcInfo::spawned(4242, 1, r"C:\Users\Public\rclone.exe", r"rclone.exe copy C:\Finance mega:loot --transfers 32");
        crate::engine::detect::evaluate_spawn(&shared, p);
        let s = shared.lock().unwrap();
        assert!(!s.alerts.is_empty(), "外传命令应告警");
        assert!(s.alerts.iter().any(|a| a.pid == Some(4242)));
    }

    /// 几条单看正常的侦察命令从同一个 Shell 连发：合成一条「内网侦察命令连发」，告警对象是那个 Shell
    #[test]
    fn discovery_burst_from_one_shell() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.scan_count = 2;
        }
        let shell = 3_900_001;
        for (i, (exe, cmd)) in [
            ("whoami.exe", "whoami /all"),
            ("net.exe", r#"net group "domain admins" /domain"#),
            ("nltest.exe", "nltest /domain_trusts"),
            ("ipconfig.exe", "ipconfig /all"),
            ("systeminfo.exe", "systeminfo"),
        ]
        .iter()
        .enumerate()
        {
            crate::engine::detect::evaluate_spawn(&shared, ProcInfo::spawned(3_900_100 + i as u32, shell, &format!(r"C:\Windows\System32\{exe}"), cmd));
        }
        let s = shared.lock().unwrap();
        let burst: Vec<_> = s.alerts.iter().filter(|a| a.title == crate::engine::detect::recon::BURST_TITLE).collect();
        assert_eq!(burst.len(), 1, "{:?}", s.alerts.iter().map(|a| &a.title).collect::<Vec<_>>());
        assert_eq!(burst[0].pid, Some(shell));
    }

    #[test]
    fn no_verdict_before_baseline() {
        let shared = Shared::armed_for_test();
        {
            let mut s = shared.lock().unwrap();
            s.scan_count = 1;
        }
        crate::engine::detect::evaluate_spawn(&shared, ProcInfo::spawned(1, 0, "vssadmin.exe", "vssadmin delete shadows /all"));
        assert!(shared.lock().unwrap().alerts.is_empty());
    }
}

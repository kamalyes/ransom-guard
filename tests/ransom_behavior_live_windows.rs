//! Windows 真实环境演练：ETW 内核文件事件 → 行为评分 → 精确 PID → 进程挂起 → 卷影副本。
//!
//! 需要管理员权限（GitHub Windows runner 默认即是），会真实派生并挂起子进程，默认忽略：
//! `cargo test --test ransom_behavior_live_windows -- --ignored --nocapture --test-threads=1`

#![cfg(target_os = "windows")]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ransom_guard::domain::{Severity};
use ransom_guard::engine::state::Shared;

const ENCRYPTOR: &str = r#"
import os, sys, time
root = sys.argv[1]
files = []
for d, _, names in os.walk(root):
    for n in names:
        if n.endswith('.docx') and not n.startswith('.'):
            files.append(os.path.join(d, n))
files.sort()
for i, f in enumerate(files):
    with open(f, 'rb') as src:
        data = src.read()
    with open(f + '.qz7k', 'wb') as dst:
        dst.write(os.urandom(len(data)))
        dst.flush(); os.fsync(dst.fileno())
    os.remove(f)
    if i % 10 == 0:
        with open(os.path.join(os.path.dirname(f), 'HOW_TO_DECRYPT.txt'), 'w') as n:
            n.write('All your files are encrypted. To decrypt pay bitcoin. Contact via Tor: abc.onion')
    time.sleep(0.08)
time.sleep(60)
"#;

const ARCHIVER: &str = r#"
import os, sys, zipfile, shutil, time
root = sys.argv[1]
for d, _, names in list(os.walk(root)):
    for n in sorted(names):
        if n.endswith('.docx') and not n.startswith('.'):
            f = os.path.join(d, n)
            with zipfile.ZipFile(f + '.zip', 'w', zipfile.ZIP_DEFLATED) as z:
                z.write(f, n)
            os.remove(f)
shutil.copytree(os.path.join(root, 'dept0'), os.path.join(root, 'copy0'))
for i in range(200):
    with open(os.path.join(root, 'dept1', 'log%d.txt' % i), 'w') as fh:
        fh.write(('2026-12-23 INFO request ok id=%d\n' % i) * 50)
time.sleep(3)
"#;

/// 间歇加密器：原地只加密每个文件开头 4KB 后改为陌生后缀，不投放勒索信
const INTERMITTENT: &str = r#"
import os, sys, time
root = sys.argv[1]
files = []
for d, _, names in os.walk(root):
    for n in names:
        if n.endswith('.csv'):
            files.append(os.path.join(d, n))
files.sort()
for f in files:
    with open(f, 'r+b') as fh:
        fh.seek(0)
        fh.write(os.urandom(4096))
        fh.flush(); os.fsync(fh.fileno())
    os.rename(f, f + '.lb3x')
    time.sleep(0.08)
time.sleep(60)
"#;

fn base_dir() -> PathBuf {
    // 避开 AppData\Local\Temp（全盘监控时被忽略的系统临时目录）
    PathBuf::from(std::env::var("RG_LIVE_DIR").unwrap_or_else(|_| r"C:\rg-live".into()))
}

fn seed(root: &PathBuf, depts: usize, per: usize, compressible: bool) {
    let _ = std::fs::remove_dir_all(root);
    for d in 0..depts {
        let sub = root.join(format!("dept{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..per {
            let mut data = b"PK\x03\x04".to_vec();
            if compressible {
                data.extend((0..256 * 1024u32).map(|x| (x % 251) as u8));
            } else {
                data.extend(std::iter::repeat(b'A').take(512 * 1024));
            }
            std::fs::write(sub.join(format!("report{i}.docx")), data).unwrap();
        }
    }
}

/// 全部用例共享一个 ETW 会话与监控线程（与正式运行一致：进程内只启动一次）
fn shared_engine(demo: bool) -> Arc<Mutex<Shared>> {
    static SHARED: OnceLock<Arc<Mutex<Shared>>> = OnceLock::new();
    let shared = SHARED
        .get_or_init(|| {
            let shared = Arc::new(Mutex::new(Shared::new(true)));
            {
                let mut s = shared.lock().unwrap();
                s.settings.shield_enabled = true;
                s.settings.notify_enabled = false;
                s.settings.watch_dirs = vec![base_dir().display().to_string()];
            }
            std::fs::create_dir_all(base_dir()).unwrap();
            match ransom_guard::engine::sensors::etw::start(&shared) {
                Ok(m) => println!("{m}"),
                Err(e) => println!("ETW 启动失败: {e}"),
            }
            ransom_guard::engine::sensors::watch::start(shared.clone());
            std::thread::sleep(Duration::from_secs(3));
            shared
        })
        .clone();
    {
        let mut s = shared.lock().unwrap();
        s.settings.demo = demo;
        s.settings.auto_suspend = true;
        s.settings.auto_kill = false;
    }
    shared
}

fn dump(shared: &Arc<Mutex<Shared>>) -> Vec<String> {
    shared
        .lock()
        .unwrap()
        .alerts
        .iter()
        .map(|a| format!("[{:?}] {} pid={:?} | {} | {}", a.severity, a.title, a.pid, a.auto_action, a.detail))
        .collect()
}

#[test]
#[ignore]
fn a_live_encryptor_is_caught_via_etw_with_exact_pid() {
    let root = base_dir().join("enc");
    seed(&root, 4, 40, false);
    let shared = shared_engine(false);
    let script = root.join("enc.py");
    std::fs::write(&script, ENCRYPTOR).unwrap();
    let mut child = Command::new("python")
        .arg(&script)
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python");
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut found = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let s = shared.lock().unwrap();
        if let Some(a) = s.alerts.iter().find(|a| {
            a.title.contains("行为引擎") && a.severity == Severity::Critical && a.pid.is_some() && !a.auto_action.is_empty()
        }) {
            found = Some(a.clone());
            break;
        }
    }
    let remaining = (0..4)
        .flat_map(|d| std::fs::read_dir(root.join(format!("dept{d}"))).unwrap().filter_map(|x| x.ok()))
        .filter(|e| e.file_name().to_string_lossy().ends_with(".docx"))
        .count();
    let _ = child.kill();
    let _ = child.wait();
    std::thread::sleep(Duration::from_secs(3));
    let alerts = dump(&shared);
    let etw_events = ransom_guard::engine::sensors::etw::events_seen();
    println!("ETW 有效事件数: {etw_events}");
    println!("未被加密的原始文件: {remaining}/160");
    for a in &alerts {
        println!("{}", a.chars().take(600).collect::<String>());
    }
    let _ = std::fs::remove_dir_all(&root);

    let alert = found.expect("未检测到带处置结果的严重行为告警");
    assert_eq!(alert.pid, Some(child_pid), "应精确归因到加密进程");
    assert!(etw_events > 0, "ETW 应收到监控目录内的文件事件");
    assert!(alert.detail.contains("事件携带 PID"), "应由 ETW 精确 PID 归因: {}", alert.detail);
    assert!(alert.auto_action.contains("已挂起"), "应自动挂起: {}", alert.auto_action);
    assert!(remaining > 0, "挂起后应保留未加密文件");
}

#[test]
#[ignore]
fn b_bulk_archiving_is_not_ransomware() {
    let root = base_dir().join("arch");
    seed(&root, 4, 40, true);
    let shared = shared_engine(true);
    let before = shared.lock().unwrap().alerts.first().map(|a| a.id).unwrap_or(0);
    let script = root.join("arch.py");
    std::fs::write(&script, ARCHIVER).unwrap();
    let status = Command::new("python").arg(&script).arg(&root).status().expect("spawn python");
    assert!(status.success());
    std::thread::sleep(Duration::from_secs(3));
    let s = shared.lock().unwrap();
    let behavior: Vec<String> = s
        .alerts
        .iter()
        .take_while(|a| a.id > before)
        .filter(|a| a.title.contains("行为引擎"))
        .map(|a| format!("[{:?}] {} | {}", a.severity, a.title, a.detail))
        .collect();
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
    println!("行为引擎告警: {behavior:#?}");
    assert!(behavior.iter().all(|a| !a.starts_with("[Critical]")), "正常归档不应判定为勒索");
}

#[test]
#[ignore]
fn c_intermittent_encryptor_is_caught_via_etw() {
    let root = base_dir().join("int");
    let _ = std::fs::remove_dir_all(&root);
    let mut line = 0u32;
    for d in 0..4 {
        let sub = root.join(format!("finance{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..40 {
            let mut text = String::new();
            while text.len() < 256 * 1024 {
                text.push_str(&format!("{line},2026-12-23,客户{},订单{},{}.{:02},已支付\n", line % 997, line * 7, line % 5000, line % 100));
                line += 1;
            }
            std::fs::write(sub.join(format!("ledger{i}.csv")), text).unwrap();
        }
    }
    let shared = shared_engine(false);
    let before = shared.lock().unwrap().alerts.first().map(|a| a.id).unwrap_or(0);
    let script = root.join("int.py");
    std::fs::write(&script, INTERMITTENT).unwrap();
    let mut child = Command::new("python")
        .arg(&script)
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python");
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut found = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let s = shared.lock().unwrap();
        if let Some(a) = s.alerts.iter().take_while(|a| a.id > before).find(|a| {
            a.title.contains("行为引擎") && a.severity == Severity::Critical && a.pid.is_some() && !a.auto_action.is_empty()
        }) {
            found = Some(a.clone());
            break;
        }
    }
    let remaining = (0..4)
        .flat_map(|d| std::fs::read_dir(root.join(format!("finance{d}"))).unwrap().filter_map(|x| x.ok()))
        .filter(|e| e.file_name().to_string_lossy().ends_with(".csv"))
        .count();
    let _ = child.kill();
    let _ = child.wait();
    std::thread::sleep(Duration::from_secs(2));
    println!("未被加密的原始文件: {remaining}/160");
    for a in dump(&shared).iter().take(4) {
        println!("{}", a.chars().take(600).collect::<String>());
    }
    let _ = std::fs::remove_dir_all(&root);

    let alert = found.expect("未检测到间歇加密的严重行为告警");
    assert_eq!(alert.pid, Some(child_pid), "应精确归因到加密进程");
    assert!(alert.detail.contains("间歇 / 头部加密"), "告警应说明间歇加密: {}", alert.detail);
    assert!(alert.auto_action.contains("已挂起"), "应自动挂起: {}", alert.auto_action);
    assert!(remaining > 0, "挂起后应保留未加密文件");
}

/// 回滚演练：卷影副本基线 → 间歇加密 → 挂起 → 自动从卷影副本还原，逐字节核对
#[test]
#[ignore]
fn d_rollback_restores_from_shadow_copy() {
    let root = base_dir().join("rb");
    let _ = std::fs::remove_dir_all(&root);
    let mut originals = Vec::new();
    let mut line = 0u32;
    for d in 0..3 {
        let sub = root.join(format!("acct{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..30 {
            let mut text = String::new();
            while text.len() < 64 * 1024 {
                text.push_str(&format!("{line},2026-12-23,凭证{},{}.{:02}\n", line * 3, line % 9000, line % 100));
                line += 1;
            }
            let path = sub.join(format!("voucher{i}.csv"));
            std::fs::write(&path, &text).unwrap();
            originals.push((path, text));
        }
    }
    let shared = shared_engine(false);
    shared.lock().unwrap().settings.auto_rollback = true;
    // 基线快照：回滚依赖加密之前就存在的还原点
    let snap = ransom_guard::engine::respond::snapshot::create(Some(&root.display().to_string()));
    println!("基线快照: {snap:?}");
    assert!(snap.is_ok(), "卷影副本创建失败: {snap:?}");
    std::thread::sleep(Duration::from_secs(4));

    let before = shared.lock().unwrap().alerts.first().map(|a| a.id).unwrap_or(0);
    let script = root.join("int.py");
    std::fs::write(&script, INTERMITTENT).unwrap();
    let mut child = Command::new("python")
        .arg(&script)
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python");

    let deadline = Instant::now() + Duration::from_secs(120);
    let mut rollback = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let s = shared.lock().unwrap();
        if let Some(a) = s.alerts.iter().take_while(|a| a.id > before).find(|a| a.title.starts_with("勒索回滚")) {
            rollback = Some(a.clone());
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let alerts: Vec<String> = dump(&shared).into_iter().take(6).collect();

    let mut intact = 0;
    let mut encrypted_left = Vec::new();
    for (path, text) in &originals {
        match std::fs::read(path) {
            Ok(b) if b == text.as_bytes() => intact += 1,
            _ => encrypted_left.push(path.display().to_string()),
        }
    }
    let quarantined = originals
        .iter()
        .filter(|(p, _)| std::path::Path::new(&format!("{}.lb3x.rg-encrypted", p.display())).exists())
        .count();
    let _ = std::fs::remove_dir_all(&root);

    for a in &alerts {
        println!("{}", a.chars().take(600).collect::<String>());
    }
    let a = rollback.unwrap_or_else(|| panic!("未产生回滚结果告警:\n{}", alerts.join("\n")));
    println!("回滚告警: [{:?}] {}", a.severity, a.title);
    println!("原文件完好（含已还原）: {intact}/90，仍被加密: {}，保留的加密副本: {quarantined}", encrypted_left.len());
    assert!(a.title.contains("已全部还原"), "应全部还原: {}", a.detail);
    assert!(encrypted_left.is_empty(), "以下文件未还原为原始内容: {encrypted_left:?}");
    assert!(quarantined > 0, "被加密的版本应改名保留为 .rg-encrypted");
}

//! 真实环境演练：启动实时文件监控，派生一个真实进程模拟勒索加密，验证
//! 「行为评分 → 磁盘写入归因 → 进程挂起」整条链路。
//!
//! 会真实派生并挂起子进程，默认忽略；手动运行：
//! `cargo test --test ransom_behavior_live -- --ignored --nocapture`

#![cfg(target_os = "macos")]

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ransom_guard::model::{Severity, Shared};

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
    out = f + '.qz7k'
    with open(f, 'rb') as src:
        data = src.read()
    with open(out, 'wb') as dst:
        dst.write(os.urandom(len(data)))
        dst.flush(); os.fsync(dst.fileno())
    os.remove(f)
    if i % 10 == 0:
        note = os.path.join(os.path.dirname(f), 'HOW_TO_DECRYPT.txt')
        with open(note, 'w') as n:
            n.write('All your files are encrypted. To decrypt pay bitcoin. Contact via Tor: abc.onion')
    time.sleep(0.08)
time.sleep(60)
"#;

#[test]
#[ignore]
fn live_encryptor_is_detected_attributed_and_suspended() {
    let root = std::env::temp_dir().join(format!("rg-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in 0..4 {
        let sub = root.join(format!("dept{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..40 {
            let mut data = b"PK\x03\x04".to_vec();
            data.extend(std::iter::repeat(b'A').take(512 * 1024));
            std::fs::write(sub.join(format!("report{i}.docx")), data).unwrap();
        }
    }

    let shared = Arc::new(Mutex::new(Shared::new(true)));
    {
        let mut s = shared.lock().unwrap();
        s.settings.demo = false;
        s.settings.shield_enabled = true;
        s.settings.auto_suspend = true;
        s.settings.auto_kill = false;
        s.settings.notify_enabled = false;
        s.settings.watch_dirs = vec![root.display().to_string()];
    }
    ransom_guard::core::watch::start(shared.clone());
    std::thread::sleep(Duration::from_secs(3));

    let script = root.join("enc.py");
    std::fs::write(&script, ENCRYPTOR).unwrap();
    let mut child = Command::new("/usr/bin/python3")
        .arg(&script)
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python3");
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(40);
    let mut found = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let s = shared.lock().unwrap();
        if let Some(a) = s
            .alerts
            .iter()
            .find(|a| a.title.contains("行为引擎") && a.severity == Severity::Critical && a.pid.is_some())
        {
            if ransom_guard::core::trial::restricted() || !a.auto_action.is_empty() {
                found = Some(a.clone());
                break;
            }
        }
    }
    let remaining = std::fs::read_dir(&root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .flat_map(|e| std::fs::read_dir(e.path()).unwrap().filter_map(|x| x.ok()))
        .filter(|e| e.file_name().to_string_lossy().ends_with(".docx"))
        .count();

    let _ = child.kill();
    let _ = child.wait();
    let alerts: Vec<String> = shared
        .lock()
        .unwrap()
        .alerts
        .iter()
        .map(|a| format!("[{:?}] {} pid={:?} | {} | {}", a.severity, a.title, a.pid, a.auto_action, a.detail))
        .collect();
    let _ = std::fs::remove_dir_all(&root);

    let alert = found.unwrap_or_else(|| panic!("未检测到带 PID 的严重行为告警，告警列表:\n{}", alerts.join("\n")));
    println!("告警: {} | pid={:?} | 处置: {}", alert.title, alert.pid, alert.auto_action);
    println!("详情: {}", alert.detail);
    println!("未被加密的原始文件: {remaining}/160");
    assert_eq!(alert.pid, Some(child_pid), "应归因到加密进程");
    if !ransom_guard::core::trial::restricted() {
        assert!(alert.auto_action.contains("已挂起"), "应自动挂起: {}", alert.auto_action);
        assert!(remaining > 0, "挂起后应保留未加密文件");
        assert!(
            alerts.iter().any(|a| a.contains("保护性快照")),
            "应创建保护性快照:\n{}",
            alerts.join("\n")
        );
    }
}

const PARALLEL: &str = r#"
import os, sys, time
root = sys.argv[1]
def work(d):
    files = sorted(os.path.join(d, n) for n in os.listdir(d) if n.endswith('.docx'))
    for f in files:
        data = open(f, 'rb').read()
        with open(f + '.lk9', 'wb') as o:
            o.write(os.urandom(len(data))); o.flush(); os.fsync(o.fileno())
        os.remove(f)
        time.sleep(0.08)
    time.sleep(60)
pids = []
for d in sorted(os.listdir(root)):
    p = os.path.join(root, d)
    if os.path.isdir(p):
        pid = os.fork()
        if pid == 0:
            work(p); os._exit(0)
        pids.append(pid)
for p in pids:
    os.waitpid(p, 0)
"#;

#[test]
#[ignore]
fn live_parallel_workers_are_attributed_to_parent_and_tree_frozen() {
    let root = std::env::temp_dir().join(format!("rg-live-par-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in 0..3 {
        let sub = root.join(format!("dept{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..50 {
            let mut data = b"PK\x03\x04".to_vec();
            data.extend(std::iter::repeat(b'A').take(512 * 1024));
            std::fs::write(sub.join(format!("report{i}.docx")), data).unwrap();
        }
    }
    let shared = Arc::new(Mutex::new(Shared::new(true)));
    {
        let mut s = shared.lock().unwrap();
        s.settings.demo = false;
        s.settings.shield_enabled = true;
        s.settings.auto_suspend = true;
        s.settings.auto_kill = false;
        s.settings.notify_enabled = false;
        s.settings.watch_dirs = vec![root.display().to_string()];
    }
    ransom_guard::core::watch::start(shared.clone());
    std::thread::sleep(Duration::from_secs(3));
    let script = root.join("par.py");
    std::fs::write(&script, PARALLEL).unwrap();
    let mut child = Command::new("/usr/bin/python3")
        .arg(&script)
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python3");
    let parent = child.id();

    let deadline = Instant::now() + Duration::from_secs(40);
    let mut found = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let s = shared.lock().unwrap();
        if let Some(a) = s.alerts.iter().find(|a| {
            a.title.contains("行为引擎") && a.severity == Severity::Critical && !a.auto_action.is_empty()
        }) {
            found = Some(a.clone());
            break;
        }
    }
    let remaining = (0..3)
        .flat_map(|d| std::fs::read_dir(root.join(format!("dept{d}"))).unwrap().filter_map(|x| x.ok()))
        .filter(|e| e.file_name().to_string_lossy().ends_with(".docx"))
        .count();
    let _ = Command::new("/bin/kill").args(["-9", &format!("-{parent}")]).status();
    let _ = Command::new("/usr/bin/pkill").args(["-9", "-f", &script.display().to_string()]).status();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);

    let alert = found.expect("应产生带处置结果的严重行为告警");
    println!("告警: {} | pid={:?} | 处置: {}", alert.title, alert.pid, alert.auto_action);
    println!("详情: {}", alert.detail);
    println!("未被加密的原始文件: {remaining}/150");
    assert_eq!(alert.pid, Some(parent), "应归因到父进程");
    assert!(alert.detail.contains("同父进程组"), "{}", alert.detail);
    assert!(alert.auto_action.contains("已挂起勒索进程树"), "{}", alert.auto_action);
    let members = alert
        .detail
        .split("个工作进程（")
        .nth(1)
        .and_then(|x| x.split('）').next())
        .unwrap_or("")
        .to_string();
    for m in members.split(", ").filter(|m| !m.is_empty()) {
        assert!(alert.auto_action.contains(m), "worker {m} 应被冻结: {}", alert.auto_action);
    }
    assert!(remaining > 0);
}

const ARCHIVER: &str = r#"
import os, sys, zipfile, shutil, time
root = sys.argv[1]
# 正常批量操作：逐个压缩为真实 zip 后删除原文件、整目录复制、批量写日志文本
for d, _, names in list(os.walk(root)):
    for n in sorted(names):
        if n.endswith('.docx'):
            f = os.path.join(d, n)
            with zipfile.ZipFile(f + '.zip', 'w', zipfile.ZIP_DEFLATED) as z:
                z.write(f, n)
            os.remove(f)
shutil.copytree(os.path.join(root, 'dept0'), os.path.join(root, 'copy0'))
for i in range(200):
    with open(os.path.join(root, 'dept1', 'log%d.txt' % i), 'w') as fh:
        fh.write('2026-12-23 INFO request ok id=%d\n' % i * 50)
time.sleep(3)
"#;

#[test]
#[ignore]
fn live_bulk_archiving_does_not_trigger_ransomware_verdict() {
    let root = std::env::temp_dir().join(format!("rg-live-benign-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in 0..4 {
        let sub = root.join(format!("dept{d}"));
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..40 {
            let mut data = b"PK\x03\x04".to_vec();
            data.extend((0..256 * 1024u32).map(|x| (x % 251) as u8));
            std::fs::write(sub.join(format!("report{i}.docx")), data).unwrap();
        }
    }
    let shared = Arc::new(Mutex::new(Shared::new(true)));
    {
        let mut s = shared.lock().unwrap();
        s.settings.demo = true; // 不做任何真实处置
        s.settings.shield_enabled = true;
        s.settings.notify_enabled = false;
        s.settings.watch_dirs = vec![root.display().to_string()];
    }
    ransom_guard::core::watch::start(shared.clone());
    std::thread::sleep(Duration::from_secs(3));
    let script = root.join("arch.py");
    std::fs::write(&script, ARCHIVER).unwrap();
    let status = Command::new("/usr/bin/python3")
        .arg(&script)
        .arg(&root)
        .status()
        .expect("spawn python3");
    assert!(status.success());
    std::thread::sleep(Duration::from_secs(2));
    let s = shared.lock().unwrap();
    let behavior: Vec<String> = s
        .alerts
        .iter()
        .filter(|a| a.title.contains("行为引擎"))
        .map(|a| format!("[{:?}] {} | {}", a.severity, a.title, a.detail))
        .collect();
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
    println!("行为引擎告警: {behavior:#?}");
    assert!(
        behavior.iter().all(|a| !a.starts_with("[Critical]")),
        "正常归档不应判定为勒索: {behavior:#?}"
    );
}

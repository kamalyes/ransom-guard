//! 读取 / 撤销隐私授权 / Read and revoke privacy permission grants
//!
//! macOS：用户级与系统级两份 TCC.db。tccd 一直开着它们，先连同 -wal / -shm 复制到临时目录再只读打开；
//! 读这两个文件本身需要「完全磁盘访问」，没有时如实返回「无法读取」，界面引导用户去授权。
//! Windows：「设置 → 隐私和安全性」背后的 CapabilityAccessManager\ConsentStore（当前用户）。

use crate::engine::detect::tcc::Grant;

/// 一次读取的结果：读到的授权，以及读不到的范围和原因
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub grants: Vec<Grant>,
    /// 本次成功读取的范围（当前用户 / 所有用户）
    pub scopes: Vec<String>,
    pub unreadable: Vec<String>,
}

pub fn read() -> Report {
    let mut report = Report::default();
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_default();
        let dbs = [
            (home.join("Library/Application Support/com.apple.TCC/TCC.db"), "当前用户"),
            (std::path::PathBuf::from("/Library/Application Support/com.apple.TCC/TCC.db"), "所有用户"),
        ];
        for (path, scope) in dbs {
            match mac::read_db(&path, scope) {
                Ok(v) => {
                    report.grants.extend(v);
                    report.scopes.push(scope.into());
                }
                Err(e) => report.unreadable.push(format!("{scope}：{e}")),
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        for cap in ["webcam", "microphone", "location"] {
            let key = format!(r"{}\{cap}", win::BASE);
            // 从没有程序申请过的权限没有这个键，reg 报错即视为空
            if let Ok(text) = crate::platform::sensors::reg(&["query", &key, "/s", "/v", "Value"]) {
                report.grants.extend(crate::engine::detect::tcc::parse_consent_store(cap, "当前用户", &text));
            }
        }
        report.scopes.push("当前用户".into());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    report.unreadable.push("当前平台不支持".into());
    report.grants.retain(Grant::known);
    fill_names(&mut report.grants);
    report
}

/// 给按包标识授权的条目补上应用名，界面不再只显示 com.xxx.yyy
fn fill_names(grants: &mut [Grant]) {
    let mut cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for g in grants.iter_mut().filter(|g| !g.is_path) {
        let name = cache.entry(g.client.clone()).or_insert_with(|| app_name(&g.client)).clone();
        g.name = name;
    }
}

/// macOS：Spotlight 按 CFBundleIdentifier 找到 .app，取文件名；Windows 商店应用：包族名去掉发布者后缀
fn app_name(id: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        let query = format!("kMDItemCFBundleIdentifier == \"{}\"", id.replace('"', ""));
        let out = std::process::Command::new("/usr/bin/mdfind").arg(&query).output();
        out.ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .find(|l| l.ends_with(".app"))
                    .and_then(|l| std::path::Path::new(l).file_stem().map(|s| s.to_string_lossy().into_owned()))
            })
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        id.split('_').next().unwrap_or_default().to_string()
    }
}

/// 撤销一条授权。macOS 只能按应用包标识撤销，命令行程序的授权返回错误，由界面改为打开系统设置
pub fn revoke(g: &Grant) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        if g.is_path {
            return Err("命令行程序的授权只能在系统设置里撤销".into());
        }
        let service = g.service.strip_prefix("kTCCService").unwrap_or(&g.service);
        let out = std::process::Command::new("/usr/bin/tccutil")
            .args(["reset", service, &g.client])
            .output()
            .map_err(|e| format!("启动 tccutil 失败: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    #[cfg(target_os = "windows")]
    {
        let leaf = if g.is_path { format!(r"NonPackaged\{}", g.client.replace('\\', "#")) } else { g.client.clone() };
        let key = format!(r"{}\{}\{leaf}", win::BASE, g.service);
        crate::platform::sensors::reg(&["add", &key, "/v", "Value", "/t", "REG_SZ", "/d", "Deny", "/f"]).map(|_| ())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = g;
        Err("当前平台不支持".into())
    }
}

/// 打开系统设置里对应的隐私页面
pub fn open_settings(service: &str) {
    #[cfg(target_os = "macos")]
    let url = {
        let pane = match service {
            "kTCCServiceSystemPolicyAllFiles" => "Privacy_AllFiles",
            "kTCCServiceScreenCapture" => "Privacy_ScreenCapture",
            "kTCCServiceAccessibility" => "Privacy_Accessibility",
            "kTCCServiceListenEvent" => "Privacy_ListenEvent",
            "kTCCServicePostEvent" => "Privacy_Accessibility",
            "kTCCServiceCamera" => "Privacy_Camera",
            "kTCCServiceMicrophone" => "Privacy_Microphone",
            "kTCCServiceAppleEvents" => "Privacy_Automation",
            "kTCCServiceAddressBook" => "Privacy_Contacts",
            "kTCCServicePhotos" => "Privacy_Photos",
            "kTCCServiceCalendar" => "Privacy_Calendars",
            _ => "Privacy_FilesAndFolders",
        };
        format!("x-apple.systempreferences:com.apple.preference.security?{pane}")
    };
    #[cfg(target_os = "windows")]
    let url = format!(
        "ms-settings:privacy-{}",
        match service {
            "microphone" => "microphone",
            "location" => "location",
            _ => "webcam",
        }
    );
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let url = {
        let _ = service;
        String::new()
    };
    if !url.is_empty() {
        let _ = crate::platform::open_url(&url);
    }
}

#[cfg(target_os = "windows")]
mod win {
    pub const BASE: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
}

#[cfg(target_os = "macos")]
mod mac {
    use std::path::Path;

    use rusqlite::{Connection, OpenFlags};

    use crate::engine::detect::tcc::Grant;

    const FDA_HINT: &str = "需要在系统设置里给勒索防护开启「完全磁盘访问」";

    pub fn read_db(path: &Path, scope: &str) -> Result<Vec<Grant>, String> {
        // 没有「完全磁盘访问」时系统连 com.apple.TCC 目录都隐藏（报不存在），而每个账户都有这份库：
        // 看不到就按无权限处理，不能当成「没有任何授权」，否则授权后所有旧授权都会被当成新增
        if !path.exists() {
            return Err(FDA_HINT.into());
        }
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rg-tcc-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let result = copy_and_query(path, &dir, scope);
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    fn copy_and_query(path: &Path, dir: &Path, scope: &str) -> Result<Vec<Grant>, String> {
        let copy = dir.join("TCC.db");
        std::fs::copy(path, &copy).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1) {
                FDA_HINT.to_string()
            } else {
                e.to_string()
            }
        })?;
        for ext in ["-wal", "-shm"] {
            let side = path.with_file_name(format!("TCC.db{ext}"));
            if side.exists() {
                let _ = std::fs::copy(&side, dir.join(format!("TCC.db{ext}")));
            }
        }
        let conn = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| format!("打开 TCC.db 失败: {e}"))?;
        // auth_value：0 拒绝 / 1 未知 / 2 允许 / 3 受限（仅部分照片）
        let rows = query(&conn, "SELECT service, client, client_type, auth_value >= 2 FROM access")
            .map_err(|e| format!("读取 TCC.db 失败: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|(service, client, client_type, allowed)| Grant { service, client, is_path: client_type == 1, scope: scope.into(), allowed, name: String::new() })
            .collect())
    }

    fn query(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<(String, String, i64, bool)>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)? != 0)))?;
        rows.collect()
    }
}

#[cfg(test)]
mod tests {
    /// 按 TCC.db 的表结构造一份库，验证读取与允许 / 拒绝判定
    #[cfg(target_os = "macos")]
    #[test]
    fn reads_tcc_schema() {
        let dir = crate::util::testdir::TestDir::new("tcc-test");
        let db = dir.join("TCC.db");
        let _ = std::fs::remove_file(&db);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,
               auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL,
               PRIMARY KEY (service, client, client_type));
             INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'us.zoom.xos', 0, 2, 2, 1);
             INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', '/private/tmp/.x/agent', 1, 2, 4, 1);
             INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.denied', 0, 0, 2, 1);
             INSERT INTO access VALUES ('kTCCServicePhotos', 'com.example.limited', 0, 3, 2, 1);",
        )
        .unwrap();
        drop(conn);
        let v = super::mac::read_db(&db, "所有用户").unwrap();
        assert_eq!(v.len(), 4);
        let find = |c: &str| v.iter().find(|g| g.client == c).unwrap();
        assert!(find("us.zoom.xos").allowed && !find("us.zoom.xos").is_path);
        assert!(find("/private/tmp/.x/agent").is_path);
        assert!(!find("com.example.denied").allowed);
        assert!(find("com.example.limited").allowed);
        assert!(super::mac::read_db(&dir.join("missing.db"), "当前用户").is_err(), "看不到库文件按无权限处理");
    }

    /// 本机真实读取，只看能否读到、各权限数量（不在 CI 里跑）
    #[test]
    #[ignore]
    fn reads_real_grants() {
        let r = super::read();
        eprintln!("scopes={:?} unreadable={:?} grants={}", r.scopes, r.unreadable, r.grants.len());
        let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
        for g in &r.grants {
            *by.entry(g.label()).or_default() += 1;
        }
        eprintln!("{by:?}");
        for g in r.grants.iter().filter(|g| g.risk().is_some()) {
            eprintln!("RISK {} {:?} path={}", g.label(), g.risk().map(|r| r.0), g.is_path);
        }
    }
}

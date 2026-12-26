//! Windows 进程创建审核（安全日志 4688）/ Process creation auditing
//!
//! 免驱动拿到「每个新进程 + 完整命令行」的系统自带办法：打开「审核进程创建」并让事件带上命令行
//! （与 Sysmon 1 号事件、Defender for Endpoint 的进程遥测同一类数据）。事件写进安全日志，
//! 几十毫秒就退出的 `net group`、`vssadmin delete shadows` 也不会错过，按记录号增量读取即可。
//!
//! 用 `wevtutil` 读 XML：原生程序，比每次拉起 PowerShell 轻得多。

/// 一条进程创建记录
#[derive(Debug, Clone, PartialEq)]
pub struct Spawn {
    /// 安全日志记录号，单调递增，用于增量读取
    pub record: u64,
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
    pub cmd: String,
}

/// 「审核进程创建」子类别的 GUID（用 GUID 而不是名称，避免中文系统下名称不同）
#[cfg(target_os = "windows")]
const SUBCATEGORY: &str = "{0CCE922B-69AE-11D9-BED3-505054503030}";

/// 解析 `wevtutil qe /f:xml` 输出中的 4688 事件
pub fn parse_events(xml: &str) -> Vec<Spawn> {
    xml.split("<Event ")
        .skip(1)
        .filter_map(|ev| {
            let record = between(ev, "<EventRecordID>", "</EventRecordID>")?.trim().parse().ok()?;
            Some(Spawn {
                record,
                pid: number(&data(ev, "NewProcessId")?)?,
                ppid: data(ev, "ProcessId").and_then(|v| number(&v)).unwrap_or(0),
                exe: data(ev, "NewProcessName").unwrap_or_default(),
                cmd: data(ev, "CommandLine").unwrap_or_default(),
            })
        })
        .collect()
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(&s[start..end])
}

/// `<Data Name='X'>值</Data>`（单双引号都认；空值写作 `<Data Name='X'/>` 或 `<Data Name='X'></Data>`）
fn data(ev: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let open = format!("<Data Name={quote}{name}{quote}");
        if let Some(i) = ev.find(&open) {
            let rest = &ev[i + open.len()..];
            if rest.starts_with("/>") {
                return Some(String::new());
            }
            let rest = rest.strip_prefix('>')?;
            return Some(unescape(&rest[..rest.find("</Data>")?]));
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// 4688 里的 PID 是十六进制（0x1a2c）
fn number(v: &str) -> Option<u32> {
    let v = v.trim();
    match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => v.parse().ok(),
    }
}

#[cfg(target_os = "windows")]
fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut cmd = std::process::Command::new(format!(r"{root}\System32\{program}"));
    cmd.args(args);
    crate::platform::no_console_window(&mut cmd);
    let out = cmd.output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 打开进程创建审核并让事件带命令行；已经开着就什么都不改。返回是否做了改动
#[cfg(target_os = "windows")]
pub fn enable() -> Result<bool, String> {
    let mut changed = false;
    let state = run("auditpol.exe", &["/get", &format!("/subcategory:{SUBCATEGORY}"), "/r"])?;
    // /r 输出 CSV，「审核设置」列在已开启时含 Success（各语言系统一致）
    if !state.lines().skip(1).any(|l| l.contains("Success")) {
        run("auditpol.exe", &["/set", &format!("/subcategory:{SUBCATEGORY}"), "/success:enable"])?;
        changed = true;
    }
    const KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
    const VALUE: &str = "ProcessCreationIncludeCmdLine_Enabled";
    let current = run("reg.exe", &["query", KEY, "/v", VALUE]).unwrap_or_default();
    if !current.contains("0x1") {
        run("reg.exe", &["add", KEY, "/v", VALUE, "/t", "REG_DWORD", "/d", "1", "/f"])?;
        changed = true;
    }
    Ok(changed)
}

/// 最新一条 4688 的记录号（没有任何记录时为 0）
#[cfg(target_os = "windows")]
pub fn latest_record() -> Result<u64, String> {
    let xml = run("wevtutil.exe", &["qe", "Security", "/q:*[System[(EventID=4688)]]", "/rd:true", "/c:1", "/f:xml"])?;
    Ok(parse_events(&xml).first().map(|s| s.record).unwrap_or(0))
}

/// 读取记录号大于 `after` 的进程创建事件（按时间先后，最多 500 条）
#[cfg(target_os = "windows")]
pub fn read_since(after: u64) -> Result<Vec<Spawn>, String> {
    let query = format!("/q:*[System[(EventID=4688) and (EventRecordID>{after})]]");
    let xml = run("wevtutil.exe", &["qe", "Security", &query, "/c:500", "/f:xml"])?;
    Ok(parse_events(&xml))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><EventRecordID>81234</EventRecordID></System><EventData><Data Name='SubjectUserName'>bob</Data><Data Name='NewProcessId'>0x1a2c</Data><Data Name='NewProcessName'>C:\Windows\System32\net.exe</Data><Data Name='TokenElevationType'>%%1936</Data><Data Name='ProcessId'>0x3f8</Data><Data Name='CommandLine'>net group &quot;domain admins&quot; /domain &amp;&amp; whoami</Data><Data Name='ParentProcessName'>C:\Windows\System32\cmd.exe</Data></EventData></Event><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventRecordID>81235</EventRecordID></System><EventData><Data Name='NewProcessId'>0x10</Data><Data Name='NewProcessName'>C:\x.exe</Data><Data Name='ProcessId'>0x4</Data><Data Name='CommandLine'/></EventData></Event>"#;

    #[test]
    fn parses_process_creation_events() {
        let got = parse_events(SAMPLE);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0],
            Spawn {
                record: 81234,
                pid: 0x1a2c,
                ppid: 0x3f8,
                exe: r"C:\Windows\System32\net.exe".into(),
                cmd: r#"net group "domain admins" /domain && whoami"#.into(),
            }
        );
        assert_eq!((got[1].record, got[1].pid, got[1].cmd.as_str()), (81235, 16, ""));
    }

    #[test]
    fn skips_garbage() {
        assert!(parse_events("").is_empty());
        assert!(parse_events("<Event ><System></System></Event>").is_empty());
    }

    /// 真实开启审核并拉起一个子进程，确认能读到它的命令行（会改系统审核策略，只在 CI 跑）
    #[cfg(target_os = "windows")]
    #[test]
    fn reads_real_process_creation() {
        if std::env::var("CI").is_err() {
            return;
        }
        enable().expect("开启进程创建审核");
        let before = latest_record().expect("读取最新记录号");
        let status = std::process::Command::new("cmd.exe").args(["/c", "echo", "rg-audit-probe-7731"]).status().unwrap();
        assert!(status.success());
        let mut found = false;
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if read_since(before).unwrap_or_default().iter().any(|s| s.cmd.contains("rg-audit-probe-7731")) {
                found = true;
                break;
            }
        }
        assert!(found, "未读到探针进程的 4688 事件");
    }
}

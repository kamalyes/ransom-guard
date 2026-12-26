//! 系统还原点 / System restore points
//!
//! - macOS：APFS 本地快照（`tmutil listlocalsnapshots`），`mount_apfs -s` 只读挂载后读取（需 root）
//! - Windows：卷影副本（`Win32_ShadowCopy`），经 `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\` 直接读取（需管理员）
//!
//! 引擎通过 [`open`] 传入挑选规则，只挂载被选中的还原点；[`Opened`] 释放时自动卸载。
#![allow(unused_imports)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::SystemTime;

use crate::util::text::truncate;

/// 一个可读取的还原点
#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    /// 展示用名称（快照 ID / 卷影设备）
    pub label: String,
    pub created: SystemTime,
    /// 快照内容的根目录（挂载点 / 卷影设备路径）
    pub root: PathBuf,
    /// 原始路径需要去掉的卷前缀（macOS `/`，Windows `C:\`）
    pub strip: String,
}

/// 解析 `tmutil listlocalsnapshots` 输出：`com.apple.TimeMachine.2026-12-23-171023.local`（本地时间）
pub fn parse_tmutil_list(text: &str) -> Vec<(SystemTime, String)> {
    use chrono::{Local, NaiveDateTime, TimeZone};
    text.lines()
        .filter_map(|l| {
            let name = l.trim();
            let date = name
                .strip_prefix("com.apple.TimeMachine.")?
                .strip_suffix(".local")?;
            let naive = NaiveDateTime::parse_from_str(date, "%Y-%m-%d-%H%M%S").ok()?;
            let local = Local.from_local_datetime(&naive).earliest()?;
            Some((SystemTime::from(local), name.to_string()))
        })
        .collect()
}

/// 解析卷影副本列表：每行 `设备对象|盘符|创建时间(UTC, RFC 3339)`
pub fn parse_shadow_list(text: &str) -> Vec<Source> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.trim().split('|');
            let device = it.next()?.trim();
            let drive = it.next()?.trim();
            let created = it.next()?.trim();
            if !device.starts_with(r"\\?\GLOBALROOT\Device\")
                || drive.len() != 2
                || !drive.ends_with(':')
            {
                return None;
            }
            let created = chrono::DateTime::parse_from_rfc3339(created).ok()?;
            Some(Source {
                label: device.rsplit('\\').next().unwrap_or(device).to_string(),
                created: SystemTime::from(created),
                root: PathBuf::from(format!("{device}\\")),
                strip: format!("{}\\", drive.to_ascii_uppercase()),
            })
        })
        .collect()
}

/// 枚举到的候选还原点：(创建时间, 尚未打开的还原点)
pub type Candidates = [(SystemTime, Source)];

/// 一组打开的还原点；释放时卸载挂载点
pub struct Opened {
    pub sources: Vec<Source>,
    #[allow(dead_code)]
    mounts: Vec<Mounted>,
}

/// 挂载点守卫：释放时卸载并删除空目录
struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("/sbin/umount")
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir(&self.0);
    }
}

/// 快照是否按卷创建（Windows 卷影按盘符，macOS 一次快照覆盖全部 APFS 卷）
pub const PER_VOLUME_SNAPSHOTS: bool = cfg!(target_os = "windows");

/// 挑选还原点时每个卷可分到的份数（Windows 每个卷各有一组卷影）
#[cfg(target_os = "windows")]
pub const VOLUME_FANOUT: usize = 4;
#[cfg(not(target_os = "windows"))]
pub const VOLUME_FANOUT: usize = 1;

/// 用户文件所在的数据卷（`/Users`、`/private/var` 等经 firmlink 落在这里）
#[cfg(target_os = "macos")]
const DATA_VOLUME: &str = "/System/Volumes/Data";

/// 枚举本机还原点，交给 `select` 挑选后打开（macOS 挂载，Windows 直接可读）
///
/// 挑选结果为空时返回空集合；选中的全部挂载失败时报错
#[cfg(target_os = "macos")]
pub fn open(select: &dyn Fn(&Candidates) -> Vec<Source>) -> Result<Opened, String> {
    use std::process::Command;
    extern "C" {
        fn geteuid() -> u32;
    }
    if unsafe { geteuid() } != 0 {
        return Err("读取 APFS 本地快照需要 root（以 LaunchDaemon 安装时即具备）".into());
    }
    let out = Command::new("/usr/bin/tmutil")
        .args(["listlocalsnapshots", DATA_VOLUME])
        .output()
        .map_err(|e| format!("无法执行 tmutil: {e}"))?;
    let all: Vec<(SystemTime, Source)> = parse_tmutil_list(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .map(|(created, name)| {
            let src = Source {
                label: name,
                created,
                root: PathBuf::new(),
                strip: "/".into(),
            };
            (created, src)
        })
        .collect();
    let chosen = select(&all);
    let base = crate::config::config_dir().join("rollback-mnt");
    let mut mounts = Vec::new();
    let mut sources = Vec::new();
    let mut errors = Vec::new();
    for (i, mut src) in chosen.into_iter().enumerate() {
        let dir = base.join(format!("{}-{i}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let st = Command::new("/sbin/mount_apfs")
            .args(["-o", "ro,nobrowse", "-s", &src.label, DATA_VOLUME])
            .arg(&dir)
            .output();
        match st {
            Ok(o) if o.status.success() => {
                mounts.push(Mounted(dir.clone()));
                src.root = dir;
                sources.push(src);
            }
            Ok(o) => errors.push(format!(
                "{}: {}",
                src.label,
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => errors.push(format!("{}: {e}", src.label)),
        }
    }
    if sources.is_empty() && !errors.is_empty() {
        return Err(format!("快照挂载失败: {}", errors.join("; ")));
    }
    Ok(Opened { sources, mounts })
}

#[cfg(target_os = "windows")]
const LIST_SCRIPT: &str = "$v=@{}; Get-CimInstance Win32_Volume | Where-Object { $_.DriveLetter } | ForEach-Object { $v[$_.DeviceID]=$_.DriveLetter }; \
    Get-CimInstance Win32_ShadowCopy | ForEach-Object { \"$($_.DeviceObject)|$($v[$_.VolumeName])|$($_.InstallDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))\" }";

/// 枚举本机还原点，交给 `select` 挑选后打开（Windows 卷影无需挂载）
#[cfg(target_os = "windows")]
pub fn open(select: &dyn Fn(&Candidates) -> Vec<Source>) -> Result<Opened, String> {
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", LIST_SCRIPT])
        .output()
        .map_err(|e| format!("无法执行 PowerShell: {e}"))?;
    let all: Vec<(SystemTime, Source)> = parse_shadow_list(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .map(|s| (s.created, s))
        .collect();
    Ok(Opened {
        sources: select(&all),
        mounts: Vec::new(),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn open(_select: &dyn Fn(&Candidates) -> Vec<Source>) -> Result<Opened, String> {
    Err("当前平台不支持快照回滚".into())
}

/// 从样例路径推断 Windows 卷（`C:\`）；只接受单个 ASCII 盘符，避免命令注入
pub fn windows_volume(sample: Option<&str>) -> String {
    let letter = sample
        .and_then(|p| {
            let b = p.as_bytes();
            (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic())
                .then(|| b[0].to_ascii_uppercase() as char)
        })
        .unwrap_or('C');
    format!("{letter}:\\")
}

/// 解析 `tmutil localsnapshot` 输出中的快照日期
pub fn parse_tmutil_created(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("Created local snapshot with date:"))
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
}

/// 同步创建快照，返回可读结果
pub fn create(sample: Option<&str>) -> Result<String, String> {
    if cfg!(target_os = "macos") {
        let out = Command::new("/usr/bin/tmutil")
            .arg("localsnapshot")
            .output()
            .map_err(|e| format!("无法执行 tmutil: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return match (out.status.success(), parse_tmutil_created(&text)) {
            (true, Some(date)) => Ok(format!(
                "已创建 APFS 本地快照 {date}（tmutil listlocalsnapshots / 查看，可用时间机器或 tmutil restore 还原）"
            )),
            _ => Err(format!("tmutil localsnapshot 失败: {}", truncate(text.trim(), 200))),
        };
    }
    if cfg!(target_os = "windows") {
        let volume = windows_volume(sample);
        let script = format!(
            "$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{{Volume='{volume}';Context='ClientAccessible'}}; \"$($r.ReturnValue)|$($r.ShadowID)\""
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .map_err(|e| format!("无法执行 PowerShell: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut parts = text
            .rsplit_once('|')
            .map(|(a, b)| (a.trim(), b.trim()))
            .unwrap_or(("", ""));
        if parts.0.is_empty() {
            parts.0 = text.as_str();
        }
        return if parts.0 == "0" && !parts.1.is_empty() {
            Ok(format!(
                "已创建卷影副本 {}（{volume}，文件属性「以前的版本」可还原）",
                parts.1
            ))
        } else {
            Err(format!(
                "卷影副本创建失败（返回 {}）: {}",
                parts.0,
                truncate(&String::from_utf8_lossy(&out.stderr), 200)
            ))
        };
    }
    Err("当前平台不支持保护性快照".into())
}

//! 摄像头 / 麦克风 / 录屏使用情况采集 / Sensor usage collection
//!
//! macOS：控制中心「传感器指示灯」统一日志（屏幕右上角绿点 / 橙点 / 录屏图标的来源），包名不脱敏；
//! Windows：「隐私 → 摄像头 / 麦克风」背后的 CapabilityAccessManager 使用记录，`LastUsedTimeStop` 为 0 即正在使用。

use crate::engine::detect::sensor_use::SensorUse;
#[cfg(target_os = "windows")]
use crate::engine::detect::sensor_use::{parse_reg_query, SensorKind};
#[cfg(target_os = "macos")]
use crate::engine::detect::sensor_use::parse_macos_line;

#[cfg(target_os = "macos")]
const PREDICATE: &str = "subsystem == \"com.apple.controlcenter\" AND category == \"sensor-indicators\" AND eventMessage BEGINSWITH \"Sorted active attributions\"";

/// 当前正在使用传感器的程序
pub fn current() -> Result<Vec<SensorUse>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/log")
            .args(["show", "--last", "5m", "--style", "compact", "--predicate", PREDICATE])
            .output()
            .map_err(|e| format!("读取系统日志失败: {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).lines().filter_map(parse_macos_line).last().unwrap_or_default())
    }
    #[cfg(target_os = "windows")]
    {
        let users = reg(&["query", "HKU"])?;
        let mut all = Vec::new();
        for sid in users.lines().map(str::trim).filter(|l| l.starts_with("HKEY_USERS\\S-1-5-21-") && !l.ends_with("_Classes")) {
            for (kind, cap) in [(SensorKind::Camera, "webcam"), (SensorKind::Microphone, "microphone")] {
                let key = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{cap}");
                if let Ok(text) = reg(&["query", &key, "/s", "/v", "LastUsedTimeStop"]) {
                    all.extend(parse_reg_query(kind, &text));
                }
            }
        }
        Ok(all)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前平台不支持".into())
    }
}

/// macOS：持续跟读传感器指示灯日志，每次状态变化回调一次当前列表；日志进程退出时返回
#[cfg(target_os = "macos")]
pub fn stream(mut on_change: impl FnMut(Vec<SensorUse>)) -> Result<(), String> {
    use std::io::BufRead;
    let mut child = std::process::Command::new("/usr/bin/log")
        .args(["stream", "--style", "compact", "--predicate", PREDICATE])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("启动 log stream 失败: {e}"))?;
    let out = child.stdout.take().ok_or("log stream 无输出")?;
    for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
        if let Some(v) = parse_macos_line(&line) {
            on_change(v);
        }
    }
    let _ = child.wait();
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn reg(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let out = std::process::Command::new(root.join(r"System32\reg.exe"))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("启动 reg.exe 失败: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use crate::engine::detect::sensor_use::{classify, SensorKind};
    use crate::domain::Severity;

    /// 写一条「临时目录程序正在用摄像头」的使用记录（只是注册表值，不打开摄像头），采集应读到并判高危
    #[test]
    fn reads_real_consent_store_usage() {
        let leaf = format!(r"C:#Users#Public#rg-cam-probe-{}.exe", std::process::id());
        let key = format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\{leaf}");
        super::reg(&["add", &key, "/v", "LastUsedTimeStart", "/t", "REG_QWORD", "/d", "133800000000000000", "/f"]).unwrap();
        super::reg(&["add", &key, "/v", "LastUsedTimeStop", "/t", "REG_QWORD", "/d", "0", "/f"]).unwrap();
        let got = super::current();
        let _ = super::reg(&["delete", &key, "/f"]);
        let got = got.expect("采集");
        let hit = got.iter().find(|u| u.id.contains("rg-cam-probe")).unwrap_or_else(|| panic!("未读到: {got:?}"));
        assert_eq!(hit.kind, SensorKind::Camera);
        assert_eq!(classify(hit).map(|v| v.severity), Some(Severity::High));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod mac_tests {
    /// 读取真实系统日志：命令可用、解析不出错（CI 无人使用摄像头时为空列表）
    #[test]
    fn reads_sensor_indicator_log() {
        let v = super::current().expect("log show 可用");
        eprintln!("当前使用传感器的程序: {v:?}");
    }
}

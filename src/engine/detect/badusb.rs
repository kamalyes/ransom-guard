//! BadUSB 键盘注入检测 / BadUSB keystroke-injection detection
//!
//! BadUSB（橡皮鸭、Digispark、Pico Ducky、Flipper 等）插上后把自己报成 USB 键盘，
//! 在几秒内敲出「打开终端 → 下载执行」的按键序列。本模块只做纯判定：
//!
//! - [`Watcher::observe`]：对比 USB 键盘列表，找出新插入的键盘（首轮只建基线）；
//! - [`dev_board_vendor`]：厂商号属于开发板 / 开源硬件（正常键盘不会用）即视为高危；
//! - [`Watcher::suspect`]：新键盘插入后 [`WINDOW`] 内启动了终端 / 脚本解释器，判定为键盘注入。

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::domain::Severity;

/// 新键盘插入后多久内启动终端算作注入
pub const WINDOW: Duration = Duration::from_secs(20);

/// 一个 USB 键盘接口
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyboard {
    /// 设备实例标识（同一物理设备拔插后仍相同）
    pub key: String,
    pub name: String,
    pub vendor_id: u16,
    pub product_id: u16,
}

impl Keyboard {
    pub fn ids(&self) -> String {
        format!("VID {:04X} / PID {:04X}", self.vendor_id, self.product_id)
    }

    pub fn label(&self) -> String {
        if self.name.trim().is_empty() {
            format!("USB 键盘（{}）", self.ids())
        } else {
            format!("{}（{}）", self.name.trim(), self.ids())
        }
    }
}

/// 开发板 / 开源硬件厂商号：BadUSB 工具几乎都基于这些板子，正常键盘不会用
pub fn dev_board_vendor(vid: u16) -> Option<&'static str> {
    Some(match vid {
        0x2341 | 0x2a03 => "Arduino",
        0x16c0 => "Teensy / V-USB",
        0x16d0 => "Digispark",
        0x1b4f => "SparkFun",
        0x239a => "Adafruit",
        0x2e8a => "Raspberry Pi Pico",
        0x1209 => "pid.codes 开源硬件",
        0x303a => "Espressif ESP32",
        0x1d50 => "OpenMoko 开源硬件",
        0x0483 => "STM32（含 Flipper Zero）",
        _ => return None,
    })
}

/// 可执行路径是否为终端 / 脚本解释器（键盘注入的第一步就是打开它们）
pub fn is_shell(exe: &str) -> bool {
    let lower = exe.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    const WIN: [&str; 7] = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "windowsterminal.exe"];
    const MAC: [&str; 4] = ["terminal", "iterm2", "osascript", "script editor"];
    WIN.contains(&name) || MAC.contains(&name) || lower.ends_with("/terminal.app/contents/macos/terminal")
}

/// 解析 `ioreg -r -c IOHIDDevice -d 1 -l`：取走 USB 且主用途为键盘（页 1 / 用途 6）的设备
pub fn parse_ioreg(text: &str) -> Vec<Keyboard> {
    let mut out: Vec<Keyboard> = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    let mut flush = |block: &mut Vec<&str>| {
        let get = |k: &str| {
            let pat = format!("\"{k}\" = ");
            block.iter().find_map(|l| l.trim().strip_prefix(pat.as_str()).map(|v| v.trim().trim_matches('"').to_string()))
        };
        let num = |k: &str| get(k).and_then(|v| v.parse::<u64>().ok());
        if get("Transport").as_deref() == Some("USB") && num("PrimaryUsagePage") == Some(1) && num("PrimaryUsage") == Some(6) {
            let vid = num("VendorID").unwrap_or(0) as u16;
            let pid = num("ProductID").unwrap_or(0) as u16;
            let loc = num("LocationID").unwrap_or(0);
            let kb = Keyboard { key: format!("{vid:04x}:{pid:04x}@{loc:x}"), name: get("Product").unwrap_or_default(), vendor_id: vid, product_id: pid };
            if !out.iter().any(|k| k.key == kb.key) {
                out.push(kb);
            }
        }
        block.clear();
    };
    for line in text.lines() {
        if line.trim_start().starts_with("+-o") {
            flush(&mut block);
        }
        block.push(line);
    }
    flush(&mut block);
    out
}

/// 解析 Windows 原始输入设备路径，如 `\\?\HID#VID_046D&PID_C31C&MI_00#7&2b4e&0&0000#{884b96c3-…}`；
/// 只认 USB（带 `VID_xxxx&PID_xxxx`），PS/2、蓝牙、远程桌面虚拟键盘不算
pub fn parse_device_path(path: &str) -> Option<Keyboard> {
    let up = path.to_ascii_uppercase();
    let hex = |tag: &str| {
        let i = up.find(tag)? + tag.len();
        u16::from_str_radix(up.get(i..i + 4)?, 16).ok()
    };
    let (vid, pid) = (hex("VID_")?, hex("PID_")?);
    // 同一物理设备的多个键盘接口（MI_00 / COL01…）合并：去掉接口号，留实例段
    let parts: Vec<&str> = up.split('#').collect();
    let instance = parts.get(2).copied().unwrap_or("");
    Some(Keyboard { key: format!("{vid:04x}:{pid:04x}#{instance}"), name: String::new(), vendor_id: vid, product_id: pid })
}

/// 判定为键盘注入：新键盘插入后短时间内启动了终端 / 解释器
#[derive(Clone, Debug)]
pub struct Injection {
    pub keyboard: Keyboard,
    pub shell: String,
    pub pid: u32,
    pub elapsed: Duration,
}

impl Injection {
    pub fn title(&self) -> String {
        "疑似 BadUSB 键盘注入".into()
    }

    pub fn detail(&self) -> String {
        let vendor = dev_board_vendor(self.keyboard.vendor_id).map(|v| format!("，厂商号属于 {v} 开发板")).unwrap_or_default();
        format!(
            "新插入的键盘 {}{vendor}，{:.1} 秒后启动了 {}（PID {}）。BadUSB 会伪装成键盘自动敲命令；若不是你本人操作，请立即拔掉该设备并结束此进程。",
            self.keyboard.label(),
            self.elapsed.as_secs_f32(),
            self.shell,
            self.pid
        )
    }

    pub fn attack(&self) -> Vec<String> {
        vec!["T1200".into(), "T1059".into()]
    }
}

/// 新插入、厂商号属于开发板的键盘
pub fn dev_board_finding(kb: &Keyboard) -> Option<(Severity, String, String)> {
    let vendor = dev_board_vendor(kb.vendor_id)?;
    Some((
        Severity::High,
        "可疑键盘设备接入".into(),
        format!("{} 以键盘身份接入，但厂商号属于 {vendor} 开发板，常见于 BadUSB 攻击工具。若不是你自己的开发板或定制键盘，请立即拔掉。", kb.label()),
    ))
}

/// 键盘列表观察器
#[derive(Default)]
pub struct Watcher {
    known: HashSet<String>,
    primed: bool,
    recent: Vec<(Keyboard, Instant)>,
}

impl Watcher {
    /// 返回本轮新插入的键盘；首轮只建立基线。拔掉的设备移出基线，再插入会再次被看到
    pub fn observe(&mut self, list: &[Keyboard], now: Instant) -> Vec<Keyboard> {
        let current: HashSet<String> = list.iter().map(|k| k.key.clone()).collect();
        let fresh: Vec<Keyboard> = if self.primed { list.iter().filter(|k| !self.known.contains(&k.key)).cloned().collect() } else { Vec::new() };
        self.known = current;
        self.primed = true;
        self.recent.retain(|(_, t)| now.duration_since(*t) < WINDOW);
        self.recent.extend(fresh.iter().map(|k| (k.clone(), now)));
        fresh
    }

    /// 是否处于「新键盘刚插入」的观察窗口内
    pub fn armed(&self, now: Instant) -> bool {
        self.recent.iter().any(|(_, t)| now.duration_since(*t) < WINDOW)
    }

    /// 新启动的进程是否构成注入；命中后该键盘不再重复判定
    pub fn suspect(&mut self, exe: &str, pid: u32, now: Instant) -> Option<Injection> {
        if !is_shell(exe) {
            return None;
        }
        let i = self.recent.iter().rposition(|(_, t)| now.duration_since(*t) < WINDOW)?;
        let (keyboard, t) = self.recent.remove(i);
        let shell = exe.replace('\\', "/").rsplit('/').next().unwrap_or(exe).to_string();
        Some(Injection { keyboard, shell, pid, elapsed: now.duration_since(t) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IOREG: &str = r#"
+-o AppleSPUHIDDevice  <class AppleSPUHIDDevice, id 0x100000aa3>
      "Transport" = "SPU"
      "Product" = "wakehint"
      "PrimaryUsage" = 255
      "PrimaryUsagePage" = 65280
+-o AppleUserUSBHostHIDDevice  <class AppleUserHIDDevice, id 0x100000d29>
      "PrimaryUsagePage" = 1
      "VendorID" = 10007
      "Product" = "Xiaomi Wireless Keyboard and Mouse Combo 3"
      "Transport" = "USB"
      "ProductID" = 20690
      "LocationID" = 1048576
      "PrimaryUsage" = 2
+-o AppleUserUSBHostHIDDevice  <class AppleUserHIDDevice, id 0x100000d2c>
      "PrimaryUsagePage" = 1
      "VendorID" = 10007
      "Product" = "Xiaomi Wireless Keyboard and Mouse Combo 3"
      "Transport" = "USB"
      "ProductID" = 20690
      "LocationID" = 1048576
      "PrimaryUsage" = 6
+-o AppleUserUSBHostHIDDevice  <class AppleUserHIDDevice, id 0x100000e01>
      "PrimaryUsagePage" = 1
      "VendorID" = 5824
      "Product" = "Keyboard"
      "Transport" = "USB"
      "ProductID" = 1158
      "LocationID" = 2162688
      "PrimaryUsage" = 6
+-o AppleBluetoothHIDKeyboard  <class AppleBluetoothHIDKeyboard>
      "PrimaryUsagePage" = 1
      "Transport" = "Bluetooth"
      "PrimaryUsage" = 6
"#;

    #[test]
    fn parses_usb_keyboards_only() {
        let kbs = parse_ioreg(IOREG);
        assert_eq!(kbs.len(), 2, "鼠标、SPU、蓝牙都不算：{kbs:?}");
        assert_eq!(kbs[0].name, "Xiaomi Wireless Keyboard and Mouse Combo 3");
        assert_eq!((kbs[1].vendor_id, kbs[1].product_id), (0x16c0, 0x0486));
        assert_eq!(dev_board_vendor(kbs[1].vendor_id), Some("Teensy / V-USB"));
        assert!(dev_board_vendor(kbs[0].vendor_id).is_none());
    }

    #[test]
    fn parses_windows_paths() {
        let a = parse_device_path(r"\\?\HID#VID_2E8A&PID_000A&MI_02#8&1a2b3c&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}").unwrap();
        let b = parse_device_path(r"\\?\HID#VID_2E8A&PID_000A&MI_02&COL01#8&1a2b3c&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}").unwrap();
        assert_eq!((a.vendor_id, a.product_id), (0x2e8a, 0x000a));
        assert_eq!(a.key, b.key, "同一设备的多个接口合并");
        assert!(parse_device_path(r"\\?\ACPI#MSFT0001#4&1d4ef0d&0#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}").is_none());
        assert!(parse_device_path(r"\\?\Root#RDP_KBD#0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}").is_none());
    }

    #[test]
    fn shell_names() {
        assert!(is_shell(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        assert!(is_shell(r"C:\Windows\System32\cmd.exe"));
        assert!(is_shell("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"));
        assert!(is_shell("/usr/bin/osascript"));
        assert!(!is_shell(r"C:\Windows\explorer.exe"));
        assert!(!is_shell("/bin/zsh"), "后台频繁启动的 sh/zsh 不算，避免误报");
    }

    #[test]
    fn new_keyboard_then_shell_is_injection() {
        let t0 = Instant::now();
        let old = parse_ioreg(IOREG)[..1].to_vec();
        let mut w = Watcher::default();
        assert!(w.observe(&parse_ioreg(IOREG), t0).is_empty(), "首轮只建基线");
        assert!(w.suspect("/usr/bin/osascript", 9, t0).is_none(), "没有新键盘就不判定");

        w.observe(&old, t0 + Duration::from_secs(1)); // 拔掉 Teensy
        let fresh = w.observe(&parse_ioreg(IOREG), t0 + Duration::from_secs(2));
        assert_eq!(fresh.len(), 1, "再插入算新设备");
        assert!(dev_board_finding(&fresh[0]).is_some());
        assert!(w.armed(t0 + Duration::from_secs(3)));
        assert!(w.suspect("/Applications/Safari.app/Contents/MacOS/Safari", 10, t0 + Duration::from_secs(3)).is_none());
        let hit = w.suspect("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", 11, t0 + Duration::from_secs(4)).unwrap();
        assert_eq!(hit.pid, 11);
        assert!(hit.detail().contains("Teensy") && hit.detail().contains("2.0 秒"));
        assert!(w.suspect("/usr/bin/osascript", 12, t0 + Duration::from_secs(5)).is_none(), "同一键盘只报一次");
    }

    #[test]
    fn shell_after_window_is_ignored() {
        let t0 = Instant::now();
        let mut w = Watcher::default();
        w.observe(&[], t0);
        w.observe(&parse_ioreg(IOREG), t0);
        let late = t0 + WINDOW + Duration::from_secs(1);
        assert!(!w.armed(late));
        assert!(w.suspect(r"C:\Windows\System32\cmd.exe", 5, late).is_none());
    }
}

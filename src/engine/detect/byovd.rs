//! 漏洞驱动 / 恶意驱动检测（BYOVD，对标 LOLDrivers、微软易受攻击驱动阻止列表）
//! / Bring-your-own-vulnerable-driver detection
//!
//! 勒索团伙（LockBit、BlackCat、AvosLocker…）常带一个签名合法但有漏洞的驱动，加载后在内核里结束杀毒软件，
//! 再开始加密。黑名单来自 LOLDrivers 项目的 SHA-256（`rules/drivers/loldrivers.tsv`）：
//! - 恶意驱动：严重
//! - 漏洞驱动：已加载为高危；作为文件落在用户可写目录（下载、临时、ProgramData…）为高危，
//!   在 Program Files / Windows 目录下多为正规软件自带（如超频工具），文件查杀不报，避免误杀

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::domain::Severity;

const LIST: &str = include_str!("../../../rules/drivers/loldrivers.tsv");

/// 黑名单条目：(是否恶意驱动, 驱动名)
pub fn lookup(sha256: &str) -> Option<(bool, &'static str)> {
    static MAP: OnceLock<HashMap<&'static str, (bool, &'static str)>> = OnceLock::new();
    MAP.get_or_init(|| {
        LIST.lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(|l| {
                let mut it = l.split('\t');
                let (h, c, n) = (it.next()?, it.next()?, it.next().unwrap_or(""));
                Some((h, (c == "m", n)))
            })
            .collect()
    })
    .get(sha256.to_ascii_lowercase().as_str())
    .copied()
}

/// 黑名单条数
pub fn list_len() -> usize {
    LIST.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).count()
}

/// 内核报告的驱动路径转为普通路径：`\SystemRoot\…`、`\??\C:\…`、`System32\drivers\…`
pub fn normalize_path(raw: &str, system_root: &str) -> String {
    let p = raw.trim();
    if let Some(rest) = p.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    let lower = p.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        return format!("{system_root}{}", &p[r"\SystemRoot".len()..]);
    }
    if lower.starts_with(r"system32\") {
        return format!(r"{system_root}\{p}");
    }
    if lower.starts_with(r"\windows\") {
        return format!("{}{}", &system_root[..2.min(system_root.len())], p);
    }
    p.to_string()
}

/// 是否在用户可写目录（攻击者落地驱动的位置）
pub fn user_writable(path: &str) -> bool {
    let l = path.to_ascii_lowercase().replace('/', "\\");
    let system = l.contains(r"\program files") || l.contains(r"\windows\") || l.starts_with(r"%systemroot%");
    !system && (l.contains(r"\users\") || l.contains(r"\temp\") || l.contains(r"\programdata\") || l.contains(r"\$recycle.bin\"))
}

/// 检出
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub malicious: bool,
    pub name: &'static str,
}

impl Finding {
    pub fn check(path: &str, sha256: &str) -> Option<Finding> {
        let (malicious, name) = lookup(sha256)?;
        Some(Finding { path: path.to_string(), sha256: sha256.to_ascii_lowercase(), malicious, name })
    }

    pub fn severity(&self) -> Severity {
        if self.malicious {
            Severity::Critical
        } else {
            Severity::High
        }
    }

    /// 已加载驱动的告警标题
    pub fn loaded_title(&self) -> String {
        if self.malicious { format!("加载了恶意驱动：{}", self.name) } else { format!("加载了已知漏洞驱动：{}", self.name) }
    }

    pub fn loaded_detail(&self) -> String {
        let why = if self.malicious {
            "这是已知的恶意内核驱动"
        } else {
            "这个驱动签名合法但有漏洞，勒索团伙常借它在内核里结束杀毒软件（BYOVD）；如果是你装的超频、硬件监控等软件自带的，可确认后忽略"
        };
        format!("{} | SHA-256 {} | {why}。建议开启系统「内核隔离 → 易受攻击的驱动程序阻止列表」", self.path, self.sha256)
    }

    /// 文件查杀命中：(名称, 家族, 级别, 说明)
    pub fn scan_hit(&self) -> (String, String, Severity, String) {
        let kind = if self.malicious { "Malware.Driver" } else { "HackTool.VulnDriver" };
        let detail = if self.malicious {
            format!("命中 LOLDrivers 恶意驱动名单（{}）", self.name)
        } else {
            format!("命中 LOLDrivers 漏洞驱动名单（{}），放在用户目录下常是勒索团伙准备用来关闭杀毒软件的工具", self.name)
        };
        (format!("{kind}.{}", self.name.trim_end_matches(".sys")), "漏洞驱动".into(), self.severity(), detail)
    }

    pub fn attack(&self) -> Vec<String> {
        vec!["T1068".into(), "T1562.001".into()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_loaded() {
        assert!(list_len() > 2000, "LOLDrivers 名单 {} 条", list_len());
        // RTCore64.sys（MSI Afterburner 自带，被 BlackByte 等勒索团伙滥用）
        let (mal, name) = lookup("01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD").unwrap();
        assert!(!mal);
        assert_eq!(name, "rtcore64.sys");
        assert!(lookup(&"0".repeat(64)).is_none());
    }

    #[test]
    fn paths() {
        let root = r"C:\Windows";
        assert_eq!(normalize_path(r"\SystemRoot\System32\drivers\ACPI.sys", root), r"C:\Windows\System32\drivers\ACPI.sys");
        assert_eq!(normalize_path(r"\??\C:\Users\a\AppData\Local\Temp\x.sys", root), r"C:\Users\a\AppData\Local\Temp\x.sys");
        assert_eq!(normalize_path(r"System32\DRIVERS\tcpip.sys", root), r"C:\Windows\System32\DRIVERS\tcpip.sys");
        assert_eq!(normalize_path(r"\Windows\System32\drivers\wd.sys", root), r"C:\Windows\System32\drivers\wd.sys");
        assert!(user_writable(r"C:\Users\a\Downloads\RTCore64.sys"));
        assert!(user_writable(r"C:\ProgramData\x\gdrv.sys"));
        assert!(!user_writable(r"C:\Program Files (x86)\MSI Afterburner\RTCore64.sys"));
        assert!(!user_writable(r"C:\Windows\System32\drivers\x.sys"));
    }

    #[test]
    fn finding_text() {
        let f = Finding::check(r"C:\Users\a\Temp\RTCore64.sys", "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd").unwrap();
        assert_eq!(f.severity(), Severity::High);
        assert!(f.loaded_title().contains("漏洞驱动"));
        assert_eq!(f.scan_hit().0, "HackTool.VulnDriver.rtcore64");
    }
}

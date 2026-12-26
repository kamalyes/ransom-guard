//! 杀软防线被拆（对标 Microsoft Defender for Endpoint 防篡改告警、Sophos Tamper Protection）/ AV tampering
//!
//! 勒索团伙动手加密前的固定步骤：把整盘、临时目录、脚本解释器或可执行扩展名加进 Defender 排除项，
//! 再关掉实时防护（Conti / LockBit 手册里都有 `Add-MpPreference -ExclusionPath C:\`）。
//! 只报这些「等于关掉杀软」的排除项；开发目录、具体软件目录的排除很常见，不报。

const LOLBINS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "explorer.exe", "svchost.exe"];

const RISKY_EXT: &[&str] = &["exe", "dll", "ps1", "bat", "cmd", "js", "vbs", "scr", "hta", "msi", "lnk", "*"];

/// 排除项条目为「类型:值」（path / process / ext），返回等于关掉防护的条目说明
pub fn dangerous_exclusions(entries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for e in entries {
        let (kind, value) = e.split_once(':').unwrap_or(("path", e.as_str()));
        let v = value.trim().trim_matches('"');
        let lower = v.to_ascii_lowercase().replace('/', "\\");
        let bad = match kind {
            "path" => {
                let p = lower.trim_end_matches('\\');
                let is_drive = p.len() <= 2 && p.ends_with(':') || p == "*" || p.is_empty();
                let broad = ["c:\\users", "c:\\windows", "c:\\windows\\system32", "c:\\programdata", "c:\\program files", "c:\\program files (x86)", "%temp%", "%appdata%", "%localappdata%", "%userprofile%", "%programdata%", "%systemroot%"]
                    .contains(&p);
                let temp = p.ends_with("\\temp") || p.contains("\\appdata\\local\\temp") || p.ends_with("\\downloads") || p == "c:\\users\\public";
                is_drive || broad || temp
            }
            "process" => {
                let name = lower.rsplit('\\').next().unwrap_or(&lower);
                LOLBINS.contains(&name) || lower.contains("\\temp\\") || lower.contains("\\users\\public\\")
            }
            "ext" => RISKY_EXT.contains(&lower.trim_start_matches("*.").trim_start_matches('.')),
            _ => false,
        };
        if bad {
            let label = match kind {
                "process" => "进程",
                "ext" => "扩展名",
                _ => "路径",
            };
            out.push(format!("{label} {v}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ransomware_style_exclusions_are_flagged() {
        let got = dangerous_exclusions(&v(&["path:C:\\", "path:D:", "path:C:\\Users\\bob\\AppData\\Local\\Temp", "process:C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "process:C:\\Users\\Public\\svc.exe", "ext:.exe", "ext:ps1"]));
        assert_eq!(got.len(), 7, "{got:?}");
        assert_eq!(got[0], "路径 C:\\");
    }

    #[test]
    fn developer_exclusions_are_fine() {
        let ok = v(&["path:C:\\src\\myrepo", "path:D:\\VMs", "process:C:\\Program Files\\Docker\\Docker\\resources\\com.docker.backend.exe", "process:devenv.exe", "ext:.vhdx", "ext:iso"]);
        assert!(dangerous_exclusions(&ok).is_empty(), "{:?}", dangerous_exclusions(&ok));
    }
}

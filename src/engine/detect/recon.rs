//! 域侦察与横向移动（对标 Conti 泄露手册、Elastic / Sigma 的发现与横向规则、
//! Defender for Endpoint「可疑的侦察活动序列」）/ Domain discovery and lateral movement
//!
//! 勒索团伙进内网后、加密前的固定动作：先摸清域（AdFind、SharpHound、nltest），
//! 再抓票据（Kerberoast），最后用 PsExec / WMI / Impacket 把加密器推到每台机器上。
//!
//! 单条命令就能定性的：
//! - Impacket wmiexec / smbexec 的回显写法（`cmd.exe /Q /c … 1> \\127.0.0.1\ADMIN$\__…`）：严重
//! - Kerberoast / AS-REP Roast（Rubeus、Invoke-Kerberoast）：严重
//! - AdFind 导出域对象 / 信任关系、SharpHound 收集：高危
//! - PsExec / PAExec 远程执行、`wmic /node: process call create`、`sc \\主机 create`：高危
//! - Advanced IP Scanner、SoftPerfect NetScan 等勒索常用内网扫描器：中危
//!
//! 单看都正常、连起来可疑的：同一个父进程 2 分钟内跑了 5 种以上侦察命令（whoami /all、
//! net group、nltest、ipconfig /all、systeminfo…）→ 高危「内网侦察命令连发」。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::domain::Severity;

use super::hit::{hit, Hit};

/// 单条命令判定（命令行已转小写；`name` 为进程名，小写）
pub fn check(cmd_l: &str, name: &str) -> Option<Hit> {
    let has = |s: &str| cmd_l.contains(s);
    let any = |list: &[&str]| list.iter().any(|s| cmd_l.contains(s));

    // Impacket：远端命令的输出重定向到本机管理共享，再读回去
    if (has("cmd.exe /q /c") || has("%comspec% /q /c")) && any(&["\\\\127.0.0.1\\admin$\\__", "\\\\127.0.0.1\\c$\\__output", "\\\\localhost\\admin$\\__"]) {
        return hit(Severity::Critical, "Impacket 远程执行", &["T1047", "T1021.002"]);
    }
    if has("rubeus") && any(&["kerberoast", "asreproast", "tgtdeleg", "dump /service:krbtgt"]) || any(&["invoke-kerberoast", "invoke-asreproast"]) {
        return hit(Severity::Critical, "Kerberoast 票据窃取", &["T1558.003", "T1558.004"]);
    }
    let adfind = name.starts_with("adfind") || has("adfind.exe") || has("adfind ");
    if adfind && any(&["objectcategory", "-sc trustdmp", "-sc dclist", "-sc dcmodes", "-gcb", "-subnets", "trusteddomain", "-sc computers", "-sc admincountdmp"]) {
        return hit(Severity::High, "AD 域信息批量导出（AdFind）", &["T1087.002", "T1482", "T1018"]);
    }
    if any(&["sharphound", "invoke-bloodhound", "azurehound"]) || has("--collectionmethod") && any(&["all", "session", "loggedon"]) {
        return hit(Severity::High, "域攻击路径收集（BloodHound）", &["T1087.002", "T1069.002", "T1482"]);
    }
    let psexec = matches!(name, "psexec.exe" | "psexec64.exe" | "paexec.exe" | "psexec" | "paexec") || any(&["psexec.exe \\\\", "psexec64.exe \\\\", "paexec.exe \\\\", "psexec \\\\", "paexec \\\\"]);
    if psexec && has("\\\\") {
        return hit(Severity::High, "远程执行工具横向（PsExec）", &["T1569.002", "T1021.002"]);
    }
    if has("wmic") && has("/node:") && has("process") && has("call create") {
        return hit(Severity::High, "WMI 远程创建进程", &["T1047"]);
    }
    if (name == "sc.exe" || cmd_l.starts_with("sc ") || has("sc.exe ")) && has(" \\\\") && any(&[" create ", " config "]) && has("binpath") {
        return hit(Severity::High, "远程创建服务", &["T1569.002", "T1021.002"]);
    }
    if any(&["advanced_ip_scanner", "advanced ip scanner", "netscan.exe", "softperfect", "lansweeper", "angryip", "ipscan.exe"]) || matches!(name, "netscan.exe" | "advanced_ip_scanner.exe" | "ipscan.exe") {
        return hit(Severity::Medium, "内网扫描工具", &["T1046", "T1018"]);
    }
    None
}

/// 侦察命令种类：单独出现都是日常命令，用于连发判定
pub fn discovery_kind(cmd_l: &str, name: &str) -> Option<&'static str> {
    let has = |s: &str| cmd_l.contains(s);
    let base = name.trim_end_matches(".exe");
    let kind = match base {
        "whoami" if has("/all") || has("/groups") || has("/priv") => "whoami",
        "net" | "net1" if has(" group") => "net group",
        "net" | "net1" if has(" user") && has("/domain") => "net user /domain",
        "net" | "net1" if has(" localgroup") => "net localgroup",
        "net" | "net1" if has(" view") => "net view",
        "net" | "net1" if has(" share") || has(" session") => "net share",
        "nltest" => "nltest",
        "ipconfig" if has("/all") => "ipconfig /all",
        "systeminfo" => "systeminfo",
        "arp" if has("-a") => "arp -a",
        "quser" | "qwinsta" => "quser",
        "query" if has(" user") || has(" session") => "quser",
        "tasklist" if has("/v") || has("/svc") => "tasklist",
        "netstat" if has("-ano") || has("-an") => "netstat",
        "route" if has("print") => "route print",
        "nslookup" if has("_ldap") || has("-type=srv") || has("-q=srv") => "nslookup srv",
        "dsquery" | "csvde" | "ldifde" => "ldap dump",
        "cmdkey" if has("/list") => "cmdkey",
        _ => return None,
    };
    Some(kind)
}

/// 连发窗口与门槛
pub const BURST_WINDOW: i64 = 120;
pub const BURST_KINDS: usize = 5;

/// 按父进程累计侦察命令种类
#[derive(Default)]
pub struct Burst {
    seen: HashMap<u32, Vec<(i64, &'static str)>>,
}

impl Burst {
    /// 记录一次侦察命令；窗口内种类首次达到门槛时返回这些种类（之后同一父进程不再重复返回）
    pub fn observe(&mut self, parent: u32, kind: &'static str, now: i64) -> Option<Vec<&'static str>> {
        self.seen.retain(|_, v| {
            v.retain(|(t, _)| now - *t <= BURST_WINDOW);
            !v.is_empty()
        });
        let list = self.seen.entry(parent).or_default();
        let before = distinct(list).len();
        list.push((now, kind));
        let kinds = distinct(list);
        (before < BURST_KINDS && kinds.len() >= BURST_KINDS).then_some(kinds)
    }
}

fn distinct(list: &[(i64, &'static str)]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for (_, k) in list {
        if !out.contains(k) {
            out.push(k);
        }
    }
    out
}

/// 全局连发状态（进程规则无状态，连发需要跨进程累计）
pub fn observe_global(parent: u32, kind: &'static str, now: i64) -> Option<Vec<&'static str>> {
    static STATE: OnceLock<Mutex<Burst>> = OnceLock::new();
    STATE.get_or_init(Default::default).lock().unwrap().observe(parent, kind, now)
}

pub const BURST_TITLE: &str = "内网侦察命令连发";
pub const BURST_ATTACK: &[&str] = &["T1087", "T1082", "T1016", "T1069"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_known_tradecraft() {
        let cases = [
            (r"cmd.exe /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1700000000.12 2>&1", "cmd.exe", Severity::Critical),
            (r"Rubeus.exe kerberoast /outfile:hashes.txt", "rubeus.exe", Severity::Critical),
            ("powershell -c Invoke-Kerberoast -OutputFormat Hashcat", "powershell.exe", Severity::Critical),
            (r#"adfind.exe -f "(objectcategory=computer)" > ad_computers.txt"#, "adfind.exe", Severity::High),
            ("adfind.exe -sc trustdmp", "adfind.exe", Severity::High),
            ("SharpHound.exe -c All --zipfilename loot.zip", "sharphound.exe", Severity::High),
            (r"psexec.exe \\10.0.0.0-255 -d -s -c C:\Users\Public\locker.exe", "psexec.exe", Severity::High),
            (r#"wmic /node:10.0.0.12 process call create "C:\p\enc.exe""#, "wmic.exe", Severity::High),
            (r#"sc.exe \\FS01 create upd binPath= "C:\Windows\Temp\x.exe""#, "sc.exe", Severity::High),
            (r#""C:\Program Files (x86)\Advanced IP Scanner\advanced_ip_scanner.exe""#, "advanced_ip_scanner.exe", Severity::Medium),
        ];
        for (cmd, name, sev) in cases {
            let h = check(&cmd.to_ascii_lowercase(), name).unwrap_or_else(|| panic!("漏报: {cmd}"));
            assert_eq!(h.severity, sev, "{cmd}");
        }
    }

    #[test]
    fn ignores_everyday_admin_commands() {
        for (cmd, name) in [
            ("psexec.exe -accepteula -s cmd.exe", "psexec.exe"),
            ("wmic process list brief", "wmic.exe"),
            ("sc.exe query spooler", "sc.exe"),
            ("sc.exe create mysvc binPath= C:\\svc.exe", "sc.exe"),
            ("cmd.exe /q /c echo hi", "cmd.exe"),
            ("net group", "net.exe"),
            ("git log --format=%h", "git"),
            ("cargo build --release", "cargo"),
        ] {
            assert!(check(&cmd.to_ascii_lowercase(), name).is_none(), "误报: {cmd}");
        }
    }

    #[test]
    fn classifies_discovery() {
        assert_eq!(discovery_kind(r#"net group "domain admins" /domain"#, "net.exe"), Some("net group"));
        assert_eq!(discovery_kind("whoami /all", "whoami.exe"), Some("whoami"));
        assert_eq!(discovery_kind("whoami", "whoami.exe"), None);
        assert_eq!(discovery_kind("nltest /domain_trusts", "nltest.exe"), Some("nltest"));
        assert_eq!(discovery_kind("ipconfig", "ipconfig.exe"), None);
    }

    #[test]
    fn burst_fires_once_at_threshold() {
        let mut b = Burst::default();
        let kinds = ["whoami", "net group", "nltest", "ipconfig /all"];
        for (i, k) in kinds.iter().enumerate() {
            assert!(b.observe(7, k, 100 + i as i64).is_none());
        }
        assert!(b.observe(7, "whoami", 105).is_none(), "重复种类不计数");
        assert!(b.observe(8, "systeminfo", 106).is_none(), "别的父进程分开算");
        let got = b.observe(7, "systeminfo", 107).expect("第 5 种应触发");
        assert_eq!(got.len(), 5);
        assert!(b.observe(7, "arp -a", 108).is_none(), "同一轮只报一次");
    }

    #[test]
    fn burst_window_expires() {
        let mut b = Burst::default();
        for (i, k) in ["whoami", "net group", "nltest", "ipconfig /all"].iter().enumerate() {
            b.observe(7, k, i as i64);
        }
        assert!(b.observe(7, "systeminfo", BURST_WINDOW + 10).is_none(), "超出窗口的旧命令不算");
    }
}

//! DNS 查询采集 / DNS query collection
//!
//! Windows：系统自带的「DNS 客户端」操作日志（Microsoft-Windows-DNS-Client/Operational，事件 3008），
//! 每条带发起查询的进程号。日志默认关闭，守护进程启动时打开（需管理员）。
//! macOS：mDNSResponder 的统一日志对域名做了隐私脱敏，拿不到可用的域名，当前不采集。

/// 打开 DNS 客户端操作日志；已打开时无副作用
pub fn enable_logging() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        let out = std::process::Command::new(root.join(r"System32\wevtutil.exe"))
            .args(["sl", "Microsoft-Windows-DNS-Client/Operational", "/e:true"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("启动 wevtutil 失败: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("打开 DNS 客户端日志失败（需管理员）：{}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("当前平台不支持 DNS 查询采集".into())
    }
}

/// 最近 `minutes` 分钟的 DNS 查询
pub fn recent_queries(minutes: u32) -> Result<Vec<crate::engine::detect::dns_threat::DnsQuery>, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; $since=(Get-Date).AddMinutes(-{minutes}); \
             Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-DNS-Client/Operational';Id=3008;StartTime=$since}} -MaxEvents 20000 | \
             ForEach-Object {{ @($_.ProcessId,$_.Properties[3].Value,$_.Properties[0].Value) -join [char]9 }}"
        );
        let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        let out = std::process::Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;
        Ok(crate::engine::detect::dns_threat::parse_windows(&String::from_utf8_lossy(&out.stdout)))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = minutes;
        Err("当前平台不支持 DNS 查询采集".into())
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use crate::engine::detect::dns_threat::{assess, Kind};

    /// 查询一批不存在的随机域名（只做 DNS 解析，不连接），采集 + 判定应报 DGA（Windows CI 执行，需管理员）
    #[test]
    fn detects_real_dga_style_lookups() {
        super::enable_logging().expect("打开 DNS 客户端日志");
        let names = ["qzxkvbtrplmwnj", "xjw8k2m9q4z7pr", "bcvhbjsdlkfjsd", "k3j9x0m2n8b7v1", "pqwrtzxcvbnmkl", "mnbvcxzlkjhgfd", "zxcvbnmqwrtpsd"];
        let me = std::process::id();
        for n in names {
            let host = format!("{n}{me}.com");
            let _ = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 443));
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
        let q = super::recent_queries(5).expect("读取 DNS 客户端日志");
        let mine: Vec<_> = q.iter().filter(|x| x.pid == Some(me)).cloned().collect();
        eprintln!("最近 DNS 查询 {} 条，本进程 {} 条", q.len(), mine.len());
        let f = assess(&mine);
        assert!(f.iter().any(|x| x.kind == Kind::Dga && x.pid == Some(me)), "{f:?} / {mine:?}");
    }
}

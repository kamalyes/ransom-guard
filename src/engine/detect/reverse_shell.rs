//! 反弹 Shell（对标 Elastic / Falco 的「标准输入输出重定向到网络」规则）/ Reverse shell
//!
//! 反弹 Shell 无论用 bash /dev/tcp、python socket、perl、nc 还是 socat 实现，最后都一样：
//! 一个 Shell 或脚本解释器的标准输入 / 输出接在一条连向外部的 TCP 连接上，攻击者在另一头敲命令。
//! 这个特征不看命令行，换写法、编码、改名都绕不过去。数据来自 `lsof -F` 的字段输出。

use crate::domain::Severity;

/// lsof 中一个进程的一条标准输入输出套接字
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StdioSocket {
    pub pid: u32,
    pub command: String,
    pub fd: u8,
    pub local: String,
    pub remote: String,
}

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "pwsh", "perl", "ruby", "php", "node", "lua", "osascript", "tclsh",
];

/// 解析 `lsof -nP +c 0 -a -d 0,1,2 -i TCP -F pcfnT`：只保留已建立的连接
pub fn parse_lsof(out: &str) -> Vec<StdioSocket> {
    let mut v = Vec::new();
    let (mut pid, mut command, mut fd, mut name) = (0u32, String::new(), None::<u8>, String::new());
    for line in out.lines() {
        let (tag, rest) = line.split_at(line.len().min(1));
        match tag {
            "p" => {
                pid = rest.parse().unwrap_or(0);
                command.clear();
                fd = None;
            }
            "c" => command = rest.to_string(),
            "f" => {
                fd = rest.parse().ok();
                name.clear();
            }
            "n" => name = rest.to_string(),
            "T" if rest == "ST=ESTABLISHED" => {
                if let (Some(fd), Some((local, remote))) = (fd, name.split_once("->")) {
                    v.push(StdioSocket { pid, command: command.clone(), fd, local: local.into(), remote: remote.into() });
                }
            }
            _ => {}
        }
    }
    v
}

/// 远端是否为本机回环（本地开发工具之间用 TCP 通信很常见）
fn loopback(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr).trim_matches(['[', ']']);
    host.starts_with("127.") || host == "::1" || host == "localhost"
}

pub fn remote_ip(addr: &str) -> String {
    addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr).trim_matches(['[', ']']).to_string()
}

fn is_shell(command: &str) -> bool {
    let c = command.rsplit('/').next().unwrap_or(command).to_ascii_lowercase();
    if SHELLS.contains(&c.as_str()) {
        return true;
    }
    // python / python3 / python3.12 / perl5.34 一类带版本号的解释器
    ["python", "perl", "ruby", "php"].iter().any(|p| c.strip_prefix(p).is_some_and(|v| v.chars().all(|ch| ch.is_ascii_digit() || ch == '.')))
}

/// 找出反弹 Shell：Shell / 解释器的 stdin 或 stdout 接在外部 TCP 连接上（同一进程只报一次）
pub fn judge(entries: &[StdioSocket]) -> Vec<&StdioSocket> {
    let mut out: Vec<&StdioSocket> = Vec::new();
    for e in entries {
        if e.fd <= 1 && is_shell(&e.command) && !loopback(&e.remote) && !out.iter().any(|o| o.pid == e.pid) {
            out.push(e);
        }
    }
    out
}

pub fn detail(e: &StdioSocket) -> String {
    let which = if e.fd == 0 { "标准输入" } else { "标准输出" };
    format!("PID {} | {} | {which}接在网络连接 {} → {} 上，远端可以直接向它下发命令", e.pid, e.command, e.local, e.remote)
}

pub const SEVERITY: Severity = Severity::Critical;

pub fn attack() -> Vec<String> {
    vec!["T1059.004".into(), "T1071".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "p501\ncbash\nf0\nn192.168.1.20:50123->45.137.21.9:4444\nTST=ESTABLISHED\nTQR=0\nf1\nn192.168.1.20:50123->45.137.21.9:4444\nTST=ESTABLISHED\n\
p502\ncpython3.12\nf2\nn192.168.1.20:50124->45.137.21.9:4445\nTST=ESTABLISHED\n\
p503\ncnode\nf1\nn127.0.0.1:50125->127.0.0.1:9229\nTST=ESTABLISHED\n\
p504\nccurl\nf1\nn192.168.1.20:50126->1.1.1.1:443\nTST=ESTABLISHED\n\
p505\ncsh\nf0\nn192.168.1.20:50127->45.137.21.9:4446\nTST=CLOSE_WAIT\n\
p506\ncpython3\nf0\nn[2001:db8::2]:50128->[2001:db8::9]:9001\nTST=ESTABLISHED\n";

    #[test]
    fn parses_lsof_fields() {
        let v = parse_lsof(SAMPLE);
        assert_eq!(v.len(), 6, "{v:?}");
        assert_eq!(v[0], StdioSocket { pid: 501, command: "bash".into(), fd: 0, local: "192.168.1.20:50123".into(), remote: "45.137.21.9:4444".into() });
        assert!(v.iter().all(|e| e.pid != 505), "未建立的连接不算");
    }

    #[test]
    fn flags_shells_on_external_sockets_only() {
        let v = parse_lsof(SAMPLE);
        let hits: Vec<u32> = judge(&v).iter().map(|e| e.pid).collect();
        // bash（报一次）与 IPv6 上的 python3；stderr 上的 python、回环上的 node、curl 都不算
        assert_eq!(hits, vec![501, 506]);
        assert_eq!(remote_ip("[2001:db8::9]:9001"), "2001:db8::9");
        assert!(detail(judge(&v)[0]).contains("标准输入"));
    }

    #[test]
    fn interpreter_names() {
        for c in ["sh", "/bin/bash", "python3", "python3.12", "perl5.34", "ruby", "pwsh"] {
            assert!(is_shell(c), "{c}");
        }
        for c in ["pythonw-helper", "curl", "ssh", "nc", "Code Helper"] {
            assert!(!is_shell(c), "{c}");
        }
    }
}

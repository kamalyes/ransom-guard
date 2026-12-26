//! 事件流向 / 攻击链关联模型

use std::collections::HashMap;

use crate::domain::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowKind {
    Process,
    Persistence,
    Network,
    File,
    Posture,
    Other,
}

impl FlowKind {
    pub fn label(self) -> &'static str {
        match self {
            FlowKind::Process => "进程",
            FlowKind::Persistence => "持久化",
            FlowKind::Network => "网络",
            FlowKind::File => "文件",
            FlowKind::Posture => "自检",
            FlowKind::Other => "事件",
        }
    }
}

#[derive(Clone, Debug)]
pub struct FlowNode {
    pub id: String,
    pub label: String,
    pub sub: String,
    pub kind: FlowKind,
    pub severity: Severity,
    /// 关联告警对应的 PID（用于「定位进程」「结束进程」快捷操作）
    pub pid: Option<u32>,
    /// 从告警详情中提取的可执行文件/文件路径（用于打开位置与取消共享）
    pub path: Option<String>,
}

/// 路径是否在共享目录里（「取消共享」只对这类文件有意义）
pub fn is_shared_path(path: &str) -> bool {
    path.to_ascii_lowercase().starts_with("/users/shared/")
}

/// 从告警详情文本中提取绝对路径（支持 macOS/Linux `/...` 与 Windows `C:\...`）
pub fn extract_path_from_detail(detail: &str) -> Option<String> {
    for seg in detail.split('|') {
        if let Some(p) = clean_path_candidate(seg) {
            return Some(p);
        }
    }
    for tok in detail.split_whitespace() {
        if let Some(p) = clean_path_candidate(tok) {
            return Some(p);
        }
    }
    None
}

fn clean_path_candidate(raw: &str) -> Option<String> {
    let t = raw.trim().trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '（' | '）' | '：' | '。' | '，' | '；'
        )
    });
    let is_unix = t.starts_with('/') && t.len() > 1 && !t.starts_with("//");
    let bytes = t.as_bytes();
    let is_win = bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if is_unix || is_win {
        Some(t.trim_end_matches(':').to_string())
    } else {
        None
    }
}

#[derive(Clone, Debug)]
pub struct FlowEdge {
    pub from: String,
    pub to: String,
    pub label: String,
}

/// 疑似同一操作链：按时间排列的事件 A → 事件 B → 事件 C
#[derive(Clone, Debug)]
pub struct FlowChain {
    pub id: String,
    pub title: String,
    pub reason: String,
    pub severity: Severity,
    pub nodes: Vec<FlowNode>,
    pub edges: Vec<FlowEdge>,
    pub total_events: usize,
}

impl FlowChain {
    /// 链中出现次数最多的 PID（次数相同时取时间更晚的节点）
    pub fn primary_pid(&self) -> Option<u32> {
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for n in &self.nodes {
            if let Some(pid) = n.pid {
                *counts.entry(pid).or_default() += 1;
            }
        }
        let mut best: Option<u32> = None;
        let mut best_count = 0usize;
        for n in &self.nodes {
            if let Some(pid) = n.pid {
                let c = counts.get(&pid).copied().unwrap_or(0);
                if c >= best_count && c > 0 {
                    best = Some(pid);
                    best_count = c;
                }
            }
        }
        best
    }

    /// 主进程/主事件关联路径（优先取主 PID 的最近节点，其次任意带路径节点）
    pub fn primary_path(&self) -> Option<String> {
        let pid = self.primary_pid();
        self.nodes
            .iter()
            .rev()
            .find(|n| n.path.is_some() && (pid.is_none() || n.pid == pid || n.pid.is_none()))
            .and_then(|n| n.path.clone())
            .or_else(|| self.nodes.iter().rev().find_map(|n| n.path.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, pid: Option<u32>, path: Option<&str>) -> FlowNode {
        FlowNode {
            id: id.into(),
            label: id.into(),
            sub: String::new(),
            kind: FlowKind::Process,
            severity: Severity::High,
            pid,
            path: path.map(|p| p.to_string()),
        }
    }

    #[test]
    fn extract_paths_from_alert_details() {
        assert_eq!(
            extract_path_from_detail(
                "PID 50256 | /Users/Shared/payload.bin | /Users/Shared/payload.bin --run"
            )
            .as_deref(),
            Some("/Users/Shared/payload.bin")
        );
        assert_eq!(
            extract_path_from_detail("检测到文件被加密: /tmp/important.docx")
                .as_deref(),
            Some("/tmp/important.docx")
        );
        assert_eq!(
            extract_path_from_detail("PID 12 | C:\\Users\\Public\\evil.exe | evil.exe")
                .as_deref(),
            Some("C:\\Users\\Public\\evil.exe")
        );
        assert_eq!(extract_path_from_detail("PID 12 | 命令已拦截"), None);
    }

    #[test]
    fn chain_primary_pid_and_path_prefer_main_process() {
        let chain = FlowChain {
            id: "c1".into(),
            title: "t".into(),
            reason: "r".into(),
            severity: Severity::High,
            nodes: vec![
                node("a", Some(100), Some("/tmp/a")),
                node("b", Some(50256), Some("/Users/Shared/evil")),
                node("c", Some(50256), Some("/Users/Shared/evil --x")),
            ],
            edges: Vec::new(),
            total_events: 3,
        };
        assert_eq!(chain.primary_pid(), Some(50256));
        assert_eq!(
            chain.primary_path().as_deref(),
            Some("/Users/Shared/evil --x")
        );
    }
}

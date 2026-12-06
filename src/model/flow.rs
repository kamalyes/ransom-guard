//! 事件流向 / 攻击链关联模型

use crate::model::Severity;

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

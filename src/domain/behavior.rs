//! 单进程深度行为画像 / Per-process deep behavior profile
//!
//! 「进程行为」页签按需采集：把共享状态里已有的进程、连接、告警、ESF 事件聚合起来，
//! 再补充一次性的系统命令采集（打开的文件句柄、加载的库、监听端口、启动信息、签名、隔离属性）。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{Alert, CodeSignature, ConnInfo, Severity};

/// 画像规则命中（每条都带可复核证据）
#[derive(Clone, Debug, PartialEq)]
pub struct BehaviorFinding {
    /// 规则标识（用于告警去重）
    pub rule: String,
    pub title: String,
    pub severity: Severity,
    pub evidence: Vec<String>,
}

impl BehaviorFinding {
    pub fn summary(&self) -> String {
        format!("[{}] {}", self.severity.label(), self.title)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.label(),
            "severity_weight": self.severity.weight(),
            "evidence": self.evidence,
        })
    }
}

/// 进程打开的文件句柄（`lsof` 一条记录）
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFile {
    /// 文件描述符（如 `12` / `cwd` / `txt`）
    pub fd: String,
    /// 类型：REG / DIR / CHR / FIFO / IPv4 / unix / KQUEUE 等
    pub kind: String,
    /// 路径或端点
    pub name: String,
}

/// 进程行为事件（来自 ESF 事件流，按 PID 缓存，供时间线展示）
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcEvent {
    pub pid: u32,
    pub time: String,
    /// exec / fork / exit / write / rename / unlink / mmap / mount / auth
    pub kind: String,
    pub detail: String,
}

impl ProcEvent {
    pub fn new(
        pid: u32,
        time: impl Into<String>,
        kind: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            pid,
            time: time.into(),
            kind: kind.into(),
            detail: detail.into(),
        }
    }
}

/// 单进程深度行为画像
#[derive(Clone, Debug, Default)]
pub struct ProcBehavior {
    pub pid: u32,
    pub name: String,
    pub ppid: u32,
    pub user: Option<String>,
    pub path: Option<String>,
    pub cmd: Option<String>,
    /// 最近一次命中的风险原因
    pub risk_reason: Option<String>,
    /// 启动时刻（`ps -o lstart`）
    pub started: Option<String>,
    /// 已运行时长（`ps -o etime`）
    pub elapsed: Option<String>,
    /// 累计 CPU 时间（`ps -o time`）
    pub cpu_time: Option<String>,
    pub threads: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub cpu_percent: Option<f32>,
    /// 代码签名（macOS）
    pub signature: Option<CodeSignature>,
    /// 可执行文件 SHA-256
    pub binary_sha256: Option<String>,
    /// com.apple.quarantine 隔离属性（从网上下载的文件会带）
    pub quarantine: Option<String>,
    /// 普通文件 / 目录句柄
    pub files: Vec<OpenFile>,
    /// 加载的动态库与框架
    pub dylibs: Vec<String>,
    /// 监听端点（含 LISTEN 标记）
    pub listeners: Vec<String>,
    /// Unix socket / 管道 / 设备等特殊句柄
    pub specials: Vec<OpenFile>,
    /// 该进程的网络连接（来自采集快照）
    pub conns: Vec<ConnInfo>,
    /// 祖先链（由近到远，最多 8 层）
    pub ancestors: Vec<(u32, String)>,
    /// 直接子进程
    pub children: Vec<(u32, String)>,
    /// 匹配的 launchd 启动项
    pub launch_items: Vec<String>,
    /// 该 PID 相关告警（最新在前）
    pub alerts: Vec<Alert>,
    /// ESF 行为时间线（最新在前）
    pub events: Vec<ProcEvent>,
    /// 采集时刻
    pub collected_at: String,
    /// 采集说明 / 权限限制提示
    pub notes: Vec<String>,
    /// 画像规则命中（按级别降序）
    pub findings: Vec<BehaviorFinding>,
    /// 落盘的画像报告路径
    pub report: Option<PathBuf>,
}

impl ProcBehavior {
    /// 是否存在可展示的行为数据
    pub fn has_evidence(&self) -> bool {
        !self.files.is_empty()
            || !self.dylibs.is_empty()
            || !self.listeners.is_empty()
            || !self.conns.is_empty()
            || !self.alerts.is_empty()
            || !self.events.is_empty()
    }

    /// 画像报告 JSON（写入 `behavior/pid-<PID>-<时间>.json`）
    pub fn to_json(&self) -> serde_json::Value {
        let signature = self.signature.as_ref().map(|s| {
            serde_json::json!({
                "identifier": s.identifier,
                "team_id": s.team_id,
                "signing_id": s.signing_id,
                "cd_hash": s.cd_hash,
                "authorities": s.authorities,
                "is_platform": s.is_platform,
                "is_adhoc": s.is_adhoc,
            })
        });
        let files: Vec<serde_json::Value> = self
            .files
            .iter()
            .map(|f| serde_json::json!({"fd": f.fd, "kind": f.kind, "name": f.name}))
            .collect();
        let specials: Vec<serde_json::Value> = self
            .specials
            .iter()
            .map(|f| serde_json::json!({"fd": f.fd, "kind": f.kind, "name": f.name}))
            .collect();
        let conns: Vec<serde_json::Value> = self
            .conns
            .iter()
            .map(|c| {
                serde_json::json!({
                    "local": format!("{}:{}", c.local_address, c.local_port),
                    "remote": format!("{}:{}", c.remote_address, c.remote_port),
                })
            })
            .collect();
        let alerts: Vec<serde_json::Value> = self
            .alerts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id,
                    "time": a.time,
                    "severity": a.severity.label(),
                    "category": a.category,
                    "title": a.title,
                    "detail": a.detail,
                })
            })
            .collect();
        let events: Vec<serde_json::Value> = self
            .events
            .iter()
            .map(|e| serde_json::json!({"time": e.time, "kind": e.kind, "detail": e.detail}))
            .collect();
        serde_json::json!({
            "kind": "process_behavior_profile",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": crate::platform::platform_name(),
            "collected_at": self.collected_at,
            "pid": self.pid,
            "name": self.name,
            "ppid": self.ppid,
            "user": self.user,
            "path": self.path,
            "cmd": self.cmd,
            "risk_reason": self.risk_reason,
            "started": self.started,
            "elapsed": self.elapsed,
            "cpu_time": self.cpu_time,
            "threads": self.threads,
            "memory_bytes": self.memory_bytes,
            "cpu_percent": self.cpu_percent,
            "signature": signature,
            "binary_sha256": self.binary_sha256,
            "quarantine": self.quarantine,
            "files": files,
            "dylibs": self.dylibs,
            "listeners": self.listeners,
            "specials": specials,
            "conns": conns,
            "ancestors": self.ancestors.iter().map(|(p, n)| serde_json::json!({"pid": p, "name": n})).collect::<Vec<_>>(),
            "children": self.children.iter().map(|(p, n)| serde_json::json!({"pid": p, "name": n})).collect::<Vec<_>>(),
            "launch_items": self.launch_items,
            "alerts": alerts,
            "events": events,
            "findings": self.findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
            "notes": self.notes,
            "report": self.report.as_ref().map(|p| p.display().to_string()),
            "notice": "画像为采集时刻快照，进程退出后部分字段可能已失效；命中规则均附证据，需人工复核",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_behavior_has_no_evidence() {
        let b = ProcBehavior::default();
        assert!(!b.has_evidence());
    }

    #[test]
    fn events_and_conns_count_as_evidence() {
        let mut b = ProcBehavior {
            pid: 7,
            ..Default::default()
        };
        assert!(!b.has_evidence());
        b.events
            .push(ProcEvent::new(7, "10:00:00", "exec", "/bin/ls -la"));
        assert!(b.has_evidence());
    }

    #[test]
    fn json_contains_findings_and_evidence() {
        let mut b = ProcBehavior {
            pid: 9,
            name: "helper".into(),
            path: Some("/tmp/helper".into()),
            ..Default::default()
        };
        b.findings.push(BehaviorFinding {
            rule: "temp_exec".into(),
            title: "从临时目录运行".into(),
            severity: Severity::Medium,
            evidence: vec!["路径: /tmp/helper".into()],
        });
        let v = b.to_json();
        assert_eq!(v["kind"], "process_behavior_profile");
        assert_eq!(v["pid"], 9);
        assert_eq!(v["findings"][0]["rule"], "temp_exec");
        assert_eq!(v["findings"][0]["severity"], "中危");
        assert!(v["notice"].as_str().unwrap().contains("人工复核"));
    }
}

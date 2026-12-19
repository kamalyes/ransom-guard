//! 进程活动指标 / Per-process activity metrics

use serde::{Deserialize, Serialize};

/// 单个进程的活动指标（活动监视）
///
/// 速率类字段由相邻两次采集的累计计数器差值计算；平台不支持或权限不足时保持 `None`，
/// 避免把「不可用」误展示为 0，也避免异常占用规则误判。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "PascalCase")]
pub struct ProcActivity {
    pub process_id: u32,
    pub name: String,
    /// 所属用户（best effort）
    pub user: Option<String>,
    /// CPU 占用百分比（单核 100% 口径，多核累加可超过 100%）
    pub cpu_percent: Option<f32>,
    /// 进程累计 CPU 时间（毫秒，user + system）
    pub cpu_time_ms: Option<u64>,
    /// 物理内存占用（字节）
    pub memory_bytes: Option<u64>,
    /// 虚拟内存大小（字节）
    pub virtual_memory_bytes: Option<u64>,
    /// 线程数
    pub threads: Option<u32>,
    /// 累计空闲唤醒次数（macOS 能量影响指标）
    pub idle_wakeups: Option<u64>,
    /// 磁盘读速率（字节/秒）
    pub disk_read_bps: Option<u64>,
    /// 磁盘写速率（字节/秒）
    pub disk_write_bps: Option<u64>,
    /// 累计磁盘读取字节
    pub disk_read_bytes: Option<u64>,
    /// 累计磁盘写入字节
    pub disk_write_bytes: Option<u64>,
    /// 网络接收速率（字节/秒）
    pub net_rx_bps: Option<u64>,
    /// 网络发送速率（字节/秒）
    pub net_tx_bps: Option<u64>,
    /// 网络接收包速率（包/秒）
    pub net_rx_pps: Option<u64>,
    /// 网络发送包速率（包/秒）
    pub net_tx_pps: Option<u64>,
    /// 累计网络接收字节
    pub net_rx_bytes: Option<u64>,
    /// 累计网络发送字节
    pub net_tx_bytes: Option<u64>,
    /// 累计网络接收包数
    pub net_rx_packets: Option<u64>,
    /// 累计网络发送包数
    pub net_tx_packets: Option<u64>,
    /// 能耗（瓦特，best effort）
    pub energy_watts: Option<f32>,
    /// GPU 利用率百分比（best effort）
    pub gpu_percent: Option<f32>,
}

impl ProcActivity {
    /// 是否包含任意可用指标（用于 UI 空态判断）
    pub fn has_metrics(&self) -> bool {
        self.cpu_percent.is_some()
            || self.cpu_time_ms.is_some()
            || self.memory_bytes.is_some()
            || self.virtual_memory_bytes.is_some()
            || self.threads.is_some()
            || self.idle_wakeups.is_some()
            || self.disk_read_bps.is_some()
            || self.disk_write_bps.is_some()
            || self.disk_read_bytes.is_some()
            || self.disk_write_bytes.is_some()
            || self.net_rx_bps.is_some()
            || self.net_tx_bps.is_some()
            || self.net_rx_pps.is_some()
            || self.net_tx_pps.is_some()
            || self.net_rx_bytes.is_some()
            || self.net_tx_bytes.is_some()
            || self.net_rx_packets.is_some()
            || self.net_tx_packets.is_some()
            || self.energy_watts.is_some()
            || self.gpu_percent.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_activity_roundtrip_json() {
        let a = ProcActivity {
            process_id: 42,
            name: "demo".into(),
            user: Some("kamalyes".into()),
            cpu_percent: Some(12.5),
            cpu_time_ms: Some(98_765),
            memory_bytes: Some(1024),
            virtual_memory_bytes: Some(4096),
            threads: Some(8),
            idle_wakeups: Some(321),
            disk_read_bps: Some(1),
            disk_write_bps: Some(2),
            disk_read_bytes: Some(10),
            disk_write_bytes: Some(20),
            net_rx_bps: Some(3),
            net_tx_bps: Some(4),
            net_rx_pps: Some(5),
            net_tx_pps: Some(6),
            net_rx_bytes: Some(30),
            net_tx_bytes: Some(40),
            net_rx_packets: Some(50),
            net_tx_packets: Some(60),
            energy_watts: Some(0.5),
            gpu_percent: Some(6.0),
        };
        let json = serde_json::to_string(&a).unwrap();
        let back: ProcActivity = serde_json::from_str(&json).unwrap();
        assert_eq!(a, back);
        assert!(json.contains("\"CpuTimeMs\":98765"));
        assert!(json.contains("\"User\":\"kamalyes\""));
        // 缺失字段与 null 均回退为 None
        let partial: ProcActivity =
            serde_json::from_str(r#"{"ProcessId":7,"Name":"p","CpuPercent":null}"#).unwrap();
        assert_eq!(partial.process_id, 7);
        assert!(partial.cpu_percent.is_none());
        assert!(partial.memory_bytes.is_none());
        assert!(partial.user.is_none());
    }

    #[test]
    fn has_metrics_detects_empty() {
        let empty = ProcActivity::default();
        assert!(!empty.has_metrics());
        let one = ProcActivity {
            process_id: 1,
            threads: Some(2),
            ..Default::default()
        };
        assert!(one.has_metrics());
        let totals_only = ProcActivity {
            process_id: 2,
            cpu_time_ms: Some(10),
            ..Default::default()
        };
        assert!(totals_only.has_metrics());
    }
}

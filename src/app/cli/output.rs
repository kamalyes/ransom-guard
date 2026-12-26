//! 命令行输出工具

#[allow(unused_imports)]
use super::*;

/// 输出活动监视 Top N（按 CPU 降序，CPU 不可用时按内存降序）
pub(crate) fn print_activity_top(acts: &[ProcActivity], top_n: usize) {
    let mut sorted: Vec<&ProcActivity> = acts.iter().collect();
    sorted.sort_by(|a, b| {
        let ca = a.cpu_percent.unwrap_or(-1.0);
        let cb = b.cpu_percent.unwrap_or(-1.0);
        cb.partial_cmp(&ca)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.memory_bytes
                    .unwrap_or(0)
                    .cmp(&a.memory_bytes.unwrap_or(0))
            })
    });
    let opt = |v: Option<String>| v.unwrap_or_else(|| "-".to_string());
    for a in sorted.iter().take(top_n) {
        println!(
            "[活动] pid={} name={} cpu={} mem={}MB threads={} disk_rw={}/{}B/s net_rx_tx={}/{}B/s energy={} gpu={}",
            a.process_id,
            a.name,
            opt(a.cpu_percent.map(|v| format!("{v:.1}%"))),
            opt(a.memory_bytes.map(|v| format!("{:.1}", v as f64 / (1024.0 * 1024.0)))),
            opt(a.threads.map(|v| v.to_string())),
            opt(a.disk_read_bps.map(|v| v.to_string())),
            opt(a.disk_write_bps.map(|v| v.to_string())),
            opt(a.net_rx_bps.map(|v| v.to_string())),
            opt(a.net_tx_bps.map(|v| v.to_string())),
            opt(a.energy_watts.map(|v| format!("{v:.1}W"))),
            opt(a.gpu_percent.map(|v| format!("{v:.0}%"))),
        );
    }
}

/// 打印 JSON 结果；序列化失败返回 1
pub(crate) fn print_json_or_fail(value: &serde_json::Value, what: &str) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(e) => {
            eprintln!("序列化{what}失败: {e}");
            1
        }
    }
}

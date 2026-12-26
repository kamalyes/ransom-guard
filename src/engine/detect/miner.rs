//! 挖矿木马（对标火绒「挖矿木马查杀」、Microsoft Defender CoinMiner 检测、Elastic 挖矿规则）/ Coin miners
//!
//! - 命令行：stratum 矿池地址、XMRig 类参数、知名矿池域名
//! - 网络：连接矿池常用端口且该进程持续高 CPU（单看端口或 CPU 都太常见，组合才报）

use crate::domain::Severity;

use super::hit::{hit, Hit};

const POOLS: &[&str] = &[
    "supportxmr", "minexmr", "moneroocean", "nanopool", "f2pool", "2miners", "hashvault", "c3pool", "unmineable",
    "herominers", "xmrpool", "monerohash", "nicehash", "ethermine", "antpool", "viabtc", "poolin", "kryptex", "zpool",
];

const MINER_ARGS: &[&str] = &["--donate-level", "--cpu-max-threads-hint", "--randomx", "--coin=", "--coin ", "--algo=rx", "-a rx/0", "--cpu-priority", "--max-cpu-usage", "--nicehash", "--rig-id"];

/// 矿池常用端口（Monero / Ethereum Classic / 比特币系 stratum）
pub const POOL_PORTS: &[u32] = &[3333, 3334, 4444, 5555, 6666, 7777, 8888, 9999, 10128, 10343, 14433, 14444, 20128, 20535, 45560, 45700];

/// 视为「持续高 CPU」的门槛（单核 100% 口径）
pub const CPU_BUSY: f32 = 60.0;

/// 命令行判定（已转小写）；进程名不参与
pub fn cmdline(cmd_l: &str, _name: &str) -> Option<Hit> {
    let stratum = cmd_l.contains("stratum+tcp://") || cmd_l.contains("stratum+ssl://") || cmd_l.contains("stratum2+tcp://");
    let args = MINER_ARGS.iter().filter(|a| cmd_l.contains(*a)).count();
    let pool = POOLS.iter().any(|p| cmd_l.contains(p));
    let xmrig = cmd_l.contains("xmrig") || cmd_l.contains("xmr-stak") || cmd_l.contains("cpuminer") || cmd_l.contains("nbminer") || cmd_l.contains("t-rex") && cmd_l.contains(" -o ");
    if stratum || args >= 2 || xmrig && (pool || args >= 1 || cmd_l.contains(" -o ")) {
        return hit(Severity::High, "挖矿程序运行（矿池地址 / 挖矿参数）", &["T1496"]);
    }
    if pool && (cmd_l.contains(" -o ") || cmd_l.contains("--url") || cmd_l.contains(" -u ")) {
        return hit(Severity::High, "连接知名矿池的挖矿命令", &["T1496"]);
    }
    None
}

/// 网络 + CPU 组合判定
pub fn pool_connection(remote_port: u32, cpu_percent: Option<f32>) -> bool {
    POOL_PORTS.contains(&remote_port) && cpu_percent.is_some_and(|c| c >= CPU_BUSY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miner_command_lines_are_caught() {
        for c in [
            "./xmrig -o pool.supportxmr.com:3333 -u 44AFFq5kSiGBoZ -k --tls",
            "/tmp/.x/kdevtmpfsi -o stratum+tcp://45.9.1.2:4444 -u x -p x",
            r"C:\Users\Public\svchost.exe --donate-level 1 --cpu-max-threads-hint 75 -o 1.2.3.4:443",
            "python3 miner.py --url pool.minexmr.com:4444 -u wallet",
        ] {
            assert!(cmdline(&c.to_lowercase(), "").is_some(), "{c}");
        }
    }

    #[test]
    fn ordinary_command_lines_are_fine() {
        for c in [
            "ssh -o StrictHostKeyChecking=no user@host",
            "curl -o out.zip https://example.com/a.zip",
            "/usr/bin/python3 -m http.server 8888",
            "redis-server --port 6666",
            "ffmpeg -i in.mp4 -c:v libx264 -preset slow out.mp4",
        ] {
            assert!(cmdline(&c.to_lowercase(), "").is_none(), "{c}");
        }
    }

    #[test]
    fn pool_port_needs_sustained_cpu() {
        assert!(pool_connection(3333, Some(390.0)));
        assert!(!pool_connection(3333, Some(4.0)), "开发服务器连 3333 但 CPU 不高");
        assert!(!pool_connection(443, Some(390.0)), "编译 / 视频转码时 CPU 高但不连矿池端口");
        assert!(!pool_connection(4444, None));
    }
}

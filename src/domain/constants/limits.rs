//! 容量与阈值常量 / Capacity and threshold limits

/// 内存告警列表上限
pub const MAX_ALERTS: usize = 400;
/// 处置记录条数上限
pub const MAX_AUTO_LOG: usize = 300;
/// 告警去重集合上限
pub const DEDUP_CAPACITY: usize = 20_000;
/// 风险历史曲线点数上限
pub const HISTORY_CAPACITY: usize = 120;
/// 风险历史初始点数
pub const HISTORY_INITIAL: usize = 60;

/// 黑名单 IP 上限
pub const MAX_BLACKLIST_IPS: usize = 500;
/// 监控目录上限
pub const MAX_WATCH_DIRS: usize = 50;
/// 监控后缀上限
pub const MAX_WATCH_EXTS: usize = 200;
/// 单个后缀长度上限（不含点）
pub const MAX_EXT_LEN: usize = 16;

/// 突发阈值下限
pub const BURST_THRESHOLD_MIN: usize = 5;
/// 突发阈值上限
pub const BURST_THRESHOLD_MAX: usize = 1000;
/// 突发阈值默认值
pub const BURST_THRESHOLD_DEFAULT: usize = 40;
/// 文件事件突发统计窗口（秒）
pub const BURST_WINDOW_SECS: u64 = 10;
/// 文件监控事件循环轮询超时（毫秒）
pub const WATCH_POLL_TIMEOUT_MS: u64 = 800;

/// 封禁决策默认 TTL（秒）
pub const BLOCK_TTL_DEFAULT: u64 = 1800;
/// 封禁决策 TTL 下限（秒）
pub const BLOCK_TTL_MIN: u64 = 60;
/// 封禁决策 TTL 上限（秒）
pub const BLOCK_TTL_MAX: u64 = 86_400;
/// 文件事件突发场景的窗口时长（秒）
pub const SCENARIO_LEAK_SPEED_SECS: u64 = 10;
/// 突发场景黑名单冷却时间（秒）
pub const SCENARIO_BLACKHOLE_SECS: u64 = 60;
/// 目录级重命名/删除场景黑名单冷却时间（秒）
pub const DIR_SCENARIO_BLACKHOLE_SECS: u64 = 300;
/// 熵检测采样上限（字节）
pub const ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;
/// 判定为高熵的阈值（0–8）
pub const ENTROPY_THRESHOLD: f64 = 7.2;
/// 决策记录保留上限
pub const MAX_DECISIONS: usize = 200;
/// ESF 事件环形缓冲上限（供进程行为时间线）
pub const MAX_PROC_EVENTS: usize = 600;
/// 进程行为画像保留的文件句柄上限
pub const MAX_BEHAVIOR_FILES: usize = 400;
/// 进程行为画像保留的加载库上限
pub const MAX_BEHAVIOR_LIBS: usize = 200;

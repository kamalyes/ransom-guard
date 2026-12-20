//! 关机后离线内存载体扫描 / Offline memory-carrier recovery
//!
//! 场景：机器已关机、蓝屏重启或勒索进程已退出，进程内存拿不到，只剩磁盘
//! 目标：从磁盘上残留的内存载体里找回密钥，再交给 `cryptorecover` 做**验证式解密**
//!
//! 载体来源（业界共识，见 docs/architecture/offline-recovery.md）：
//! - Windows：`hiberfil.sys`（休眠文件，完整内存的压缩副本）、`pagefile.sys`、
//!   `swapfile.sys`、`MEMORY.DMP`、`Minidump\*.dmp`、`%LOCALAPPDATA%\CrashDumps\*.dmp`
//! - macOS：`/var/vm/sleepimage`、`/var/vm/swapfile*`
//!
//! 纪律（对齐取证流程）：
//! - 只读打开，绝不修改载体
//! - 单次扫描总量限额，避免占满 IO
//! - 读不到（权限不足 / 不存在 / 为空）必须写进报告，不静默跳过
//!
//! 能力边界：
//! - 休眠文件是压缩格式，本模块按原始字节扫描，命中率低于 Volatility 的转换层方案
//! - FileVault / BitLocker 已锁定时读到的是密文，扫描无意义
//! - 密钥只在内存且进程退出即清零（如 NotPetya）时，磁盘上不会留下任何抓手

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::core::keyscan;
use crate::model::{KeyFinding, Severity, Shared};

/// 单次扫描的总字节上限：避免一口气读完几十 GB 休眠文件
pub const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// 小于该体积的载体没有页面数据价值
const MIN_CARRIER_BYTES: u64 = 64 * 1024;
/// 目录型载体（Minidump / CrashDumps / swapfile*）最多取多少个
const MAX_SMALL_DUMPS: usize = 8;
const GIB: u64 = 1024 * 1024 * 1024;

/// 内存载体类型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierKind {
    Hibernation,
    PageFile,
    SwapFile,
    CrashDump,
    MiniDump,
    WerDump,
    SleepImage,
    SwapImage,
}

impl CarrierKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hibernation => "休眠文件",
            Self::PageFile => "页面文件",
            Self::SwapFile => "交换文件",
            Self::CrashDump => "完整崩溃转储",
            Self::MiniDump => "小型转储",
            Self::WerDump => "WER 崩溃转储",
            Self::SleepImage => "休眠镜像",
            Self::SwapImage => "交换镜像",
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Hibernation => "hiberfil",
            Self::PageFile => "pagefile",
            Self::SwapFile => "swapfile",
            Self::CrashDump => "memory_dmp",
            Self::MiniDump => "minidump",
            Self::WerDump => "wer_dump",
            Self::SleepImage => "sleepimage",
            Self::SwapImage => "swap_image",
        }
    }
}

/// 一个磁盘上的内存载体（含可读性与扫描结果）
#[derive(Clone, Debug)]
pub struct OfflineCarrier {
    pub path: PathBuf,
    pub kind: CarrierKind,
    /// 文件体积（字节），不可读时为 0
    pub size: u64,
    /// 是否成功以只读方式打开
    pub readable: bool,
    /// 实际扫描的字节数
    pub scanned: u64,
    /// 状态说明：不可读原因、跳过原因、命中数量
    pub note: String,
}

impl OfflineCarrier {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.path.display().to_string(),
            "kind": self.kind.tag(),
            "kind_label": self.kind.label(),
            "size": self.size,
            "readable": self.readable,
            "scanned": self.scanned,
            "note": self.note,
        })
    }
}

/// 一次离线扫描的结果摘要
#[derive(Clone, Debug, Default)]
pub struct OfflineReport {
    pub dir: PathBuf,
    pub carriers: usize,
    pub readable: usize,
    pub scanned_bytes: u64,
    pub findings: usize,
    pub message: String,
}

/// 离线报告目录
pub fn report_dir() -> PathBuf {
    config_dir().join("offline")
}

/// 是否正在扫描（供界面判断）
pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// 探测当前平台上可能存在的内存载体（不打开、只列清单）
pub fn discover() -> Vec<OfflineCarrier> {
    discover_from(&default_probes())
}

fn discover_from(probes: &[(PathBuf, CarrierKind)]) -> Vec<OfflineCarrier> {
    probes
        .iter()
        .map(|(path, kind)| inspect(path, *kind))
        .collect()
}

/// 探测单个载体：记录体积、是否可读、读不到的原因
fn inspect(path: &Path, kind: CarrierKind) -> OfflineCarrier {
    let mut carrier = OfflineCarrier {
        path: path.to_path_buf(),
        kind,
        size: 0,
        readable: false,
        scanned: 0,
        note: String::new(),
    };
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            carrier.note = format!("未发现：{e}");
            return carrier;
        }
    };
    if !meta.is_file() {
        carrier.note = "不是普通文件，已跳过".to_string();
        return carrier;
    }
    carrier.size = meta.len();
    match std::fs::File::open(path) {
        Ok(_) => {
            carrier.readable = true;
            if meta.len() == 0 {
                carrier.note = "文件为空，无内容可扫描".to_string();
            } else if meta.len() < MIN_CARRIER_BYTES {
                carrier.note = format!("体积小于 {} KiB，无页面数据价值", MIN_CARRIER_BYTES / 1024);
            }
        }
        Err(e) => {
            carrier.note = if e.kind() == std::io::ErrorKind::PermissionDenied {
                "不可读：权限不足（Windows 需管理员权限，macOS 需 root）".to_string()
            } else {
                format!("不可读：{e}")
            };
        }
    }
    carrier
}

/// 按顺序扫描多个载体，返回去重后的密钥发现
///
/// `budget` 为本次扫描允许读取的总字节数，用尽后其余载体标记为跳过
fn scan_carriers(carriers: &mut [OfflineCarrier], budget: u64) -> Vec<KeyFinding> {
    let mut findings: Vec<KeyFinding> = Vec::new();
    let mut remaining = budget;
    for c in carriers.iter_mut() {
        if !c.readable || c.size < MIN_CARRIER_BYTES {
            continue;
        }
        let payload = c.size.min(keyscan::MAX_FILE_BYTES);
        if payload > remaining {
            c.note = format!(
                "跳过：超出单次扫描总量上限 {} GiB",
                MAX_TOTAL_BYTES / GIB
            );
            continue;
        }
        match keyscan::scan_file(&c.path) {
            Ok(items) => {
                c.scanned = payload;
                c.note = if c.size > keyscan::MAX_FILE_BYTES {
                    format!(
                        "仅扫描前 {} GiB（单文件上限），命中 {} 个密钥结构",
                        keyscan::MAX_FILE_BYTES / GIB,
                        items.len()
                    )
                } else {
                    format!("已完整扫描 {} 字节，命中 {} 个密钥结构", payload, items.len())
                };
                findings.extend(items);
                remaining -= payload;
            }
            Err(e) => {
                c.scanned = 0;
                c.note = format!("扫描失败：{e}");
            }
        }
    }
    dedup_findings(&mut findings);
    findings
}

/// 同一密钥可能出现在多个载体里：按（算法 + 密钥）去重，保留置信度最高的一条
fn dedup_findings(items: &mut Vec<KeyFinding>) {
    items.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(a.offset.cmp(&b.offset)));
    let mut seen = std::collections::HashSet::new();
    items.retain(|f| seen.insert((f.algorithm.clone(), f.key_hex.clone())));
}

/// 写离线扫描报告（含每个载体的路径、体积、可读性、扫描字节与未命中原因）
fn write_report(
    dir: &Path,
    carriers: &[OfflineCarrier],
    findings: &[KeyFinding],
) -> Result<PathBuf, String> {
    let path = dir.join("report.json");
    let scanned: u64 = carriers.iter().map(|c| c.scanned).sum();
    let doc = serde_json::json!({
        "kind": "offline_memory_carriers",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "limit_bytes": MAX_TOTAL_BYTES,
        "scanned_bytes": scanned,
        "carrier_count": carriers.len(),
        "readable_count": carriers.iter().filter(|c| c.readable).count(),
        "carriers": carriers.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
        "key_count": findings.len(),
        "findings": findings.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "notice": "只读扫描磁盘内存载体，密钥仅用于本机数据自救；请勿外传",
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

/// 扫描磁盘内存载体：命中密钥后自动进入验证式解密链路
pub fn scan(shared: &Arc<Mutex<Shared>>) -> Result<OfflineReport, String> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次离线载体扫描仍在进行".to_string());
    }
    let result = scan_inner(shared);
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn scan_inner(shared: &Arc<Mutex<Shared>>) -> Result<OfflineReport, String> {
    let mut carriers = discover();
    if carriers.is_empty() {
        let message = format!(
            "关机后恢复：当前平台（{}）没有可探测的休眠/页面文件载体",
            crate::platform::platform_name()
        );
        if let Ok(mut s) = shared.lock() {
            s.key_message = message.clone();
            s.log(message.clone());
        }
        return Ok(OfflineReport {
            message,
            ..Default::default()
        });
    }
    let findings = scan_carriers(&mut carriers, MAX_TOTAL_BYTES);
    let readable = carriers.iter().filter(|c| c.readable).count();
    let scanned_bytes: u64 = carriers.iter().map(|c| c.scanned).sum();

    let dir = report_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建离线报告目录失败: {e}"))?;
    let report = write_report(&dir, &carriers, &findings)?;

    let message = if !findings.is_empty() {
        format!(
            "关机后恢复：扫描 {} 个可读载体（{} 字节），提取 {} 个疑似密钥",
            readable,
            scanned_bytes,
            findings.len()
        )
    } else if readable == 0 {
        format!(
            "关机后恢复：探测到 {} 个内存载体但均不可读（Windows 需管理员，macOS 需 root）",
            carriers.len()
        )
    } else {
        format!(
            "关机后恢复：已扫描 {} 个可读载体（{} 字节），未发现可识别的密钥结构",
            readable, scanned_bytes
        )
    };

    if let Ok(mut s) = shared.lock() {
        s.key_message = message.clone();
        s.log(format!("{message}，报告 {}", report.display()));
        if !findings.is_empty() {
            s.push_key_findings(findings.clone());
            let brief = findings
                .iter()
                .take(3)
                .map(|f| format!("{}@0x{:X}", f.algorithm, f.offset))
                .collect::<Vec<_>>()
                .join(" / ");
            s.raise(
                Severity::Medium,
                "关机后恢复",
                "磁盘内存载体中发现疑似密钥",
                &format!(
                    "{}：{}（来源 {}, 密钥默认打码）",
                    brief,
                    report.display(),
                    findings
                        .first()
                        .map(|f| f.source.clone())
                        .unwrap_or_default()
                ),
                None,
                None,
                format!("offline:{}", dir.display()),
            );
        }
    }

    // 有密钥就立刻做真实解密验证：只有解出可识别明文头才算恢复成功
    if !findings.is_empty() {
        crate::core::cryptorecover::recover_from_state(shared, &dir, &findings);
    }

    Ok(OfflineReport {
        dir,
        carriers: carriers.len(),
        readable,
        scanned_bytes,
        findings: findings.len(),
        message,
    })
}

/// 当前平台的默认探测清单（顺序即扫描优先级）
#[cfg(target_os = "windows")]
fn default_probes() -> Vec<(PathBuf, CarrierKind)> {
    let mut out = vec![
        (PathBuf::from(r"C:\hiberfil.sys"), CarrierKind::Hibernation),
        (PathBuf::from(r"C:\pagefile.sys"), CarrierKind::PageFile),
        (PathBuf::from(r"C:\swapfile.sys"), CarrierKind::SwapFile),
        (PathBuf::from(r"C:\Windows\MEMORY.DMP"), CarrierKind::CrashDump),
    ];
    push_dir_dumps(
        Path::new(r"C:\Windows\Minidump"),
        CarrierKind::MiniDump,
        &mut out,
    );
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        push_dir_dumps(
            &PathBuf::from(local).join("CrashDumps"),
            CarrierKind::WerDump,
            &mut out,
        );
    }
    out
}

#[cfg(target_os = "macos")]
fn default_probes() -> Vec<(PathBuf, CarrierKind)> {
    let mut out = vec![(
        PathBuf::from("/var/vm/sleepimage"),
        CarrierKind::SleepImage,
    )];
    let vm = Path::new("/var/vm");
    if let Ok(entries) = std::fs::read_dir(vm) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with("swapfile"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        out.extend(
            files
                .into_iter()
                .take(MAX_SMALL_DUMPS)
                .map(|p| (p, CarrierKind::SwapImage)),
        );
    }
    out
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn default_probes() -> Vec<(PathBuf, CarrierKind)> {
    Vec::new()
}

/// 目录里的转储文件（按文件名排序取前 N 个，保证结果可复现）
#[cfg(target_os = "windows")]
fn push_dir_dumps(dir: &Path, kind: CarrierKind, out: &mut Vec<(PathBuf, CarrierKind)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("dmp"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    out.extend(files.into_iter().take(MAX_SMALL_DUMPS).map(|p| (p, kind)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-offline-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 模拟休眠文件：随机填充 + 一段真实 AES-128 密钥扩展计划（FIPS-197）
    fn fake_hiberfil(len: usize, key: &[u8]) -> Vec<u8> {
        let mut buf = vec![0xA5u8; len];
        let sched = keyscan::expand_aes_key(key).unwrap();
        let off = len / 2;
        buf[off..off + sched.len()].copy_from_slice(&sched);
        buf
    }

    #[test]
    fn discovers_and_reports_missing_and_unreadable() {
        let dir = tmpdir("discover");
        let present = dir.join("hiberfil.sys");
        std::fs::write(&present, vec![0u8; 128 * 1024]).unwrap();
        let missing = dir.join("pagefile.sys");
        let carriers = discover_from(&[
            (present.clone(), CarrierKind::Hibernation),
            (missing.clone(), CarrierKind::PageFile),
        ]);
        assert_eq!(carriers.len(), 2);
        assert!(carriers[0].readable);
        assert_eq!(carriers[0].size, 128 * 1024);
        assert!(!carriers[1].readable);
        assert!(carriers[1].note.starts_with("未发现"), "note={}", carriers[1].note);
    }

    #[test]
    fn finds_key_extension_inside_fake_hiberfil() {
        let dir = tmpdir("hiber");
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let path = dir.join("hiberfil.sys");
        std::fs::write(&path, fake_hiberfil(512 * 1024, &key)).unwrap();
        let mut carriers = discover_from(&[(path, CarrierKind::Hibernation)]);
        let findings = scan_carriers(&mut carriers, MAX_TOTAL_BYTES);
        assert_eq!(findings.len(), 1, "应命中 1 条 AES-128 密钥扩展");
        assert_eq!(findings[0].algorithm, "AES-128");
        assert_eq!(findings[0].key_hex, keyscan::hex(&key));
        assert_eq!(findings[0].confidence, 100);
        assert_eq!(carriers[0].scanned, 512 * 1024);
        assert!(carriers[0].note.contains("命中 1 个密钥结构"));
    }

    #[test]
    fn dedups_same_key_across_carriers() {
        let dir = tmpdir("dedup");
        let key: Vec<u8> = (0u8..32).collect();
        let a = dir.join("hiberfil.sys");
        let b = dir.join("pagefile.sys");
        std::fs::write(&a, fake_hiberfil(256 * 1024, &key)).unwrap();
        std::fs::write(&b, fake_hiberfil(256 * 1024, &key)).unwrap();
        let mut carriers = discover_from(&[
            (a, CarrierKind::Hibernation),
            (b, CarrierKind::PageFile),
        ]);
        let findings = scan_carriers(&mut carriers, MAX_TOTAL_BYTES);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].algorithm, "AES-256");
    }

    #[test]
    fn respects_budget_and_marks_skipped() {
        let dir = tmpdir("budget");
        let key = [7u8; 16];
        let a = dir.join("hiberfil.sys");
        let b = dir.join("pagefile.sys");
        std::fs::write(&a, fake_hiberfil(256 * 1024, &key)).unwrap();
        std::fs::write(&b, fake_hiberfil(256 * 1024, &key)).unwrap();
        let mut carriers = discover_from(&[
            (a, CarrierKind::Hibernation),
            (b, CarrierKind::PageFile),
        ]);
        // 预算只够扫第一个载体
        let findings = scan_carriers(&mut carriers, 300 * 1024);
        assert_eq!(carriers[1].scanned, 0);
        assert!(carriers[1].note.contains("总量上限"), "note={}", carriers[1].note);
        assert!(!findings.is_empty());
    }

    #[test]
    fn writes_report_with_carrier_fields() {
        let dir = tmpdir("report");
        let key = [9u8; 16];
        let path = dir.join("hiberfil.sys");
        std::fs::write(&path, fake_hiberfil(128 * 1024, &key)).unwrap();
        let mut carriers = discover_from(&[(path, CarrierKind::Hibernation)]);
        let findings = scan_carriers(&mut carriers, MAX_TOTAL_BYTES);
        let report = write_report(&dir, &carriers, &findings).unwrap();
        let text = std::fs::read_to_string(&report).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["kind"], "offline_memory_carriers");
        assert_eq!(doc["carrier_count"], 1);
        assert_eq!(doc["readable_count"], 1);
        assert_eq!(doc["key_count"], 1);
        assert_eq!(doc["carriers"][0]["readable"], true);
        assert!(doc["carriers"][0]["note"].as_str().unwrap().contains("命中"));
    }
}

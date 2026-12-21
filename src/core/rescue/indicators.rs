//! 固定攻击指示器扫描 / Fixed incident indicator scan
//!
//! 对应 c3rb3r-rescue 的 scan_indicators.py：在已保存副本 / 内存转储中查找本案固定的
//! 攻击链字符串，输出有界数量与上下文，报告写入私有目录
//!
//! 纪律：
//! - 只扫描已保存的常规文件，拒绝符号链接
//! - 不解码、不执行、不访问网络；命中的上下文字节可能包含凭据，报告必须私有保存
//! - 内存命中可能是常量或过期数据，不能据此证明攻击者利用了某个入口

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::config::config_dir;
use crate::model::{IndicatorHit, IndicatorReport};

/// 本案固定指示器（来自 c3rb3r-rescue scan_indicators.py）
pub const MARKERS: &[&str] = &[
    "PLUGIN_VALUE_END",
    "PLUGIN_VALUE_START",
    "LD_PRELOAD",
    "LD_DEBUG_OUTPUT",
    "synotgkk",
    "synotade",
    "l0ck.enc",
    "libgld",
    "qnetd",
    "xdy5",
];

/// 流式扫描块大小
const CHUNK: usize = 4 * 1024 * 1024;
/// 块间重叠，覆盖标记跨块与上下文窗口
const OVERLAP: usize = 1024;
/// 命中前保留上下文
const CONTEXT_BEFORE: usize = 128;
/// 命中后保留上下文
const CONTEXT_AFTER: usize = 256;
/// 单次扫描最大字节数
const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 每个指示器默认最多保留的命中数
pub const DEFAULT_MAX_PER_MARKER: usize = 200;

fn find_subslice(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= hay.len() {
        return None;
    }
    hay[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + start)
}

/// 将上下文字节转为可读文本：可打印 ASCII 保留，其余输出 \xHH
fn escape_context(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

fn identity(meta: &std::fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            size: meta.len(),
            mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
            ctime_ns: meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128,
        }
    }
    #[cfg(not(unix))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        FileIdentity {
            size: meta.len(),
            mtime_ns,
            ctime_ns,
        }
    }
}

/// 默认私有报告路径：`<配置目录>/rescue/indicators-<时间>-<PID>.json`
pub fn default_report_path() -> Result<PathBuf, String> {
    let dir = config_dir().join("rescue");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建报告目录失败 {}: {e}", dir.display()))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    Ok(dir.join(format!("indicators-{stamp}-{}.json", std::process::id())))
}

fn write_private_report(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!("报告目录不存在：{}", parent.display()));
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("创建报告文件失败 {}: {e}", path.display()))?;
    file.write_all(data)
        .map_err(|e| format!("写入报告失败 {}: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("刷新报告失败: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("同步报告失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400));
    }
    Ok(())
}

/// 扫描单个已保存文件（内存转储或副本）
///
/// `report` 为空时写入 `<配置目录>/rescue/indicators-*.json` 私有报告
pub fn scan_saved_file(
    path: &Path,
    max_per_marker: usize,
    report: Option<&Path>,
) -> Result<IndicatorReport, String> {
    if max_per_marker == 0 {
        return Err("每个指示器的命中上限必须大于 0".to_string());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取 {} 元数据: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err("输入不能是符号链接".to_string());
    }
    if !meta.is_file() {
        return Err("只接受已保存的常规文件".to_string());
    }
    let before = identity(&meta);
    let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;

    let mut seen: HashSet<(usize, u64)> = HashSet::new();
    let mut counts = vec![0usize; MARKERS.len()];
    let mut truncated_flags = vec![false; MARKERS.len()];
    let mut hits: Vec<IndicatorHit> = Vec::new();
    let mut buf = vec![0u8; CHUNK + OVERLAP];
    let mut carry = 0usize;
    let mut stream_pos: u64 = 0;
    loop {
        if stream_pos >= MAX_SCAN_BYTES {
            break;
        }
        let n = file
            .read(&mut buf[carry..])
            .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let total = carry + n;
        let base = stream_pos.saturating_sub(carry as u64);
        for (idx, marker) in MARKERS.iter().enumerate() {
            if truncated_flags[idx] {
                continue;
            }
            let needle = marker.as_bytes();
            let mut search = 0usize;
            while let Some(pos) = find_subslice(&buf[..total], needle, search) {
                let abs = base + pos as u64;
                search = pos + 1;
                if !seen.insert((idx, abs)) {
                    continue;
                }
                if counts[idx] >= max_per_marker {
                    truncated_flags[idx] = true;
                    hits.push(IndicatorHit {
                        marker: (*marker).to_string(),
                        offset: abs,
                        context: String::new(),
                        truncated: true,
                    });
                    break;
                }
                let start = pos.saturating_sub(CONTEXT_BEFORE);
                let end = (pos + needle.len() + CONTEXT_AFTER).min(total);
                hits.push(IndicatorHit {
                    marker: (*marker).to_string(),
                    offset: abs,
                    context: escape_context(&buf[start..end]),
                    truncated: false,
                });
                counts[idx] += 1;
            }
        }
        stream_pos += n as u64;
        if total > OVERLAP {
            let tail = total - OVERLAP;
            buf.copy_within(tail..total, 0);
            carry = OVERLAP;
        } else {
            carry = total;
        }
    }
    let after = file
        .metadata()
        .map_err(|e| format!("读取 {} 元数据失败: {e}", path.display()))?;
    if identity(&after) != before {
        return Err("输入在扫描期间发生变化".to_string());
    }
    hits.sort_by(|a, b| a.offset.cmp(&b.offset).then(a.marker.cmp(&b.marker)));
    let bytes = before.size.min(MAX_SCAN_BYTES);
    let mut out = IndicatorReport {
        file: path.to_path_buf(),
        bytes,
        hits,
        report_path: None,
    };
    let report_path = match report {
        Some(p) => p.to_path_buf(),
        None => default_report_path()?,
    };
    let doc = out.to_json();
    let text = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("序列化指示器报告失败: {e}"))?;
    write_private_report(&report_path, &text)?;
    out.report_path = Some(report_path);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_markers_with_bounded_context() {
        let base = std::env::temp_dir().join(format!("rg-rescue-ind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("dump.bin");
        let mut data = vec![0u8; 64];
        data.extend_from_slice(b"prefix LD_PRELOAD=/x/libgld.so suffix");
        data.extend_from_slice(&vec![0u8; 5000]);
        data.extend_from_slice(b"l0ck.enc");
        std::fs::write(&file, &data).unwrap();
        let report_path = base.join("report.json");
        let report = scan_saved_file(&file, 1, Some(&report_path)).unwrap();
        assert_eq!(report_path, report.report_path.clone().unwrap());
        assert!(report_path.exists());
        let markers: Vec<&str> = report.hits.iter().map(|h| h.marker.as_str()).collect();
        assert!(markers.contains(&"LD_PRELOAD"));
        assert!(markers.contains(&"libgld"));
        assert!(markers.contains(&"l0ck.enc"));
        let hit = report.hits.iter().find(|h| h.marker == "LD_PRELOAD").unwrap();
        assert!(hit.context.contains("LD_PRELOAD"));
        assert!(!hit.truncated);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn respects_limit_and_marks_truncated() {
        let base = std::env::temp_dir().join(format!("rg-rescue-ind-limit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("many.bin");
        std::fs::write(&file, b"xdy5 xdy5 xdy5").unwrap();
        let report_path = base.join("report.json");
        let report = scan_saved_file(&file, 1, Some(&report_path)).unwrap();
        let hits: Vec<&IndicatorHit> = report.hits.iter().filter(|h| h.marker == "xdy5").collect();
        assert_eq!(hits.len(), 2);
        assert!(!hits[0].truncated);
        assert!(hits[1].truncated);
        let _ = std::fs::remove_dir_all(&base);
    }
}

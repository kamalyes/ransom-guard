//! DLL 劫持 / proxy DLL（转发导出）检测 / DLL hijack & proxy DLL detection
//!
//! 两条入口共用同一套判定：
//! - 静态扫描：枚举默认程序目录（临时目录、AppData、下载、启动目录）与用户监控目录里的 DLL
//! - 实时监控：文件监控发现新的 `.dll` 落盘时，就地解析 PE 导出表并告警
//!
//! 判定依据（全部可复核）：文件名是否与系统 DLL 同名、是否位于 System32 / SysWOW64、
//! 导出函数数、转发（forwarder）函数数与转发目标 DLL、以及可选的 Authenticode 签名状态
//!
//! 只做两件确定的判断，不做启发式猜测：
//! 1. 与系统 DLL 同名但不在系统目录 → 高危（典型的 DLL 搜索顺序劫持前置条件）
//! 2. 导出 ≥4 且转发占比 ≥80% → proxy DLL；全部转发到系统 DLL 时升级为高危
//!
//! 签名纪律：未校验时 signed 为 None 并写明原因，绝不假设「已签名」或「未签名」

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::model::dllhijack::{DllFinding, DllHijackReport};
use crate::model::{Severity, Shared};

/// 扫描目录递归深度
const MAX_DEPTH: usize = 3;
/// 单次扫描的 DLL 数量上限
const MAX_FILES: usize = 2000;
/// 头部读取字节数（DOS + PE + 可选头 + 节表）
const HEADER_BYTES: usize = 4096;
/// 导出表条目上限，避免恶意/损坏文件把扫描拖死
const MAX_EXPORTS: u32 = 4096;
/// 转发字符串最大读取长度
const MAX_FORWARDER_BYTES: usize = 192;
/// 证据里保留的导出名数量
const MAX_NAMES: usize = 8;
/// 判定为 proxy 的最小导出数
const PROXY_MIN_EXPORTS: usize = 4;
/// 判定为 proxy 的最小转发占比（百分比）
const PROXY_FORWARD_RATIO: usize = 80;
/// 静态扫描补查签名的文件数上限（每次 PowerShell 调用都有成本）
const MAX_SIG_CHECKS: usize = 10;

/// 常见系统 DLL（小写，含扩展名）
const SYSTEM_DLLS: &[&str] = &[
    "kernel32.dll",
    "kernelbase.dll",
    "ntdll.dll",
    "user32.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "advapi32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ws2_32.dll",
    "wsock32.dll",
    "version.dll",
    "winmm.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "crypt32.dll",
    "bcrypt.dll",
    "secur32.dll",
    "psapi.dll",
    "iphlpapi.dll",
    "dnsapi.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "rpcrt4.dll",
    "setupapi.dll",
    "wintrust.dll",
    "wininet.dll",
    "winhttp.dll",
    "dbghelp.dll",
    "imagehlp.dll",
    "netapi32.dll",
    "userenv.dll",
    "sechost.dll",
    "cfgmgr32.dll",
    "powrprof.dll",
    "propsys.dll",
    "dwmapi.dll",
    "uxtheme.dll",
    "mpr.dll",
    "oleacc.dll",
    "wtsapi32.dll",
    "credui.dll",
    "authz.dll",
    "sspicli.dll",
    "normaliz.dll",
    "winspool.drv",
    "dbgcore.dll",
    "textshaping.dll",
];

/// DLL 导出表摘要
#[derive(Debug, Default)]
struct Exports {
    /// 非空导出地址表条目数
    total: usize,
    /// 其中落在导出目录范围内（即转发）的条目数
    forwarders: usize,
    /// 转发目标（形如 KERNEL32.Sleep）
    forward_targets: Vec<String>,
    /// 导出函数名（最多 MAX_NAMES 个）
    names: Vec<String>,
}

/// PE 节表项
#[derive(Debug, Clone, Copy)]
struct Section {
    va: u32,
    vsize: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// 解析出的 PE 头信息
#[derive(Debug)]
struct Pe {
    export_rva: u32,
    export_size: u32,
    sections: Vec<Section>,
}

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// DLL 检测报告目录
pub fn dllhijack_dir() -> PathBuf {
    config_dir().join("dllhijack")
}

/// 默认扫描目录：Windows 上覆盖临时目录、AppData、下载与启动目录，再拼接用户监控目录
pub fn default_dirs(watch: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if cfg!(windows) {
        for key in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"] {
            if let Ok(v) = std::env::var(key) {
                push_unique(&mut out, v);
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            push_unique(&mut out, format!("{profile}\\Downloads"));
            push_unique(&mut out, format!("{profile}\\Desktop"));
            push_unique(&mut out, format!("{profile}\\Documents"));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            push_unique(
                &mut out,
                format!("{appdata}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            );
        }
    }
    for w in watch {
        push_unique(&mut out, w.clone());
    }
    // 只保留真实存在的目录，避免把环境变量里的空值/陈旧路径写进报告
    out.retain(|d| Path::new(d).is_dir());
    out
}

/// 静态扫描指定目录
pub fn scan(dirs: &[String]) -> Result<DllHijackReport, String> {
    scan_in(dirs, &dllhijack_dir())
}

/// 从共享配置取扫描目录（界面后台线程入口）
pub fn scan_from_state(shared: &Arc<Mutex<Shared>>) -> Result<DllHijackReport, String> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次 DLL 劫持扫描仍在进行".to_string());
    }
    let dirs = shared
        .lock()
        .map(|s| default_dirs(&s.settings.watch_dirs))
        .unwrap_or_default();
    let result = scan(&dirs);
    BUSY.store(false, Ordering::SeqCst);
    result
}

/// 扫描并写报告：`case` 为报告目录（测试可指向临时目录）
fn scan_in(dirs: &[String], case: &Path) -> Result<DllHijackReport, String> {
    let dirs: Vec<String> = dirs
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    if dirs.is_empty() {
        return Err(
            "未提供可扫描目录：非 Windows 平台没有默认程序目录，请指定 --dir 或配置监控目录"
                .to_string(),
        );
    }
    let own_dir = config_dir().to_string_lossy().to_ascii_lowercase();
    let mut files: Vec<PathBuf> = Vec::new();
    for d in &dirs {
        let p = Path::new(d);
        if !p.is_dir() {
            continue;
        }
        walk(p, &mut files, 0, &own_dir);
    }
    files.sort();
    files.dedup();

    let mut report = DllHijackReport {
        dirs: dirs.clone(),
        ..Default::default()
    };
    for p in files {
        if !is_dll(&p) {
            continue;
        }
        match inspect_inner(&p) {
            Ok(Some(f)) => {
                report.scanned += 1;
                report.findings.push(f);
            }
            Ok(None) => report.scanned += 1,
            Err(e) => {
                report.skipped += 1;
                // 解析失败但名字与系统 DLL 相同，仍然是确凿的劫持前置条件
                if let Some(f) = shadow_fallback(&p, &e) {
                    report.findings.push(f);
                }
            }
        }
    }
    report
        .findings
        .sort_by(|a, b| b.severity.weight().cmp(&a.severity.weight()).then(a.name.cmp(&b.name)));
    report.findings.truncate(200);
    verify_signatures(&mut report.findings);
    report.message = build_message(&report);
    report.report = Some(write_report(case, &report)?);
    Ok(report)
}

/// 把静态扫描结果写入共享状态
pub fn publish(shared: &Arc<Mutex<Shared>>, report: &DllHijackReport) {
    if let Ok(mut s) = shared.lock() {
        s.dllhijack_message = report.message.clone();
        s.dllhijack_findings = report.findings.clone();
        s.dllhijack_scanned = report.scanned;
    }
}

/// 单个文件判定：不命中返回 None，读取或解析失败返回 Err
pub fn inspect(path: &Path) -> Option<DllFinding> {
    match inspect_inner(path) {
        Ok(f) => f,
        Err(e) => shadow_fallback(path, &e),
    }
}

fn inspect_inner(path: &Path) -> Result<Option<DllFinding>, String> {
    if !is_dll(path) {
        return Ok(None);
    }
    let name = file_name_lower(path);
    let dir = dir_lower(path);
    let ex = read_exports(path)?;
    Ok(judge(path, &name, &dir, &ex))
}

/// 实时监控入口：新 DLL 落盘时就地判定，命中则告警并记入共享列表
pub fn on_dll_write(shared: &mut Shared, path: &Path, bucket: &str) {
    if !is_dll(path) {
        return;
    }
    if let Some(f) = inspect(path) {
        on_dll_finding(shared, &f, bucket);
    }
}

/// 实时链路专用：给已解析的命中补上「未校验签名」说明后告警
/// （文件解析在持锁前完成，避免阻塞文件监控循环）
pub fn on_dll_finding(s: &mut Shared, f: &DllFinding, bucket: &str) {
    let mut f = f.clone();
    f.signed = None;
    f.note = "实时事件未做签名校验（可在「DLL 劫持」卡片静态扫描补查）".to_string();
    raise(s, &f, bucket);
}

/// 记录命中并写入告警（同路径只保留最新一条，告警按 dedup_key 去重）
pub fn raise(s: &mut Shared, f: &DllFinding, bucket: &str) {
    s.dllhijack_findings.retain(|x| x.path != f.path);
    s.dllhijack_findings.insert(0, f.clone());
    if s.dllhijack_findings.len() > 50 {
        s.dllhijack_findings.truncate(50);
    }
    s.dllhijack_message = f.summary();
    let title = match f.kind.as_str() {
        "shadow_system_dll" => "系统 DLL 被同名文件替换（疑似 DLL 劫持）",
        "shadow_proxy" => "同名系统 DLL 且导出以转发为主（疑似 proxy DLL 劫持）",
        _ => "发现转发导出为主的 proxy DLL（疑似 DLL 劫持）",
    };
    let detail = format!(
        "文件: {} | 类型: {} | 导出 {} / 转发 {}（{}%）| 签名: {} | 证据: {}",
        f.path.display(),
        f.label,
        f.exports,
        f.forwarders,
        f.forward_ratio(),
        f.signature_label(),
        f.evidence.join("；")
    );
    s.raise_tagged(
        f.severity,
        "DLL",
        title,
        &detail,
        None,
        None,
        format!("dllhijack:{}:{bucket}", f.path.display()),
        vec!["T1574.001".into()],
    );
    crate::model::refresh_risk(s);
}

fn judge(path: &Path, name: &str, dir: &str, ex: &Exports) -> Option<DllFinding> {
    let shadow = is_system_dll(name) && !in_system_dir(dir);
    let ratio = if ex.total == 0 {
        0
    } else {
        ex.forwarders * 100 / ex.total
    };
    let proxy = ex.total >= PROXY_MIN_EXPORTS && ratio >= PROXY_FORWARD_RATIO;
    if !shadow && !proxy {
        return None;
    }
    let all_system = !ex.forward_targets.is_empty()
        && ex
            .forward_targets
            .iter()
            .all(|t| is_system_dll(&target_dll(t)));
    let targets = dedupe_targets(&ex.forward_targets);

    let mut evidence: Vec<String> = Vec::new();
    if shadow {
        evidence.push(format!("文件名与系统 DLL {name} 相同"));
        evidence.push(format!("所在目录 {dir} 不在 System32 / SysWOW64"));
    }
    if proxy {
        evidence.push(format!(
            "导出 {} 个函数，其中 {} 个为转发（{}%）",
            ex.total, ex.forwarders, ratio
        ));
        if !targets.is_empty() {
            evidence.push(format!("转发目标: {}", targets.join("、")));
        }
        if all_system {
            evidence.push("全部转发到系统 DLL（典型 proxy DLL 结构）".to_string());
        }
        if !ex.names.is_empty() {
            evidence.push(format!(
                "导出名: {}{}",
                ex.names.join("、"),
                if ex.total > ex.names.len() {
                    " 等"
                } else {
                    ""
                }
            ));
        }
    }
    let (kind, label, severity) = match (shadow, proxy, all_system) {
        (true, true, _) => (
            "shadow_proxy",
            "同名系统 DLL 且以转发导出为主",
            Severity::High,
        ),
        (true, false, _) => ("shadow_system_dll", "同名系统 DLL（不在系统目录）", Severity::High),
        (false, true, true) => ("proxy_forwarder", "proxy DLL（全转发到系统 DLL）", Severity::High),
        (false, true, false) => ("proxy_forwarder", "proxy DLL（转发导出为主）", Severity::Medium),
        _ => return None,
    };
    Some(DllFinding {
        path: path.to_path_buf(),
        name: name.to_string(),
        dir: dir.to_string(),
        kind: kind.to_string(),
        label: label.to_string(),
        severity,
        evidence,
        exports: ex.total,
        forwarders: ex.forwarders,
        targets,
        signed: None,
        note: "未校验签名".to_string(),
    })
}

/// PE 解析失败时仅在同名系统 DLL 的情况给出命中，其余一律不判定
fn shadow_fallback(path: &Path, err: &str) -> Option<DllFinding> {
    let name = file_name_lower(path);
    let dir = dir_lower(path);
    if !is_system_dll(&name) || in_system_dir(&dir) {
        return None;
    }
    Some(DllFinding {
        path: path.to_path_buf(),
        name: name.clone(),
        dir: dir.clone(),
        kind: "shadow_system_dll".to_string(),
        label: "同名系统 DLL（不在系统目录）".to_string(),
        severity: Severity::High,
        evidence: vec![
            format!("文件名与系统 DLL {name} 相同"),
            format!("所在目录 {dir} 不在 System32 / SysWOW64"),
            format!("PE 解析失败: {err}"),
        ],
        exports: 0,
        forwarders: 0,
        targets: Vec::new(),
        signed: None,
        note: format!("无法解析 PE 导出表（{err}），仅依据文件名与目录判定"),
    })
}

/// 读取并解析导出表
fn read_exports(path: &Path) -> Result<Exports, String> {
    let mut file =
        File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let head = read_at(&mut file, 0, HEADER_BYTES)?;
    let pe = parse_pe(&head)?;
    if pe.export_rva == 0 || pe.export_size == 0 {
        return Ok(Exports::default());
    }
    let dir_off = rva_to_offset(&pe, pe.export_rva)
        .ok_or_else(|| "导出目录 RVA 无法映射到文件偏移".to_string())?;
    let dir = read_at(&mut file, dir_off as u64, 40)?;
    if dir.len() < 40 {
        return Err("导出目录不完整".to_string());
    }
    let nfunc = u32::from_le_bytes([dir[20], dir[21], dir[22], dir[23]]).min(MAX_EXPORTS);
    let nnames = u32::from_le_bytes([dir[24], dir[25], dir[26], dir[27]]).min(MAX_EXPORTS);
    let addr_funcs = u32::from_le_bytes([dir[28], dir[29], dir[30], dir[31]]);
    let addr_names = u32::from_le_bytes([dir[32], dir[33], dir[34], dir[35]]);

    let mut ex = Exports::default();
    if nfunc == 0 {
        return Ok(ex);
    }
    let funcs_off = rva_to_offset(&pe, addr_funcs)
        .ok_or_else(|| "导出地址表 RVA 无法映射到文件偏移".to_string())?;
    let raw = read_at(&mut file, funcs_off as u64, nfunc as usize * 4)?;
    let export_end = pe.export_rva.saturating_add(pe.export_size);
    for i in 0..nfunc as usize {
        let off = i * 4;
        if off + 4 > raw.len() {
            break;
        }
        let rva = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        if rva == 0 {
            continue;
        }
        ex.total += 1;
        // 导出地址落在导出目录范围内 = 该条目是转发字符串，而不是真实代码
        if rva < pe.export_rva || rva >= export_end {
            continue;
        }
        ex.forwarders += 1;
        if let Some(fo) = rva_to_offset(&pe, rva) {
            if let Ok(bytes) = read_at(&mut file, fo as u64, MAX_FORWARDER_BYTES) {
                let target = nul_string(&bytes);
                if !target.is_empty() {
                    ex.forward_targets.push(target);
                }
            }
        }
    }
    ex.names = read_export_names(&mut file, &pe, addr_names, nnames);
    Ok(ex)
}

fn read_export_names(file: &mut File, pe: &Pe, addr_names: u32, nnames: u32) -> Vec<String> {
    if addr_names == 0 || nnames == 0 {
        return Vec::new();
    }
    let want = nnames.min(MAX_NAMES as u32) as usize;
    let Some(off) = rva_to_offset(pe, addr_names) else {
        return Vec::new();
    };
    let Ok(raw) = read_at(file, off as u64, want * 4) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..want {
        let p = i * 4;
        if p + 4 > raw.len() {
            break;
        }
        let rva = u32::from_le_bytes([raw[p], raw[p + 1], raw[p + 2], raw[p + 3]]);
        let Some(so) = rva_to_offset(pe, rva) else {
            continue;
        };
        if let Ok(bytes) = read_at(file, so as u64, 96) {
            let name = nul_string(&bytes);
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out
}

fn parse_pe(head: &[u8]) -> Result<Pe, String> {
    if head.len() < 0x40 || &head[0..2] != b"MZ" {
        return Err("缺少 MZ 头".to_string());
    }
    let e_lfanew =
        u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as usize;
    if e_lfanew == 0 || e_lfanew + 24 > head.len() {
        return Err("PE 头偏移越界".to_string());
    }
    if &head[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("缺少 PE 签名".to_string());
    }
    let coff = e_lfanew + 4;
    let nsec = u16::from_le_bytes([head[coff + 2], head[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([head[coff + 16], head[coff + 17]]) as usize;
    let opt = coff + 20;
    if opt + 2 > head.len() {
        return Err("可选头越界".to_string());
    }
    let magic = u16::from_le_bytes([head[opt], head[opt + 1]]);
    let dd_off = match magic {
        0x10B => 96usize,
        0x20B => 112usize,
        other => return Err(format!("未知可选头 Magic 0x{other:X}")),
    };
    let dd = opt + dd_off;
    if dd + 8 > head.len() || dd + 8 > opt + opt_size {
        return Err("可选头缺少数据目录".to_string());
    }
    let export_rva = u32::from_le_bytes([head[dd], head[dd + 1], head[dd + 2], head[dd + 3]]);
    let export_size =
        u32::from_le_bytes([head[dd + 4], head[dd + 5], head[dd + 6], head[dd + 7]]);
    let sec_off = opt + opt_size;
    if nsec == 0 || sec_off + nsec * 40 > head.len() {
        return Err("节表越界".to_string());
    }
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = sec_off + i * 40;
        sections.push(Section {
            vsize: u32::from_le_bytes([head[s + 8], head[s + 9], head[s + 10], head[s + 11]]),
            va: u32::from_le_bytes([head[s + 12], head[s + 13], head[s + 14], head[s + 15]]),
            raw_size: u32::from_le_bytes([head[s + 16], head[s + 17], head[s + 18], head[s + 19]]),
            raw_ptr: u32::from_le_bytes([head[s + 20], head[s + 21], head[s + 22], head[s + 23]]),
        });
    }
    Ok(Pe {
        export_rva,
        export_size,
        sections,
    })
}

fn rva_to_offset(pe: &Pe, rva: u32) -> Option<u32> {
    for s in &pe.sections {
        let span = s.vsize.max(s.raw_size);
        if rva < s.va || rva >= s.va.saturating_add(span) {
            continue;
        }
        let delta = rva - s.va;
        if delta >= s.raw_size {
            return None;
        }
        return Some(s.raw_ptr + delta);
    }
    // 头部数据（RVA 小于第一个节的 VA）按 1:1 映射
    let first = pe.sections.iter().map(|s| s.va).min().unwrap_or(u32::MAX);
    if rva < first {
        return Some(rva);
    }
    None
}

fn read_at(file: &mut File, off: u64, len: usize) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(off))
        .map_err(|e| format!("seek 到 {off} 失败: {e}"))?;
    let mut buf = vec![0u8; len];
    let mut read = 0usize;
    loop {
        let n = file
            .read(&mut buf[read..])
            .map_err(|e| format!("读取偏移 {off} 失败: {e}"))?;
        if n == 0 {
            break;
        }
        read += n;
        if read == len {
            break;
        }
    }
    buf.truncate(read);
    Ok(buf)
}

/// 取到第一个 NUL 的可打印字符串
fn nul_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let text: String = bytes[..end]
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' || *b == b'.' {
                *b as char
            } else {
                '?'
            }
        })
        .collect();
    text.trim().to_string()
}

/// 转发目标形如 `KERNEL32.Sleep`，取出其中的 DLL 名并补 `.dll`
fn target_dll(target: &str) -> String {
    let dll = target.split('.').next().unwrap_or(target).to_ascii_lowercase();
    if dll.ends_with(".dll") || dll.is_empty() {
        dll
    } else {
        format!("{dll}.dll")
    }
}

fn dedupe_targets(targets: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in targets {
        let dll = target_dll(t);
        if !seen.insert(dll.clone()) {
            continue;
        }
        out.push(dll);
        if out.len() >= 5 {
            break;
        }
    }
    out
}

fn build_message(r: &DllHijackReport) -> String {
    if r.scanned == 0 && r.skipped == 0 {
        return "未在扫描目录发现 DLL 文件（可指定下载目录、启动目录或应用安装目录）".to_string();
    }
    if r.findings.is_empty() {
        return format!(
            "未发现 DLL 劫持或 proxy DLL 迹象（解析 {} 个 DLL，跳过 {} 个）",
            r.scanned, r.skipped
        );
    }
    format!(
        "发现 {} 个可疑 DLL（高危 {} 个）：重点核验所在目录的 DLL 搜索顺序与文件签名，proxy DLL 会把调用转发给系统 DLL 以掩盖真实行为",
        r.findings.len(),
        r.high_count()
    )
}

fn write_report(case: &Path, report: &DllHijackReport) -> Result<PathBuf, String> {
    std::fs::create_dir_all(case).map_err(|e| format!("创建 DLL 检测报告目录失败: {e}"))?;
    let path = case.join("report.json");
    let text =
        serde_json::to_string_pretty(&report.to_json()).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

fn verify_signatures(findings: &mut [DllFinding]) {
    for f in findings.iter_mut().take(MAX_SIG_CHECKS) {
        f.signed = verify_signature(&f.path);
        f.note = match f.signed {
            Some(true) => "Authenticode 签名有效".to_string(),
            Some(false) => "Authenticode 签名无效或缺失".to_string(),
            None => "签名未能校验（PowerShell 不可用或非 Windows 平台）".to_string(),
        };
    }
}

#[cfg(windows)]
fn verify_signature(path: &Path) -> Option<bool> {
    let escaped = path.display().to_string().replace('\'', "''");
    let script = format!(
        "try {{ (Get-AuthenticodeSignature -LiteralPath '{escaped}').Status }} catch {{ 'UnknownError' }}"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    if text.contains("Valid") {
        Some(true)
    } else {
        Some(false)
    }
}

#[cfg(not(windows))]
fn verify_signature(_path: &Path) -> Option<bool> {
    None
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, own_dir: &str) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if out.len() >= MAX_FILES {
            return;
        }
        let lower = p.to_string_lossy().to_ascii_lowercase();
        if lower.starts_with(own_dir) {
            continue;
        }
        if p.is_dir() {
            walk(&p, out, depth + 1, own_dir);
        } else if p.is_file() && is_dll(&p) {
            out.push(p);
        }
    }
}

fn is_dll(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("dll") || s.eq_ignore_ascii_case("ocx"))
        .unwrap_or(false)
}

fn file_name_lower(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn dir_lower(path: &Path) -> String {
    path.parent()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_system_dll(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    SYSTEM_DLLS.contains(&name.as_str())
        || name.starts_with("api-ms-win-")
        || name.starts_with("ext-ms-win-")
}

fn in_system_dir(dir: &str) -> bool {
    let d = dir.replace('\\', "/").to_ascii_lowercase();
    d.contains("/windows/system32")
        || d.contains("/windows/syswow64")
        || d.ends_with("/system32")
        || d.ends_with("/syswow64")
        || d == "system32"
        || d == "syswow64"
}

fn push_unique(list: &mut Vec<String>, value: String) {
    let value = value.trim().to_string();
    if value.is_empty() {
        return;
    }
    if list
        .iter()
        .any(|x| x.eq_ignore_ascii_case(value.trim_end_matches(|c| c == '\\' || c == '/')))
    {
        return;
    }
    list.push(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rg-dll-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 构造最小可解析的 PE32：一个节，导出目录 + 转发字符串
    ///
    /// `exports` 每项为 (导出名, Option<转发目标>)；None 表示真实代码导出（RVA 落在节外）
    fn build_pe(exports: &[(&str, Option<&str>)]) -> Vec<u8> {
        assert!(exports.len() <= 8, "测试样本最多 8 个导出");
        const SEC_VA: usize = 0x1000;
        const SEC_RAW: usize = 0x200;
        const SEC_SIZE: usize = 0x400;
        const EXPORT_DIR: usize = 0x200;
        const FUNCS: usize = 0x240;
        const NAMES: usize = 0x280;
        const ORDS: usize = 0x2C0;
        const DLL_NAME: usize = 0x300;
        const NAME_STR: usize = 0x320;
        const FWD_STR: usize = 0x420;
        let rva = |off: usize| (SEC_VA + (off - SEC_RAW)) as u32;

        let mut buf = vec![0u8; SEC_RAW + SEC_SIZE];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        let pe = 0x40usize;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        buf[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        let opt_size = 0xE0usize;
        buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        let dd = opt + 96;
        buf[dd..dd + 4].copy_from_slice(&(SEC_VA as u32).to_le_bytes());
        buf[dd + 4..dd + 8].copy_from_slice(&(SEC_SIZE as u32).to_le_bytes());
        let sec = opt + opt_size;
        buf[sec..sec + 8].copy_from_slice(b".edata\0\0");
        buf[sec + 8..sec + 12].copy_from_slice(&(SEC_SIZE as u32).to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&(SEC_VA as u32).to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&(SEC_SIZE as u32).to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&(SEC_RAW as u32).to_le_bytes());

        let n = exports.len() as u32;
        let put = |buf: &mut Vec<u8>, off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut buf, EXPORT_DIR + 12, rva(DLL_NAME));
        put(&mut buf, EXPORT_DIR + 16, 1);
        put(&mut buf, EXPORT_DIR + 20, n);
        put(&mut buf, EXPORT_DIR + 24, n);
        put(&mut buf, EXPORT_DIR + 28, rva(FUNCS));
        put(&mut buf, EXPORT_DIR + 32, rva(NAMES));
        put(&mut buf, EXPORT_DIR + 36, rva(ORDS));
        buf[DLL_NAME..DLL_NAME + 8].copy_from_slice(b"test.dll");

        for (i, (name, target)) in exports.iter().enumerate() {
            let name_off = NAME_STR + i * 32;
            buf[name_off..name_off + name.len()].copy_from_slice(name.as_bytes());
            put(&mut buf, NAMES + i * 4, rva(name_off));
            buf[ORDS + i * 2..ORDS + i * 2 + 2].copy_from_slice(&(i as u16).to_le_bytes());
            let func_rva = match target {
                Some(t) => {
                    let fwd_off = FWD_STR + i * 32;
                    buf[fwd_off..fwd_off + t.len()].copy_from_slice(t.as_bytes());
                    rva(fwd_off)
                }
                // 真实代码导出：RVA 落在节外，任何节的 raw 映射都不会命中转发区间
                None => 0x5000,
            };
            put(&mut buf, FUNCS + i * 4, func_rva);
        }
        buf
    }

    fn write_dll(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn detects_fully_forwarded_proxy_dll() {
        let dir = tmpdir("proxy");
        let p = write_dll(
            &dir,
            "helper.dll",
            &build_pe(&[
                ("Sleep", Some("KERNEL32.Sleep")),
                ("GetTickCount", Some("KERNEL32.GetTickCount")),
                ("MessageBoxA", Some("USER32.MessageBoxA")),
                ("GetProcAddress", Some("KERNEL32.GetProcAddress")),
                ("LoadLibraryA", Some("KERNEL32.LoadLibraryA")),
            ]),
        );
        let f = inspect(&p).expect("全转发应命中");
        assert_eq!(f.kind, "proxy_forwarder");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exports, 5);
        assert_eq!(f.forwarders, 5);
        assert_eq!(f.forward_ratio(), 100);
        assert!(f.evidence.iter().any(|e| e.contains("全部转发到系统 DLL")));
        assert!(f.targets.contains(&"kernel32.dll".to_string()));
        assert!(f.signed.is_none());
    }

    #[test]
    fn mixed_exports_below_threshold_is_ignored() {
        let dir = tmpdir("mixed");
        let p = write_dll(
            &dir,
            "app.dll",
            &build_pe(&[
                ("Sleep", Some("KERNEL32.Sleep")),
                ("Real1", None),
                ("Real2", None),
                ("Real3", None),
                ("Real4", None),
            ]),
        );
        assert!(inspect(&p).is_none());
    }

    #[test]
    fn partial_forwarders_are_medium_when_target_not_system() {
        let dir = tmpdir("partial");
        let p = write_dll(
            &dir,
            "wrapper.dll",
            &build_pe(&[
                ("A", Some("helper.RealA")),
                ("B", Some("helper.RealB")),
                ("C", Some("helper.RealC")),
                ("D", Some("helper.RealD")),
                ("E", Some("helper.RealE")),
                ("F", None),
            ]),
        );
        let f = inspect(&p).expect("5/6 转发应命中");
        assert_eq!(f.kind, "proxy_forwarder");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.forward_ratio(), 83);
        assert!(f.targets.contains(&"helper.dll".to_string()));
    }

    #[test]
    fn shadow_system_dll_name_is_high() {
        let dir = tmpdir("shadow");
        // 无导出表（导出 RVA 为 0）也算：同名系统 DLL 且不在系统目录
        let mut bytes = build_pe(&[]);
        bytes[0x40 + 4 + 20 + 96..0x40 + 4 + 20 + 104].copy_from_slice(&[0u8; 8]);
        let p = write_dll(&dir, "version.dll", &bytes);
        let f = inspect(&p).expect("同名系统 DLL 应命中");
        assert_eq!(f.kind, "shadow_system_dll");
        assert_eq!(f.severity, Severity::High);
        assert!(f.evidence.iter().any(|e| e.contains("不在 System32")));
    }

    #[test]
    fn system_directory_shadow_is_not_flagged() {
        let dir = tmpdir("sysdir").join("Windows").join("System32");
        std::fs::create_dir_all(&dir).unwrap();
        let p = write_dll(&dir, "version.dll", &build_pe(&[]));
        assert!(inspect(&p).is_none());
    }

    #[test]
    fn non_pe_file_is_rejected_unless_named_like_system_dll() {
        let dir = tmpdir("nonpe");
        let plain = write_dll(&dir, "data.dll", b"not a portable executable");
        assert!(inspect_inner(&plain).is_err());
        assert!(inspect(&plain).is_none(), "非 PE 且名字普通时不应判定");

        let fake = write_dll(&dir, "kernel32.dll", b"not a portable executable");
        let f = inspect(&fake).expect("同名系统 DLL 的非 PE 仍应命中");
        assert_eq!(f.kind, "shadow_system_dll");
        assert!(f.note.contains("无法解析 PE"));
    }

    #[test]
    fn scan_reports_proxy_and_ignores_benign() {
        let dir = tmpdir("scan");
        write_dll(
            &dir,
            "wrapper.dll",
            &build_pe(&[
                ("A", Some("KERNEL32.Sleep")),
                ("B", Some("KERNEL32.GetTickCount")),
                ("C", Some("KERNEL32.GetProcAddress")),
                ("D", Some("KERNEL32.LoadLibraryA")),
            ]),
        );
        write_dll(
            &dir,
            "normal.dll",
            &build_pe(&[("OnlyOne", None), ("OnlyTwo", None)]),
        );
        std::fs::write(dir.join("readme.txt"), b"ignore me").unwrap();
        let case = dir.join("case");
        let report = scan_in(&[dir.display().to_string()], &case).unwrap();
        assert_eq!(report.scanned, 2);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].name, "wrapper.dll");
        assert!(report.message.contains("可疑 DLL"));
        assert!(case.join("report.json").exists());
        let json = report.to_json();
        assert_eq!(json["kind"], "dll_hijack_proxy_check");
        assert_eq!(json["scanned"], 2);
    }

    #[test]
    fn raise_records_finding_and_alert() {
        let mut s = Shared::new(true);
        let f = DllFinding {
            path: PathBuf::from("/tmp/version.dll"),
            name: "version.dll".into(),
            dir: "/tmp".into(),
            kind: "shadow_system_dll".into(),
            label: "同名系统 DLL（不在系统目录）".into(),
            severity: Severity::High,
            evidence: vec!["文件名与系统 DLL version.dll 相同".into()],
            ..Default::default()
        };
        raise(&mut s, &f, "bucket");
        assert_eq!(s.dllhijack_findings.len(), 1);
        assert!(s.dllhijack_message.contains("version.dll"));
        assert!(s
            .alerts
            .iter()
            .any(|a| a.category == "DLL" && a.attack.contains(&"T1574.001".to_string())));
        // 同 bucket 重复触发不再新增告警
        raise(&mut s, &f, "bucket");
        assert_eq!(
            s.alerts.iter().filter(|a| a.category == "DLL").count(),
            1
        );
    }
}

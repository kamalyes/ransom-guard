//! YARA 规则查杀 / YARA rules
//!
//! 对标 ClamAV 与商用引擎的自定义规则能力：内置少量勒索规则，用户把社区 / 自写的 `.yar` 放进
//! 数据目录下的 `yara/` 即可生效。引擎用纯 Rust 的 boreal（兼容主流 YARA 语法，含 hash / pe / macho 模块）。
//! 每个规则文件独立命名空间，编译失败的文件跳过并记录原因，不影响其它规则。
//!
//! 规则 meta 约定：`family`（家族 / 类别）、`severity`（critical / high / medium）、`description`（告警说明）

use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

use boreal::{Compiler, MetadataValue, Scanner};

use super::{obf_decode, obf_encode, Severity};

type Sig = (String, String, Severity, String);

const BUILTIN_ENC: &[u8] = &obf_encode(include_bytes!("../../../rules/yara/builtin.yar"));

/// 当前生效的规则
pub struct Loaded {
    scanner: Option<Scanner>,
    /// 生效的规则条数（含内置）
    pub rules: usize,
    /// 用户规则文件数
    pub files: usize,
    /// 编译失败的文件与原因
    pub errors: Vec<String>,
    /// 规则内容指纹：规则变化后，全盘查杀的「未改动免读」缓存随之失效
    pub fingerprint: u64,
}

fn state() -> &'static RwLock<Arc<Loaded>> {
    static S: OnceLock<RwLock<Arc<Loaded>>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(Arc::new(load())))
}

/// 用户规则目录
pub fn rules_dir() -> PathBuf {
    crate::config::paths::config_dir().join("yara")
}

/// 当前规则概况
pub fn status() -> Arc<Loaded> {
    state().read().unwrap().clone()
}

/// 重新读取规则目录（界面「重新加载」、规则文件变化后调用）
pub fn reload() -> Arc<Loaded> {
    let fresh = Arc::new(load());
    *state().write().unwrap() = fresh.clone();
    fresh
}

fn load() -> Loaded {
    let mut compiler = Compiler::new();
    let mut errors = Vec::new();
    let builtin = String::from_utf8_lossy(&obf_decode(BUILTIN_ENC)).into_owned();
    if let Err(e) = compiler.add_rules_str_in_namespace(&builtin, "builtin") {
        errors.push(format!("内置规则: {e:?}"));
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(rules_dir())
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara")))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let mut ok_files = 0;
    let mut fp = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            fp ^= *b as u64;
            fp = fp.wrapping_mul(0x100_0000_01b3);
        }
    };
    mix(BUILTIN_ENC);
    for (i, f) in files.iter().enumerate() {
        let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{name}: 读取失败 {e}"));
                continue;
            }
        };
        match compiler.add_rules_str_in_namespace(&text, format!("user{i}")) {
            Ok(_) => {
                ok_files += 1;
                mix(text.as_bytes());
            }
            Err(e) => errors.push(format!("{name}: {}", short_error(&e.to_string()))),
        }
    }
    let scanner = compiler.finalize();
    let rules = scanner.rules().count();
    Loaded { scanner: (rules > 0).then_some(scanner), rules, files: ok_files, errors, fingerprint: fp }
}

/// 「mem:4:1: error: syntax error」→「第 4 行：syntax error」
fn short_error(e: &str) -> String {
    let line = e.lines().next().unwrap_or(e);
    let rest = line.strip_prefix("mem:").unwrap_or(line);
    let mut parts = rest.splitn(3, ':');
    let msg = match (parts.next().and_then(|l| l.trim().parse::<u32>().ok()), parts.next(), parts.next()) {
        (Some(n), Some(_), Some(m)) => format!("第 {n} 行：{}", m.trim().trim_start_matches("error:").trim()),
        _ => line.to_string(),
    };
    crate::util::text::truncate(&msg, 160).to_string()
}

/// 用全部规则检查一段内容，返回第一条命中
pub(super) fn scan(data: &[u8]) -> Option<Sig> {
    let loaded = status();
    let scanner = loaded.scanner.as_ref()?;
    let res = match scanner.scan_mem(data) {
        Ok(r) => r,
        Err((_, r)) => r,
    };
    let rule = res.rules.into_iter().find(|r| r.matched)?;
    let meta = |key: &str| {
        rule.metadatas.iter().find(|m| scanner.get_string_symbol(m.name) == key).and_then(|m| match m.value {
            MetadataValue::Bytes(b) => Some(String::from_utf8_lossy(scanner.get_bytes_symbol(b)).into_owned()),
            MetadataValue::Integer(i) => Some(i.to_string()),
            MetadataValue::Boolean(b) => Some(b.to_string()),
        })
    };
    let severity = match meta("severity").unwrap_or_default().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "medium" => Severity::Medium,
        "low" | "info" => Severity::Info,
        _ => Severity::High,
    };
    let family = meta("family").unwrap_or_else(|| "YARA 规则".into());
    let source = if rule.namespace == "builtin" { "内置 YARA 规则" } else { "自定义 YARA 规则" };
    let detail = match meta("description") {
        Some(d) => format!("{source} {}：{d}", rule.name),
        None => format!("命中{source} {}", rule.name),
    };
    Some((format!("YARA.{}", rule.name), family, severity, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_errors_are_readable() {
        assert_eq!(short_error("mem:4:1: error: syntax error"), "第 4 行：syntax error");
        assert_eq!(short_error("unknown"), "unknown");
    }

    #[test]
    fn builtin_rules_compile() {
        let l = status();
        assert!(l.errors.is_empty(), "{:?}", l.errors);
        assert!(l.rules >= 2);
    }

    #[test]
    fn esxi_locker_is_detected_and_plain_elf_is_not() {
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(64, 0);
        elf.extend_from_slice(b"vim-cmd vmsvc/getallvms\0esxcli vm process kill --type=force --world-id=%s\0.vmdk\0.vmx\0");
        let hit = scan(&elf).expect("应命中");
        assert_eq!(hit.0, "YARA.Ransom_ESXi_VM_Killer");
        assert_eq!(hit.2, Severity::Critical);
        assert!(hit.3.contains("内置 YARA 规则"));
        // 运维工具：只列虚拟机不杀
        let mut ops = b"\x7fELF\x02\x01\x01".to_vec();
        ops.resize(64, 0);
        ops.extend_from_slice(b"vim-cmd vmsvc/getallvms\0.vmx\0");
        assert!(scan(&ops).is_none());
    }

    #[test]
    fn windows_locker_traits() {
        let mut pe = b"MZ".to_vec();
        pe.resize(64, 0);
        pe.extend_from_slice(b"CryptEncrypt\0FindFirstFileW\0");
        pe.extend("vssadmin delete shadows /all /quiet".encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert_eq!(scan(&pe).unwrap().0, "YARA.Ransom_Win_ShadowWipe_Crypto");
        // 普通加密软件：有加密 API 与遍历，但不删卷影
        let mut tool = b"MZ".to_vec();
        tool.resize(64, 0);
        tool.extend_from_slice(b"BCryptEncrypt\0FindFirstFileExW\0");
        assert!(scan(&tool).is_none());
    }
}

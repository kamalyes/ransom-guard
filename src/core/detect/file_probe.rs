//! 文件内容探针 / File content probe for ransomware behavior scoring
//!
//! 只凭「后缀 + 熵」判断加密会把 zip / docx / jpg 等本身高熵的正常文件误报为勒索。
//! 本模块读取文件头部一次，给出三类可解释证据：
//! - **格式破坏**：后缀声明的格式与文件魔数不符，且内容高熵（例如 `.docx` 不再以 `PK` 开头）。
//!   这是勒索加密最强的内容特征：原格式头被整体加密覆盖，而正常程序写出的文件头一定合法。
//! - **低熵类型高熵化**：txt / csv / sql / json / log 等文本类型出现接近随机的内容。
//! - **勒索信**：文件名符合勒索信命名习惯，或文本内容包含赎金 / 解密 / 比特币 / onion 等关键词。
//!
//! 对改名追加后缀的情况（`report.docx` → `report.docx.x7k2`）按「内层后缀」校验魔数。

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::core::util::file::shannon_entropy;

/// 单次探测读取的最大字节数
pub const PROBE_BYTES: usize = 64 * 1024;
/// 判定为「接近随机」的熵阈值（0–8）
pub const RANDOM_ENTROPY: f64 = 7.5;
/// 小于该字节数的文件不做熵判定（样本太少，熵值不可靠）
pub const MIN_ENTROPY_BYTES: usize = 512;

/// 文件内容探测结果
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Probe {
    /// 文件是否可读
    pub readable: bool,
    /// 采样字节数
    pub sampled: usize,
    /// 采样熵值
    pub entropy: Option<f64>,
    /// 用于校验魔数的「声明格式」后缀（小写，不含点）
    pub declared_ext: Option<String>,
    /// 声明格式与魔数不符且内容高熵：格式头已被破坏（强加密特征）
    pub format_destroyed: bool,
    /// 低熵文本类型出现高熵内容
    pub text_randomized: bool,
    /// 文件名命中勒索信命名习惯
    pub note_name: bool,
    /// 文本内容命中勒索信关键词（至少 2 类）
    pub note_content: bool,
}

impl Probe {
    /// 内容是否接近随机
    pub fn high_entropy(&self) -> bool {
        self.sampled >= MIN_ENTROPY_BYTES && self.entropy.map(|e| e >= RANDOM_ENTROPY).unwrap_or(false)
    }

    /// 是否命中勒索信（命名 + 内容，或内容关键词足够强）
    pub fn ransom_note(&self) -> bool {
        self.note_content
    }
}

/// 格式魔数：(后缀列表, 偏移, 魔数)
const MAGIC: &[(&[&str], usize, &[u8])] = &[
    (&["pdf"], 0, b"%PDF"),
    (
        &[
            "zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "jar",
            "apk", "epub", "ofd", "wps",
        ],
        0,
        b"PK",
    ),
    (&["doc", "xls", "ppt", "msg", "et", "dps"], 0, &[0xD0, 0xCF, 0x11, 0xE0]),
    (&["png"], 0, &[0x89, b'P', b'N', b'G']),
    (&["jpg", "jpeg"], 0, &[0xFF, 0xD8, 0xFF]),
    (&["gif"], 0, b"GIF8"),
    (&["bmp"], 0, b"BM"),
    (&["tif", "tiff"], 0, b"II*"),
    (&["webp"], 8, b"WEBP"),
    (&["7z"], 0, &[b'7', b'z', 0xBC, 0xAF]),
    (&["rar"], 0, b"Rar!"),
    (&["gz", "tgz"], 0, &[0x1F, 0x8B]),
    (&["bz2"], 0, b"BZh"),
    (&["xz"], 0, &[0xFD, b'7', b'z', b'X', b'Z']),
    (&["sqlite", "sqlite3", "db3"], 0, b"SQLite format 3"),
    (&["mp4", "m4a", "m4v", "mov", "heic", "3gp"], 4, b"ftyp"),
    (&["mp3"], 0, b"ID3"),
    (&["rtf"], 0, b"{\\rtf"),
    (&["psd"], 0, b"8BPS"),
    (&["exe", "dll", "sys"], 0, b"MZ"),
    (&["class"], 0, &[0xCA, 0xFE, 0xBA, 0xBE]),
];

/// 正常情况下内容为低熵文本的后缀
const TEXT_EXTS: &[&str] = &[
    "txt", "csv", "tsv", "log", "sql", "json", "xml", "html", "htm", "md", "ini", "conf", "cfg",
    "yaml", "yml", "properties", "py", "java", "go", "rs", "c", "cpp", "h", "js", "ts", "php",
    "sh", "bat", "ps1", "cs", "rb", "toml", "env", "svg",
];

/// 常见勒索信文件名片段（小写）
const NOTE_NAME_HINTS: &[&str] = &[
    "readme",
    "read_me",
    "read-me",
    "how_to",
    "how-to",
    "howto",
    "decrypt",
    "restore",
    "recover",
    "ransom",
    "unlock",
    "!!!",
    "help_your_files",
    "your_files",
    "_help_",
    "instruction",
    "attention",
    "warning",
    "important",
    "恢复",
    "解密",
];

/// 勒索信内容关键词分组：命中 ≥2 组才认定为勒索信，单个词（如 decrypt）不足以定性
const NOTE_KEYWORD_GROUPS: &[&[&str]] = &[
    &["encrypted", "encrypt", "加密"],
    &["decrypt", "decryption", "decryptor", "解密"],
    &["bitcoin", "btc", "monero", "xmr", "wallet", "比特币", "usdt"],
    &[".onion", "tor browser", "torproject"],
    &["ransom", "pay ", "payment", "赎金", "支付"],
    &["your files", "all your", "your data", "您的文件", "你的文件", "所有文件"],
    &["private key", "unique key", "personal id", "your id", "私钥"],
];

/// 后缀（小写，不含点）
pub fn ext_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// 改名追加后缀时的内层后缀：`a.docx.x7k2` → `docx`
pub fn inner_ext_of(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    ext_of(Path::new(stem))
}

/// 后缀是否属于已知文件格式（魔数表或文本类型）
pub fn is_known_format(ext: &str) -> bool {
    let ext = ext.to_ascii_lowercase();
    TEXT_EXTS.contains(&ext.as_str()) || MAGIC.iter().any(|(exts, _, _)| exts.contains(&ext.as_str()))
}

/// 后缀是否为可校验魔数的二进制格式
fn magic_for(ext: &str) -> Option<(usize, &'static [u8])> {
    MAGIC
        .iter()
        .find(|(exts, _, _)| exts.contains(&ext))
        .map(|(_, off, magic)| (*off, *magic))
}

/// 文件名是否像勒索信
pub fn looks_like_note_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_lowercase();
    let note_ext = matches!(
        ext_of(path).as_deref(),
        Some("txt" | "html" | "htm" | "hta" | "rtf" | "url" | "md" | "png" | "jpg" | "bmp")
    ) || !lower.contains('.');
    note_ext && NOTE_NAME_HINTS.iter().any(|h| lower.contains(h))
}

/// 文本内容命中的勒索信关键词组数
pub fn note_keyword_groups(text: &str) -> usize {
    let lower = text.to_lowercase();
    NOTE_KEYWORD_GROUPS
        .iter()
        .filter(|group| group.iter().any(|k| lower.contains(k)))
        .count()
}

/// 对内存中的样本做探测（便于单元测试与已读缓冲复用）
pub fn probe_bytes(path: &Path, data: &[u8]) -> Probe {
    let mut probe = Probe {
        readable: true,
        sampled: data.len(),
        ..Default::default()
    };
    if data.len() >= MIN_ENTROPY_BYTES {
        probe.entropy = Some(shannon_entropy(data));
    }
    let high = probe.high_entropy();

    // 优先校验外层后缀；外层未知时（被追加了勒索后缀）回退到内层后缀
    let outer = ext_of(path);
    let declared = match outer.as_deref() {
        Some(e) if is_known_format(e) => Some(e.to_string()),
        _ => inner_ext_of(path).filter(|e| is_known_format(e)),
    };
    if let Some(ext) = declared.as_deref() {
        if let Some((off, magic)) = magic_for(ext) {
            let header_ok = data.len() >= off + magic.len() && &data[off..off + magic.len()] == magic;
            probe.format_destroyed = high && !header_ok;
        } else if TEXT_EXTS.contains(&ext) {
            probe.text_randomized = high;
        }
    }
    probe.declared_ext = declared;

    probe.note_name = looks_like_note_name(path);
    // 勒索信通常很小；只对体积不大的类文本内容做关键词扫描
    if !high && data.len() <= PROBE_BYTES {
        let text = String::from_utf8_lossy(data);
        let groups = note_keyword_groups(&text);
        probe.note_content = groups >= 3 || (probe.note_name && groups >= 2);
    }
    probe
}

/// 读取文件头部并探测；不可读（已删除 / 无权限 / 目录）返回 `readable=false`
pub fn probe_file(path: &Path) -> Probe {
    let Ok(meta) = std::fs::metadata(path) else {
        return Probe::default();
    };
    if !meta.is_file() {
        return Probe::default();
    }
    let Ok(file) = File::open(path) else {
        return Probe::default();
    };
    let mut buf = Vec::with_capacity(PROBE_BYTES.min(meta.len() as usize));
    if file.take(PROBE_BYTES as u64).read_to_end(&mut buf).is_err() {
        return Probe::default();
    }
    probe_bytes(path, &buf)
}

#[cfg(test)]
pub(crate) fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
    // xorshift64*：确定性伪随机，熵接近 8.0
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_office_file_is_format_destroyed() {
        let data = random_bytes(8192, 7);
        let p = probe_bytes(Path::new("/d/report.docx"), &data);
        assert!(p.high_entropy());
        assert!(p.format_destroyed);
        // 追加勒索后缀时按内层后缀校验
        let p = probe_bytes(Path::new("/d/report.docx.x7k2q"), &data);
        assert_eq!(p.declared_ext.as_deref(), Some("docx"));
        assert!(p.format_destroyed);
    }

    #[test]
    fn valid_compressed_files_are_not_flagged() {
        // 合法 zip / docx：头部 PK，内容高熵 —— 不应判为格式破坏
        let mut data = b"PK\x03\x04".to_vec();
        data.extend(random_bytes(8192, 9));
        for name in ["a.zip", "a.docx", "a.xlsx"] {
            let p = probe_bytes(Path::new(name), &data);
            assert!(p.high_entropy());
            assert!(!p.format_destroyed, "{name}");
        }
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpg.extend(random_bytes(8192, 11));
        assert!(!probe_bytes(Path::new("IMG_1.JPG"), &jpg).format_destroyed);
        let mut mp4 = vec![0, 0, 0, 0x20];
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend(random_bytes(8192, 12));
        assert!(!probe_bytes(Path::new("clip.mp4"), &mp4).format_destroyed);
    }

    #[test]
    fn text_types_detect_randomization_only_when_random() {
        let text = "id,name,amount\n".repeat(400);
        let p = probe_bytes(Path::new("ledger.csv"), text.as_bytes());
        assert!(!p.text_randomized);
        let p = probe_bytes(Path::new("ledger.csv"), &random_bytes(4096, 3));
        assert!(p.text_randomized);
    }

    #[test]
    fn small_files_do_not_produce_entropy_verdicts() {
        let p = probe_bytes(Path::new("a.pdf"), &random_bytes(100, 5));
        assert!(!p.high_entropy());
        assert!(!p.format_destroyed);
    }

    #[test]
    fn ransom_note_detection_needs_keywords() {
        let note = "All your files have been ENCRYPTED!\nTo decrypt them send 0.5 bitcoin to wallet ...\nContact us via Tor Browser: http://abcdef.onion";
        let p = probe_bytes(Path::new("/u/Docs/HOW_TO_DECRYPT.txt"), note.as_bytes());
        assert!(p.note_name);
        assert!(p.ransom_note());
        // 普通 README 不是勒索信
        let readme = "# Project\n\nBuild with cargo build. See docs for how to restore a backup.";
        let p = probe_bytes(Path::new("/src/README.md"), readme.as_bytes());
        assert!(p.note_name);
        assert!(!p.ransom_note());
        // 中文勒索信
        let cn = "您的文件已被加密！如需解密请支付比特币到以下钱包";
        assert!(probe_bytes(Path::new("/d/恢复文件.txt"), cn.as_bytes()).ransom_note());
    }

    #[test]
    fn unknown_extension_is_not_known_format() {
        assert!(is_known_format("docx"));
        assert!(is_known_format("CSV"));
        assert!(!is_known_format("x7k2q"));
        assert_eq!(inner_ext_of(Path::new("/a/b.pdf.lockbit")).as_deref(), Some("pdf"));
    }
}

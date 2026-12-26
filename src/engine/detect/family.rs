//! 勒索家族识别与解密器匹配 / Ransomware family attribution
//!
//! P2 能力：按「加密后缀 + 勒索信文件名 + 勒索信正文片段」推断家族，
//! 并给出**现实**结论：有公开解密器 / 走执法密钥库 / 无公开解密器只能靠备份
//!
//! 与 No More Ransom 的研判模型对齐（2 个样本 + 勒索信），可一键打包待提交材料
//!
//! 判定纪律：
//! - 每条候选都带证据（哪个后缀、哪封勒索信、命中的文本片段），可人工复核
//! - 单一后缀不足以定家族：得分需同时满足阈值与「后缀或勒索信」至少一类证据
//! - 不承诺无公开解密器的家族可解；建议动作以「备份 / 快照 / 执法渠道」优先
//!
//! 业界参考：Emsisoft STOP/Djvu 解密器、No More Ransom Crypto Sheriff、
//! FBI Operation Cronos（LockBit 密钥库）、FBI ALPHV 解密工具、wanakiwi、
//! CERT Polska Phobos 分析、Hive keystream 缺陷论文（arXiv 2202.08477）

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::config_dir;
use crate::util::file::sha256_bytes;
use crate::domain::family::{FamilyCandidate, FamilyReport, NoteEvidence};
use crate::engine::state::Shared;

/// 扫描文件数上限
const MAX_FILES: usize = 4000;
/// 目录递归深度
const MAX_DEPTH: usize = 3;
/// 勒索信读取的头部字节数
const NOTE_HEAD: usize = 256 * 1024;
/// 待提交样本每个文件保留的头部字节数
const SAMPLE_HEAD: u64 = 512 * 1024;
/// 打包的勒索信与样本数量
const MAX_NOTES: usize = 2;
const MAX_SAMPLES: usize = 2;
/// 候选家族数量
const MAX_CANDIDATES: usize = 5;
/// 候选最低得分
const MIN_SCORE: u32 = 6;
/// 后缀命中、勒索信文件名命中、正文片段命中的分值
const EXT_POINTS: u32 = 3;
const NOTE_NAME_POINTS: u32 = 5;
const MARKER_POINTS: u32 = 5;

/// 无品牌归属的通用勒索后缀（只用于统计「疑似加密文件」）
const GENERIC_EXTS: &[&str] = &[
    "locked", "encrypted", "enc", "crypt", "crypto", "locky", "wncry", "cerber", "sage", "mailto",
    "crypted", "encrypt",
];

/// 勒索信候选文件名片段（只读这些文件，避免全盘读文本）
/// 勒索信文件名线索（小写片段）；查杀引擎也用它挑出值得读正文的小文本
pub(crate) const NOTE_HINTS: &[&str] = &[
    "readme", "read_me", "how_to", "howto", "decrypt", "restore", "recover", "info", "note",
    "instructions", "help",
];

struct Signature {
    id: &'static str,
    name: &'static str,
    exts: &'static [&'static str],
    /// 勒索信文件名片段（小写）
    note_names: &'static [&'static str],
    /// 勒索信正文片段（小写）
    markers: &'static [&'static str],
    decryptor: &'static str,
    action: &'static str,
    url: &'static str,
}

/// 内置家族特征库（只收录公开可核实的事实）
static SIGNATURES: &[Signature] = &[
    Signature {
        id: "stop_djvu",
        name: "STOP / Djvu",
        exts: &[".djvu", ".djvus", ".djvur", ".stopped", ".duzdu"],
        note_names: &["_readme.txt"],
        markers: &[
            "all your files like photos",
            "do not rename encrypted files",
            "you have to pay",
        ],
        decryptor: "Emsisoft Decryptor for STOP Djvu（免费，覆盖离线密钥变种）",
        action: "先用离线解密器；在线密钥变种需按「2 个样本 + _readme.txt」提交厂商配对密钥",
        url: "https://www.emsisoft.com/en/ransomware-decryption/howtos/emsisoft_howto_stopdjvu/",
    },
    Signature {
        id: "lockbit",
        name: "LockBit",
        exts: &[".lockbit"],
        note_names: &["restore-my-files.txt", "restore_my_files.txt"],
        markers: &["your data are stolen and encrypted", "lockbit"],
        decryptor: "No More Ransom / 执法密钥库（Operation Cronos 缴获 2500+ 密钥）",
        action: "保留样本与勒索信，走 Crypto Sheriff 密钥库匹配；不要支付",
        url: "https://www.nomoreransom.org/",
    },
    Signature {
        id: "blackcat",
        name: "BlackCat / ALPHV",
        exts: &[".alphv", ".blackcat"],
        note_names: &["recover-", "recover_"],
        markers: &["alphv", "blackcat"],
        decryptor: "FBI 2023-12 解密工具（仅经执法渠道分发）",
        action: "联系执法机构 / 通过 No More Ransom 提交样本，本地无公开解密器",
        url: "https://www.nomoreransom.org/",
    },
    Signature {
        id: "hive",
        name: "Hive",
        exts: &[".hive"],
        note_names: &["how_to_decrypt.txt"],
        markers: &["hive"],
        decryptor: "FBI 2021-11 起提供的密钥 + 本地 keystream 缺陷可恢复",
        action: "优先用本工具「已知明文 / keystream 复用」分析（Hive 只加密前 1 MiB 且 keystream 重复）",
        url: "https://arxiv.org/pdf/2202.08477v1.pdf",
    },
    Signature {
        id: "conti",
        name: "Conti",
        exts: &[".conti"],
        note_names: &["readme.txt"],
        markers: &["conti", "all of your files are encrypted"],
        decryptor: "2022 年泄露的 Conti 源码与密钥（第三方恢复工具，命中率有限）",
        action: "先检查备份与快照；可提交样本到 No More Ransom 研判泄露密钥匹配",
        url: "https://www.nomoreransom.org/",
    },
    Signature {
        id: "phobos",
        name: "Phobos / Dharma 系",
        exts: &[".phobos", ".phobosencrypted", ".dharma"],
        note_names: &["info.txt", "info.hta"],
        markers: &["phobos", "dharma"],
        decryptor: "无通用公开解密器（CERT Polska 仅 PoC，需要可约束的随机源）",
        action: "保留样本与勒索信，联系执法；不要支付，优先从备份恢复",
        url: "https://cert.pl/en/posts/2023/02/breaking-phobos/",
    },
    Signature {
        id: "ryuk",
        name: "Ryuk",
        exts: &[".ryk", ".ryuk"],
        note_names: &["ryukreadme.txt"],
        markers: &["ryuk"],
        decryptor: "无通用公开解密器（仅个别案件密钥泄露）",
        action: "检查备份与卷影快照，联系执法；不要支付",
        url: "https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-302a",
    },
    Signature {
        id: "wannacry",
        name: "WannaCry",
        exts: &[".wncry", ".wcry"],
        note_names: &["@please_read_me@.txt", "!please_read_me!.txt"],
        markers: &["oops, your files have been encrypted", "wannacry"],
        decryptor: "wanakiwi / WanaKiwi（Windows 7 且未重启时可解）",
        action: "未重启先做内存 / 休眠取证；重启后只能依赖备份",
        url: "https://github.com/gentilkiwi/wanakiwi",
    },
    Signature {
        id: "revil",
        name: "REvil / Sodinokibi",
        exts: &[".sodinokibi", ".revil"],
        note_names: &["-readme.txt"],
        markers: &["sodinokibi", "revil"],
        decryptor: "无通用公开解密器（2021 万能密钥已失效）",
        action: "检查备份与云版本历史；保留样本供执法研判",
        url: "https://www.nomoreransom.org/",
    },
];

/// 识别目录内的勒索家族（报告写入 `families/report.json`）
pub fn identify(dir: &Path) -> Result<FamilyReport, String> {
    identify_in(dir, &families_dir(), false)
}

/// 识别并打包待提交样本（`families/samples-<时间戳>/`）
pub fn identify_and_package(dir: &Path) -> Result<FamilyReport, String> {
    identify_in(dir, &families_dir(), true)
}

/// 家族报告目录
pub fn families_dir() -> PathBuf {
    config_dir().join("families")
}

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// 带总线保护的识别（界面后台线程入口）
pub fn identify_from_path(dir: &str, package: bool) -> Result<FamilyReport, String> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("上一次家族识别仍在进行".to_string());
    }
    let path = if dir.trim().is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(dir.trim())
    };
    let result = if package {
        identify_and_package(&path)
    } else {
        identify(&path)
    };
    BUSY.store(false, Ordering::SeqCst);
    result
}

fn identify_in(dir: &Path, case: &Path, package: bool) -> Result<FamilyReport, String> {
    if !dir.is_dir() {
        return Err(format!("目录不存在: {}", dir.display()));
    }
    let files = collect_files(dir);
    let mut ext_counts: HashMap<String, usize> = HashMap::new();
    let mut encrypted = 0usize;
    for p in &files {
        let ext = ext_of(p);
        if is_ransom_ext(&ext) {
            encrypted += 1;
            *ext_counts.entry(ext).or_insert(0) += 1;
        }
    }
    let notes = read_notes(&files);
    let mut candidates = score_candidates(&ext_counts, &notes);
    candidates.sort_by(|a, b| b.score.cmp(&a.score));
    candidates.truncate(MAX_CANDIDATES);

    let mut exts: Vec<(String, usize)> = ext_counts.into_iter().collect();
    exts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let exts: Vec<String> = exts
        .into_iter()
        .take(8)
        .map(|(e, n)| format!("{e}×{n}"))
        .collect();

    let mut report = FamilyReport {
        dir: dir.to_path_buf(),
        encrypted_files: encrypted,
        exts,
        notes: notes.iter().map(|(n, _)| n.clone()).collect(),
        candidates,
        ..Default::default()
    };
    report.message = build_message(&report);
    if package {
        let pkg = package_samples(dir, &report)?;
        report.package = Some(pkg.clone());
        report.message = format!("{}；已打包待提交样本 {}", report.message, pkg.display());
    }
    report.report = Some(write_report(case, &report)?);
    Ok(report)
}

/// 单封勒索信识别家族：文件名规则 + 正文片段，至少命中一条正文片段才认；返回 (家族名, 解密途径)
pub(crate) fn identify_note(file: &str, text: &str) -> Option<(&'static str, &'static str)> {
    let name = file.to_ascii_lowercase();
    SIGNATURES
        .iter()
        .filter_map(|sig| {
            let markers = sig.markers.iter().filter(|m| text.contains(*m)).count() as u32;
            if markers == 0 {
                return None;
            }
            let by_name = sig.note_names.iter().any(|r| name.contains(r)) as u32;
            Some((markers * MARKER_POINTS + by_name * NOTE_NAME_POINTS, sig))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, sig)| (sig.name, sig.decryptor))
}

/// 逐家族打分：后缀、勒索信文件名、正文片段三类证据加权
fn score_candidates(
    ext_counts: &HashMap<String, usize>,
    notes: &[(NoteEvidence, String)],
) -> Vec<FamilyCandidate> {
    let mut out = Vec::new();
    for sig in SIGNATURES {
        let mut score = 0u32;
        let mut evidence: Vec<String> = Vec::new();
        let mut ext_hit = false;
        for ext in sig.exts {
            let n = ext_counts.get(*ext).copied().unwrap_or(0);
            if n == 0 {
                continue;
            }
            ext_hit = true;
            score += EXT_POINTS * n.min(4) as u32;
            evidence.push(format!("{} 后缀 {} 个", ext, n));
        }
        let mut note_hit = false;
        let mut marker_score = 0u32;
        let mut markers_hit = 0usize;
        for (note, text) in notes {
            let name = note.file.to_ascii_lowercase();
            if sig.note_names.iter().any(|r| name.contains(r)) && !note_hit {
                note_hit = true;
                score += NOTE_NAME_POINTS;
                evidence.push(format!("勒索信 {} 命中文件名规则", note.file));
            }
            if markers_hit >= 2 {
                continue;
            }
            for m in sig.markers {
                if markers_hit >= 2 {
                    break;
                }
                if text.contains(m) && !evidence.iter().any(|e| e.contains(m)) {
                    markers_hit += 1;
                    marker_score += MARKER_POINTS;
                    evidence.push(format!("勒索信 {} 正文命中「{}」", note.file, m));
                }
            }
        }
        score += marker_score.min(10);
        // 只有分值够、且至少有一类实质证据（后缀或勒索信）才作为候选
        if score < MIN_SCORE || !(ext_hit || note_hit || markers_hit > 0) {
            continue;
        }
        out.push(FamilyCandidate {
            id: sig.id.to_string(),
            name: sig.name.to_string(),
            score,
            evidence,
            decryptor: sig.decryptor.to_string(),
            action: sig.action.to_string(),
            url: sig.url.to_string(),
        });
    }
    out
}

fn build_message(r: &FamilyReport) -> String {
    if let Some(top) = r.candidates.first() {
        let mut msg = format!(
            "疑似 {}（{} 分）：{} → {}；{}",
            top.name,
            top.score,
            top.evidence.join("、"),
            top.decryptor,
            top.action
        );
        if r.candidates.len() > 1 {
            msg.push_str(&format!("（另有 {} 个候选家族）", r.candidates.len() - 1));
        }
        msg
    } else if r.encrypted_files == 0 {
        "未发现疑似加密文件（未命中常见勒索后缀）；若确有中招，请指定被加密文件所在目录"
            .to_string()
    } else {
        format!(
            "未匹配到已知家族：发现 {} 个疑似加密文件（后缀 {}）；建议按「2 个样本 + 勒索信」提交 Crypto Sheriff / ID Ransomware 人工研判",
            r.encrypted_files,
            if r.exts.is_empty() {
                "未知".to_string()
            } else {
                r.exts.join("、")
            }
        )
    }
}

fn write_report(case: &Path, report: &FamilyReport) -> Result<PathBuf, String> {
    std::fs::create_dir_all(case).map_err(|e| format!("创建家族报告目录失败: {e}"))?;
    let path = case.join("report.json");
    let text = serde_json::to_string_pretty(&report.to_json())
        .map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

/// 打包待提交样本：勒索信副本 + 加密文件头部 + manifest + 提交说明
pub fn package_samples(dir: &Path, report: &FamilyReport) -> Result<PathBuf, String> {
    let dest = families_dir().join(format!(
        "samples-{}",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    ));
    std::fs::create_dir_all(&dest).map_err(|e| format!("创建样本目录失败: {e}"))?;

    let mut notes_json = Vec::new();
    for note in report.notes.iter().take(MAX_NOTES) {
        let dst = dest.join(format!("note_{}", sanitize(&note.file)));
        if std::fs::copy(&note.path, &dst).is_ok() {
            notes_json.push(serde_json::json!({
                "orig": note.path.display().to_string(),
                "file": dst.file_name().and_then(|s| s.to_str()).unwrap_or_default(),
                "marker": note.marker,
            }));
        }
    }

    let files = collect_files(dir);
    let mut samples = Vec::new();
    for p in files {
        if samples.len() >= MAX_SAMPLES {
            break;
        }
        if !is_ransom_ext(&ext_of(&p)) {
            continue;
        }
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let head = match read_head(&p, SAMPLE_HEAD as usize) {
            Ok(h) => h,
            Err(_) => continue,
        };
        let name = format!("sample{}.head", samples.len() + 1);
        let dst = dest.join(&name);
        if std::fs::write(&dst, &head).is_err() {
            continue;
        }
        samples.push(serde_json::json!({
            "orig": p.display().to_string(),
            "file": name,
            "size": size,
            "head_bytes": head.len(),
            "sha256": sha256_bytes(&head),
        }));
    }
    if samples.is_empty() {
        return Err("未找到可提交的加密样本（需要至少 1 个常见勒索后缀文件）".to_string());
    }

    let manifest = serde_json::json!({
        "kind": "ransomware_samples_for_submission",
        "created_at": chrono::Local::now().to_rfc3339(),
        "platform": crate::platform::platform_name(),
        "dir": dir.display().to_string(),
        "candidates": report.candidates.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
        "notes": notes_json,
        "samples": samples,
        "notice": "仅含文件头部与勒索信，不含完整数据；sha256 为头部摘要",
    });
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| format!("序列化失败: {e}"))?;
    std::fs::write(dest.join("manifest.json"), text)
        .map_err(|e| format!("写入 manifest.json 失败: {e}"))?;

    let readme = "No More Ransom / Crypto Sheriff 提交说明\n\
1 打开 https://www.nomoreransom.org/crypto-sheriff.php\n\
2 上传本目录下的 note_*（勒索信）与 sample*.head（加密文件头部样本）\n\
3 manifest.json 中记录原始路径、体积、头部 SHA-256 与家族候选\n\
4 若候选家族有厂商解密器，先按对应说明离线尝试\n\
5 不要向攻击者支付赎金，优先从备份与快照恢复\n";
    std::fs::write(dest.join("README.txt"), readme)
        .map_err(|e| format!("写入 README.txt 失败: {e}"))?;
    Ok(dest)
}

/// 把识别结果写入共享状态
pub fn publish(shared: &Arc<Mutex<Shared>>, report: &FamilyReport) {
    if let Ok(mut s) = shared.lock() {
        s.family_message = report.message.clone();
        s.family_candidates = report.candidates.clone();
    }
}

fn collect_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk(dir, &mut out, 0);
    out.sort();
    out.dedup();
    out
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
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
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if matches!(name, "families" | "keystream" | "forensics" | "recovered") {
                continue;
            }
            walk(&p, out, depth + 1);
        } else if p.is_file() {
            if p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.ends_with(".recovered"))
                .unwrap_or(false)
            {
                continue;
            }
            out.push(p);
        }
    }
}

/// 读取疑似勒索信：只读文件名含 readme / info / how_to 等片段的小文本文件
fn read_notes(files: &[PathBuf]) -> Vec<(NoteEvidence, String)> {
    let mut out = Vec::new();
    for p in files {
        if out.len() >= 16 {
            break;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let lower = name.to_ascii_lowercase();
        if !NOTE_HINTS.iter().any(|h| lower.contains(h)) {
            continue;
        }
        let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        if size == 0 || size > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(head) = read_head(p, NOTE_HEAD) else {
            continue;
        };
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let marker = SIGNATURES
            .iter()
            .flat_map(|s| s.markers.iter())
            .find(|m| text.contains(**m))
            .map(|m| (*m).to_string())
            .unwrap_or_else(|| "文件名匹配勒索信特征".to_string());
        out.push((
            NoteEvidence {
                file: name,
                path: p.clone(),
                marker,
            },
            text,
        ));
    }
    out
}

fn read_head(path: &Path, want: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(want as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    Ok(buf)
}

fn ext_of(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn is_ransom_ext(ext: &str) -> bool {
    if ext.is_empty() {
        return false;
    }
    let bare = &ext[1..];
    SIGNATURES
        .iter()
        .any(|s| s.exts.iter().any(|e| *e == ext))
        || GENERIC_EXTS.contains(&bare)
}

fn sanitize(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.len() > 80 {
        s[..80].to_string()
    } else if s.is_empty() {
        "note.txt".to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> crate::util::testdir::TestDir {
        crate::util::testdir::TestDir::new(&format!("family-{tag}"))
    }

    #[test]
    fn identifies_stop_djvu_from_ext_and_note() {
        let dir = tmpdir("stop");
        let case = dir.join("case");
        for i in 0..3 {
            std::fs::write(dir.join(format!("report{i}.xlsx.djvu")), vec![0xAB; 2048]).unwrap();
        }
        std::fs::write(
            dir.join("_readme.txt"),
            "All your files like photos, databases, documents and other important files are encrypted.\n\
             Do not rename encrypted files.",
        )
        .unwrap();
        let report = identify_in(&dir, &case, false).unwrap();
        assert_eq!(report.encrypted_files, 3);
        assert!(!report.notes.is_empty());
        let top = &report.candidates[0];
        assert_eq!(top.id, "stop_djvu");
        assert!(top.decryptor.contains("Emsisoft"));
        assert!(top.evidence.iter().any(|e| e.contains(".djvu")));
        assert!(top.evidence.iter().any(|e| e.contains("_readme.txt")));
        assert!(report.message.contains("STOP / Djvu"));
        assert!(case.join("report.json").exists());
    }

    #[test]
    fn identifies_phobos_without_public_decryptor() {
        let dir = tmpdir("phobos");
        let case = dir.join("case");
        for i in 0..2 {
            std::fs::write(dir.join(format!("data{i}.docx.phobos")), vec![0xCD; 1024]).unwrap();
        }
        std::fs::write(dir.join("info.txt"), "!!! Phobos ransomware !!!\nAll files encrypted").unwrap();
        let report = identify_in(&dir, &case, false).unwrap();
        let top = &report.candidates[0];
        assert_eq!(top.id, "phobos");
        assert!(top.decryptor.contains("无通用公开解密器"), "{}", top.decryptor);
    }

    #[test]
    fn unknown_dir_reports_no_match() {
        let dir = tmpdir("unknown");
        let case = dir.join("case");
        std::fs::write(dir.join("notes.md"), "hello").unwrap();
        std::fs::write(dir.join("photo.jpg"), vec![0u8; 128]).unwrap();
        let report = identify_in(&dir, &case, false).unwrap();
        assert_eq!(report.encrypted_files, 0);
        assert!(report.candidates.is_empty());
        assert!(report.message.contains("未发现疑似加密文件"));
    }

    #[test]
    fn packages_samples_with_manifest_and_heads() {
        let dir = tmpdir("package");
        for i in 0..3 {
            std::fs::write(dir.join(format!("a{i}.pdf.lockbit")), vec![0x11; 4096]).unwrap();
        }
        std::fs::write(dir.join("Restore-My-Files.txt"), "LockBit").unwrap();
        let report = identify_in(&dir, &dir.join("case"), true).unwrap();
        let pkg = report.package.expect("应完成打包");
        assert!(pkg.join("manifest.json").exists());
        assert!(pkg.join("README.txt").exists());
        let manifest = std::fs::read_to_string(pkg.join("manifest.json")).unwrap();
        assert!(manifest.contains("ransomware_samples_for_submission"));
        let heads = std::fs::read_dir(&pkg)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("sample"))
            .count();
        assert_eq!(heads, MAX_SAMPLES);
        assert!(report.message.contains("已打包待提交样本"));
    }
}

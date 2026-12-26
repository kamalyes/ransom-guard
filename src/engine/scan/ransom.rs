//! 勒索软件静态通用规则 / Generic static ransomware rules
//!
//! 行为引擎在「加密发生时」拦截；这里在「落地还没运行时」就把勒索程序查出来，覆盖病毒库里没有哈希的新变种：
//!
//! - `Ransom.Generic.EmbeddedNote`：可执行文件（PE / ELF / Mach-O）里内嵌了勒索信。
//!   勒索程序几乎都把勒索信正文编进自身，要求 ≥2 句不同的勒索信语句 + ≥1 个付款 / 联络渠道才认定，
//!   单个词（decrypt、bitcoin）不足以定性；ASCII 与 UTF-16 两种编码都查
//! - `Ransom.Script.Encryptor`：脚本同时具备「递归遍历文件 + 对称加密 + 勒索信 / 付款文本」三要素；
//!   正常的加密备份脚本（有遍历、有加密、没有勒索信）不会命中
//!
//! 语句表经过 `obf!` 编码，引擎自身的二进制里不出现明文，避免被其它杀软或自己误判

use super::{decode_all, normalize, obf_decode, obf_encode, Severity};

type Sig = (String, String, Severity, String);

/// 只检查可执行文件的前 16 MiB：勒索信正文通常在数据段前部，避免全盘扫描时为大文件做整份小写拷贝
const EXEC_SCAN_BYTES: usize = 16 * 1024 * 1024;

/// 勒索信典型语句（小写）
const NOTE_PHRASES: &[&[u8]] = &[
    obf!(b"your files have been encrypted"),
    obf!(b"your files are encrypted"),
    obf!(b"all your files"),
    obf!(b"files have been encrypted"),
    obf!(b"your network has been"),
    obf!(b"to decrypt your files"),
    obf!(b"to recover your files"),
    obf!(b"restore your files"),
    obf!(b"buy the decryptor"),
    obf!(b"purchase the decryptor"),
    obf!(b"decryption tool"),
    obf!(b"private decryption key"),
    obf!(b"do not rename encrypted files"),
    obf!(b"do not try to decrypt"),
    obf!(b"we have downloaded"),
    obf!(b"data will be published"),
    obf!(b"\xe6\x96\x87\xe4\xbb\xb6\xe5\xb7\xb2\xe8\xa2\xab\xe5\x8a\xa0\xe5\xaf\x86"), // 文件已被加密
    obf!(b"\xe6\x94\xaf\xe4\xbb\x98\xe8\xb5\x8e\xe9\x87\x91"),                         // 支付赎金
];

/// 付款 / 联络渠道
const PAY_MARKERS: &[&[u8]] = &[
    obf!(b"bitcoin"),
    obf!(b"monero"),
    obf!(b".onion"),
    obf!(b"tor browser"),
    obf!(b"btc wallet"),
    obf!(b"\xe6\xaf\x94\xe7\x89\xb9\xe5\xb8\x81"), // 比特币
];

/// 递归遍历文件
const SCRIPT_WALK: &[&[u8]] = &[
    obf!(b"get-childitem"),
    obf!(b"-recurse"),
    obf!(b"enumeratefiles"),
    obf!(b"getfiles("),
    obf!(b"os.walk"),
    obf!(b"find / "),
    obf!(b"find ~"),
    obf!(b"find $home"),
    obf!(b"for /r"),
    obf!(b"subfolders"),
];

/// 对称加密实现
const SCRIPT_CRYPT: &[&[u8]] = &[
    obf!(b"createencryptor"),
    obf!(b"aesmanaged"),
    obf!(b"aescryptoserviceprovider"),
    obf!(b"rijndaelmanaged"),
    obf!(b"[system.security.cryptography.aes]"),
    obf!(b"openssl enc"),
    obf!(b"openssl aes"),
    obf!(b"gpg --symmetric"),
    obf!(b"gpg -c"),
    obf!(b"crypto.createcipheriv"),
    obf!(b"aes.new("),
    obf!(b"fernet("),
];

/// 停止服务 / 结束进程的命令
const STOP_VERBS: &[&[u8]] = &[
    obf!(b"net stop "),
    obf!(b"net1 stop "),
    obf!(b"sc stop "),
    obf!(b"sc.exe stop "),
    obf!(b"sc config "),
    obf!(b"stop-service "),
    obf!(b"taskkill "),
    obf!(b"set-service "),
];

/// 勒索加密前要清掉的服务：备份、数据库、邮件、卷影与安全软件（让文件解锁、让备份失效）
const STOP_TARGETS: &[&[u8]] = &[
    obf!(b"veeam"),
    obf!(b"backup"),
    obf!(b"sql"),
    obf!(b"msexchange"),
    obf!(b"vss"),
    obf!(b"wbengine"),
    obf!(b"acronis"),
    obf!(b"oracle"),
    obf!(b"memtas"),
    obf!(b"mepocs"),
    obf!(b"sophos"),
    obf!(b"savservice"),
    obf!(b"ntrtscan"),
    obf!(b"bedbg"),
];

/// 清除日志 / 文件系统日志：抹掉取证痕迹
const LOG_WIPE: &[&[u8]] = &[
    obf!(b"wevtutil cl "),
    obf!(b"wevtutil.exe cl "),
    obf!(b"clear-eventlog"),
    obf!(b"remove-eventlog"),
    obf!(b"fsutil usn deletejournal"),
];

fn decoded(list: &[&[u8]]) -> Vec<Vec<u8>> {
    list.iter().map(|e| obf_decode(e)).collect()
}

/// 真正的二进制可执行文件（不含 `#!` 脚本）
fn is_binary_exec(data: &[u8]) -> bool {
    data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF")
        || data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
}

/// 只认「独立成词」的命中：前后不能紧贴字母数字。
/// 勒索信是带空格标点的自然语句；检测规则里的关键词表在二进制里是首尾相接的（"deletedyour files…"），这样就不会把安全软件自身当成勒索程序
fn word_hits(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    memchr::memmem::find_iter(hay, needle)
        .filter(|&i| {
            let before = i.checked_sub(1).map(|j| hay[j]);
            let after = hay.get(i + needle.len()).copied();
            // 以标点开头的词（".onion"）本身就是后缀，前面允许紧贴域名
            let edge_start = needle.first().is_some_and(|c| c.is_ascii_alphanumeric());
            let edge_end = needle.last().is_some_and(|c| c.is_ascii_alphanumeric());
            !(edge_start && before.is_some_and(|c| c.is_ascii_alphanumeric()))
                && !(edge_end && after.is_some_and(|c| c.is_ascii_alphanumeric()))
        })
        .collect()
}

/// 勒索信是一段连续正文：语句与付款渠道必须落在同一窗口内
const NOTE_WINDOW: usize = 2048;

/// 在 `hay` 中找一个窗口，返回窗口内（不同语句数, 不同付款渠道数）的最大组合
fn best_window(hay: &[u8], phrases: &[Vec<u8>], pays: &[Vec<u8>]) -> (usize, usize) {
    // (位置, 是否付款渠道, 序号)
    let mut hits: Vec<(usize, bool, usize)> = Vec::new();
    for (k, n) in phrases.iter().enumerate() {
        hits.extend(word_hits(hay, n).into_iter().map(|i| (i, false, k)));
    }
    if hits.len() < 2 {
        return (0, 0);
    }
    for (k, n) in pays.iter().enumerate() {
        hits.extend(word_hits(hay, n).into_iter().map(|i| (i, true, k)));
    }
    hits.sort_unstable();
    let mut best = (0, 0);
    let mut lo = 0;
    for hi in 0..hits.len() {
        while hits[hi].0 - hits[lo].0 > NOTE_WINDOW {
            lo += 1;
        }
        let win = &hits[lo..=hi];
        let mut ph: Vec<usize> = win.iter().filter(|h| !h.1).map(|h| h.2).collect();
        let mut py: Vec<usize> = win.iter().filter(|h| h.1).map(|h| h.2).collect();
        ph.sort_unstable();
        ph.dedup();
        py.sort_unstable();
        py.dedup();
        let cur = (ph.len(), py.len());
        if cur.1 > 0 && cur.0 >= 2 && cur > best {
            best = cur;
        }
    }
    best
}

/// UTF-16LE 字符串（Windows 程序常见）摊平成 ASCII：单个 0 字节去掉，让字符重新相邻；
/// 连续两个以上的 0（字符串结束符）换成空格，避免相邻字符串首尾粘连
fn utf16_flatten(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut zeros = 0usize;
    for &b in bytes {
        if b == 0 {
            zeros += 1;
            if zeros == 2 {
                out.push(b' ');
            }
        } else {
            zeros = 0;
            out.push(b);
        }
    }
    out
}

/// 可执行文件内嵌勒索信
pub(super) fn embedded_note(data: &[u8]) -> Option<Sig> {
    if !is_binary_exec(data) {
        return None;
    }
    let head = &data[..data.len().min(EXEC_SCAN_BYTES)];
    let phrases = decoded(NOTE_PHRASES);
    let pays = decoded(PAY_MARKERS);
    let ascii = head.to_ascii_lowercase();
    let wide = utf16_flatten(&ascii);
    let (phrase_hits, pay_hits) = best_window(&ascii, &phrases, &pays).max(best_window(&wide, &phrases, &pays));
    if phrase_hits < 2 || pay_hits == 0 {
        return None;
    }
    Some((
        "Ransom.Generic.EmbeddedNote".into(),
        "勒索软件".into(),
        Severity::Critical,
        format!("可执行文件内嵌勒索信：同一段正文命中 {phrase_hits} 句勒索信语句与 {pay_hits} 个付款 / 联络渠道"),
    ))
}

/// 勒索信可能的载体：小文本 / 网页，文件名带 readme、decrypt、restore 等线索
const NOTE_EXTS: &[&str] = &["txt", "hta", "html", "htm", "rtf"];
const NOTE_MAX_BYTES: u64 = 64 * 1024;

pub(super) fn note_candidate(path: &std::path::Path, ext: &str, len: u64) -> bool {
    if len > NOTE_MAX_BYTES || !NOTE_EXTS.contains(&ext) {
        return false;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
    crate::engine::detect::family::NOTE_HINTS.iter().any(|h| name.contains(h))
}

/// 磁盘上残留的勒索信：说明这台机器（或拷进来的数据）已经被勒索过，顺带识别家族与解密途径
pub(super) fn note_file(path: &std::path::Path, ext: &str, data: &[u8]) -> Option<Sig> {
    if !note_candidate(path, ext, data.len() as u64) {
        return None;
    }
    let ascii = data.to_ascii_lowercase();
    let wide = utf16_flatten(&ascii);
    let phrases = decoded(NOTE_PHRASES);
    let pays = decoded(PAY_MARKERS);
    let (phrase_hits, pay_hits) = best_window(&ascii, &phrases, &pays).max(best_window(&wide, &phrases, &pays));
    if phrase_hits < 2 || pay_hits == 0 {
        return None;
    }
    let file = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let text = String::from_utf8_lossy(if wide.len() * 2 > ascii.len() { &wide } else { &ascii }).into_owned();
    let (family, detail) = match crate::engine::detect::family::identify_note(file, &text) {
        Some((name, decryptor)) => (
            format!("{name} 勒索信"),
            format!("勒索信（感染痕迹），疑似 {name} 家族 · 解密途径：{decryptor}"),
        ),
        None => ("勒索信".to_string(), "勒索信（感染痕迹）：这里的文件可能已被加密，先别支付，请到「加密文件还原」尝试恢复".to_string()),
    };
    Some(("Ransom.Note".into(), family, Severity::High, detail))
}

/// 加密前清场脚本：成批停掉备份 / 数据库 / 安全服务，或停服务的同时清日志（`text` 为规范化后的脚本）
pub(super) fn pre_encrypt_cleanup(text: &str) -> Option<Sig> {
    let verbs = decode_all(STOP_VERBS);
    let targets = decode_all(STOP_TARGETS);
    let mut hit: Vec<&str> = Vec::new();
    let mut commands = 0usize;
    for v in &verbs {
        for (i, _) in text.match_indices(v.as_str()) {
            // 命令参数：动词之后到下一个命令分隔符（最多 96 字节）
            let rest = &text[i + v.len()..];
            let end = rest
                .char_indices()
                .take_while(|(k, _)| *k < 96)
                .find(|(_, c)| matches!(c, '&' | ';' | '|'))
                .map(|(k, _)| k)
                .unwrap_or_else(|| rest.char_indices().nth(96).map(|(k, _)| k).unwrap_or(rest.len()));
            let arg = &rest[..end];
            if targets.iter().any(|t| arg.contains(t.as_str())) {
                commands += 1;
            }
            for t in &targets {
                if arg.contains(t.as_str()) && !hit.contains(&t.as_str()) {
                    hit.push(t.as_str());
                }
            }
        }
    }
    let wipe: Vec<String> = decode_all(LOG_WIPE).into_iter().filter(|w| text.contains(w.as_str())).collect();
    // 软件自身的升级脚本也会停几项自家服务（Veeam 停 Veeam + 自带 SQL）：要求成批（≥5 条命令、≥3 类）才算
    let mass = commands >= 5 && hit.len() >= 3;
    if !mass && (wipe.is_empty() || hit.is_empty()) {
        return None;
    }
    let mut what = format!("{commands} 条命令停止 {} 类关键服务（{}）", hit.len(), hit.join("、"));
    if !wipe.is_empty() {
        what.push_str(&format!("，并清除日志（{}）", wipe.iter().map(|w| w.trim()).collect::<Vec<_>>().join("、")));
    }
    Some((
        "Ransom.PreEncrypt.Cleanup".into(),
        "勒索加密前清场".into(),
        Severity::Critical,
        format!("脚本在加密前清场：{what}"),
    ))
}

/// 加密型勒索脚本
pub(super) fn script_encryptor(data: &[u8]) -> Option<Sig> {
    let text = normalize(data);
    let has = |list: &[&[u8]]| decode_all(list).iter().any(|n| text.contains(n.as_str()));
    if !(has(SCRIPT_WALK) && has(SCRIPT_CRYPT)) {
        return None;
    }
    // 必须有勒索信语句：只出现 bitcoin / monero 的大型 JS 包（图标名、假数据生成器）不算
    let bytes = text.as_bytes();
    let phrases = decoded(NOTE_PHRASES).into_iter().filter(|n| !word_hits(bytes, n).is_empty()).count();
    let pays = decoded(PAY_MARKERS).into_iter().filter(|n| !word_hits(bytes, n).is_empty()).count();
    if phrases == 0 || (phrases < 2 && pays == 0) {
        return None;
    }
    Some((
        "Ransom.Script.Encryptor".into(),
        "勒索脚本".into(),
        Severity::Critical,
        "脚本同时包含递归遍历文件、对称加密与勒索信文本".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macho(body: &[u8]) -> Vec<u8> {
        let mut v = vec![0xCF, 0xFA, 0xED, 0xFE];
        v.extend_from_slice(&[0u8; 60]);
        v.extend_from_slice(body);
        v
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn executable_with_embedded_note_is_ransomware() {
        let note = b"All your files have been encrypted! To decrypt your files send 0.1 Bitcoin to wallet.";
        let hit = embedded_note(&macho(note)).expect("应命中");
        assert_eq!(hit.0, "Ransom.Generic.EmbeddedNote");
        assert_eq!(hit.2, Severity::Critical);
    }

    #[test]
    fn utf16_note_in_pe_is_detected() {
        let mut pe = b"MZ".to_vec();
        pe.extend_from_slice(&[0u8; 62]);
        pe.extend(wide("YOUR FILES ARE ENCRYPTED. Do not try to decrypt them. Visit http://abc.onion"));
        assert!(embedded_note(&pe).is_some());
    }

    #[test]
    fn single_phrase_or_no_payment_is_not_enough() {
        // 安全软件 / 备份软件里常见的单句描述
        assert!(embedded_note(&macho(b"Protects against tools that encrypt files. Supports bitcoin donations.")).is_none());
        // 两句勒索信语句但没有付款渠道
        assert!(embedded_note(&macho(b"to recover your files use restore your files wizard")).is_none());
        // 不是可执行文件（文档、研究报告）
        assert!(embedded_note(b"All your files have been encrypted. Send bitcoin.").is_none());
    }

    #[test]
    fn concatenated_keyword_tables_are_not_a_note() {
        // 检测规则自身的关键词表：编译后首尾相接，不是自然语句
        let table = b"shadow copies have been deletedyour files have been encryptedall your files have been encryptedhow to restore your filesbitcoinbtcmoneroxmrwallet.oniontor browser";
        assert!(embedded_note(&macho(table)).is_none());
        // 语句与付款渠道相距很远（分散在不同模块的帮助文案里）
        let mut far = b"Your files are encrypted by FileVault. ".to_vec();
        far.extend(vec![b' '; 8192]);
        far.extend_from_slice(b" restore your files from backup. Pay with bitcoin.");
        assert!(embedded_note(&macho(&far)).is_none());
    }

    #[test]
    fn ransom_note_on_disk_is_traced_with_family() {
        let note = b"ATTENTION!\n\nDon't worry, you can return all your files!\nAll your files like photos, databases, documents and other important are encrypted with strongest encryption and unique key.\nThe only method of recovering files is to purchase decrypt tool and unique key for you.\nPrice of private key and decrypt software is $980. Do not rename encrypted files.\nPayment in bitcoin. Contact: support@freshmail.top";
        let hit = note_file(std::path::Path::new("/Users/demo/Documents/_readme.txt"), "txt", note).expect("应命中");
        assert_eq!(hit.0, "Ransom.Note");
        assert!(hit.1.contains("STOP"), "{}", hit.1);
        assert!(hit.3.contains("Emsisoft"), "{}", hit.3);
    }

    #[test]
    fn ordinary_readme_is_not_a_note() {
        let readme = b"Backup tool README\nThis tool helps you restore your files from Time Machine. Donations accepted in bitcoin.";
        assert!(note_file(std::path::Path::new("/x/README.txt"), "txt", readme).is_none());
        // 文件名没有勒索信线索：不读正文
        let note = b"All your files have been encrypted. To decrypt your files pay bitcoin.";
        assert!(note_file(std::path::Path::new("/x/chapter3.txt"), "txt", note).is_none());
    }

    #[test]
    fn mass_service_kill_before_encryption() {
        let bat = normalize(b"@echo off\r\nnet stop \"Veeam Backup Catalog Data Service\" /y\r\nnet stop MSSQLSERVER /y\r\nsc config SQLWriter start= disabled\r\ntaskkill /F /IM sqlservr.exe\r\nnet stop MSExchangeIS /y\r\n");
        let hit = pre_encrypt_cleanup(&bat).expect("应命中");
        assert_eq!(hit.0, "Ransom.PreEncrypt.Cleanup");
        assert!(hit.3.contains("veeam"), "{}", hit.3);
        // 停一个数据库服务 + 清日志：同样是清场
        let ps = normalize(b"Stop-Service -Name MSSQLSERVER -Force; wevtutil cl System; wevtutil cl Security");
        assert!(pre_encrypt_cleanup(&ps).unwrap().3.contains("wevtutil"));
    }

    #[test]
    fn routine_service_restart_is_benign() {
        // 运维常见：重启打印服务、停一个数据库做维护
        let ops = normalize(b"net stop spooler\r\nnet start spooler\r\nnet stop MSSQLSERVER\r\nrobocopy D:\\data E:\\bak /MIR\r\nnet start MSSQLSERVER\r\n");
        assert!(pre_encrypt_cleanup(&ops).is_none());
        // 单独清日志（日志轮转脚本）不算
        assert!(pre_encrypt_cleanup(&normalize(b"wevtutil cl Application")).is_none());
        // 备份软件升级：停自家服务与自带数据库
        let upgrade = normalize(b"net stop VeeamBackupSvc\r\nnet stop VeeamCatalogSvc\r\nnet stop MSSQL$VEEAMSQL2016\r\nmsiexec /i VeeamUpdate.msi /qn\r\n");
        assert!(pre_encrypt_cleanup(&upgrade).is_none());
    }

    #[test]
    fn js_bundle_with_only_currency_names_is_benign() {
        let js = br#"function walk(d){fs.readdirSync(d)} subfolders; crypto.createCipheriv("aes-256-cbc",k,iv); ["fa-bitcoin","fa-monero"]"#;
        assert!(script_encryptor(js).is_none());
    }

    #[test]
    fn encryptor_script_needs_walk_crypt_and_note() {
        let evil = br#"
$aes = [System.Security.Cryptography.Aes]::Create()
Get-ChildItem C:\Users -Recurse -Include *.docx | ForEach-Object {
  $e = $aes.CreateEncryptor(); # encrypt and rename
}
Set-Content README.txt "Your files have been encrypted. Pay 0.5 bitcoin."
"#;
        assert_eq!(script_encryptor(evil).unwrap().0, "Ransom.Script.Encryptor");
    }

    #[test]
    fn encrypted_backup_script_is_benign() {
        let backup = b"#!/bin/sh\nfind ~/Documents -type f | tar czf - -T - | openssl enc -aes-256-cbc -pbkdf2 -out /Volumes/backup/docs.tar.gz.enc\n";
        assert!(script_encryptor(backup).is_none());
    }
}

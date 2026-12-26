//! 钓鱼投递载体（对标卡巴斯基 / ESET 的「初始访问」附件检测）/ Phishing lure containers
//!
//! 近年钓鱼邮件已很少直接发 exe，而是用这些载体绕过邮件网关与浏览器的「网页标记」：
//! - PDF：打开即执行 JavaScript（/OpenAction、/AA + /JavaScript）、启动外部程序（/Launch）、内嵌可执行文件；
//!   脚本常藏在压缩流里，这里会解开 FlateDecode 流再看；
//! - HTML 走私：网页里塞一大段 Base64，用 Blob + 下载链接在浏览器里拼出 zip / iso / exe 并自动下载；
//! - OneNote：笔记里嵌入 hta / bat / vbs / exe，用「双击查看」诱导运行；
//! - ISO / IMG 镜像：里面放快捷方式或脚本，挂载后打开不会带网页标记（Qakbot、IcedID 惯用）。

use std::io::Read;

use super::*;

/// 交给本模块检查的扩展名
pub(super) const LURE_EXTS: &[&str] = &["pdf", "html", "htm", "shtml", "xhtml", "svg", "one", "iso", "img"];

/// 视为可执行的内部文件扩展名
const RUNNABLE: &[&str] = &[
    "lnk", "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi", "cpl", "dll",
];
const SCRIPTS: &[&str] = &["bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1"];

type Sig = (String, String, Severity, String);

fn sig(name: &str, severity: Severity, what: String) -> Option<Sig> {
    Some((name.into(), "钓鱼载体".into(), severity, what))
}

pub(super) fn lure_signature(ext: &str, data: &[u8]) -> Option<Sig> {
    match ext {
        "pdf" => pdf(data),
        "html" | "htm" | "shtml" | "xhtml" | "svg" => html_smuggling(data),
        "one" => onenote(data),
        "iso" | "img" => iso(data),
        _ => None,
    }
}

// ---------- PDF ----------

const MAX_STREAMS: usize = 64;
const MAX_INFLATE: u64 = 2 * 1024 * 1024;

fn pdf(data: &[u8]) -> Option<Sig> {
    let head = &data[..data.len().min(1024)];
    if !head.windows(5).any(|w| w == b"%PDF-") {
        return None;
    }
    // 只看 PDF 语法本身：字体、图片等流的二进制内容里随机字节也会凑出 /AA、/JS，必须排除
    let mut text = pdf_names(&outside_streams(data));
    for stream in object_streams(data) {
        text.push('\n');
        text.push_str(&pdf_names(&stream));
    }
    let auto = has_name(&text, "/OpenAction") || has_name(&text, "/AA");
    let js = has_name(&text, "/JavaScript") || has_name(&text, "/JS");
    let launch = has_name(&text, "/Launch");
    let embedded = has_name(&text, "/EmbeddedFile").then(|| embedded_runnable(&text.to_ascii_lowercase())).flatten();
    if launch {
        let sev = if auto { Severity::Critical } else { Severity::High };
        return sig("Trojan.PDF.Launch", sev, "PDF 含启动外部程序的动作（/Launch），打开或点击后会运行本机程序".into());
    }
    if let Some(name) = embedded {
        return sig("Trojan.PDF.EmbeddedExe", Severity::High, format!("PDF 里嵌着可执行文件 / 脚本（{name}），会诱导你打开附件"));
    }
    if js && auto {
        return sig("Trojan.PDF.AutoJS", Severity::High, "PDF 一打开就自动执行 JavaScript（/OpenAction + /JavaScript），常用于漏洞利用与跳转钓鱼".into());
    }
    None
}

/// PDF 名字对象可以用 #xx 转义（/J#61vaScript）躲关键字：解码还原。名字区分大小写，不转小写
fn pdf_names(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().min(1 << 20));
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == b'#' && i + 2 < data.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(data[i + 1]), hex(data[i + 2])) {
                out.push((h * 16 + l) as u8 as char);
                i += 3;
                continue;
            }
        }
        out.push(if b.is_ascii() { b as char } else { ' ' });
        i += 1;
    }
    out
}

/// 名字后面紧跟的不是字母数字才算命中（/JS 不能匹配 /JSFoo）
fn has_name(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let end = from + i + name.len();
        if bytes.get(end).map_or(true, |c| !c.is_ascii_alphanumeric()) {
            return true;
        }
        from = end;
    }
    false
}

fn embedded_runnable(text: &str) -> Option<String> {
    for ext in RUNNABLE {
        let pat = format!(".{ext})");
        if let Some(i) = text.find(&pat) {
            let start = text[..i].rfind('(').map(|p| p + 1).unwrap_or(i);
            return Some(text[start..i + pat.len() - 1].to_string());
        }
    }
    None
}

/// 去掉所有流的内容（stream … endstream 之间），只留对象字典等 PDF 语法
fn outside_streams(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().min(1 << 20));
    let mut pos = 0;
    while let Some(i) = find(&data[pos..], b"stream") {
        let kw = pos + i;
        out.extend_from_slice(&data[pos..kw]);
        pos = kw + 6;
        if kw >= 3 && &data[kw - 3..kw] == b"end" {
            continue;
        }
        pos = find(&data[pos..], b"endstream").map(|e| pos + e + 9).unwrap_or(data.len());
    }
    out.extend_from_slice(&data[pos..]);
    out
}

/// 解开压缩的对象流（/ObjStm）：PDF 1.5 起对象字典可以整体压缩进去，/JavaScript 常藏在这里；
/// 字体、图片等其它流是二进制内容，不解
fn object_streams(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while out.len() < MAX_STREAMS {
        let Some(i) = find(&data[pos..], b"stream") else { break };
        let kw = pos + i;
        pos = kw + 6;
        // 跳过 endstream
        if kw >= 3 && &data[kw - 3..kw] == b"end" {
            continue;
        }
        let dict = &data[kw.saturating_sub(512)..kw];
        let dict = &dict[dict.windows(3).rposition(|w| w == b"obj").unwrap_or(0)..];
        if find(dict, b"/ObjStm").is_none() || find(dict, b"FlateDecode").is_none() && find(dict, b"/Fl").is_none() {
            continue;
        }
        let mut start = pos;
        if data.get(start) == Some(&b'\r') {
            start += 1;
        }
        if data.get(start) == Some(&b'\n') {
            start += 1;
        }
        let end = find(&data[start..], b"endstream").map(|e| start + e).unwrap_or(data.len());
        let mut buf = Vec::new();
        let _ = flate2::read::ZlibDecoder::new(&data[start..end]).take(MAX_INFLATE).read_to_end(&mut buf);
        if !buf.is_empty() {
            out.push(buf);
        }
        pos = end;
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------- HTML 走私 ----------

pub(super) const SMUGGLE_MIN_B64: usize = 64 * 1024;

fn html_smuggling(data: &[u8]) -> Option<Sig> {
    let text = String::from_utf8_lossy(&data[..data.len().min(16 * 1024 * 1024)]).to_ascii_lowercase();
    let saves = text.contains("mssaveoropenblob")
        || text.contains("mssaveblob")
        || (text.contains("createobjecturl") && (text.contains(".download") || text.contains("download=") || text.contains("\"download\"")));
    if !saves || !(text.contains("new blob") || text.contains("blob(")) {
        return None;
    }
    let payload = longest_inline_base64(text.as_bytes());
    if payload < SMUGGLE_MIN_B64 {
        return None;
    }
    sig(
        "Trojan.HTML.Smuggling",
        Severity::High,
        format!("网页内嵌约 {} KB 的编码数据，并用 Blob 在浏览器里拼成文件自动下载（HTML 走私），常用来绕过邮件网关投递压缩包或镜像", payload * 3 / 4 / 1024),
    )
}

/// 最长的一段 Base64；图片 / 字体等 data: URI 不算（离线保存的网页里很常见）
fn longest_inline_base64(text: &[u8]) -> usize {
    let mut best = 0;
    let mut i = 0;
    while i < text.len() {
        if !is_b64(text[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && is_b64(text[i]) {
            i += 1;
        }
        let len = i - start;
        if len > best {
            let before = String::from_utf8_lossy(&text[start.saturating_sub(48)..start]);
            let media = ["data:image/", "data:font/", "data:application/font", "data:application/x-font", "data:audio/", "data:video/"];
            if !media.iter().any(|m| before.contains(m)) {
                best = len;
            }
        }
    }
    best
}

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

// ---------- OneNote ----------

const ONE_MAGIC: [u8; 16] = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
/// FileDataStoreObject 头 {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}；之后 cbLength(8) + unused(4) + reserved(8) 才是文件内容
const ONE_FILE_DATA: [u8; 16] = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

fn onenote(data: &[u8]) -> Option<Sig> {
    if !data.starts_with(&ONE_MAGIC) {
        return None;
    }
    let mut pos = 0;
    while let Some(i) = find(&data[pos..], &ONE_FILE_DATA) {
        let start = pos + i + 16 + 20;
        pos = pos + i + 16;
        let Some(body) = data.get(start..) else { break };
        if let Some(kind) = embedded_kind(&body[..body.len().min(4096)]) {
            return sig("Trojan.OneNote.Dropper", Severity::High, format!("OneNote 笔记里嵌着{kind}，诱导「双击查看」后会直接运行"));
        }
    }
    None
}

fn embedded_kind(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"MZ") {
        return Some("可执行程序");
    }
    if head.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return Some("快捷方式");
    }
    let low = String::from_utf8_lossy(head).to_ascii_lowercase();
    let t = low.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("<hta:") || (t.starts_with("<html") && low.contains("<script")) || low.contains("<hta:application") {
        return Some("HTA 网页程序");
    }
    if t.starts_with("@echo") || t.starts_with("echo off") || low.contains("\r\nstart ") || low.contains("cmd /c") {
        return Some("批处理脚本");
    }
    if low.contains("wscript.shell") || low.contains("createobject(") {
        return Some("VBScript / JScript 脚本");
    }
    if low.contains("powershell") || low.contains("invoke-expression") || low.contains("iex(") {
        return Some("PowerShell 脚本");
    }
    None
}

// ---------- ISO / IMG ----------

const SECTOR: usize = 2048;
const MAX_ENTRIES: usize = 4000;

fn iso(data: &[u8]) -> Option<Sig> {
    if data.get(0x8001..0x8006) != Some(b"CD001") {
        return None;
    }
    let files = iso_files(data);
    if files.is_empty() {
        return None;
    }
    let ext_of = |n: &str| n.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let lnk: Vec<&String> = files.iter().filter(|(n, _)| ext_of(n) == "lnk").map(|(n, _)| n).collect();
    if !lnk.is_empty() {
        let runnable = files.iter().filter(|(n, _)| RUNNABLE.contains(&ext_of(n).as_str())).count();
        return sig(
            "Trojan.ISO.Dropper",
            if runnable > lnk.len() { Severity::Critical } else { Severity::High },
            format!("镜像里放着快捷方式（{}），挂载后打开不会带网页标记，常用来绕过系统拦截运行木马", short_list(&lnk)),
        );
    }
    let root_scripts: Vec<&String> = files.iter().filter(|(n, depth)| *depth == 0 && SCRIPTS.contains(&ext_of(n).as_str())).map(|(n, _)| n).collect();
    if !root_scripts.is_empty() && files.len() <= 10 {
        return sig("Trojan.ISO.Dropper", Severity::High, format!("只有寥寥几个文件的镜像里放着脚本（{}），典型的钓鱼投递包", short_list(&root_scripts)));
    }
    None
}

fn short_list(names: &[&String]) -> String {
    let mut s: Vec<&str> = names.iter().take(3).map(|n| n.as_str()).collect();
    if names.len() > 3 {
        s.push("…");
    }
    s.join("、")
}

/// 列出镜像内的文件（文件名, 目录深度）；有 Joliet 扩展时用它的长文件名
fn iso_files(data: &[u8]) -> Vec<(String, usize)> {
    let mut root: Option<(u32, u32, bool)> = None;
    for n in 16..64 {
        let off = n * SECTOR;
        let Some(vd) = data.get(off..off + SECTOR) else { break };
        if &vd[1..6] != b"CD001" || vd[0] == 255 {
            break;
        }
        let rec = &vd[156..190];
        let extent = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]);
        let size = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]);
        let joliet = vd[0] == 2 && vd[88] == b'%' && vd[89] == b'/' && matches!(vd[90], b'@' | b'C' | b'E');
        if vd[0] == 1 && root.is_none() {
            root = Some((extent, size, false));
        }
        if joliet {
            root = Some((extent, size, true));
        }
    }
    let Some((extent, size, joliet)) = root else { return Vec::new() };
    let mut out = Vec::new();
    walk_dir(data, extent, size, joliet, 0, &mut out);
    out
}

fn walk_dir(data: &[u8], extent: u32, size: u32, joliet: bool, depth: usize, out: &mut Vec<(String, usize)>) {
    if depth > 4 || out.len() >= MAX_ENTRIES {
        return;
    }
    let start = extent as usize * SECTOR;
    let Some(dir) = data.get(start..start.saturating_add(size as usize).min(data.len())) else { return };
    let mut pos = 0;
    let mut subdirs = Vec::new();
    while pos < dir.len() && out.len() < MAX_ENTRIES {
        let len = dir[pos] as usize;
        if len == 0 {
            // 记录不跨扇区：跳到下一扇区
            pos = (pos / SECTOR + 1) * SECTOR;
            continue;
        }
        let Some(rec) = dir.get(pos..pos + len) else { break };
        pos += len;
        if rec.len() < 34 {
            continue;
        }
        let name_len = rec[32] as usize;
        let Some(raw) = rec.get(33..33 + name_len) else { continue };
        // . 与 .. 记录
        if name_len == 1 && (raw[0] == 0 || raw[0] == 1) {
            continue;
        }
        let name = if joliet {
            let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        let name = name.split(';').next().unwrap_or_default().trim_end_matches('.').to_string();
        let child_extent = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]);
        let child_size = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]);
        if rec[25] & 0x02 != 0 {
            if child_extent != extent {
                subdirs.push((child_extent, child_size));
            }
        } else {
            out.push((name, depth));
        }
    }
    for (e, s) in subdirs {
        walk_dir(data, e, s, joliet, depth + 1, out);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn pdf_auto_javascript_launch_and_embedded() {
        let auto_js = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF";
        assert_eq!(pdf(auto_js).unwrap().0, "Trojan.PDF.AutoJS");
        let launch = b"%PDF-1.4\n1 0 obj << /OpenAction << /S /Launch /F (cmd.exe) >> >> endobj";
        let s = pdf(launch).unwrap();
        assert_eq!((s.0.as_str(), s.2), ("Trojan.PDF.Launch", Severity::Critical));
        let emb = b"%PDF-1.4\n<< /Type /EmbeddedFile >> << /Type /Filespec /F (invoice.hta) >>";
        assert!(pdf(emb).unwrap().3.contains("invoice.hta"));
        // #xx 转义的名字
        let hex = b"%PDF-1.4\n<< /Open#41ction 2 0 R >> << /S /J#61vaScript /JS (x) >>";
        assert_eq!(pdf(hex).unwrap().0, "Trojan.PDF.AutoJS");
    }

    #[test]
    fn pdf_script_hidden_in_compressed_object_stream() {
        let body = deflate(b"<< /Type /Catalog /OpenAction 5 0 R >> << /S /JavaScript /JS (this.exportDataObject()) >>");
        let mut doc = b"%PDF-1.7\n3 0 obj << /Type /ObjStm /Filter /FlateDecode /Length 99 >>\nstream\n".to_vec();
        doc.extend_from_slice(&body);
        doc.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        assert_eq!(pdf(&doc).unwrap().0, "Trojan.PDF.AutoJS");
    }

    /// 真实误报回归（GarageBand 许可协议）：字体 / 图片流的二进制里凑出 /aa、/js 字样不算
    #[test]
    fn binary_stream_bytes_are_not_pdf_syntax() {
        let mut doc = b"%PDF-1.7\n4 0 obj << /Length 40 /Filter /FlateDecode /Subtype /Type1C >>\nstream\n".to_vec();
        doc.extend_from_slice(b"\x8f/aa \x01\x02/js)\xff/OpenAction /JavaScript\x00");
        doc.extend_from_slice(b"\nendstream\nendobj\n5 0 obj << /Length 9 /Filter /FlateDecode >>\nstream\n");
        doc.extend_from_slice(&deflate(b"<< /OpenAction 1 0 R >> << /S /JavaScript /JS (x) >>"));
        doc.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        assert!(pdf(&doc).is_none(), "非对象流的内容不应参与判定");
        assert!(pdf(b"%PDF-1.7\n<< /openaction 2 0 R >> << /s /javascript /js (x) >>").is_none(), "PDF 名字区分大小写");
    }

    #[test]
    fn pdf_forms_and_plain_documents_are_clean() {
        // 表单里的计算脚本没有自动触发：不报
        assert!(pdf(b"%PDF-1.7\n<< /AcroForm << /Fields [] >> >> << /S /JavaScript /JS (calc()) >>").is_none());
        assert!(pdf(b"%PDF-1.7\n<< /Type /Catalog /Pages 2 0 R /JSFoo 1 >>").is_none());
        assert!(pdf(b"not a pdf /OpenAction /JavaScript").is_none());
    }

    #[test]
    fn html_smuggling_needs_blob_download_and_big_payload() {
        let payload = "UEsDBBQ".repeat(SMUGGLE_MIN_B64 / 7 + 10);
        let page = format!("<script>var d=atob('{payload}');var b=new Blob([d]);var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='invoice.zip';a.click();</script>");
        assert_eq!(html_smuggling(page.as_bytes()).unwrap().0, "Trojan.HTML.Smuggling");
        // 离线保存的网页：大图是 data:image，不算
        let saved = format!("<img src=\"data:image/png;base64,{payload}\"><script>a.href=URL.createObjectURL(new Blob([x]));a.download='a.csv'</script>");
        assert!(html_smuggling(saved.as_bytes()).is_none());
        // 只有导出功能没有大段载荷：普通网页应用
        assert!(html_smuggling(b"<script>a.href=URL.createObjectURL(new Blob([csv]));a.download='r.csv'</script>").is_none());
    }

    #[test]
    fn onenote_embedded_payloads() {
        let mut one = ONE_MAGIC.to_vec();
        one.extend_from_slice(&[0u8; 64]);
        one.extend_from_slice(&ONE_FILE_DATA);
        one.extend_from_slice(&[0u8; 20]);
        one.extend_from_slice(b"<HTA:APPLICATION id=x><script>new ActiveXObject('WScript.Shell').Run('cmd')</script>");
        assert!(onenote(&one).unwrap().3.contains("HTA"));
        // 嵌入图片：正常笔记
        let mut img = ONE_MAGIC.to_vec();
        img.extend_from_slice(&ONE_FILE_DATA);
        img.extend_from_slice(&[0u8; 20]);
        img.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        assert!(onenote(&img).is_none());
    }

    /// 构造最小 ISO9660：PVD 在 16 扇区、终止符在 17 扇区，根目录在 20 扇区，子目录在 21 扇区
    pub(crate) fn build_iso(root: &[(&str, bool)], sub: &[&str]) -> Vec<u8> {
        let mut img = vec![0u8; 24 * SECTOR];
        let record = |name: &[u8], extent: u32, size: u32, dir: bool| -> Vec<u8> {
            let len = 33 + name.len() + (name.len() + 1) % 2;
            let mut r = vec![0u8; len];
            r[0] = len as u8;
            r[2..6].copy_from_slice(&extent.to_le_bytes());
            r[10..14].copy_from_slice(&size.to_le_bytes());
            r[25] = if dir { 2 } else { 0 };
            r[32] = name.len() as u8;
            r[33..33 + name.len()].copy_from_slice(name);
            r
        };
        let pvd = 16 * SECTOR;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        img[pvd + 156..pvd + 190].copy_from_slice(&record(&[0], 20, SECTOR as u32, true)[..34]);
        img[17 * SECTOR] = 255;
        img[17 * SECTOR + 1..17 * SECTOR + 6].copy_from_slice(b"CD001");
        let mut dir = record(&[0], 20, SECTOR as u32, true);
        dir.extend(record(&[1], 20, SECTOR as u32, true));
        for (name, is_dir) in root {
            dir.extend(record(name.as_bytes(), if *is_dir { 21 } else { 22 }, if *is_dir { SECTOR as u32 } else { 10 }, *is_dir));
        }
        img[20 * SECTOR..20 * SECTOR + dir.len()].copy_from_slice(&dir);
        let mut sdir = record(&[0], 21, SECTOR as u32, true);
        sdir.extend(record(&[1], 20, SECTOR as u32, true));
        for name in sub {
            sdir.extend(record(name.as_bytes(), 22, 10, false));
        }
        img[21 * SECTOR..21 * SECTOR + sdir.len()].copy_from_slice(&sdir);
        img
    }

    #[test]
    fn iso_with_shortcut_or_scripts_is_flagged() {
        let qbot = build_iso(&[("INVOICE.LNK;1", false), ("DATA", true)], &["LOADER.DLL;1", "RUN.CMD;1"]);
        let files = iso_files(&qbot);
        assert!(files.contains(&("LOADER.DLL".into(), 1)), "{files:?}");
        let s = iso(&qbot).unwrap();
        assert_eq!((s.0.as_str(), s.2), ("Trojan.ISO.Dropper", Severity::Critical));
        assert!(s.3.contains("INVOICE.LNK"));
        let script = build_iso(&[("README.TXT;1", false), ("OPEN.VBS;1", false)], &[]);
        assert_eq!(iso(&script).unwrap().2, Severity::High);
    }

    #[test]
    fn installer_isos_are_clean() {
        let mut names: Vec<String> = (0..30).map(|i| format!("FILE{i}.CAB;1")).collect();
        names.push("SETUP.EXE;1".into());
        names.push("AUTORUN.INF;1".into());
        let root: Vec<(&str, bool)> = names.iter().map(|n| (n.as_str(), false)).collect();
        assert!(iso(&build_iso(&root, &[])).is_none());
        assert!(iso(b"not an iso").is_none());
    }
}

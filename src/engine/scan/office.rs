//! Office 宏病毒：从 .doc / .xls / .ppt（OLE）与 .docm 等文档的 vbaProject.bin 中
//! 找出 VBA 源码压缩容器，按 MS-OVBA 解压后检查「自动执行 + 下载 / 执行命令」组合

use super::*;

/// 每个文件最多解压的模块数与总字节数
const MAX_MODULES: usize = 32;
const MAX_SOURCE: usize = 4 * 1024 * 1024;

/// 会携带 VBA 宏的 Office 扩展名
pub(super) const MACRO_EXTS: &[&str] =
    &["doc", "dot", "xls", "xlt", "xla", "ppt", "pps", "pot", "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppsm", "potm"];

/// MS-OVBA 2.4.1 压缩容器解压；`src` 以签名字节 0x01 开头
pub(super) fn decompress(src: &[u8]) -> Option<Vec<u8>> {
    if src.first() != Some(&1) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 1;
    while pos + 2 <= src.len() && out.len() < MAX_SOURCE {
        let header = u16::from_le_bytes([src[pos], src[pos + 1]]);
        if (header >> 12) & 0b111 != 0b011 {
            break;
        }
        let chunk_end = (pos + (header & 0x0FFF) as usize + 3).min(src.len());
        let mut p = pos + 2;
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            // 未压缩块：固定 4096 字节
            out.extend_from_slice(&src[p..(p + 4096).min(src.len())]);
            pos = (p + 4096).min(src.len());
            continue;
        }
        while p < chunk_end {
            let flags = src[p];
            p += 1;
            for bit in 0..8 {
                if p >= chunk_end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    out.push(src[p]);
                    p += 1;
                } else {
                    if p + 2 > chunk_end {
                        return Some(out);
                    }
                    let token = u16::from_le_bytes([src[p], src[p + 1]]);
                    p += 2;
                    let diff = out.len() - chunk_start;
                    let mut bits = 0u32;
                    while (1usize << bits) < diff {
                        bits += 1;
                    }
                    let bits = bits.clamp(4, 12);
                    let len_mask = 0xFFFFu16 >> bits;
                    let length = (token & len_mask) as usize + 3;
                    let offset = (token >> (16 - bits)) as usize + 1;
                    if offset > diff {
                        return Some(out);
                    }
                    let from = out.len() - offset;
                    for i in 0..length {
                        let b = out[from + i];
                        out.push(b);
                    }
                }
            }
        }
        pos = chunk_end;
    }
    Some(out)
}

/// 文件中所有 VBA 模块源码（小写）
pub(super) fn vba_source(data: &[u8]) -> String {
    let mut text = String::new();
    // 模块源码以「Attribute VB_Name」开头：压缩后是 0x01 + 两字节块头 + 标志字节 0x00 + "Attribut"
    for (n, i) in memchr::memmem::find_iter(data, b"\x00Attribut").enumerate() {
        if n >= MAX_MODULES || text.len() >= MAX_SOURCE {
            break;
        }
        let Some(start) = i.checked_sub(3) else { continue };
        if let Some(src) = decompress(&data[start..]) {
            text.push_str(&String::from_utf8_lossy(&src).to_ascii_lowercase());
            text.push('\n');
        }
    }
    text
}

/// 宏病毒判定：必须有自动执行入口，且同时下载文件或执行系统命令，避免把普通办公宏当病毒
pub(super) fn judge(src: &str) -> Option<(String, String, Severity, String)> {
    if src.is_empty() {
        return None;
    }
    let auto = macro_auto().iter().find(|k| src.contains(k.as_str()))?;
    let exec = macro_exec().iter().find(|k| src.contains(k.as_str()));
    let fetch = macro_fetch().iter().find(|k| src.contains(k.as_str()));
    let (name, what) = match (fetch, exec) {
        (Some(f), Some(e)) => ("Trojan.Macro.Downloader", format!("下载文件（{}）并执行（{}）", f.trim_end_matches('('), e.trim_end_matches('('))),
        (Some(f), None) => ("Trojan.Macro.Downloader", format!("下载文件（{}）", f.trim_end_matches('('))),
        (None, Some(e)) => ("Trojan.Macro.Exec", format!("执行系统命令（{}）", e.trim_end_matches('('))),
        (None, None) => return None,
    };
    Some((
        name.into(),
        "宏病毒".into(),
        Severity::High,
        format!("文档打开时自动运行宏（{}），宏会{what}", auto.trim_end_matches('(')),
    ))
}

/// 文档宏检查入口
pub(super) fn macro_signature(path: &Path, ext: &str, data: &[u8]) -> Option<(String, String, Severity, String)> {
    let vba_bin = path.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("vbaproject.bin"));
    if !vba_bin && !MACRO_EXTS.contains(&ext) {
        return None;
    }
    judge(&vba_source(data))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn decompress_literals() {
        // MS-OVBA 3.2.1 示例：无可压缩内容
        let c = [
            0x01, 0x19, 0xB0, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x69, 0x6A, 0x6B, 0x6C, 0x6D,
            0x6E, 0x6F, 0x70, 0x00, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x2E,
        ];
        assert_eq!(decompress(&c).unwrap(), b"abcdefghijklmnopqrstuv.");
    }

    #[test]
    fn decompress_copy_tokens() {
        // MS-OVBA 3.2.2 示例：含复制标记
        let c = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66, 0x00, 0x70, 0x61, 0x67,
            0x68, 0x69, 0x6A, 0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00, 0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02,
            0x70, 0x04, 0x10, 0x72, 0x73, 0x74, 0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        assert_eq!(
            String::from_utf8(decompress(&c).unwrap()).unwrap(),
            "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
    }

    /// 测试用「压缩」：全部按字面量写入未压缩容器之外的压缩块格式（每 8 字节一个 0x00 标志）
    pub(crate) fn pack_literal(text: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for chunk in text.chunks(8) {
            body.push(0);
            body.extend_from_slice(chunk);
        }
        assert!(body.len() + 2 <= 4098);
        let header = 0xB000u16 | (body.len() as u16 + 2 - 3);
        let mut out = vec![0x01];
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn finds_auto_downloader_macro_in_ole_bytes() {
        let src = b"Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\nSet x = CreateObject(\"MSXML2.XMLHTTP\")\r\nShell \"cmd /c start %TEMP%\\a.exe\"\r\nEnd Sub\r\n";
        let mut doc = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        doc.extend(std::iter::repeat(0u8).take(600));
        doc.extend(pack_literal(src));
        doc.extend(std::iter::repeat(0u8).take(100));
        let hit = macro_signature(Path::new("发票.doc"), "doc", &doc).expect("应检出宏病毒");
        assert_eq!(hit.0, "Trojan.Macro.Downloader");
        assert!(hit.3.contains("autoopen"), "{}", hit.3);
    }

    #[test]
    fn ordinary_macro_is_clean() {
        // 自动执行但只做排版 / 计算的宏不报
        let src = b"Attribute VB_Name = \"Module1\"\r\nSub Workbook_Open()\r\nRange(\"A1\").Value = Now\r\nEnd Sub\r\n";
        let doc = pack_literal(src);
        assert!(macro_signature(Path::new("a.xlsm"), "xlsm", &[vec![0u8; 8], doc.clone()].concat()).is_none());
        // 有下载但没有自动执行入口也不报
        let src2 = b"Attribute VB_Name = \"Module1\"\r\nSub Fetch()\r\nURLDownloadToFile 0, u, p, 0, 0\r\nEnd Sub\r\n";
        assert!(macro_signature(Path::new("a.xls"), "xls", &[vec![0u8; 8], pack_literal(src2)].concat()).is_none());
        // 非文档扩展名不检查
        assert!(macro_signature(Path::new("a.txt"), "txt", &doc).is_none());
    }
}

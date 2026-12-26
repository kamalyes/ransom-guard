//! 文本工具 / Text helpers

/// 耗时的中文写法：不到 1 秒、12 秒、3 分 05 秒、1 小时 02 分
pub fn fmt_elapsed(ms: u64) -> String {
    let s = ms / 1000;
    if s == 0 {
        if ms == 0 { "0 秒".into() } else { "不到 1 秒".into() }
    } else if s < 60 {
        format!("{s} 秒")
    } else if s < 3600 {
        format!("{} 分 {:02} 秒", s / 60, s % 60)
    } else {
        format!("{} 小时 {:02} 分", s / 3600, s % 3600 / 60)
    }
}

/// 截断长文本（按字符，避免截断 UTF-8）
pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

/// 从左侧截断长文本，保留尾部（例如文件路径末尾的文件名）
pub fn truncate_left(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out = String::from('…');
        out.extend(s.chars().skip(count - max_chars));
        out
    }
}

/// 取末尾若干字符并去掉首尾空白（用于截取命令输出的最后几行）
pub fn tail_trimmed(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.trim().to_string();
    }
    chars[chars.len() - max_chars..]
        .iter()
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_keeps_short_text() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn truncate_by_chars_with_ellipsis() {
        assert_eq!(truncate("你好世界abc", 4), "你好世界…");
        assert_eq!(truncate("abc", 3), "abc");
    }

    #[test]
    fn truncate_left_keeps_tail() {
        assert_eq!(truncate_left("/tmp/a/b.json", 20), "/tmp/a/b.json");
        assert_eq!(truncate_left("/Users/a/b.json", 8), "…a/b.json");
    }
}

//! 文本工具 / Text helpers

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
}

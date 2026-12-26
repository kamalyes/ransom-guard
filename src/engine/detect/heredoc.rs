//! Shell heredoc 正文剔除 / Strip heredoc bodies from shell command lines
//!
//! `sh -c "python3 - <<'EOF' … EOF"` 里 heredoc 的正文是喂给子程序的数据，不是 Shell 要执行的命令：
//! 编辑安全规则、写测试时正文里常出现 rclone、mimikatz 之类字样，整段匹配会误报。
//! 子程序真正执行的东西会作为独立进程再过一遍规则，剔除正文不会漏检。
//!
//! `ps` 显示的命令行把换行写成字面的 `\012`，两种写法都按换行处理；
//! 经 `eval '…'` 包裹后分隔符会写成 `'"'"'EOF'"'"'`，去掉引号即可还原。

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];

/// 是否为 Shell 进程
pub fn is_shell(name: &str) -> bool {
    SHELLS.contains(&name.trim_end_matches(".exe"))
}

/// 剔除 heredoc 正文；没有 heredoc 时返回 None
pub fn strip(cmd: &str) -> Option<String> {
    if !cmd.contains("<<") {
        return None;
    }
    let text = cmd.replace("\\012", "\n");
    let mut out: Vec<&str> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let mut stripped = false;
    for line in text.split('\n') {
        if let Some(delim) = pending.first() {
            if unquote(line.trim()) == *delim {
                pending.remove(0);
            }
            stripped = true;
            continue;
        }
        out.push(line);
        pending.extend(delimiters(line));
    }
    stripped.then(|| out.join("\n"))
}

/// 一行里所有 heredoc 的分隔符（`<<EOF`、`<<-EOF`、`<< 'EOF'`；`<<<` 是 here-string，不算）
fn delimiters(line: &str) -> Vec<String> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'<' && b[i + 1] == b'<' && (i == 0 || b[i - 1] != b'<') && b.get(i + 2) != Some(&b'<') {
            let mut j = i + 2;
            if b.get(j) == Some(&b'-') {
                j += 1;
            }
            while b.get(j) == Some(&b' ') {
                j += 1;
            }
            let start = j;
            while j < b.len() && !matches!(b[j], b' ' | b'\t' | b';' | b'|' | b'&' | b')' | b'>' | b'<') {
                j += 1;
            }
            let delim = unquote(&line[start..j]);
            if !delim.is_empty() {
                out.push(delim);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

fn unquote(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_body_of_eval_wrapped_heredoc() {
        // 真实误报：编辑测试代码的命令，正文里出现 rclone 与 mega
        let cmd = r#"/bin/zsh -c source /x.sh 2>/dev/null || true && eval 'cd /w; python3 - <<'"'"'EOF'"'"'\012p='"'"'a.rs'"'"'\012s=s.replace("rclone.exe copy C:\\Finance mega:loot --transfers 32")\012EOF\012cargo test -q --lib' < /dev/null"#;
        let out = strip(cmd).expect("应剔除");
        assert!(!out.contains("mega:loot"), "{out}");
        assert!(out.contains("python3 -") && out.contains("cargo test"), "{out}");
    }

    #[test]
    fn handles_real_newlines_dash_and_multiple() {
        let cmd = "cat <<-A > x\n\tmimikatz\n\tA\ncat << \"B\"\nrclone mega:\nB\necho done";
        assert_eq!(strip(cmd).unwrap(), "cat <<-A > x\ncat << \"B\"\necho done");
    }

    #[test]
    fn leaves_commands_without_heredoc() {
        assert!(strip("rclone copy /data mega:loot").is_none());
        assert!(strip("bash -c 'grep x <<< \"$v\"'").is_none(), "here-string 不是 heredoc");
    }

    #[test]
    fn unterminated_body_is_dropped() {
        assert_eq!(strip("sh -c 'cat <<EOF\nrclone mega:").unwrap(), "sh -c 'cat <<EOF");
    }
}

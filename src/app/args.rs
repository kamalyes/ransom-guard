//! 命令行参数与环境变量帮助 / CLI flag and env helpers

/// 读取 `--flag value` 形式的参数值
pub fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

/// 是否存在布尔开关
pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// 读取可选字符串参数：参数优先，其次环境变量，空白视为未设置
pub fn opt_value(args: &[String], flag: &str, env_key: &str) -> Option<String> {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// 参数优先，其次环境变量，最后默认值
pub fn arg_or_env(args: &[String], flag: &str, env_key: &str, default: &str) -> String {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| default.to_string())
}

/// 读取整数值参数/环境变量
pub fn arg_u64_or_env(args: &[String], flag: &str, env_key: &str, default: u64) -> u64 {
    flag_value(args, flag)
        .or_else(|| std::env::var(env_key).ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let args: Vec<String> = ["--listen", "127.0.0.1:0", "--token", "abc"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(flag_value(&args, "--listen").as_deref(), Some("127.0.0.1:0"));
        assert_eq!(flag_value(&args, "--token").as_deref(), Some("abc"));
        assert_eq!(flag_value(&args, "--missing"), None);
        assert!(has_flag(&args, "--token"));
        assert!(!has_flag(&args, "--demo"));
        assert_eq!(arg_u64_or_env(&args, "--missing", "RG_TEST_NO_ENV_XYZ", 7), 7);
    }
}

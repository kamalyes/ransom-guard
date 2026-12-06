//! 持久化路径判定 / Persistence path matching

use std::path::Path;

/// 是否为 launchd 持久化目录下的 plist
pub fn is_persistence_path(p: &Path) -> bool {
    if p.extension().and_then(|e| e.to_str()) != Some("plist") {
        return false;
    }
    let s = p.to_string_lossy();
    s.contains("/Library/LaunchAgents/")
        || s.contains("/Library/LaunchDaemons/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_path_matching() {
        assert!(is_persistence_path(Path::new(
            "/Library/LaunchDaemons/com.evil.agent.plist"
        )));
        assert!(is_persistence_path(Path::new(
            "/Users/a/Library/LaunchAgents/com.evil.plist"
        )));
        assert!(!is_persistence_path(Path::new("/Users/a/foo.plist")));
        assert!(!is_persistence_path(Path::new(
            "/Library/LaunchDaemons/readme.txt"
        )));
    }
}

//! 动态库注入检测（对标 Objective-See、Jamf Protect 的 DYLD 环境变量注入告警）/ DYLD injection
//!
//! 木马通过 `DYLD_INSERT_LIBRARIES` 把自己的 dylib 塞进别的进程（键盘记录、窃取浏览器会话、劫持登录），
//! 这个变量藏在进程环境里，命令行上看不到；新版 macOS 也不再让普通程序读别的进程的环境变量，
//! 由 ESF helper 在进程启动（NOTIFY_EXEC）时取出 DYLD_* 变量回传，这里定级：
//! - 注入的库在临时 / 下载 / 隐藏目录，或库文件已被删掉（注入后自删痕迹）：严重；
//! - 其它位置的不明库：高危；
//! - Homebrew 等包管理器装的库（proxychains、libfaketime 一类开发工具）：中危，提示即可；
//! - Xcode 调试、内存检测（libgmalloc、sanitizer）与系统库：不报。
//!
//! `DYLD_LIBRARY_PATH` / `DYLD_FRAMEWORK_PATH` 指向可疑目录时同样告警：同名库会被优先从那里加载。

use crate::domain::Severity;

/// 一次注入发现
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    pub variable: String,
    pub library: String,
    pub severity: Severity,
    pub why: String,
}

/// 调试器与系统自带的注入：Xcode 视图调试、主线程检查器、内存检测
const BENIGN: &[&str] = &[
    "/applications/xcode", "/library/developer/", "/usr/lib/", "/system/", "libclang_rt.", "/xcode.app/",
];

/// 包管理器目录：用户自己装的开发工具
const PACKAGE_DIRS: &[&str] = &["/opt/homebrew/", "/usr/local/", "/opt/local/", "/nix/store/"];

const SEARCH_PATH_VARS: &[&str] = &["DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH"];

/// 按环境变量判定注入（纯函数便于测试；`exists` 由调用方注入以便测试「库已删除」）
pub fn judge(env: &[String], exists: impl Fn(&str) -> bool) -> Vec<Injection> {
    let mut out = Vec::new();
    for entry in env {
        let Some((key, value)) = entry.split_once('=') else { continue };
        if key == "DYLD_INSERT_LIBRARIES" {
            for lib in value.split(':').map(str::trim).filter(|l| !l.is_empty()) {
                if let Some((severity, why)) = rate_library(lib, &exists) {
                    out.push(Injection { variable: key.into(), library: lib.into(), severity, why });
                }
            }
        } else if SEARCH_PATH_VARS.contains(&key) {
            for dir in value.split(':').map(str::trim).filter(|d| !d.is_empty()) {
                let probe = format!("{}/x", dir.trim_end_matches('/'));
                if crate::util::file::shady_location(&probe) {
                    out.push(Injection {
                        variable: key.into(),
                        library: dir.into(),
                        severity: Severity::High,
                        why: "库搜索路径指向临时 / 下载 / 隐藏目录，同名库会被优先从这里加载".into(),
                    });
                }
            }
        }
    }
    out
}

fn rate_library(lib: &str, exists: &impl Fn(&str) -> bool) -> Option<(Severity, String)> {
    let low = lib.to_ascii_lowercase();
    if BENIGN.iter().any(|b| low.contains(b)) {
        return None;
    }
    if crate::util::file::shady_location(&low) {
        return Some((Severity::Critical, "注入的库放在临时 / 下载 / 隐藏目录".into()));
    }
    if !exists(lib) {
        return Some((Severity::Critical, "注入的库文件已被删除，常见于注入后自删痕迹".into()));
    }
    if PACKAGE_DIRS.iter().any(|d| low.starts_with(d)) {
        return Some((Severity::Medium, "包管理器安装的库被注入进程（proxychains、libfaketime 等工具会这样用）".into()));
    }
    Some((Severity::High, "进程被注入了不明动态库".into()))
}

pub fn title(inj: &Injection) -> &'static str {
    if inj.variable == "DYLD_INSERT_LIBRARIES" {
        "动态库注入（DYLD_INSERT_LIBRARIES）"
    } else {
        "动态库搜索路径劫持"
    }
}

pub fn detail(pid: u32, exe: &str, inj: &Injection) -> String {
    format!("PID {pid} | {exe} | {}={} | {}", inj.variable, inj.library, inj.why)
}

pub fn attack(_inj: &Injection) -> Vec<String> {
    vec!["T1574.006".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_injected_libraries() {
        let yes = |_: &str| true;
        let env = |s: &str| vec![s.to_string()];
        let v = judge(&env("DYLD_INSERT_LIBRARIES=/private/tmp/.k/hook.dylib"), yes);
        assert_eq!(v[0].severity, Severity::Critical);
        assert_eq!(judge(&env("DYLD_INSERT_LIBRARIES=/Users/a/Library/Application Support/x/libx.dylib"), yes)[0].severity, Severity::High);
        assert_eq!(judge(&env("DYLD_INSERT_LIBRARIES=/Users/a/lib/gone.dylib"), |_| false)[0].severity, Severity::Critical);
        assert_eq!(judge(&env("DYLD_INSERT_LIBRARIES=/opt/homebrew/lib/libproxychains4.dylib"), yes)[0].severity, Severity::Medium);
        // 冒号分隔多个库，各自判定
        assert_eq!(judge(&env("DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib:/tmp/x.dylib"), yes).len(), 1);
    }

    #[test]
    fn ignores_debuggers_and_normal_env() {
        let yes = |_: &str| true;
        for v in [
            "DYLD_INSERT_LIBRARIES=/Applications/Xcode.app/Contents/Developer/usr/lib/libMainThreadChecker.dylib",
            "DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib",
            "DYLD_INSERT_LIBRARIES=/opt/homebrew/opt/llvm/lib/clang/17/lib/darwin/libclang_rt.asan_osx_dynamic.dylib",
            "DYLD_LIBRARY_PATH=/opt/homebrew/lib",
            "PATH=/tmp/bin:/usr/bin",
            "DYLD_INSERT_LIBRARIES=",
        ] {
            assert!(judge(&[v.to_string()], yes).is_empty(), "{v}");
        }
        let v = judge(&["DYLD_LIBRARY_PATH=/Users/a/.cache/lib".to_string()], yes);
        assert_eq!(v[0].severity, Severity::High);
        assert_eq!(title(&v[0]), "动态库搜索路径劫持");
    }
}

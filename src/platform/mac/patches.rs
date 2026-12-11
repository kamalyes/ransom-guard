//! macOS 系统更新扫描与安装 / macOS software update scan & install
//!
//! 扫描使用 `/usr/sbin/softwareupdate --list`，安装使用
//! `/usr/sbin/softwareupdate --install --all --agree-to-license`（需要管理员 / root 权限）。

use std::process::{Command, Stdio};

use crate::core::util::text::truncate;
use crate::model::{PatchInstall, PatchScan};

/// 解析 `softwareupdate --list` 输出中的更新 Label 列表
fn parse_softwareupdate_list(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        let label = t
            .strip_prefix("* Label:")
            .or_else(|| t.strip_prefix("Label:"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(l) = label {
            if !out.iter().any(|x| x == l) {
                out.push(l.to_string());
            }
        }
    }
    out
}

/// 统计输出中安装动作条目数量
fn count_installed_markers(output: &str) -> usize {
    let mut seen: Vec<String> = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t
            .strip_prefix("Installing ")
            .or_else(|| t.strip_prefix("installing "))
        {
            let name = rest.trim().trim_end_matches("...").trim();
            if !name.is_empty() && !seen.iter().any(|x| x == name) {
                seen.push(name.to_string());
            }
        }
    }
    seen.len()
}

/// 扫描 macOS 可用系统更新
pub fn scan_patches() -> Result<PatchScan, String> {
    let out = Command::new("/usr/sbin/softwareupdate")
        .arg("--list")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行 softwareupdate --list 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "扫描系统更新失败 (exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(detail, 200)
        ));
    }
    let all = parse_softwareupdate_list(&stdout);
    let total = all.len();
    let mut updates = all;
    updates.truncate(20);
    let summary = if total == 0 {
        "未发现可用系统更新".to_string()
    } else {
        format!("发现 {total} 个可用系统更新")
    };
    Ok(PatchScan {
        total,
        updates,
        summary,
    })
}

/// 安装 macOS 全部可用系统更新（需 root / 管理员权限）
pub fn install_patches() -> Result<PatchInstall, String> {
    let out = Command::new("/usr/sbin/softwareupdate")
        .args(["--install", "--all", "--agree-to-license"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行 softwareupdate --install 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "安装系统更新失败（需管理员 / root 权限）(exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(detail, 220)
        ));
    }
    let combined = format!("{stdout}\n{stderr}");
    let low = combined.to_ascii_lowercase();
    let installed = count_installed_markers(&combined);
    let reboot_required = low.contains("restart") || low.contains("reboot");
    let last_line = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .last()
        .unwrap_or("");
    let summary = if installed > 0 {
        format!(
            "已安装 {installed} 个更新{}",
            if reboot_required {
                "，需要重启生效"
            } else {
                ""
            }
        )
    } else if low.contains("no new software") || low.contains("no updates") {
        "未发现可安装的更新".to_string()
    } else if last_line.is_empty() {
        "系统更新命令已完成".to_string()
    } else {
        format!("系统更新命令已完成：{}", truncate(last_line, 160))
    };
    Ok(PatchInstall {
        installed,
        reboot_required,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_softwareupdate_output_labels() {
        let sample = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sequoia 15.6.1-24G90\n\tTitle: macOS Sequoia 15.6.1, Version: 15.6.1, Size: 1234KiB, Recommended: YES, Action: restart,\n* Label: Command Line Tools for Xcode-16.2\n\tTitle: Command Line Tools for Xcode, Version: 16.2,\n";
        let list = parse_softwareupdate_list(sample);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], "macOS Sequoia 15.6.1-24G90");
        assert_eq!(list[1], "Command Line Tools for Xcode-16.2");
        assert!(parse_softwareupdate_list("No new software available.\n").is_empty());
    }

    #[test]
    fn parse_install_markers() {
        let out = "Installing macOS Sequoia 15.6.1...\nInstalling macOS Sequoia 15.6.1...\nInstalling Command Line Tools...\nYou must restart your computer.\n";
        assert_eq!(count_installed_markers(out), 2);
    }
}

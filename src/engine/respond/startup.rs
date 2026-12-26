//! 启动项禁用 / 恢复（对标火绒「启动项管理」、Sysinternals Autoruns）/ Autostart disable & restore
//!
//! 所有禁用（用户手动、启动项防护自动）都记录到数据目录 `startup_disabled.json`，
//! 记录里保存原始启动项与备份文件，随时可以一键恢复。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::detect::startup_watch::StartupItem;

/// 一条禁用记录
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Disabled {
    pub item: StartupItem,
    /// 文件类启动项移到的备份位置
    pub backup: Option<String>,
    pub time: String,
    /// 是否由启动项防护自动禁用
    pub auto: bool,
}

fn dir() -> PathBuf {
    crate::config::paths::config_dir()
}

fn store_path(dir: &Path) -> PathBuf {
    dir.join("startup_disabled.json")
}

fn load_in(dir: &Path) -> Vec<Disabled> {
    std::fs::read(store_path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_in(dir: &Path, list: &[Disabled]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let b = serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?;
    std::fs::write(store_path(dir), b).map_err(|e| format!("保存禁用记录失败: {e}"))
}

/// 全部禁用记录（最新在前）
pub fn disabled() -> Vec<Disabled> {
    let mut v = load_in(&dir());
    v.reverse();
    v
}

/// 当前全部启动项（含计划任务）
pub fn list() -> Vec<StartupItem> {
    let mut v = crate::platform::startup::quick_items();
    v.extend(crate::platform::startup::task_items());
    v
}

/// 禁用并记录
pub fn disable(item: &StartupItem, auto: bool) -> Result<(), String> {
    disable_in(&dir(), item, auto)
}

/// 按启动项 key 恢复
pub fn restore(key: &str) -> Result<StartupItem, String> {
    restore_in(&dir(), key)
}

fn disable_in(dir: &Path, item: &StartupItem, auto: bool) -> Result<(), String> {
    if item.is_self() {
        return Err("这是 Ransom Guard 自己的启动项".into());
    }
    let backup = crate::platform::startup::disable(item, &dir.join("startup-disabled"))?;
    let mut list = load_in(dir);
    list.retain(|d| d.item.key() != item.key());
    list.push(Disabled {
        item: item.clone(),
        backup: backup.map(|p| p.display().to_string()),
        time: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        auto,
    });
    if list.len() > 200 {
        list.drain(..list.len() - 200);
    }
    save_in(dir, &list)
}

fn restore_in(dir: &Path, key: &str) -> Result<StartupItem, String> {
    let mut list = load_in(dir);
    let i = list.iter().position(|d| d.item.key() == key).ok_or("没有这条禁用记录")?;
    let d = list[i].clone();
    crate::platform::startup::restore(&d.item, d.backup.as_deref().map(Path::new))?;
    list.remove(i);
    save_in(dir, &list)?;
    Ok(d.item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_records_and_restore_removes_record() {
        let dir = crate::util::testdir::TestDir::new("startup-store");
        std::fs::create_dir_all(dir.join("Startup")).unwrap();
        let file = dir.join("Startup").join("x.bat");
        std::fs::write(&file, "@echo off").unwrap();
        let item = StartupItem { location: "启动文件夹".into(), name: "x.bat".into(), command: file.display().to_string(), path: file.display().to_string() };
        disable_in(&dir, &item, true).unwrap();
        let rec = load_in(&dir);
        assert_eq!(rec.len(), 1);
        assert!(rec[0].auto && rec[0].backup.is_some() && !file.exists());
        assert_eq!(restore_in(&dir, &item.key()).unwrap(), item);
        assert!(file.exists() && load_in(&dir).is_empty());
        assert!(restore_in(&dir, &item.key()).is_err());
        let me = StartupItem { location: "HKCU\\Run".into(), name: "RansomGuard".into(), command: "C:\\Program Files\\RansomGuard\\ransom-guard.exe".into(), path: String::new() };
        assert!(disable_in(&dir, &me, false).is_err(), "不能禁用自己");
    }
}

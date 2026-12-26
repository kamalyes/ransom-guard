//! 持久化基线：记住上次见过的条目，下次只报新增 / Persistent "seen before" baseline
//!
//! 启动项、隐私授权等「新增即可疑」的清单共用：基线存成 JSON，程序重启后依然有效，
//! 期间新增的条目也能被发现；首次运行（没有基线文件）只建立基线、不报。

use std::collections::BTreeSet;
use std::path::PathBuf;

/// 可放进基线的条目：用稳定的字符串标识自己，内容变了标识也要变
pub trait Keyed {
    fn key(&self) -> String;
}

pub struct Baseline {
    path: PathBuf,
    keys: Option<BTreeSet<String>>,
}

impl Baseline {
    pub fn load(path: PathBuf) -> Self {
        let keys = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<BTreeSet<String>>(&b).ok());
        Self { path, keys }
    }

    /// 返回新增项并更新基线；没有基线时（首次运行）只建立基线
    pub fn diff<T: Keyed + Clone>(&mut self, current: &[T]) -> Vec<T> {
        let now: BTreeSet<String> = current.iter().map(Keyed::key).collect();
        let fresh = match &self.keys {
            Some(old) => current.iter().filter(|i| !old.contains(&i.key())).cloned().collect(),
            None => Vec::new(),
        };
        if self.keys.as_ref() != Some(&now) {
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Ok(b) = serde_json::to_vec(&now) {
                let _ = std::fs::write(&self.path, b);
            }
            self.keys = Some(now);
        }
        fresh
    }
}

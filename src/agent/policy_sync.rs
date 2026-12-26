//! Agent 策略同步 / Agent policy synchronisation
//!
//! 校验下发策略的 SHA-256 与 YAML schema，成功后原子替换本地文件并记录已应用版本；
//! 校验或写入失败保留旧版本并回报错误，供 Master 汇总漂移

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::domain::protocol::PolicyUpdate;

use super::outbox::Outbox;

const POLICY_FILE: &str = "remote_policy.yaml";

pub struct PolicySync {
    dir: PathBuf,
    applied_version: u64,
    applied_hash: String,
}

impl PolicySync {
    pub fn new(dir: PathBuf, outbox: &Outbox) -> Self {
        let version = outbox
            .meta_get("policy_version")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let hash = outbox.meta_get("policy_hash").ok().flatten().unwrap_or_default();
        Self {
            dir,
            applied_version: version,
            applied_hash: hash,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn applied_version(&self) -> u64 {
        self.applied_version
    }

    pub fn applied_hash(&self) -> &str {
        &self.applied_hash
    }

    /// 校验并应用策略：哈希不匹配、YAML 非法或写入失败时保留旧版本
    pub fn apply(&mut self, update: &PolicyUpdate, outbox: &Outbox) -> Result<(), String> {
        if update.version == 0 {
            return Err("策略版本号非法: 0".into());
        }
        let content = update.content.as_str();
        if content.trim().is_empty() {
            return Err("策略内容为空".into());
        }
        let actual_hash = sha256_hex(content.as_bytes());
        if !update.content_hash.trim().is_empty() && actual_hash != update.content_hash.trim() {
            return Err(format!(
                "策略哈希校验失败: 期望 {} 实际 {}",
                &update.content_hash[..12.min(update.content_hash.len())],
                &actual_hash[..12]
            ));
        }
        crate::engine::detect::schema::parse_rules_document(content)
            .map_err(|e| format!("策略 YAML 校验失败: {e}"))?;
        write_atomic(&self.dir.join(POLICY_FILE), content.as_bytes())?;
        self.applied_version = update.version;
        self.applied_hash = actual_hash.clone();
        outbox.meta_set("policy_version", &update.version.to_string())?;
        outbox.meta_set("policy_hash", &actual_hash)?;
        Ok(())
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建策略目录失败: {e}"))?;
    }
    let tmp = path.with_extension("yaml.tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("写入临时策略文件失败: {e}"))?;
    if std::fs::rename(&tmp, path).is_err() {
        // Windows 目标已存在时 rename 可能失败：先删除旧文件再替换
        let _ = std::fs::remove_file(path);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("替换策略文件失败: {e}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::domain::protocol::PolicyUpdate;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ransomguard-agent-policy-{}-{}-{}",
            std::process::id(),
            tag,
            nanos
        ))
    }

    fn valid_yaml(pattern: &str) -> String {
        format!(
            "version: 1\ncommand_rules:\n  - pattern: \"{pattern}\"\n    title: \"测试\"\n    severity: high\n"
        )
    }

    #[test]
    fn applies_valid_policy_and_keeps_previous_on_failure() {
        let dir = temp_dir("sync");
        let outbox_path = dir.join("outbox.db");
        let outbox = Outbox::open(&outbox_path).unwrap();
        let mut sync = PolicySync::new(dir.join("policy"), &outbox);
        assert_eq!(sync.applied_version(), 0);

        let content = valid_yaml("evil");
        let update = PolicyUpdate {
            version: 1,
            content_hash: sha256_hex(content.as_bytes()),
            content: content.clone(),
        };
        sync.apply(&update, &outbox).unwrap();
        assert_eq!(sync.applied_version(), 1);
        let saved = std::fs::read_to_string(sync.dir().join(POLICY_FILE)).unwrap();
        assert_eq!(saved, content);

        // 哈希不匹配：拒绝且保留旧版本与旧文件
        let bad_hash = PolicyUpdate {
            version: 2,
            content_hash: "deadbeef".into(),
            content: valid_yaml("other"),
        };
        assert!(sync.apply(&bad_hash, &outbox).is_err());
        assert_eq!(sync.applied_version(), 1);
        assert_eq!(
            std::fs::read_to_string(sync.dir().join(POLICY_FILE)).unwrap(),
            content
        );

        // YAML 非法：拒绝且保留旧版本
        let bad_yaml = PolicyUpdate {
            version: 3,
            content_hash: sha256_hex(b"bad: [yaml"),
            content: "bad: [yaml".into(),
        };
        assert!(sync.apply(&bad_yaml, &outbox).is_err());
        assert_eq!(sync.applied_version(), 1);

        // 新会话重启后从 outbox meta 恢复版本
        drop(outbox);
        let outbox2 = Outbox::open(&outbox_path).unwrap();
        let restored = PolicySync::new(dir.join("policy"), &outbox2);
        assert_eq!(restored.applied_version(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

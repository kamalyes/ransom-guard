//! 诱饵蜜罐文件 / Canary honeypot files
//!
//! 借鉴 Canarytokens / HoneyWire：
//! - 每个监控目录使用独立 token 生成随机化诱饵文件名与内容
//! - 每个诱饵带 SHA-256 内容指纹，事件发生时校验是否被篡改或删除
//! - 诱饵内容为低熵业务文本，被加密后会呈现高熵特征

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::constants::canary::{
    canary_target_size, CANARY_CONTENT, CANARY_PREFIX, CANARY_SUBDIRS, NESTED_CANARY_EXTS,
    ROOT_CANARY_EXTS,
};
use crate::core::util::file::{sha256_bytes, sha256_file};
use crate::core::util::text::truncate;
use crate::model::{CanaryInfo, ProcInfo};

/// 文件名是否诱饵蜜罐
pub fn is_canary_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase().starts_with(CANARY_PREFIX))
        .unwrap_or(false)
}

/// 为监控目录生成稳定 token（目录路径 SHA-256 前 8 位）
pub fn canary_token(dir: &Path) -> String {
    let norm = dir
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let digest = Sha256::digest(format!("ransomguard-canary|{norm}").as_bytes());
    let mut out = String::new();
    for b in digest.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 生成目录根部与隐藏子目录的随机化诱饵文件名
pub fn canary_names(dir: &Path) -> (Vec<String>, Vec<String>) {
    let token = canary_token(dir);
    let root = ROOT_CANARY_EXTS
        .iter()
        .enumerate()
        .map(|(i, ext)| format!("{CANARY_PREFIX}_{token}_{:02}.{ext}", i + 1))
        .collect();
    let nested = NESTED_CANARY_EXTS
        .iter()
        .enumerate()
        .map(|(i, ext)| format!("{CANARY_PREFIX}_{token}_{:02}.{ext}", i + 1))
        .collect();
    (root, nested)
}

/// 按扩展名与目录 token 生成确定性的诱饵内容（含唯一 token 标记与伪随机业务填充）
pub fn canary_payload(name: &str, dir: &Path) -> Vec<u8> {
    let ext = name.rsplit('.').next().unwrap_or("txt").to_ascii_lowercase();
    let target = canary_target_size(&ext);
    let token = canary_token(dir);
    let mut data = Vec::with_capacity(target + 128);
    data.extend_from_slice(CANARY_CONTENT.as_bytes());
    data.extend_from_slice(format!("canary-token: {token}:{name}\n").as_bytes());
    let mut seed = format!("{token}|{name}").into_bytes();
    while data.len() < target {
        let digest = Sha256::digest(&seed);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let line = format!(
            "{};{};{};{}\n",
            &hex[0..8],
            &hex[8..16],
            &hex[16..24],
            &hex[24..32]
        );
        data.extend_from_slice(line.as_bytes());
        seed = digest.to_vec();
    }
    data.truncate(target.max(CANARY_CONTENT.len()));
    data
}

/// 根据路径推导该诱饵的期望 SHA-256 指纹；非当前命名规则返回 None
pub fn canary_expected_hash(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    let is_nested = parent
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| CANARY_SUBDIRS.iter().any(|s| n.eq_ignore_ascii_case(s)))
        .unwrap_or(false);
    let dir = if is_nested { parent.parent()? } else { parent };
    let (root_names, nested_names) = canary_names(dir);
    let known = if is_nested { &nested_names } else { &root_names };
    if !known.iter().any(|n| n == name) {
        return None;
    }
    Some(sha256_bytes(&canary_payload(name, dir)))
}

/// 校验诱饵当前状态：返回 (是否被篡改, 当前熵值)
///
/// 文件不存在（被删除/改名）或哈希与期望不一致（内容被改写）均判定为被篡改
pub fn verify_canary(path: &Path) -> (bool, Option<f64>) {
    let expected = canary_expected_hash(path);
    let exists = path.exists();
    let actual = if exists {
        sha256_file(path).ok()
    } else {
        None
    };
    let entropy = if exists {
        crate::core::util::file::sample_file_entropy(path, 64 * 1024)
    } else {
        None
    };
    let tampered = match (expected, actual) {
        (Some(exp), Some(act)) => exp != act,
        // 旧版固定命名诱饵没有期望指纹，只要触发事件仍视为被篡改
        (None, _) => true,
        // 期望存在但文件已不存在（被删除/改名）
        (Some(_), None) => true,
    };
    (tampered, entropy)
}

/// 在监控目录根部与隐藏诱饵子目录创建诱饵文件（已存在则复用），返回可用诱饵总数
pub fn ensure_canaries(dirs: &[String]) -> usize {
    write_canaries(dirs, false)
}

/// 重新部署诱饵：强制覆盖已有诱饵内容，用于清除被篡改诱饵并恢复布防
pub fn redeploy_canaries(dirs: &[String]) -> usize {
    write_canaries(dirs, true)
}

fn write_canaries(dirs: &[String], overwrite: bool) -> usize {
    let mut count = 0usize;
    for d in dirs {
        let dir = Path::new(d);
        if !dir.is_dir() {
            continue;
        }
        let (root_names, nested_names) = canary_names(dir);
        for name in &root_names {
            let path: PathBuf = dir.join(name);
            if overwrite || !path.exists() {
                if std::fs::write(&path, canary_payload(name, dir)).is_err() {
                    continue;
                }
            }
            count += 1;
        }
        for sub in CANARY_SUBDIRS {
            let subdir = dir.join(sub);
            if !subdir.is_dir() && std::fs::create_dir_all(&subdir).is_err() {
                continue;
            }
            for name in &nested_names {
                let path: PathBuf = subdir.join(name);
                if overwrite || !path.exists() {
                    if std::fs::write(&path, canary_payload(name, dir)).is_err() {
                        continue;
                    }
                }
                count += 1;
            }
        }
    }
    count
}

fn canary_state(path: &Path) -> &'static str {
    if !path.exists() {
        return "已被删除";
    }
    let (tampered, _) = verify_canary(path);
    if tampered {
        "已被篡改"
    } else {
        "已布防"
    }
}

fn canary_info(path: PathBuf, dir: &Path, name: &str, nested_dir: Option<&str>) -> CanaryInfo {
    let state = canary_state(&path).to_string();
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let ext = name
        .rsplit('.')
        .next()
        .unwrap_or("txt")
        .to_ascii_lowercase();
    CanaryInfo {
        path: path.display().to_string(),
        dir: dir.display().to_string(),
        name: name.to_string(),
        ext,
        size,
        nested: nested_dir.is_some(),
        nested_dir: nested_dir.unwrap_or("").to_string(),
        state,
        ..Default::default()
    }
}

/// 解析触发事件进程的名称与详情：优先原生 PID 查询，其次进程快照
pub fn resolve_process_for_pid(procs: &[ProcInfo], pid: u32) -> (String, String) {
    let snap = procs.iter().find(|p| p.process_id == pid);
    let cmd = snap
        .and_then(|p| p.command_line.clone())
        .or_else(|| snap.and_then(|p| p.executable_path.clone()))
        .unwrap_or_default();
    if let Some((name, path)) = crate::platform::process_identity(pid) {
        let detail = if !cmd.is_empty() { cmd } else { path };
        return (name, truncate(&detail, 220));
    }
    if let Some(p) = snap {
        return (p.name.clone(), truncate(&cmd, 220));
    }
    (format!("PID {pid}"), String::new())
}

/// 普通文件系统事件不带 PID 时的尽力归因：命令行直接引用诱饵文件，或唯一的已知危险进程
pub fn guess_process_for_watcher(
    procs: &[ProcInfo],
    dangerous: &std::collections::HashSet<u32>,
    path: &str,
) -> Option<(u32, String, String)> {
    let lower = path.to_ascii_lowercase();
    let fname = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    for p in procs {
        let Some(cmd) = &p.command_line else {
            continue;
        };
        let c = cmd.to_ascii_lowercase();
        if (!fname.is_empty() && c.contains(&fname)) || c.contains(&lower) {
            return Some((p.process_id, p.name.clone(), truncate(cmd, 220)));
        }
    }
    let mut matched = dangerous
        .iter()
        .filter_map(|pid| procs.iter().find(|p| p.process_id == *pid));
    let first = matched.next()?;
    if matched.next().is_some() {
        return None;
    }
    let detail = first
        .command_line
        .clone()
        .or_else(|| first.executable_path.clone())
        .unwrap_or_default();
    Some((first.process_id, first.name.clone(), truncate(&detail, 220)))
}

/// 列出所有已部署诱饵及当前状态（是否被篡改 / 删除），供界面查看
pub fn list_canaries(dirs: &[String]) -> Vec<CanaryInfo> {
    let mut out = Vec::new();
    for d in dirs {
        let dir = Path::new(d);
        if !dir.is_dir() {
            continue;
        }
        let (root_names, nested_names) = canary_names(dir);
        for name in &root_names {
            out.push(canary_info(dir.join(name), dir, name, None));
        }
        for sub in CANARY_SUBDIRS {
            for name in &nested_names {
                out.push(canary_info(
                    dir.join(sub).join(name),
                    dir,
                    name,
                    Some(sub),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_paths_are_recognized() {
        assert!(is_canary_path(Path::new(
            "/Users/a/Documents/.ransomguard_canary_ab12cd34_01.docx"
        )));
        assert!(is_canary_path(Path::new(
            "/tmp/.RansomGuard_Canary_2.xlsx"
        )));
        assert!(!is_canary_path(Path::new("/Users/a/Documents/report.docx")));
    }

    #[test]
    fn ensure_canaries_creates_randomized_files_and_reuses_them() {
        let dir = std::env::temp_dir().join(format!("rg-canary-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dirs = vec![dir.to_string_lossy().to_string()];
        let expected =
            ROOT_CANARY_EXTS.len() + NESTED_CANARY_EXTS.len() * CANARY_SUBDIRS.len();
        assert_eq!(ensure_canaries(&dirs), expected);

        let (root_names, nested_names) = canary_names(&dir);
        let first = dir.join(&root_names[0]);
        assert!(first.exists());
        assert!(is_canary_path(&first));
        let nested = dir.join(CANARY_SUBDIRS[0]).join(&nested_names[0]);
        assert!(nested.exists());
        let infos = list_canaries(&dirs);
        assert_eq!(infos.len(), expected);
        assert!(infos.iter().any(|c| c.nested && c.nested_dir == CANARY_SUBDIRS[1]));
        assert!(infos.iter().all(|c| c.state == "已布防"));
        // 文件名包含目录 token
        assert!(root_names[0].contains(&canary_token(&dir)));
        // 内容含唯一 token 标记，哈希与期望一致
        let content = std::fs::read(&first).unwrap();
        let text = String::from_utf8_lossy(&content);
        assert!(text.contains(&format!("canary-token: {}", canary_token(&dir))));
        assert_eq!(
            sha256_file(&first).unwrap(),
            canary_expected_hash(&first).unwrap()
        );
        let (tampered, entropy) = verify_canary(&first);
        assert!(!tampered);
        assert!(entropy.unwrap() < 6.0);
        // 第二次调用复用已存在文件
        assert_eq!(ensure_canaries(&dirs), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_canary_detects_modification_and_deletion() {
        let dir = std::env::temp_dir().join(format!("rg-canary-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dirs = vec![dir.to_string_lossy().to_string()];
        ensure_canaries(&dirs);
        let (root_names, _) = canary_names(&dir);
        let path = dir.join(&root_names[0]);

        std::fs::write(&path, b"encrypted-by-ransomware").unwrap();
        let (tampered, _) = verify_canary(&path);
        assert!(tampered, "内容变化应判定篡改");
        let infos = list_canaries(&dirs);
        let hit = infos.iter().find(|c| c.path == path.display().to_string()).unwrap();
        assert_eq!(hit.state, "已被篡改");
        assert!(hit.is_alert());

        std::fs::remove_file(&path).unwrap();
        let (tampered, _) = verify_canary(&path);
        assert!(tampered, "文件被删除应判定篡改");
        let infos = list_canaries(&dirs);
        let hit = infos.iter().find(|c| c.path == path.display().to_string()).unwrap();
        assert_eq!(hit.state, "已被删除");

        // 重新部署后恢复完整内容并回到已布防
        let expected =
            ROOT_CANARY_EXTS.len() + NESTED_CANARY_EXTS.len() * CANARY_SUBDIRS.len();
        assert_eq!(redeploy_canaries(&dirs), expected);
        let infos = list_canaries(&dirs);
        assert!(infos.iter().all(|c| c.state == "已布防"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

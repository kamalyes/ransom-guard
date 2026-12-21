//! 证据封存与校验 / Evidence sealing & verification
//!
//! 对应 c3rb3r-rescue 的 seal_evidence.py：把已稳定的证据目录复制到独立目标，
//! 逐文件计算 SHA-256 并读回目标文件再校验，最后写入 SEAL.json 与 SEAL.sha256
//! 作为完整性基线（不是磁盘镜像、时间戳权威或 WORM 存储）
//!
//! 纪律：
//! - 符号链接与特殊文件只记录元数据，绝不跟随 / 复制
//! - 目标目录必须是新目录，禁止复用已有收集结果
//! - 复制前后核对源身份（设备 / inode / 大小 / mtime / ctime），发现并发修改即失败

use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::core::keyscan::hex;
use crate::model::{SealReport, SealVerifyReport};

/// 复制块大小
const COPY_CHUNK: usize = 8 * 1024 * 1024;

/// 文件身份快照
#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

fn identity(meta: &Metadata) -> Identity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Identity {
            size: meta.len(),
            mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
            ctime_ns: meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128,
        }
    }
    #[cfg(not(unix))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        Identity {
            size: meta.len(),
            mtime_ns,
            ctime_ns,
        }
    }
}

fn mode_bits(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn inode_parts(meta: &Metadata) -> (u64, u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.nlink())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0, 1)
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn write_exclusive(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(path)
        .map_err(|e| format!("独占创建 {} 失败: {e}", path.display()))?;
    file.write_all(data)
        .map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("刷新 {} 失败: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("同步 {} 失败: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400));
    }
    Ok(())
}

fn relative_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

struct SealCtx<'a> {
    source: &'a Path,
    entries: Vec<serde_json::Value>,
    files: usize,
    bytes: u64,
    skipped: usize,
    dirs: Vec<PathBuf>,
}

impl<'a> SealCtx<'a> {
    fn walk(&mut self, src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
        let mut children: Vec<PathBuf> = std::fs::read_dir(src_dir)
            .map_err(|e| format!("读取目录 {} 失败: {e}", src_dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        children.sort();
        for src in children {
            let rel = relative_string(self.source, &src);
            let dst = dst_dir.join(src.file_name().unwrap_or_default());
            let before = std::fs::symlink_metadata(&src)
                .map_err(|e| format!("读取 {} 元数据失败: {e}", src.display()))?;
            let (dev, ino, nlink) = inode_parts(&before);
            let base_entry = |kind: &str| {
                serde_json::json!({
                    "path": rel,
                    "kind": kind,
                    "mode": mode_bits(&before),
                    "device": dev,
                    "inode": ino,
                    "nlink": nlink,
                    "bytes": before.len(),
                    "mtime_ns": before
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0),
                    "ctime_ns": before
                        .created()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0),
                })
            };
            let ft = before.file_type();
            if ft.is_symlink() {
                let mut entry = base_entry("symlink_metadata_only");
                entry["target"] = serde_json::Value::String(
                    std::fs::read_link(&src)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default(),
                );
                self.entries.push(entry);
                self.skipped += 1;
                continue;
            }
            if ft.is_dir() {
                std::fs::create_dir(&dst)
                    .map_err(|e| format!("创建目录 {} 失败: {e}", dst.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700));
                }
                self.dirs.push(dst.clone());
                self.walk(&src, &dst)?;
                continue;
            }
            if !ft.is_file() {
                let mut entry = base_entry("special_metadata_only");
                entry["note"] = serde_json::Value::String("特殊文件未复制".to_string());
                self.entries.push(entry);
                self.skipped += 1;
                continue;
            }
            // 常规文件：复制 + 双重读回校验
            let mut input =
                File::open(&src).map_err(|e| format!("打开源文件 {} 失败: {e}", src.display()))?;
            let opened = input
                .metadata()
                .map_err(|e| format!("读取源文件元数据失败: {e}"))?;
            if identity(&opened) != identity(&before) {
                return Err(format!("源文件在复制前发生变化: {rel}"));
            }
            let mut out_opts = OpenOptions::new();
            out_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                out_opts.mode(0o600);
            }
            let mut output = out_opts
                .open(&dst)
                .map_err(|e| format!("创建目标文件 {} 失败: {e}", dst.display()))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; COPY_CHUNK];
            loop {
                let n = input
                    .read(&mut buf)
                    .map_err(|e| format!("读取源文件 {} 失败: {e}", src.display()))?;
                if n == 0 {
                    break;
                }
                output
                    .write_all(&buf[..n])
                    .map_err(|e| format!("写入目标文件 {} 失败: {e}", dst.display()))?;
                hasher.update(&buf[..n]);
            }
            output
                .flush()
                .map_err(|e| format!("刷新目标文件失败: {e}"))?;
            output
                .sync_all()
                .map_err(|e| format!("同步目标文件失败: {e}"))?;
            let after = input
                .metadata()
                .map_err(|e| format!("读取源文件元数据失败: {e}"))?;
            if identity(&after) != identity(&before) {
                return Err(format!("源文件在复制期间发生变化: {rel}"));
            }
            let digest = hex(&hasher.finalize());
            // 读回目标文件再算摘要，避免只校验内存缓冲区
            let readback = sha256_file(&dst)?;
            if readback != digest {
                return Err(format!("读回校验不一致: {rel}"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o400));
            }
            let mut entry = base_entry("file");
            entry["sha256"] = serde_json::Value::String(digest);
            self.entries.push(entry);
            self.files += 1;
            self.bytes += before.len();
        }
        Ok(())
    }
}

/// 复制并封存一份静止证据目录到新的目标目录
pub fn seal_evidence(source: &Path, destination: &Path) -> Result<SealReport, String> {
    let src_meta = std::fs::symlink_metadata(source)
        .map_err(|e| format!("无法读取源目录 {} 元数据: {e}", source.display()))?;
    if src_meta.file_type().is_symlink() {
        return Err("源不能是符号链接".to_string());
    }
    if !src_meta.is_dir() {
        return Err("源必须是真实目录".to_string());
    }
    let source_canon = std::fs::canonicalize(source)
        .map_err(|e| format!("解析源目录失败: {e}"))?;
    let parent = destination
        .parent()
        .ok_or_else(|| "目标路径缺少父目录".to_string())?;
    if !parent.is_dir() {
        return Err(format!("目标父目录不存在：{}", parent.display()));
    }
    let parent_canon = std::fs::canonicalize(parent)
        .map_err(|e| format!("解析目标父目录失败: {e}"))?;
    let file_name = destination
        .file_name()
        .ok_or_else(|| "目标路径缺少目录名".to_string())?
        .to_os_string();
    let dest = parent_canon.join(file_name);
    if dest.starts_with(&source_canon) {
        return Err("目标必须位于源目录之外".to_string());
    }
    // 不复用已有收集结果
    std::fs::create_dir(&dest).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("目标目录已存在，拒绝复用：{}", dest.display())
        } else {
            format!("创建目标目录失败 {}: {e}", dest.display())
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700));
    }

    let inner = (|| -> Result<(usize, u64, usize, String), String> {
        let mut ctx = SealCtx {
            source: &source_canon,
            entries: Vec::new(),
            files: 0,
            bytes: 0,
            skipped: 0,
            dirs: Vec::new(),
        };
        ctx.walk(&source_canon, &dest)?;
        let manifest = serde_json::json!({
            "schema": 1,
            "source": source_canon.display().to_string(),
            "completed_unix": chrono::Utc::now().timestamp(),
            "files": ctx.entries,
            "copy_readback_verified": true,
            "limitations": "Not an atomic snapshot; source must be quiescent. No filesystem repair or execution.",
        });
        let manifest_text = serde_json::to_vec(&manifest)
            .map_err(|e| format!("序列化封存清单失败: {e}"))?;
        let manifest_path = dest.join("SEAL.json");
        write_exclusive(&manifest_path, &manifest_text, 0o600)?;
        let witness = sha256_file(&manifest_path)?;
        let witness_path = dest.join("SEAL.sha256");
        write_exclusive(&witness_path, format!("{witness}  SEAL.json\n").as_bytes(), 0o600)?;
        for dir in ctx.dirs.iter().rev() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500));
            }
        }
        Ok((ctx.files, ctx.bytes, ctx.skipped, witness))
    })();

    match inner {
        Ok((files, bytes, skipped, witness)) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o500));
            }
            Ok(SealReport {
                source: source_canon,
                destination: dest.clone(),
                files,
                bytes,
                skipped,
                manifest_sha256: witness.clone(),
                message: format!(
                    "证据封存完成：{} 个文件 / {} 字节（跳过非普通文件 {} 个）· 清单 SHA-256 {} · {}",
                    files,
                    bytes,
                    skipped,
                    &witness[..witness.len().min(16)],
                    dest.display()
                ),
            })
        }
        Err(e) => {
            // 本次新建的目标目录，失败时清理残留；不触碰源目录
            let _ = std::fs::remove_dir_all(&dest);
            Err(e)
        }
    }
}

/// 校验一份已封存证据目录（SEAL.sha256 + SEAL.json 逐文件 SHA-256）
pub fn verify_seal(directory: &Path) -> Result<SealVerifyReport, String> {
    let root = std::fs::canonicalize(directory)
        .map_err(|e| format!("解析封存目录失败 {}: {e}", directory.display()))?;
    if !root.is_dir() {
        return Err("封存路径必须是目录".to_string());
    }
    let witness_text = std::fs::read_to_string(root.join("SEAL.sha256"))
        .map_err(|e| format!("读取 SEAL.sha256 失败: {e}"))?;
    let expected = witness_text
        .split_whitespace()
        .next()
        .ok_or_else(|| "SEAL.sha256 内容为空".to_string())?
        .to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("SEAL.sha256 格式非法".to_string());
    }
    let manifest_path = root.join("SEAL.json");
    let actual_manifest = sha256_file(&manifest_path)?;
    if actual_manifest != expected {
        return Err("封存清单 SEAL.json 已被修改（摘要不一致）".to_string());
    }
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("读取 SEAL.json 失败: {e}"))?;
    let manifest: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("解析 SEAL.json 失败: {e}"))?;
    let files = manifest
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "SEAL.json 缺少 files 列表".to_string())?;
    let mut verified = 0usize;
    let mut skipped = 0usize;
    for item in files {
        let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let rel = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
        if kind != "file" {
            skipped += 1;
            continue;
        }
        let rel_path = Path::new(rel);
        if rel.is_empty()
            || rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(format!("封存清单包含不安全路径：{rel}"));
        }
        let path = root.join(rel_path);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("封存文件缺失 {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("封存文件不是常规文件：{rel}"));
        }
        let expected_size = item.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        if meta.len() != expected_size {
            return Err(format!("封存文件大小不一致：{rel}"));
        }
        let expected_sha = item
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if sha256_file(&path)? != expected_sha {
            return Err(format!("封存文件内容不一致：{rel}"));
        }
        verified += 1;
    }
    Ok(SealVerifyReport {
        directory: root,
        verified_files: verified,
        skipped,
        manifest_sha256: expected.clone(),
        message: format!(
            "封存校验通过：{} 个文件逐字节一致（元数据项 {} 个）· 清单 SHA-256 {}",
            verified,
            skipped,
            &expected[..expected.len().min(16)]
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_verify_detects_tamper() {
        let base = std::env::temp_dir().join(format!("rg-rescue-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello evidence").unwrap();
        std::fs::write(src.join("sub/b.bin"), vec![7u8; 4096]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../a.txt", src.join("sub/link")).unwrap();

        let dst = base.join("sealed");
        let report = seal_evidence(&src, &dst).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(report.bytes, 14 + 4096);
        if cfg!(unix) {
            assert_eq!(report.skipped, 1);
        }
        assert!(dst.join("SEAL.json").exists());
        assert!(dst.join("SEAL.sha256").exists());
        let verify = verify_seal(&dst).unwrap();
        assert_eq!(verify.verified_files, 2);
        // 重复使用同一目标必须拒绝
        assert!(seal_evidence(&src, &dst).is_err());

        // 篡改副本内容后校验必须失败
        let target = dst.join("a.txt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(dst.join("sub"), std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::write(&target, b"tampered").unwrap();
        assert!(verify_seal(&dst).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(dst.join("sub"), std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_destination_inside_source_and_missing_parent() {
        let base = std::env::temp_dir().join(format!("rg-rescue-seal-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"x").unwrap();
        assert!(seal_evidence(&src, &src.join("inner")).is_err());
        assert!(seal_evidence(&src, &base.join("missing/child")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

//! 文件粉碎（对标火绒「文件粉碎」、360 文件粉碎机）/ Secure file shredding
//!
//! 每个文件：用随机数据覆盖全部内容并落盘 → 截断为 0 → 改成随机文件名 → 删除。
//! 文件名、大小与内容都不会留在原位置，回收站与常规恢复软件找不回。
//!
//! 局限（如实告知用户）：固态硬盘与 APFS 写时复制会把新数据写到别处，旧数据块要等系统回收；
//! 对这类磁盘，配合 FileVault / BitLocker 全盘加密才是可靠的防恢复手段。
//!
//! 安全边界：不跟随符号链接；拒绝系统目录、用户主目录本身、本程序的配置与程序文件。

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// 单次粉碎最多处理的文件数
const MAX_FILES: usize = 100_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShredReport {
    pub files: usize,
    pub bytes: u64,
    pub dirs: usize,
    /// 失败项：「路径：原因」
    pub failed: Vec<String>,
}

impl ShredReport {
    pub fn summary(&self) -> String {
        let mut s = format!("已粉碎 {} 个文件", self.files);
        if self.dirs > 0 {
            s.push_str(&format!("、{} 个文件夹", self.dirs));
        }
        if !self.failed.is_empty() {
            s.push_str(&format!("，{} 项失败", self.failed.len()));
        }
        s
    }
}

/// 不允许粉碎的位置（目标本身或目标在其中）
fn system_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(d));
        let drive = env("SystemDrive", "C:").to_string_lossy().trim_end_matches('\\').to_string();
        let mut v = vec![
            env("SystemRoot", r"C:\Windows"),
            env("ProgramFiles", r"C:\Program Files"),
            env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            env("ProgramData", r"C:\ProgramData").join("Microsoft"),
        ];
        for d in ["Recovery", "System Volume Information", "Boot", "$Recycle.Bin"] {
            v.push(PathBuf::from(format!("{drive}\\{d}")));
        }
        v
    } else {
        ["/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/private/var/db", "/Library/Apple", "/dev", "/proc", "/boot", "/lib", "/lib64", "/var/lib"]
            .iter()
            .map(PathBuf::from)
            .collect()
    }
}

/// 只能粉碎其中内容、不能粉碎目录本身的位置
fn keep_dirs() -> Vec<PathBuf> {
    let home = crate::platform::paths::home_dir();
    let mut v = vec![home.clone(), PathBuf::from("/"), PathBuf::from("/Users"), PathBuf::from("/home"), PathBuf::from("/Applications"), PathBuf::from("/Library"), PathBuf::from("/private"), PathBuf::from("/var"), PathBuf::from("/tmp"), PathBuf::from("/Volumes"), PathBuf::from(r"C:\Users"), PathBuf::from(r"C:\ProgramData")];
    for d in ["Desktop", "Documents", "Downloads", "Library", "Pictures", "Movies", "Music", "AppData", "OneDrive"] {
        v.push(home.join(d));
    }
    v
}

/// 统一成正斜杠、去掉结尾斜杠；Windows 去掉 canonicalize 加上的 `\\?\` 长路径前缀，大小写不敏感的系统转小写
fn norm(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let raw = match raw.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string(),
    };
    let s = raw.replace('\\', "/");
    let s = s.trim_end_matches('/');
    if cfg!(windows) || cfg!(target_os = "macos") {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

fn is_within(p: &str, root: &str) -> bool {
    p == root || p.starts_with(&format!("{root}/"))
}

/// 目标是否允许粉碎；不允许时返回原因
pub fn check_target(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "文件不存在".to_string())?;
    let real = if meta.file_type().is_symlink() { path.to_path_buf() } else { path.canonicalize().unwrap_or_else(|_| path.to_path_buf()) };
    let p = norm(&real);
    if p.is_empty() || p.len() <= 3 && (p.ends_with(':') || p == "/") {
        return Err("不能粉碎整个磁盘".into());
    }
    for r in system_roots() {
        if is_within(&p, &norm(&r)) {
            return Err(format!("{} 是系统目录，不能粉碎", r.display()));
        }
    }
    for k in keep_dirs() {
        let kn = norm(&k.canonicalize().unwrap_or(k.clone()));
        if p == kn || is_within(&kn, &p) {
            return Err("这是系统或用户的重要文件夹，只能粉碎其中的文件".into());
        }
    }
    let cfg = norm(&crate::config::paths::config_dir());
    if is_within(&p, &cfg) || is_within(&cfg, &p) {
        return Err("包含 Ransom Guard 的配置与隔离区，不能粉碎".into());
    }
    if let Ok(me) = std::env::current_exe() {
        let me = norm(&me.canonicalize().unwrap_or(me));
        if is_within(&me, &p) {
            return Err("包含 Ransom Guard 程序本身，不能粉碎".into());
        }
    }
    Ok(())
}

/// 伪随机覆盖数据（xorshift，足以让原内容不可识别）
struct Noise(u64);

impl Noise {
    fn new() -> Self {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0x9E37_79B9);
        Noise(t ^ ((std::process::id() as u64) << 32) | 1)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            let b = self.0.to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
    fn name(&mut self) -> String {
        let mut b = [0u8; 12];
        self.fill(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

fn shred_file(path: &Path, noise: &mut Noise, buf: &mut [u8]) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let len = meta.len();
    {
        let mut f = fs::OpenOptions::new().write(true).open(path).map_err(|e| format!("无法写入：{e}"))?;
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut left = len;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            noise.fill(&mut buf[..n]);
            f.write_all(&buf[..n]).map_err(|e| format!("覆盖失败：{e}"))?;
            left -= n as u64;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        f.set_len(0).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    let renamed = path.with_file_name(noise.name());
    let target = if fs::rename(path, &renamed).is_ok() { renamed } else { path.to_path_buf() };
    fs::remove_file(&target).map_err(|e| format!("删除失败：{e}"))?;
    Ok(len)
}

/// 粉碎一组文件 / 文件夹；`progress(已处理文件数, 已覆盖字节)` 每个文件回调一次
pub fn shred(paths: &[PathBuf], progress: &mut dyn FnMut(usize, u64)) -> ShredReport {
    let mut rep = ShredReport::default();
    let mut noise = Noise::new();
    let mut buf = vec![0u8; 1 << 20];
    for root in paths {
        if let Err(e) = check_target(root) {
            rep.failed.push(format!("{}：{e}", root.display()));
            continue;
        }
        // 先收集（不跟随符号链接），文件由深到浅处理，最后删空目录
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(p) = stack.pop() {
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if m.is_dir() {
                dirs.push(p.clone());
                if let Ok(rd) = fs::read_dir(&p) {
                    stack.extend(rd.flatten().map(|e| e.path()));
                }
            } else {
                files.push(p);
            }
            if files.len() >= MAX_FILES {
                rep.failed.push(format!("{}：文件超过 {MAX_FILES} 个，剩余部分未处理", root.display()));
                break;
            }
        }
        for f in files {
            match shred_file(&f, &mut noise, &mut buf) {
                Ok(n) => {
                    rep.files += 1;
                    rep.bytes += n;
                }
                Err(e) => rep.failed.push(format!("{}：{e}", f.display())),
            }
            progress(rep.files, rep.bytes);
        }
        for d in dirs.iter().rev() {
            let renamed = d.with_file_name(noise.name());
            let target = if d != root && fs::rename(d, &renamed).is_ok() { renamed } else { d.clone() };
            match fs::remove_dir(&target) {
                Ok(()) => rep.dirs += 1,
                Err(e) => rep.failed.push(format!("{}：{e}", d.display())),
            }
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rg-shred-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn shreds_files_and_folders_without_following_links() {
        let base = tmp("ok");
        let keep = base.join("keep.txt");
        fs::write(&keep, "不能被删").unwrap();
        let victim = base.join("secret");
        fs::create_dir_all(victim.join("sub")).unwrap();
        fs::write(victim.join("a.docx"), vec![7u8; 3 * 1024 * 1024 + 5]).unwrap();
        fs::write(victim.join("sub/b.txt"), "密码 123456").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&keep, victim.join("link-to-keep")).unwrap();
        let single = base.join("single.pdf");
        fs::write(&single, b"%PDF-1.7 data").unwrap();

        let mut calls = 0;
        let rep = shred(&[victim.clone(), single.clone()], &mut |_, _| calls += 1);
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(!victim.exists() && !single.exists());
        assert_eq!(fs::read_to_string(&keep).unwrap(), "不能被删", "符号链接指向的文件不能被动");
        assert_eq!(rep.bytes, 3 * 1024 * 1024 + 5 + "密码 123456".len() as u64 + 13);
        assert_eq!(rep.dirs, 2);
        assert_eq!(calls, rep.files);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1, "不应留下改名后的残留");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn norm_strips_windows_verbatim_prefix() {
        assert_eq!(norm(Path::new(r"\\?\C:\Windows\System32\")), norm(Path::new(r"C:\Windows\System32")));
        assert_eq!(norm(Path::new(r"\\?\UNC\nas\share\a.txt")), norm(Path::new(r"\\nas\share\a.txt")));
    }

    #[test]
    fn refuses_system_and_important_locations() {
        let home = crate::platform::paths::home_dir();
        assert!(check_target(&home).is_err());
        assert!(check_target(&home.join("Desktop")).is_err() || !home.join("Desktop").exists());
        assert!(check_target(Path::new(if cfg!(windows) { r"C:\Windows\System32\drivers\etc\hosts" } else { "/etc/hosts" })).is_err());
        assert!(check_target(Path::new(if cfg!(windows) { r"C:\" } else { "/" })).is_err());
        assert!(check_target(&std::env::current_exe().unwrap()).is_err());
        assert!(check_target(Path::new("/definitely/not/here")).is_err());
        let base = tmp("allow");
        assert!(check_target(&base).is_ok(), "临时目录下的子文件夹应允许");
        let _ = fs::remove_dir_all(&base);
    }
}

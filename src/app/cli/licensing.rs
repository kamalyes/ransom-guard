//! 授权命令：--gen-license、--license-keygen、--machine-code 等

#[allow(unused_imports)]
use super::*;

/// 授权码命令行工具：密钥生成 / 签发授权码 / 校验授权码 / 输出机器码
pub(crate) fn run_license_cli(args: &[String]) -> Option<i32> {
    if args.iter().any(|a| a == "--machine-code") {
        println!("{}", license::current_machine_code());
        return Some(0);
    }
    if args.iter().any(|a| a == "--license-keygen") {
        let path = flag_value(args, "--license-keygen")
            .filter(|v| !v.starts_with("--"))
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir().join("license_private_key.txt"));
        match license::generate_keypair() {
            Ok((pubkey, privkey)) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = std::fs::write(&path, &privkey) {
                    eprintln!("保存私钥失败 {}: {e}", path.display());
                    return Some(1);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                println!("授权公钥（写入构建环境 RANSOM_GUARD_LICENSE_PUBKEY_HEX）: {pubkey}");
                println!("授权私钥已保存: {}", path.display());
                Some(0)
            }
            Err(e) => {
                eprintln!("生成授权密钥对失败: {e}");
                Some(1)
            }
        }
    } else if args.iter().any(|a| a == "--gen-license") {
        let machine = match flag_value(args, "--machine").filter(|v| !v.starts_with("--")) {
            Some(v) => v,
            None => {
                eprintln!("用法: ransom-guard --gen-license --machine <机器码> [--key-file <私钥文件>] [--kind license|uninstall] [--edition personal|pro|enterprise] [--days 365] [--holder 名称] [--serial 编号] [--modules vault,business,cluster,unattended]");
                return Some(2);
            }
        };
        let key_file = flag_value(args, "--key-file")
            .filter(|v| !v.starts_with("--"))
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("RANSOM_GUARD_LICENSE_PRIVATE_KEY_FILE")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| config_dir().join("license_private_key.txt"));
        let privkey = match license::read_private_key_file(&key_file) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let kind = flag_value(args, "--kind")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| "license".to_string());
        let edition = flag_value(args, "--edition")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| "pro".to_string());
        let days = flag_value(args, "--days")
            .filter(|v| !v.starts_with("--"))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(365);
        let expires = if days <= 0 {
            "never".to_string()
        } else {
            (chrono::Local::now().date_naive() + chrono::Duration::days(days))
                .format("%Y-%m-%d")
                .to_string()
        };
        let holder = flag_value(args, "--holder")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_default();
        let serial = flag_value(args, "--serial")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| chrono::Local::now().format("%Y%m%d%H%M%S").to_string());
        let modules = flag_value(args, "--modules")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_default();
        match license::sign_license(
            &privkey,
            &machine,
            &kind,
            &edition,
            &expires,
            &holder,
            &serial,
            &modules,
        ) {
            Ok(code) => {
                println!("{code}");
                Some(0)
            }
            Err(e) => {
                eprintln!("签发授权码失败: {e}");
                Some(1)
            }
        }
    } else if args.iter().any(|a| a == "--verify-auth-code") {
        let code = match flag_value(args, "--verify-auth-code").filter(|v| !v.starts_with("--")) {
            Some(v) => v,
            None => {
                eprintln!("缺少授权码参数");
                return Some(2);
            }
        };
        match license::verify_for_uninstall(&code) {
            Ok(info) => {
                println!(
                    "授权码校验通过：{} · {} · {}",
                    info.kind_label(),
                    info.edition_label(),
                    info.expires_label()
                );
                Some(0)
            }
            Err(e) => {
                eprintln!("授权码校验失败: {e}");
                Some(1)
            }
        }
    } else {
        None
    }
}

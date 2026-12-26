//! 安全密码 / Admin password
//!
//! 设置后，关闭防护、修改设置、从隔离区恢复或删除文件、调整信任区都需要先输入密码。
//! 只保存加盐、多轮 SHA-256 的结果，不保存明文：`v1$<盐>$<结果>`。

use sha2::{Digest, Sha256};

const ROUNDS: u32 = 60_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn derive(salt: &str, password: &str) -> String {
    let mut h: [u8; 32] = Sha256::new().chain_update(salt).chain_update(password.as_bytes()).finalize().into();
    for _ in 0..ROUNDS {
        h = Sha256::new().chain_update(h).chain_update(salt).finalize().into();
    }
    hex(&h)
}

fn new_salt() -> String {
    let seed = format!(
        "{}:{}:{:?}",
        crate::services::license::current_machine_code(),
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()
    );
    hex(&Sha256::digest(seed.as_bytes())[..16])
}

/// 密码强度要求：至少 6 位
pub fn validate(password: &str) -> Result<(), String> {
    if password.chars().count() < 6 {
        return Err("密码至少 6 位".into());
    }
    Ok(())
}

/// 生成存储值
pub fn hash(password: &str) -> String {
    let salt = new_salt();
    format!("v1${salt}${}", derive(&salt, password))
}

/// 校验输入的密码（逐字节比较全部内容，耗时与匹配位置无关）
pub fn verify(stored: &str, password: &str) -> bool {
    let mut parts = stored.splitn(3, '$');
    let (Some("v1"), Some(salt), Some(want)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let got = derive(salt, password);
    got.len() == want.len() && got.bytes().zip(want.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash("secret12");
        assert!(h.starts_with("v1$"));
        assert!(!h.contains("secret12"));
        assert!(verify(&h, "secret12"));
        assert!(!verify(&h, "secret13"));
        assert!(!verify("", "secret12"));
        assert!(!verify("v1$abc", "x"));
        assert_ne!(hash("secret12"), h, "每次加盐不同");
        assert!(validate("12345").is_err());
        assert!(validate("123456").is_ok());
    }
}

//! 离线授权码 / Offline license & authorization codes
//!
//! 采用 Ed25519 签名授权码，绑定机器码并可设置版本与有效期；
//! 授权码包含 `license`（正式授权）与 `uninstall`（卸载/关闭自我防护授权）两种用途

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};

/// 内置验签公钥（可通过环境变量 `RANSOM_GUARD_LICENSE_PUBKEY_HEX` 覆盖，便于自定义构建）
pub const EMBEDDED_PUBLIC_KEY_HEX: &str = "457b94eb5ca0b5c98395114ea63460f2e075a65311edf12f31a4ea916766fff8";

/// 授权码解析后的内容
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicenseInfo {
    pub machine: String,
    pub kind: String,
    pub edition: String,
    pub expires: String,
    pub holder: String,
    pub serial: String,
    /// 已授权的付费插件模块（vault / business / cluster / unattended），空表示仅基础版
    pub modules: Vec<String>,
}

impl LicenseInfo {
    /// 是否为卸载 / 关闭自我防护专用授权
    pub fn is_uninstall(&self) -> bool {
        self.kind == "uninstall"
    }

    /// 版本展示名称
    pub fn edition_label(&self) -> String {
        match self.edition.as_str() {
            "personal" => "个人版".to_string(),
            "pro" => "专业版".to_string(),
            "enterprise" => "企业版".to_string(),
            other if other.is_empty() => "-".to_string(),
            other => other.to_string(),
        }
    }

    /// 是否已过期
    pub fn is_expired(&self) -> bool {
        if self.expires.is_empty() || self.expires == "never" || self.expires == "永久" {
            return false;
        }
        match chrono::NaiveDate::parse_from_str(&self.expires, "%Y-%m-%d") {
            Ok(date) => date < chrono::Local::now().date_naive(),
            Err(_) => true,
        }
    }

    /// 有效期展示
    pub fn expires_label(&self) -> String {
        if self.expires.is_empty() || self.expires == "never" || self.expires == "永久" {
            "永久有效".to_string()
        } else if self.is_expired() {
            format!("已过期（{}）", self.expires)
        } else {
            format!("有效期至 {}", self.expires)
        }
    }

    /// 用途展示
    pub fn kind_label(&self) -> String {
        match self.kind.as_str() {
            "uninstall" => "卸载/关闭防护授权".to_string(),
            "license" => "正式授权".to_string(),
            other => other.to_string(),
        }
    }

    /// 是否包含某个付费插件模块授权（企业版默认包含全部模块）
    pub fn has_module(&self, module: &str) -> bool {
        if self.is_uninstall() {
            return false;
        }
        if self.edition == "enterprise" {
            return true;
        }
        self.modules
            .iter()
            .any(|m| m.eq_ignore_ascii_case(module))
    }

    /// 模块列表展示
    pub fn modules_label(&self) -> String {
        if self.edition == "enterprise" {
            return "全部插件".to_string();
        }
        if self.modules.is_empty() {
            "基础版（无付费插件）".to_string()
        } else {
            self.modules.join(" / ")
        }
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        }
    }
    out
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.trim().chars() {
        if c == '=' || c == '\n' || c == '\r' || c == ' ' {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '-' | '+' => 62,
            '_' | '/' => 63,
            _ => return Err(format!("授权码包含非法字符: {c}")),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return Err("授权码 Base64 长度非法".into());
        }
        let n = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((*chunk.get(2).unwrap_or(&0) as u32) << 6)
            | (*chunk.get(3).unwrap_or(&0) as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("十六进制长度非法".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "十六进制字符非法".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "十六进制字符非法".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn public_key_bytes() -> Result<Vec<u8>, String> {
    // 仅 debug 构建允许用环境变量替换公钥（测试 / 自签发行）；发布版固定使用内置公钥，
    // 否则攻击者可注入自己的公钥并用自签授权码绕过授权与体验期
    let hex = if cfg!(debug_assertions) {
        std::env::var("RANSOM_GUARD_LICENSE_PUBKEY_HEX")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| EMBEDDED_PUBLIC_KEY_HEX.to_string())
    } else {
        EMBEDDED_PUBLIC_KEY_HEX.to_string()
    };
    let bytes = hex_decode(&hex)?;
    if bytes.len() != 32 || bytes.iter().all(|b| *b == 0) {
        return Err("内置授权验签公钥未配置（请使用内置公钥构建或设置 RANSOM_GUARD_LICENSE_PUBKEY_HEX）".into());
    }
    Ok(bytes)
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown-host".to_string())
}

#[cfg(target_os = "macos")]
fn platform_machine_id() -> String {
    let out = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(v) = line.split('"').nth(3) {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

#[cfg(target_os = "windows")]
fn platform_machine_id() -> String {
    let out = Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if line.contains("MachineGuid") {
                if let Some(v) = line.split_whitespace().last() {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_machine_id() -> String {
    String::new()
}

/// 计算本机机器码（XXXX-XXXX-XXXX-XXXX），同机稳定；可用 `RANSOM_GUARD_MACHINE_CODE` 覆盖便于测试
pub fn current_machine_code() -> String {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(compute_machine_code).clone()
}

fn compute_machine_code() -> String {
    // 仅 debug 构建允许覆盖机器码（测试用）；发布版按本机标识计算，防止伪造机器码规避绑定
    if cfg!(debug_assertions) {
        if let Ok(v) = std::env::var("RANSOM_GUARD_MACHINE_CODE") {
            let v = v.trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    let raw = format!(
        "RansomGuard|{}|{}",
        hostname(),
        platform_machine_id()
    );
    let hash = Sha256::digest(raw.as_bytes());
    let hex = hex_encode(&hash);
    format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
    .to_uppercase()
}

fn normalize_machine(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// 生成新的 Ed25519 授权密钥对，返回 (public_hex, private_pkcs8_base64)
pub fn generate_keypair() -> Result<(String, String), String> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "生成授权密钥失败".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "解析授权密钥失败".to_string())?;
    Ok((
        hex_encode(kp.public_key().as_ref()),
        b64url_encode(pkcs8.as_ref()),
    ))
}

/// 用私钥签发授权码
#[allow(clippy::too_many_arguments)]
pub fn sign_license(
    private_key_b64: &str,
    machine: &str,
    kind: &str,
    edition: &str,
    expires: &str,
    holder: &str,
    serial: &str,
    modules: &str,
) -> Result<String, String> {
    let pkcs8 = b64url_decode(private_key_b64)?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| "授权私钥格式非法".to_string())?;
    let clean = |s: &str| s.replace(['|', '\n', '\r'], " ").trim().to_string();
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        clean(machine).to_uppercase(),
        clean(kind),
        clean(edition),
        clean(expires),
        clean(holder),
        clean(serial),
        "1",
        clean(modules)
    );
    let sig = kp.sign(payload.as_bytes());
    Ok(format!(
        "RG1.{}.{}",
        b64url_encode(payload.as_bytes()),
        b64url_encode(sig.as_ref())
    ))
}

/// 验证授权码签名、机器码绑定与有效期
pub fn verify_code_for_machine(code: &str, machine: &str) -> Result<LicenseInfo, String> {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let mut parts = compact.split('.');
    let ver = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if ver != "RG1" || payload_b64.is_empty() || sig_b64.is_empty() || parts.next().is_some() {
        return Err("授权码格式非法（应为 RG1.<载荷>.<签名>）".into());
    }
    let payload_bytes = b64url_decode(payload_b64)?;
    let sig_bytes = b64url_decode(sig_b64)?;
    let pubkey = public_key_bytes()?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&payload_bytes, &sig_bytes)
        .map_err(|_| "授权码签名校验失败（可能被篡改或非本产品签发）".to_string())?;
    let payload = String::from_utf8(payload_bytes)
        .map_err(|_| "授权码载荷不是有效文本".to_string())?;
    let fields: Vec<&str> = payload.split('|').collect();
    if fields.len() < 7 {
        return Err("授权码载荷字段不完整".into());
    }
    let info = LicenseInfo {
        machine: fields[0].to_string(),
        kind: fields[1].to_string(),
        edition: fields[2].to_string(),
        expires: fields[3].to_string(),
        holder: fields[4].to_string(),
        serial: fields[5].to_string(),
        modules: fields
            .get(7)
            .map(|m| {
                m.split(',')
                    .map(|x| x.trim().to_ascii_lowercase())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
    };
    if normalize_machine(&info.machine) != normalize_machine(machine) {
        return Err(format!(
            "授权码与当前机器不匹配（授权机器 {}，当前机器 {}）",
            info.machine, machine
        ));
    }
    if info.is_expired() {
        return Err(format!("授权码已过期（有效期至 {}）", info.expires));
    }
    Ok(info)
}

/// 用私钥对任意文本签名，返回 (payload_b64, sig_b64)；用于升级清单等离线分发
pub fn sign_text(private_key_b64: &str, payload: &str) -> Result<(String, String), String> {
    let pkcs8 = b64url_decode(private_key_b64)?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "授权私钥格式非法".to_string())?;
    let sig = kp.sign(payload.as_bytes());
    Ok((
        b64url_encode(payload.as_bytes()),
        b64url_encode(sig.as_ref()),
    ))
}

/// 校验文本签名（内置公钥），成功返回原文
pub fn verify_signed_text(payload_b64: &str, sig_b64: &str) -> Result<Vec<u8>, String> {
    let payload_bytes = b64url_decode(payload_b64)?;
    let sig_bytes = b64url_decode(sig_b64)?;
    let pubkey = public_key_bytes()?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&payload_bytes, &sig_bytes)
        .map_err(|_| "签名校验失败（可能被篡改或非本产品签发）".to_string())?;
    Ok(payload_bytes)
}

/// 验证当前机器的授权码
pub fn verify_code(code: &str) -> Result<LicenseInfo, String> {
    verify_code_for_machine(code, &current_machine_code())
}

/// 校验是否持有可用于关闭自我防护/卸载的本机授权（正式授权或卸载授权均可）
pub fn verify_for_uninstall(code: &str) -> Result<LicenseInfo, String> {
    verify_code(code)
}

/// 读取私钥文件
pub fn read_private_key_file(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("读取授权私钥失败 {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> (String, String) {
        generate_keypair().unwrap()
    }

    #[test]
    fn sign_and_verify_roundtrip_binds_machine_and_expiry() {
        let (pubkey, privkey) = test_keypair();
        let machine = "ABCD-1234-EF56-7890";
        let code = sign_license(
            &privkey,
            machine,
            "license",
            "pro",
            "2099-12-31",
            "测试用户",
            "SN-001",
            "vault,business",
        )
        .unwrap();
        // 通过环境变量注入测试公钥
        let old = std::env::var("RANSOM_GUARD_LICENSE_PUBKEY_HEX").ok();
        std::env::set_var("RANSOM_GUARD_LICENSE_PUBKEY_HEX", &pubkey);
        let info = verify_code_for_machine(&code, "abcd-1234-ef56-7890").unwrap();
        assert_eq!(info.machine, "ABCD-1234-EF56-7890");
        assert_eq!(info.edition_label(), "专业版");
        assert!(!info.is_expired());
        assert!(verify_code_for_machine(&code, "OTHER-0000-0000-0000").is_err());
        // 篡改载荷导致验签失败
        let tampered = code.replacen(&code[4..8], "AAAA", 1);
        assert!(verify_code_for_machine(&tampered, machine).is_err());
        assert!(verify_code("bad-code").is_err());
        // 过期授权被拒绝
        let expired = sign_license(
            &privkey,
            machine,
            "uninstall",
            "personal",
            "2000-01-01",
            "",
            "SN-002",
            "",
        )
        .unwrap();
        assert!(verify_code_for_machine(&expired, machine).is_err());
        if let Some(v) = old {
            std::env::set_var("RANSOM_GUARD_LICENSE_PUBKEY_HEX", v);
        } else {
            std::env::remove_var("RANSOM_GUARD_LICENSE_PUBKEY_HEX");
        }
    }

    #[test]
    fn machine_code_override_and_normalization() {
        std::env::set_var("RANSOM_GUARD_MACHINE_CODE", "TEST-MACHINE-0001");
        assert_eq!(normalize_machine("test-machine-0001"), "TESTMACHINE0001");
        assert_eq!(normalize_machine("TESTMACHINE0001"), "TESTMACHINE0001");
        std::env::remove_var("RANSOM_GUARD_MACHINE_CODE");
    }

    #[test]
    fn base64url_roundtrip() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"hello world!!"] {
            let enc = b64url_encode(data);
            let dec = b64url_decode(&enc).unwrap();
            assert_eq!(dec, data);
        }
    }
}

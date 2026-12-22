//! 轻量 PKI / Minimal PKI
//!
//! 仅使用 ring 的 ECDSA P-256 与手写 DER 编码生成 CA、服务端与客户端证书，
//! 并提供 PEM 编解码、CN / 序列号解析与 `ransom-guard-master pki` 子命令；
//! 证书与主体绑定：Agent 证书 CN = agent_id，Control 证书 CN = control:<name>

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{Duration, Utc};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// 证书与私钥 PEM
#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub common_name: String,
    pub serial_hex: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// 解析后的证书关键信息
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub common_name: String,
    pub serial_hex: String,
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut v = len;
        while v > 0 {
            bytes.push((v & 0xff) as u8);
            v >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &concat(parts))
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn der_bool(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

fn der_int(raw: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < raw.len() && raw[start] == 0 {
        start += 1;
    }
    let mut bytes = raw[start..].to_vec();
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(0x02, &bytes)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(unused_bits);
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

fn der_utf8(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

fn der_utc_time(t: chrono::DateTime<Utc>) -> Vec<u8> {
    tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
}

fn der_name(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(OID_CN), der_utf8(cn)]);
    der_seq(&[der_set(&[attr])])
}

fn der_alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[der_oid(OID_ECDSA_SHA256)])
}

fn der_spki(pubkey: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[der_oid(OID_ID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
    der_seq(&[alg, der_bit_string(0, pubkey)])
}

fn der_extension(oid: &[u8], critical: bool, value_der: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_bool(true));
    }
    parts.push(der_octet_string(&value_der));
    der_seq(&parts)
}

fn der_extensions(exts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0xA3, &der_seq(exts))
}

fn key_usage_bits(unused: u8, bits: &[u8]) -> Vec<u8> {
    der_bit_string(unused, bits)
}

fn subject_alt_name(dns: &[String], ips: &[IpAddr]) -> Option<Vec<u8>> {
    let mut names = Vec::new();
    for name in dns {
        let name = name.trim();
        if !name.is_empty() {
            names.push(tlv(0x82, name.as_bytes()));
        }
    }
    for ip in ips {
        match ip {
            IpAddr::V4(v4) => names.push(tlv(0x87, &v4.octets())),
            IpAddr::V6(v6) => names.push(tlv(0x87, &v6.octets())),
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(der_extension(
            OID_SUBJECT_ALT_NAME,
            false,
            der_seq(&names),
        ))
    }
}

fn random_serial() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut bytes)
        .map_err(|_| "生成证书序列号失败".to_string())?;
    bytes[0] &= 0x7F;
    if bytes.iter().all(|b| *b == 0) {
        bytes[15] = 1;
    }
    Ok(bytes.to_vec())
}

fn normalize_serial_bytes(raw: &[u8]) -> String {
    let mut start = 0;
    while start + 1 < raw.len() && raw[start] == 0 {
        start += 1;
    }
    let mut out = String::with_capacity((raw.len() - start) * 2);
    for b in &raw[start..] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    if out.is_empty() {
        "00".to_string()
    } else {
        out
    }
}

/// 规范化序列号十六进制（小写、去前导零），用于吊销列表比对
pub fn normalize_serial_hex(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let trimmed = trimmed.trim_start_matches("0x");
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() {
        "00".to_string()
    } else {
        stripped.to_string()
    }
}

fn generate_key_pair() -> Result<(EcdsaKeyPair, Vec<u8>, Vec<u8>), String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "生成 ECDSA 密钥失败".to_string())?;
    let pkcs8 = doc.as_ref().to_vec();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
        .map_err(|e| format!("加载 ECDSA 密钥失败: {e}"))?;
    let public = key.public_key().as_ref().to_vec();
    Ok((key, pkcs8, public))
}

fn load_ca_key(ca_key_pem: &str) -> Result<EcdsaKeyPair, String> {
    let der = pem_decode(ca_key_pem)?;
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
        .map_err(|e| format!("解析 CA 私钥失败: {e}"))
}

fn build_cert(
    serial: &[u8],
    issuer_cn: &str,
    subject_cn: &str,
    subject_pubkey: &[u8],
    not_before: chrono::DateTime<Utc>,
    not_after: chrono::DateTime<Utc>,
    is_ca: bool,
    server_auth: bool,
    dns: &[String],
    ips: &[IpAddr],
    signer: &EcdsaKeyPair,
) -> Result<Vec<u8>, String> {
    let mut exts = Vec::new();
    if is_ca {
        exts.push(der_extension(
            OID_BASIC_CONSTRAINTS,
            true,
            der_seq(&[der_bool(true)]),
        ));
        // keyCertSign(5) + cRLSign(6)
        exts.push(der_extension(
            OID_KEY_USAGE,
            true,
            key_usage_bits(1, &[0x06]),
        ));
    } else {
        exts.push(der_extension(
            OID_BASIC_CONSTRAINTS,
            false,
            der_seq(&[]),
        ));
        // digitalSignature(0)
        exts.push(der_extension(
            OID_KEY_USAGE,
            true,
            key_usage_bits(7, &[0x80]),
        ));
        let eku = if server_auth {
            OID_SERVER_AUTH
        } else {
            OID_CLIENT_AUTH
        };
        exts.push(der_extension(
            OID_EXT_KEY_USAGE,
            false,
            der_seq(&[der_oid(eku)]),
        ));
        if let Some(san) = subject_alt_name(dns, ips) {
            exts.push(san);
        }
    }
    let validity = der_seq(&[der_utc_time(not_before), der_utc_time(not_after)]);
    let tbs = der_seq(&[
        tlv(0xA0, &der_int(&[2])),
        der_int(serial),
        der_alg_ecdsa_sha256(),
        der_name(issuer_cn),
        validity,
        der_name(subject_cn),
        der_spki(subject_pubkey),
        der_extensions(&exts),
    ]);
    let rng = SystemRandom::new();
    let sig = signer
        .sign(&rng, &tbs)
        .map_err(|_| "证书签名失败".to_string())?;
    let cert = der_seq(&[
        tbs,
        der_alg_ecdsa_sha256(),
        der_bit_string(0, sig.as_ref()),
    ]);
    Ok(cert)
}

/// 生成自签 CA
pub fn generate_ca(common_name: &str, days: i64) -> Result<IssuedCert, String> {
    let (signer, pkcs8, public) = generate_key_pair()?;
    let serial = random_serial()?;
    let now = Utc::now();
    let cert = build_cert(
        &serial,
        common_name,
        common_name,
        &public,
        now - Duration::minutes(5),
        now + Duration::days(days.max(1)),
        true,
        true,
        &[],
        &[],
        &signer,
    )?;
    Ok(IssuedCert {
        common_name: common_name.to_string(),
        serial_hex: normalize_serial_bytes(&serial),
        cert_pem: pem_encode("CERTIFICATE", &cert),
        key_pem: pem_encode("PRIVATE KEY", &pkcs8),
    })
}

/// 用 CA 签发叶子证书；server_auth 为 true 时带 serverAuth 与 SAN，否则带 clientAuth
#[allow(clippy::too_many_arguments)]
pub fn issue_leaf(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    common_name: &str,
    server_auth: bool,
    dns: &[String],
    ips: &[IpAddr],
    days: i64,
) -> Result<IssuedCert, String> {
    if common_name.trim().is_empty() {
        return Err("证书 CN 不能为空".to_string());
    }
    let ca_der = pem_decode(ca_cert_pem)?;
    let ca_info = parse_cert_der(&ca_der)?;
    let issuer_cn = if ca_info.common_name.is_empty() {
        "RansomGuard CA".to_string()
    } else {
        ca_info.common_name
    };
    let signer = load_ca_key(ca_key_pem)?;
    let (_leaf_key, pkcs8, public) = generate_key_pair()?;
    let serial = random_serial()?;
    let now = Utc::now();
    let cert = build_cert(
        &serial,
        &issuer_cn,
        common_name,
        &public,
        now - Duration::minutes(5),
        now + Duration::days(days.max(1)),
        false,
        server_auth,
        dns,
        ips,
        &signer,
    )?;
    Ok(IssuedCert {
        common_name: common_name.to_string(),
        serial_hex: normalize_serial_bytes(&serial),
        cert_pem: pem_encode("CERTIFICATE", &cert),
        key_pem: pem_encode("PRIVATE KEY", &pkcs8),
    })
}

/// PEM 编码（64 字符换行）
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// 解析第一个 PEM 块的 DER
pub fn pem_decode(pem: &str) -> Result<Vec<u8>, String> {
    let mut blocks = pem_decode_all(pem)?;
    if blocks.is_empty() {
        return Err("PEM 中没有证书/密钥块".to_string());
    }
    Ok(blocks.remove(0))
}

/// 解析 PEM 中所有块（用于证书链）
pub fn pem_decode_all(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut rest = pem;
    loop {
        let Some(begin) = rest.find("-----BEGIN ") else {
            break;
        };
        let after_begin = &rest[begin + "-----BEGIN ".len()..];
        let Some(label_end) = after_begin.find("-----") else {
            return Err("PEM BEGIN 行格式错误".to_string());
        };
        let label = &after_begin[..label_end];
        let body_start = label_end + "-----".len();
        let after_line = &after_begin[body_start..];
        let end_marker = format!("-----END {label}-----");
        let Some(end_rel) = after_line.find(&end_marker) else {
            return Err(format!("PEM {label} 缺少 END 行"));
        };
        let body: String = after_line[..end_rel]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = B64
            .decode(body.as_bytes())
            .map_err(|e| format!("PEM base64 解码失败: {e}"))?;
        out.push(der);
        rest = &after_line[end_rel + end_marker.len()..];
    }
    Ok(out)
}

/// 读取文件中的证书 PEM 并返回 DER
pub fn read_cert_der(path: &Path) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("读取证书 {} 失败: {e}", path.display()))?;
    pem_decode(&text)
}

/// 读取文件中的全部证书 DER
pub fn read_certs_der(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("读取证书 {} 失败: {e}", path.display()))?;
    pem_decode_all(&text)
}

/// 读取私钥文件并返回（PEM 标签, DER），仅支持未加密 PKCS#8 / PKCS#1 / SEC1
pub fn read_key_der(path: &Path) -> Result<(String, Vec<u8>), String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("读取私钥 {} 失败: {e}", path.display()))?;
    let begin = text
        .find("-----BEGIN ")
        .ok_or_else(|| format!("私钥 {} 缺少 PEM 头", path.display()))?;
    let after = &text[begin + "-----BEGIN ".len()..];
    let label_end = after
        .find("-----")
        .ok_or_else(|| "私钥 PEM 标签格式错误".to_string())?;
    let label = after[..label_end].to_string();
    let der = pem_decode(&text)?;
    Ok((label, der))
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), String> {
    if *pos >= data.len() {
        return Err("DER 数据提前结束".to_string());
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err("DER 长度字段缺失".to_string());
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err("不支持的 DER 长度编码".to_string());
        }
        let mut v = 0usize;
        for _ in 0..n {
            if *pos >= data.len() {
                return Err("DER 长度字段截断".to_string());
            }
            v = (v << 8) | data[*pos] as usize;
            *pos += 1;
        }
        v
    };
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| "DER 内容越界".to_string())?;
    let content = &data[*pos..end];
    *pos = end;
    Ok((tag, content))
}

/// 解析证书 DER 中的 CN 与序列号
pub fn parse_cert_der(der: &[u8]) -> Result<CertInfo, String> {
    let mut pos = 0usize;
    let (tag, cert_body) = read_tlv(der, &mut pos)?;
    if tag != 0x30 {
        return Err("证书不是 DER SEQUENCE".to_string());
    }
    let mut cert_pos = 0usize;
    let (tag, tbs) = read_tlv(cert_body, &mut cert_pos)?;
    if tag != 0x30 {
        return Err("证书 tbsCertificate 格式错误".to_string());
    }
    let mut t = 0usize;
    let field_start = t;
    let (tag, _) = read_tlv(tbs, &mut t)?;
    if tag != 0xA0 {
        t = field_start;
    }
    let (tag, serial_raw) = read_tlv(tbs, &mut t)?;
    if tag != 0x02 {
        return Err("证书序列号格式错误".to_string());
    }
    let serial_hex = normalize_serial_bytes(serial_raw);
    // 跳过 signature / issuer / validity
    for _ in 0..3 {
        let _ = read_tlv(tbs, &mut t)?;
    }
    let (tag, subject) = read_tlv(tbs, &mut t)?;
    if tag != 0x30 {
        return Err("证书 subject 格式错误".to_string());
    }
    let common_name = parse_name_cn(subject)?;
    Ok(CertInfo {
        common_name,
        serial_hex,
    })
}

fn parse_name_cn(name: &[u8]) -> Result<String, String> {
    let mut pos = 0usize;
    while pos < name.len() {
        let (tag, rdn) = read_tlv(name, &mut pos)?;
        if tag != 0x31 {
            continue;
        }
        let mut q = 0usize;
        while q < rdn.len() {
            let (tag, attr) = read_tlv(rdn, &mut q)?;
            if tag != 0x30 {
                continue;
            }
            let mut a = 0usize;
            let (tag1, oid) = read_tlv(attr, &mut a)?;
            if tag1 != 0x06 {
                continue;
            }
            let (_tag2, value) = read_tlv(attr, &mut a)?;
            if oid == OID_CN {
                return Ok(String::from_utf8_lossy(value).into_owned());
            }
        }
    }
    Ok(String::new())
}

fn write_file(path: &Path, content: &str, secret: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = secret;
    Ok(())
}

fn safe_file_stem(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
    {
        return Err(format!("非法文件名主体: {raw}"));
    }
    Ok(name.to_string())
}

fn require_dir(args: &[String]) -> Result<PathBuf, String> {
    crate::app::args::flag_value(args, "--dir")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "缺少参数 --dir".to_string())
}

/// `ransom-guard-master pki` 子命令入口（args 为完整 argv）
pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args
        .get(2)
        .map(|s| s.as_str())
        .ok_or_else(|| "用法: ransom-guard-master pki <init|issue-agent|issue-control|revoke|inspect> ...".to_string())?;
    match sub {
        "init" => {
            let dir = require_dir(args)?;
            let force = crate::app::args::has_flag(args, "--force");
            let ca_cert = dir.join("ca.crt");
            if ca_cert.exists() && !force {
                return Err(format!(
                    "{} 已存在；如需覆盖请加 --force",
                    ca_cert.display()
                ));
            }
            fs::create_dir_all(&dir)
                .map_err(|e| format!("创建目录 {} 失败: {e}", dir.display()))?;
            let ca = generate_ca("RansomGuard CA", 3650)?;
            let server_names = crate::app::args::flag_value(args, "--server-name")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "localhost".to_string());
            let mut dns = vec!["localhost".to_string()];
            for server_name in server_names
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                if !dns
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(server_name))
                {
                    dns.push(server_name.to_string());
                }
            }
            let ips = vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ];
            let server = issue_leaf(
                &ca.cert_pem,
                &ca.key_pem,
                "ransom-guard-master",
                true,
                &dns,
                &ips,
                825,
            )?;
            let control = issue_leaf(
                &ca.cert_pem,
                &ca.key_pem,
                "control:default",
                false,
                &[],
                &[],
                825,
            )?;
            write_file(&dir.join("ca.crt"), &ca.cert_pem, false)?;
            write_file(&dir.join("ca.key"), &ca.key_pem, true)?;
            write_file(&dir.join("server.crt"), &server.cert_pem, false)?;
            write_file(&dir.join("server.key"), &server.key_pem, true)?;
            write_file(&dir.join("control.crt"), &control.cert_pem, false)?;
            write_file(&dir.join("control.key"), &control.key_pem, true)?;
            let revoked = dir.join("revoked.txt");
            if !revoked.exists() {
                write_file(&revoked, "# 每行一个被吊销证书序列号（十六进制）\n", false)?;
            }
            println!(
                "pki init: dir={} ca_serial={} server_serial={} control_serial={}",
                dir.display(),
                ca.serial_hex,
                server.serial_hex,
                control.serial_hex
            );
            Ok(())
        }
        "issue-agent" => {
            let dir = require_dir(args)?;
            let agent_id = crate::app::args::flag_value(args, "--agent-id")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "缺少参数 --agent-id".to_string())?;
            let ca_cert = read_cert_pem(&dir.join("ca.crt"))?;
            let ca_key = read_key_pem(&dir.join("ca.key"))?;
            let issued = issue_leaf(&ca_cert, &ca_key, &agent_id, false, &[], &[], 365)?;
            let out = crate::app::args::flag_value(args, "--out")
                .map(|v| PathBuf::from(v.trim()))
                .unwrap_or_else(|| dir.join("agents"));
            let stem = safe_file_stem(&agent_id)?;
            let cert_path = out.join(format!("{stem}.crt"));
            let key_path = out.join(format!("{stem}.key"));
            write_file(&cert_path, &issued.cert_pem, false)?;
            write_file(&key_path, &issued.key_pem, true)?;
            println!(
                "issued agent cert: cn={} serial={} cert={} key={}",
                issued.common_name,
                issued.serial_hex,
                cert_path.display(),
                key_path.display()
            );
            Ok(())
        }
        "issue-control" => {
            let dir = require_dir(args)?;
            let raw_name = crate::app::args::flag_value(args, "--name")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "default".to_string());
            let cn = if raw_name.starts_with("control:") {
                raw_name.clone()
            } else {
                format!("control:{raw_name}")
            };
            let ca_cert = read_cert_pem(&dir.join("ca.crt"))?;
            let ca_key = read_key_pem(&dir.join("ca.key"))?;
            let issued = issue_leaf(&ca_cert, &ca_key, &cn, false, &[], &[], 365)?;
            let out = crate::app::args::flag_value(args, "--out")
                .map(|v| PathBuf::from(v.trim()))
                .unwrap_or_else(|| dir.join("control-clients"));
            let stem = safe_file_stem(&raw_name)?;
            let cert_path = out.join(format!("{stem}.crt"));
            let key_path = out.join(format!("{stem}.key"));
            write_file(&cert_path, &issued.cert_pem, false)?;
            write_file(&key_path, &issued.key_pem, true)?;
            println!(
                "issued control cert: cn={} serial={} cert={} key={}",
                issued.common_name,
                issued.serial_hex,
                cert_path.display(),
                key_path.display()
            );
            Ok(())
        }
        "revoke" => {
            let dir = require_dir(args)?;
            let serial = if let Some(cert_path) = crate::app::args::flag_value(args, "--cert") {
                let der = read_cert_der(Path::new(cert_path.trim()))?;
                parse_cert_der(&der)?.serial_hex
            } else if let Some(serial) = crate::app::args::flag_value(args, "--serial") {
                normalize_serial_hex(&serial)
            } else {
                return Err("需要 --serial 或 --cert".to_string());
            };
            let revoked = dir.join("revoked.txt");
            let existing = fs::read_to_string(&revoked).unwrap_or_default();
            let already = existing
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .any(|l| normalize_serial_hex(l) == serial);
            if !already {
                let mut content = existing;
                if !content.is_empty() && !content.ends_with('\n') {
                    content.push('\n');
                }
                content.push_str(&serial);
                content.push('\n');
                write_file(&revoked, &content, false)?;
            }
            println!("revoked serial={serial}");
            Ok(())
        }
        "inspect" => {
            let cert_path = crate::app::args::flag_value(args, "--cert")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "缺少参数 --cert".to_string())?;
            let der = read_cert_der(Path::new(&cert_path))?;
            let info = parse_cert_der(&der)?;
            println!("cn={} serial={}", info.common_name, info.serial_hex);
            Ok(())
        }
        other => Err(format!("未知 pki 子命令: {other}")),
    }
}

fn read_cert_pem(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))
}

fn read_key_pem(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_and_leaf_roundtrip_parses_cn_and_serial() {
        let ca = generate_ca("Test CA", 365).unwrap();
        let ca_der = pem_decode(&ca.cert_pem).unwrap();
        let ca_info = parse_cert_der(&ca_der).unwrap();
        assert_eq!(ca_info.common_name, "Test CA");
        assert_eq!(ca_info.serial_hex, ca.serial_hex);

        let server = issue_leaf(
            &ca.cert_pem,
            &ca.key_pem,
            "ransom-guard-master",
            true,
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            30,
        )
        .unwrap();
        let der = pem_decode(&server.cert_pem).unwrap();
        let info = parse_cert_der(&der).unwrap();
        assert_eq!(info.common_name, "ransom-guard-master");
        assert_eq!(info.serial_hex, server.serial_hex);
        assert_ne!(server.serial_hex, ca.serial_hex);
        assert!(server.key_pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn cli_init_issue_revoke_and_inspect() {
        let dir = std::env::temp_dir().join(format!(
            "ransomguard-pki-cli-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir_s = dir.display().to_string();
        let mk = |parts: &[&str]| -> Vec<String> {
            parts.iter().map(|s| s.to_string()).collect()
        };
        run_cli(&mk(&[
            "ransom-guard-master",
            "pki",
            "init",
            "--dir",
            &dir_s,
            "--server-name",
            "master.local",
        ]))
        .unwrap();
        for f in [
            "ca.crt",
            "ca.key",
            "server.crt",
            "server.key",
            "control.crt",
            "control.key",
            "revoked.txt",
        ] {
            assert!(dir.join(f).exists(), "缺少 {f}");
        }
        let server_der = read_cert_der(&dir.join("server.crt")).unwrap();
        let server_info = parse_cert_der(&server_der).unwrap();
        assert_eq!(server_info.common_name, "ransom-guard-master");

        run_cli(&mk(&[
            "ransom-guard-master",
            "pki",
            "issue-agent",
            "--dir",
            &dir_s,
            "--agent-id",
            "demo-agent",
        ]))
        .unwrap();
        let agent_cert = dir.join("agents/demo-agent.crt");
        assert!(agent_cert.exists());
        assert!(dir.join("agents/demo-agent.key").exists());
        let agent_der = read_cert_der(&agent_cert).unwrap();
        let agent_info = parse_cert_der(&agent_der).unwrap();
        assert_eq!(agent_info.common_name, "demo-agent");

        run_cli(&mk(&[
            "ransom-guard-master",
            "pki",
            "issue-control",
            "--dir",
            &dir_s,
            "--name",
            "ops",
        ]))
        .unwrap();
        let control_cert = dir.join("control-clients/ops.crt");
        let control_der = read_cert_der(&control_cert).unwrap();
        assert_eq!(parse_cert_der(&control_der).unwrap().common_name, "control:ops");

        run_cli(&mk(&[
            "ransom-guard-master",
            "pki",
            "revoke",
            "--dir",
            &dir_s,
            "--cert",
            agent_cert.to_str().unwrap(),
        ]))
        .unwrap();
        let revoked = fs::read_to_string(dir.join("revoked.txt")).unwrap();
        assert!(revoked.contains(&agent_info.serial_hex));
        run_cli(&mk(&[
            "ransom-guard-master",
            "pki",
            "inspect",
            "--cert",
            control_cert.to_str().unwrap(),
        ]))
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serial_normalization_and_pem_helpers() {
        assert_eq!(normalize_serial_hex("0x00AbC"), "abc");
        assert_eq!(normalize_serial_hex("0000"), "00");
        let der = b"abc123".to_vec();
        let pem = pem_encode("CERTIFICATE", &der);
        assert_eq!(pem_decode(&pem).unwrap(), der);
        let two = format!("{pem}{pem}");
        assert_eq!(pem_decode_all(&two).unwrap().len(), 2);
        assert!(pem_decode("no pem").is_err());
    }
}

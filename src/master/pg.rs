//! 最小 PostgreSQL 同步客户端 / Minimal synchronous PostgreSQL wire client
//!
//! 仅覆盖 Master 持久化需要的能力：启动握手（trust / cleartext / md5 / SCRAM-SHA-256）、
//! Simple Query 执行、DataRow/ErrorResponse 解析与事务封装；不引入额外第三方依赖，
//! 便于 macOS / Windows 交叉编译与离线构建

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
}

impl PgConfig {
    /// 解析 `postgres://user:pass@host:port/db?sslmode=disable` 形式的 DSN
    pub fn parse(dsn: &str) -> Result<Self, String> {
        let raw = dsn.trim();
        let rest = raw
            .strip_prefix("postgres://")
            .or_else(|| raw.strip_prefix("postgresql://"))
            .ok_or("DATABASE_URL 必须以 postgres:// 或 postgresql:// 开头")?;
        let (authority, path_query) = rest.split_once('/').unwrap_or((rest, ""));
        let (db_part, query) = path_query.split_once('?').unwrap_or((path_query, ""));
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "sslmode" {
                    let mode = v.to_ascii_lowercase();
                    if matches!(mode.as_str(), "require" | "verify-ca" | "verify-full") {
                        return Err(format!(
                            "sslmode={mode} 暂不支持，请使用 sslmode=disable 并通过内网或隧道保护连接"
                        ));
                    }
                }
            }
        }
        let (userinfo, hostport) = authority
            .rsplit_once('@')
            .map(|(u, h)| (Some(u), h))
            .unwrap_or((None, authority));
        let (user_raw, pass_raw) = userinfo
            .map(|u| u.split_once(':').unwrap_or((u, "")))
            .unwrap_or(("postgres", ""));
        let user = percent_decode(user_raw);
        let user = if user.is_empty() { "postgres".to_string() } else { user };
        let password = percent_decode(pass_raw);
        let (host_raw, port_raw) = if let Some(h) = hostport.strip_prefix('[') {
            match h.split_once(']') {
                Some((ip, tail)) => {
                    let port = tail.strip_prefix(':').unwrap_or("5432");
                    (ip.to_string(), port.to_string())
                }
                None => return Err("DATABASE_URL 主机部分格式错误".into()),
            }
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.to_string()),
                None => (hostport.to_string(), "5432".to_string()),
            }
        };
        let host = if host_raw.is_empty() { "127.0.0.1".to_string() } else { host_raw };
        let port = port_raw.parse::<u16>().map_err(|_| "DATABASE_URL 端口非法")?;
        let db = percent_decode(db_part);
        let database = if db.is_empty() { user.clone() } else { db };
        Ok(Self {
            host,
            port,
            user,
            password,
            database,
        })
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

enum ScramState {
    WaitingServerFirst {
        client_first_bare: String,
        client_nonce: String,
    },
    WaitingServerFinal {
        expected_server_sig: Vec<u8>,
    },
}

pub struct PgClient {
    stream: TcpStream,
    config: PgConfig,
}

impl PgClient {
    /// 建立连接并完成认证握手
    pub fn connect(dsn: &str) -> Result<Self, String> {
        let config = PgConfig::parse(dsn)?;
        let addr = format!("{}:{}", config.host, config.port);
        let stream = TcpStream::connect(&addr)
            .map_err(|e| format!("连接 PostgreSQL {addr} 失败: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("设置 PostgreSQL 读超时失败: {e}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("设置 PostgreSQL 写超时失败: {e}"))?;
        let mut client = Self { stream, config };
        client.startup()?;
        Ok(client)
    }

    fn startup(&mut self) -> Result<(), String> {
        let mut body = Vec::new();
        body.extend_from_slice(&196608i32.to_be_bytes());
        for (k, v) in [
            ("user", self.config.user.as_str()),
            ("database", self.config.database.as_str()),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
            ("application_name", "ransom-guard-master"),
        ] {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let len = (body.len() + 4) as i32;
        self.stream
            .write_all(&len.to_be_bytes())
            .and_then(|_| self.stream.write_all(&body))
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("发送 PostgreSQL 启动包失败: {e}"))?;

        let mut scram: Option<ScramState> = None;
        loop {
            let (tag, payload) = self.read_message()?;
            match tag {
                b'R' => {
                    let code = read_i32(&payload, 0)?;
                    match code {
                        0 => {}
                        3 => {
                            let mut msg = self.config.password.as_bytes().to_vec();
                            msg.push(0);
                            self.send_message(b'p', &msg)?;
                        }
                        5 => {
                            let salt = payload.get(4..8).ok_or("MD5 认证盐长度不足")?;
                            let inner = md5_hex(
                                format!("{}{}", self.config.password, self.config.user).as_bytes(),
                            );
                            let mut outer_input = inner.into_bytes();
                            outer_input.extend_from_slice(salt);
                            let outer = md5_hex(&outer_input);
                            let mut msg = format!("md5{outer}").into_bytes();
                            msg.push(0);
                            self.send_message(b'p', &msg)?;
                        }
                        10 => {
                            let mechs = parse_mechanisms(&payload[4..]);
                            if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(format!(
                                    "PostgreSQL 要求不支持的 SASL 机制: {}",
                                    mechs.join(",")
                                ));
                            }
                            let client_nonce = gen_nonce();
                            let bare = format!("n=,r={client_nonce}");
                            let first = format!("n,,{bare}");
                            let mut msg = b"SCRAM-SHA-256\0".to_vec();
                            msg.extend_from_slice(&(first.len() as i32).to_be_bytes());
                            msg.extend_from_slice(first.as_bytes());
                            self.send_message(b'p', &msg)?;
                            scram = Some(ScramState::WaitingServerFirst {
                                client_first_bare: bare,
                                client_nonce,
                            });
                        }
                        11 => {
                            let server_first = String::from_utf8_lossy(&payload[4..]).into_owned();
                            let (client_first_bare, client_nonce) = match scram.take() {
                                Some(ScramState::WaitingServerFirst { client_first_bare, client_nonce }) => {
                                    (client_first_bare, client_nonce)
                                }
                                _ => return Err("PostgreSQL SCRAM 状态异常".into()),
                            };
                            let (server_nonce, salt, iterations) = parse_server_first(&server_first)?;
                            if !server_nonce.starts_with(&client_nonce) {
                                return Err("PostgreSQL SCRAM server nonce 非法".into());
                            }
                            let salted = pbkdf2_hmac_sha256(
                                self.config.password.as_bytes(),
                                &salt,
                                iterations,
                                32,
                            );
                            let client_key = hmac_sha256(&salted, b"Client Key");
                            let stored_key = Sha256::digest(client_key);
                            let final_without_proof = format!("c=biws,r={server_nonce}");
                            let auth_message =
                                format!("{client_first_bare},{server_first},{final_without_proof}");
                            let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
                            let mut proof = [0u8; 32];
                            for i in 0..32 {
                                proof[i] = client_key[i] ^ client_sig[i];
                            }
                            let final_msg =
                                format!("{final_without_proof},p={}", base64_encode(&proof));
                            self.send_message(b'p', final_msg.as_bytes())?;
                            let server_key = hmac_sha256(&salted, b"Server Key");
                            let expected_server_sig =
                                hmac_sha256(&server_key, auth_message.as_bytes()).to_vec();
                            scram = Some(ScramState::WaitingServerFinal {
                                expected_server_sig,
                            });
                        }
                        12 => {
                            let server_final = String::from_utf8_lossy(&payload[4..]).into_owned();
                            if let Some(rest) = server_final.strip_prefix("e=") {
                                return Err(format!("PostgreSQL SCRAM 认证失败: {rest}"));
                            }
                            if let Some(ScramState::WaitingServerFinal { expected_server_sig }) =
                                scram.take()
                            {
                                if let Some(v) = server_final.strip_prefix("v=") {
                                    let got = base64_decode(v)?;
                                    if got != expected_server_sig {
                                        return Err("PostgreSQL SCRAM 服务端签名校验失败".into());
                                    }
                                } else {
                                    return Err("PostgreSQL SCRAM 响应缺少签名".into());
                                }
                            }
                        }
                        other => return Err(format!("不支持的 PostgreSQL 认证方式: {other}")),
                    }
                }
                b'S' | b'K' | b'N' => {}
                b'Z' => return Ok(()),
                b'E' => return Err(parse_error(&payload)),
                _ => {}
            }
        }
    }

    fn send_message(&mut self, tag: u8, payload: &[u8]) -> Result<(), String> {
        let len = (payload.len() + 4) as i32;
        let mut buf = Vec::with_capacity(payload.len() + 5);
        buf.push(tag);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
        self.stream
            .write_all(&buf)
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("发送 PostgreSQL 消息失败: {e}"))
    }

    fn read_message(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut tag = [0u8; 1];
        self.stream
            .read_exact(&mut tag)
            .map_err(|e| format!("读取 PostgreSQL 消息类型失败: {e}"))?;
        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|e| format!("读取 PostgreSQL 消息长度失败: {e}"))?;
        let len = i32::from_be_bytes(len_buf);
        if len < 4 || (len as usize - 4) > MAX_MESSAGE_BYTES {
            return Err(format!("PostgreSQL 消息长度非法: {len}"));
        }
        let mut payload = vec![0u8; len as usize - 4];
        self.stream
            .read_exact(&mut payload)
            .map_err(|e| format!("读取 PostgreSQL 消息负载失败: {e}"))?;
        Ok((tag[0], payload))
    }

    /// 执行一条 Simple Query，返回所有结果行（文本格式）；语句无结果时返回空集合
    pub fn query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        if sql.len() > MAX_MESSAGE_BYTES {
            return Err("SQL 语句过长".into());
        }
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        self.send_message(b'Q', &payload)?;
        let mut rows = Vec::new();
        let mut error: Option<String> = None;
        loop {
            let (tag, payload) = self.read_message()?;
            match tag {
                b'D' => {
                    if error.is_none() {
                        rows.push(parse_data_row(&payload)?);
                    }
                }
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&payload));
                    }
                }
                b'Z' => {
                    if let Some(e) = error {
                        return Err(e);
                    }
                    return Ok(rows);
                }
                b'T' | b'C' | b'N' | b'S' | b'I' | b'1' | b'2' | b'3' | b't' | b'n' => {}
                _ => {}
            }
        }
    }

    /// 执行不需要返回值的语句
    pub fn execute(&mut self, sql: &str) -> Result<(), String> {
        self.query(sql).map(|_| ())
    }

    /// 在显式事务中执行一组语句，任一失败则回滚并返回错误
    pub fn transaction(&mut self, statements: &[String]) -> Result<(), String> {
        self.execute("BEGIN")?;
        for sql in statements {
            if let Err(e) = self.execute(sql) {
                let _ = self.execute("ROLLBACK");
                return Err(e);
            }
        }
        self.execute("COMMIT")
    }
}

fn read_i32(payload: &[u8], offset: usize) -> Result<i32, String> {
    let bytes = payload
        .get(offset..offset + 4)
        .ok_or("PostgreSQL 消息负载长度不足")?;
    Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_mechanisms(payload: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < payload.len() {
        if payload[i] == 0 {
            if i > start {
                out.push(String::from_utf8_lossy(&payload[start..i]).into_owned());
            }
            start = i + 1;
        }
        i += 1;
    }
    out
}

fn parse_server_first(msg: &str) -> Result<(String, Vec<u8>, u32), String> {
    let mut nonce = String::new();
    let mut salt = Vec::new();
    let mut iterations = 0u32;
    for part in msg.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            nonce = v.to_string();
        } else if let Some(v) = part.strip_prefix("s=") {
            salt = base64_decode(v)?;
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse::<u32>().map_err(|_| "SCRAM 迭代次数非法")?;
        }
    }
    if nonce.is_empty() || salt.is_empty() || iterations == 0 {
        return Err("PostgreSQL SCRAM 质询解析失败".into());
    }
    Ok((nonce, salt, iterations))
}

fn parse_data_row(payload: &[u8]) -> Result<Vec<Option<String>>, String> {
    if payload.len() < 2 {
        return Err("PostgreSQL DataRow 长度不足".into());
    }
    let count = i16::from_be_bytes([payload[0], payload[1]]).max(0) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_i32(payload, pos)?;
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let len = len as usize;
            let bytes = payload
                .get(pos..pos + len)
                .ok_or("PostgreSQL DataRow 字段长度越界")?;
            row.push(Some(String::from_utf8_lossy(bytes).into_owned()));
            pos += len;
        }
    }
    Ok(row)
}

fn parse_error(payload: &[u8]) -> String {
    let mut code = String::new();
    let mut message = String::new();
    let mut i = 0;
    while i < payload.len() && payload[i] != 0 {
        let field = payload[i];
        i += 1;
        let start = i;
        while i < payload.len() && payload[i] != 0 {
            i += 1;
        }
        let value = String::from_utf8_lossy(&payload[start..i]).into_owned();
        match field {
            b'C' | b'V' => {
                if code.is_empty() {
                    code = value;
                }
            }
            b'M' => message = value,
            _ => {}
        }
        i += 1;
    }
    if message.is_empty() {
        "PostgreSQL 返回未知错误".to_string()
    } else if code.is_empty() {
        format!("PostgreSQL 错误: {message}")
    } else {
        format!("PostgreSQL 错误 [{code}]: {message}")
    }
}

fn gen_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(count.to_be_bytes());
    base64_encode(&hasher.finalize()[..18])
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block = 1u32;
    while out.len() < out_len {
        let mut input = salt.to_vec();
        input.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha256(password, &input);
        let mut t = u;
        for _ in 1..iterations.max(1) {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(out_len);
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::new();
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return Err("base64 字符非法".into()),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Ok(out)
}

/// 精简 MD5 实现，仅用于 PostgreSQL `md5` 认证方式
fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| (((i + 1) as f64).sin().abs() * 4294967296.0) as u32)
        .collect();
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk
            .chunks(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for b in word.to_le_bytes() {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_postgres_dsn() {
        let cfg = PgConfig::parse("postgres://rg:pass%40word@127.0.0.1:5433/rgdb?sslmode=disable").unwrap();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 5433);
        assert_eq!(cfg.user, "rg");
        assert_eq!(cfg.password, "pass@word");
        assert_eq!(cfg.database, "rgdb");
        assert!(PgConfig::parse("postgres://u:p@h/db?sslmode=require").is_err());
        assert!(PgConfig::parse("mysql://u:p@h/db").is_err());
        let def = PgConfig::parse("postgresql://localhost/test").unwrap();
        assert_eq!(def.user, "postgres");
        assert_eq!(def.port, 5432);
        assert_eq!(def.database, "test");
    }

    #[test]
    fn base64_and_md5_are_standard() {
        assert_eq!(base64_encode(b"n,,"), "biws");
        assert_eq!(base64_decode("biws").unwrap(), b"n,,");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}

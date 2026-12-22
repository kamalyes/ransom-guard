//! 异步 TLS / mTLS 传输层 / Async TLS and mTLS transport (P8c)
//!
//! 基于 rustls 0.23 + ring 手工衔接 tokio 异步读写，避免额外引入 tokio-rustls；
//! 支持服务端证书热加载、客户端 CA 校验、证书吊销列表检查、Tonic gRPC 与 Axum HTTPS

use std::collections::HashSet;
use std::future::poll_fn;
use std::io::{self, Read, Write as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

use super::pki;

/// Master / Control 内部 gRPC 使用的 ALPN
pub const ALPN_H2: &[&[u8]] = &[b"h2"];
/// Control HTTPS 监听使用的 ALPN
pub const ALPN_HTTP11: &[&[u8]] = &[b"http/1.1"];

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// TLS 服务端配置（Master gRPC / Control HTTPS）
#[derive(Clone, Debug, Default)]
pub struct TlsServerOptions {
    pub cert: Option<String>,
    pub key: Option<String>,
    /// 客户端 CA；配置后强制校验客户端证书（mTLS）
    pub ca: Option<String>,
    /// 吊销序列号列表文件，每行一个十六进制序列号
    pub revoked_file: Option<String>,
}

impl TlsServerOptions {
    pub fn enabled(&self) -> bool {
        non_empty(&self.cert).is_some()
            || non_empty(&self.key).is_some()
            || non_empty(&self.ca).is_some()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled() {
            return Ok(());
        }
        if non_empty(&self.cert).is_none() || non_empty(&self.key).is_none() {
            return Err("TLS 服务端需要同时配置 --tls-cert 与 --tls-key".to_string());
        }
        Ok(())
    }
}

/// TLS 客户端配置（Agent / Control 连接 Master）
#[derive(Clone, Debug, Default)]
pub struct TlsClientOptions {
    /// 服务端 CA 证书路径
    pub ca: Option<String>,
    /// 客户端证书路径（mTLS）
    pub cert: Option<String>,
    /// 客户端私钥路径
    pub key: Option<String>,
    /// 覆盖 SNI / 校验用的服务端名称
    pub server_name: Option<String>,
}

impl TlsClientOptions {
    pub fn enabled(&self) -> bool {
        non_empty(&self.ca).is_some()
            || non_empty(&self.cert).is_some()
            || non_empty(&self.key).is_some()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled() {
            return Ok(());
        }
        if non_empty(&self.ca).is_none() {
            return Err("TLS 客户端需要配置 CA 证书路径".to_string());
        }
        if non_empty(&self.cert).is_some() != non_empty(&self.key).is_some() {
            return Err("TLS 客户端证书与私钥必须同时配置".to_string());
        }
        Ok(())
    }
}

fn tls_io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    let (label, der) = pki::read_key_der(Path::new(path))?;
    match label.as_str() {
        "PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
        "RSA PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
        "EC PRIVATE KEY" => Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
        other => Err(format!("不支持的私钥 PEM 类型: {other}")),
    }
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let ders = pki::read_certs_der(Path::new(path))?;
    if ders.is_empty() {
        return Err(format!("证书文件 {path} 为空"));
    }
    Ok(ders.into_iter().map(CertificateDer::from).collect())
}

fn load_root_store(ca_path: &str) -> Result<RootCertStore, String> {
    let ders = pki::read_certs_der(Path::new(ca_path))?;
    let mut roots = RootCertStore::empty();
    for der in ders {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| format!("加载 CA 证书失败: {e}"))?;
    }
    if roots.is_empty() {
        return Err(format!("CA 证书文件 {ca_path} 为空"));
    }
    Ok(roots)
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_server_config(
    cert_path: &str,
    key_path: &str,
    ca_path: Option<&str>,
    alpn: &[Vec<u8>],
) -> Result<ServerConfig, String> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let builder = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("初始化 TLS 协议版本失败: {e}"))?;
    let mut cfg = match ca_path.filter(|s| !s.trim().is_empty()) {
        Some(ca) => {
            let roots = Arc::new(load_root_store(ca)?);
            let verifier = WebPkiClientVerifier::builder_with_provider(roots, ring_provider())
                .build()
                .map_err(|e| format!("初始化 mTLS 客户端校验失败: {e}"))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| format!("加载服务端证书/私钥失败: {e}"))?
        }
        None => builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("加载服务端证书/私钥失败: {e}"))?,
    };
    cfg.alpn_protocols = alpn.to_vec();
    Ok(cfg)
}

fn build_client_config(opts: &TlsClientOptions, alpn: &[&[u8]]) -> Result<ClientConfig, String> {
    opts.validate()?;
    let ca_path = non_empty(&opts.ca).ok_or_else(|| "TLS 客户端缺少 CA 证书".to_string())?;
    let roots = load_root_store(ca_path)?;
    let builder = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("初始化 TLS 协议版本失败: {e}"))?
        .with_root_certificates(roots);
    let mut cfg = match (non_empty(&opts.cert), non_empty(&opts.key)) {
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert)?;
            let key = load_private_key(key)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("加载客户端证书失败: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("TLS 客户端证书与私钥必须同时配置".to_string()),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    entries: Vec<(String, Option<(u64, Option<SystemTime>)>)>,
}

fn file_stamp(paths: &[&str]) -> FileStamp {
    let entries = paths
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            let value = meta.map(|m| (m.len(), m.modified().ok()));
            ((*p).to_string(), value)
        })
        .collect();
    FileStamp { entries }
}

struct AcceptorInner {
    stamp: Option<FileStamp>,
    config: Option<Arc<ServerConfig>>,
}

/// TLS 服务端接受器：按证书文件 mtime 热重载，并在握手后检查客户端证书吊销列表
pub struct TlsAcceptor {
    options: TlsServerOptions,
    alpn: Vec<Vec<u8>>,
    inner: Mutex<AcceptorInner>,
}

impl TlsAcceptor {
    pub fn new(options: TlsServerOptions, alpn: &[&[u8]]) -> Result<Self, String> {
        options.validate()?;
        if !options.enabled() {
            return Err("未启用 TLS 服务端配置".to_string());
        }
        let acceptor = Self {
            options,
            alpn: alpn.iter().map(|p| p.to_vec()).collect(),
            inner: Mutex::new(AcceptorInner {
                stamp: None,
                config: None,
            }),
        };
        acceptor.refresh()?;
        Ok(acceptor)
    }

    fn refresh(&self) -> Result<Arc<ServerConfig>, String> {
        let cert = non_empty(&self.options.cert)
            .ok_or_else(|| "TLS 服务端缺少 --tls-cert".to_string())?;
        let key = non_empty(&self.options.key)
            .ok_or_else(|| "TLS 服务端缺少 --tls-key".to_string())?;
        let ca = non_empty(&self.options.ca);
        let mut paths = vec![cert, key];
        if let Some(ca) = ca {
            paths.push(ca);
        }
        let current = file_stamp(&paths);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "TLS 配置锁异常".to_string())?;
        if guard.stamp.as_ref() == Some(&current) {
            if let Some(cfg) = &guard.config {
                return Ok(cfg.clone());
            }
        }
        let cfg = Arc::new(build_server_config(cert, key, ca, &self.alpn)?);
        guard.stamp = Some(current);
        guard.config = Some(cfg.clone());
        Ok(cfg)
    }

    fn revoked_serials(&self) -> Result<HashSet<String>, io::Error> {
        let Some(path) = non_empty(&self.options.revoked_file) else {
            return Ok(HashSet::new());
        };
        let text = std::fs::read_to_string(path).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("读取吊销列表 {path} 失败: {e}"),
            )
        })?;
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(pki::normalize_serial_hex)
            .collect())
    }

    /// 完成 TLS 握手并校验客户端证书身份与吊销状态
    pub async fn accept(&self, tcp: TcpStream) -> io::Result<TlsIo> {
        let config = self.refresh().map_err(tls_io_err)?;
        let conn = rustls::ServerConnection::new(config).map_err(tls_io_err)?;
        let mut stream = TlsStream::new(tcp, TlsConn::Server(Box::new(conn)));
        tokio::time::timeout(Duration::from_secs(10), stream.handshake())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS 握手超时"))??;
        let revoked = self.revoked_serials()?;
        let info = match stream.peer_certificate_der() {
            Some(der) => {
                let cert = pki::parse_cert_der(&der).map_err(tls_io_err)?;
                if revoked.contains(&pki::normalize_serial_hex(&cert.serial_hex)) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("客户端证书已被吊销 serial={}", cert.serial_hex),
                    ));
                }
                if cert.common_name.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "客户端证书缺少 CN",
                    ));
                }
                TlsConnectInfo {
                    common_name: Some(cert.common_name),
                    serial: Some(cert.serial_hex),
                }
            }
            None => TlsConnectInfo::default(),
        };
        Ok(TlsIo { stream, info })
    }
}

/// 连接级证书身份：由 tonic `Connected` 注入到请求扩展
#[derive(Clone, Debug, Default)]
pub struct TlsConnectInfo {
    pub common_name: Option<String>,
    pub serial: Option<String>,
}

impl TlsConnectInfo {
    /// 证书主体；未启用 mTLS 时为 None
    pub fn identity(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    /// 是否为 Control 证书（CN = control:<name> 或 control）
    pub fn is_control(&self) -> bool {
        self.common_name
            .as_deref()
            .map(|cn| cn == "control" || cn.starts_with("control:"))
            .unwrap_or(false)
    }
}

enum TlsConn {
    Server(Box<rustls::ServerConnection>),
    Client(Box<rustls::ClientConnection>),
}

impl TlsConn {
    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TlsConn::Server(c) => c.reader().read(buf),
            TlsConn::Client(c) => c.reader().read(buf),
        }
    }

    fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            TlsConn::Server(c) => c.writer().write(buf),
            TlsConn::Client(c) => c.writer().write(buf),
        }
    }

    fn feed_tls(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = match self {
                TlsConn::Server(c) => c.read_tls(&mut data),
                TlsConn::Client(c) => c.read_tls(&mut data),
            }
            .map_err(tls_io_err)?;
            if n == 0 {
                break;
            }
            match self {
                TlsConn::Server(c) => c.process_new_packets().map(|_| ()),
                TlsConn::Client(c) => c.process_new_packets().map(|_| ()),
            }
            .map_err(tls_io_err)?;
        }
        Ok(())
    }

    fn wants_write(&self) -> bool {
        match self {
            TlsConn::Server(c) => c.wants_write(),
            TlsConn::Client(c) => c.wants_write(),
        }
    }

    fn is_handshaking(&self) -> bool {
        match self {
            TlsConn::Server(c) => c.is_handshaking(),
            TlsConn::Client(c) => c.is_handshaking(),
        }
    }

    fn drain_write(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        while self.wants_write() {
            let mut tmp = Vec::new();
            let n = match self {
                TlsConn::Server(c) => c.write_tls(&mut tmp),
                TlsConn::Client(c) => c.write_tls(&mut tmp),
            }
            .map_err(tls_io_err)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp);
        }
        Ok(())
    }

    fn send_close_notify(&mut self) {
        match self {
            TlsConn::Server(c) => c.send_close_notify(),
            TlsConn::Client(c) => c.send_close_notify(),
        }
    }

    fn peer_certificate_der(&self) -> Option<Vec<u8>> {
        let certs = match self {
            TlsConn::Server(c) => c.peer_certificates(),
            TlsConn::Client(c) => c.peer_certificates(),
        };
        certs.and_then(|list| list.first().map(|c| c.as_ref().to_vec()))
    }
}

fn poll_read_raw<S: AsyncRead + Unpin>(
    io: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut read_buf = ReadBuf::new(buf);
    match Pin::new(io).poll_read(cx, &mut read_buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
    }
}

/// 异步 TLS 流：在任意 tokio 连接上完成 rustls 握手与加解密
pub struct TlsStream<S> {
    io: S,
    conn: TlsConn,
    out: Vec<u8>,
    out_pos: usize,
    pending_in: Vec<u8>,
    close_sent: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    fn new(io: S, conn: TlsConn) -> Self {
        Self {
            io,
            conn,
            out: Vec::new(),
            out_pos: 0,
            pending_in: Vec::new(),
            close_sent: false,
        }
    }

    /// 向 rustls 喂入一段已读到的密文：每次只做一次 read_tls 与 process_new_packets，
    /// 剩余密文保留在 pending_in，等待上层取走明文后再继续，避免触发 received plaintext buffer full
    fn feed_pending_once(&mut self) -> io::Result<()> {
        if self.pending_in.is_empty() {
            return Ok(());
        }
        let mut slice: &[u8] = &self.pending_in;
        let n = match &mut self.conn {
            TlsConn::Server(c) => c.read_tls(&mut slice),
            TlsConn::Client(c) => c.read_tls(&mut slice),
        }
        .map_err(tls_io_err)?;
        if n == 0 {
            self.pending_in.clear();
            return Ok(());
        }
        self.pending_in.drain(..n);
        match &mut self.conn {
            TlsConn::Server(c) => c.process_new_packets().map(|_| ()),
            TlsConn::Client(c) => c.process_new_packets().map(|_| ()),
        }
        .map_err(tls_io_err)
    }

    /// 作为 TLS 客户端连接并完成握手
    pub async fn connect(
        io: S,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let conn = rustls::ClientConnection::new(config, server_name).map_err(tls_io_err)?;
        let mut stream = Self::new(io, TlsConn::Client(Box::new(conn)));
        stream.handshake().await?;
        Ok(stream)
    }

    fn peer_certificate_der(&self) -> Option<Vec<u8>> {
        self.conn.peer_certificate_der()
    }

    async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 底层写入返回 0",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.out.clear();
        self.out_pos = 0;
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Poll::Ready(res) = self.poll_flush_out(cx) {
                res?;
            } else {
                return Poll::Pending;
            }
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if self.conn.wants_write() {
                self.conn.drain_write(&mut self.out).map_err(tls_io_err)?;
                continue;
            }
            let mut raw = [0u8; 4096];
            match poll_read_raw(&mut self.io, cx, &mut raw) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS 握手期间连接被关闭",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.conn.feed_tls(&raw[..n]).map_err(tls_io_err)?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Poll::Ready(Err(e)) = me.poll_flush_out(cx) {
                return Poll::Ready(Err(e));
            }
            let mut plain = vec![0u8; buf.remaining().min(16 * 1024)];
            if plain.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match me.conn.read_plain(&mut plain) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.put_slice(&plain[..n]);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if !me.pending_in.is_empty() {
                if let Err(e) = me.feed_pending_once() {
                    return Poll::Ready(Err(e));
                }
                continue;
            }
            let mut raw = [0u8; 4096];
            match poll_read_raw(&mut me.io, cx, &mut raw) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(n)) => me.pending_in.extend_from_slice(&raw[..n]),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // 先排空 rustls 中待发送的加密数据并尽量刷到底层，避免发送缓冲已满导致 write_plain 返回 0
        if let Err(e) = me.conn.drain_write(&mut me.out) {
            return Poll::Ready(Err(e));
        }
        match me.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let n = match me.conn.write_plain(buf) {
            Ok(0) if !buf.is_empty() => {
                // 已排空仍无法写入时注册可写通知，绝不向 h2 返回 Ok(0) 触发 WriteZero
                return match me.poll_flush_out(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 发送缓冲无法写入",
                    ))),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                };
            }
            Ok(n) => n,
            Err(e) => return Poll::Ready(Err(e)),
        };
        if let Err(e) = me.conn.drain_write(&mut me.out) {
            return Poll::Ready(Err(e));
        }
        if let Poll::Ready(Err(e)) = me.poll_flush_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_out(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.close_sent {
            me.conn.send_close_notify();
            if let Err(e) = me.conn.drain_write(&mut me.out) {
                return Poll::Ready(Err(e));
            }
            me.close_sent = true;
        }
        if let Poll::Ready(res) = me.poll_flush_out(cx) {
            res?;
        } else {
            return Poll::Pending;
        }
        Pin::new(&mut me.io).poll_shutdown(cx)
    }
}

/// 供 Tonic 服务端使用的 TLS IO：携带客户端证书身份
pub struct TlsIo {
    stream: TlsStream<TcpStream>,
    info: TlsConnectInfo,
}

impl Connected for TlsIo {
    type ConnectInfo = TlsConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
    }
}

impl AsyncRead for TlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// 把 TCP 监听器包装为 TLS 入站流，失败握手记录日志并跳过（不终止服务）
pub fn tls_incoming(
    listener: TcpListener,
    acceptor: Arc<TlsAcceptor>,
) -> ReceiverStream<Result<TlsIo, io::Error>> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = tx.closed() => break,
                res = listener.accept() => res,
            };
            let (tcp, peer) = match accepted {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("TLS accept 失败: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                match acceptor.accept(tcp).await {
                    Ok(io) => {
                        let _ = tx.send(Ok(io)).await;
                    }
                    Err(e) => eprintln!("TLS 连接被拒绝 {peer}: {e}"),
                }
            });
        }
    });
    ReceiverStream::new(rx)
}

/// 用 TLS 承载 Axum Router（Control HTTPS 监听）
pub async fn serve_https(
    listener: TcpListener,
    acceptor: Arc<TlsAcceptor>,
    router: Router,
) -> Result<(), String> {
    loop {
        let (tcp, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("HTTPS accept 失败: {e}"))?;
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            match acceptor.accept(tcp).await {
                Ok(io) => {
                    let service = TowerToHyperService::new(router);
                    let builder = HttpBuilder::new(TokioExecutor::new());
                    if let Err(e) = builder
                        .serve_connection_with_upgrades(TokioIo::new(io), service)
                        .await
                    {
                        eprintln!("HTTPS 连接异常 {peer}: {e}");
                    }
                }
                Err(e) => eprintln!("HTTPS TLS 握手失败 {peer}: {e}"),
            }
        });
    }
}

/// 连接到 Master 的 gRPC Channel：配置 TLS 时一律走客户端 TLS（HTTP/2 ALPN）
pub async fn connect_channel(
    addr: &str,
    tls: Option<&TlsClientOptions>,
) -> Result<Channel, String> {
    let url = ensure_url(addr);
    let endpoint = Endpoint::from_shared(url.clone())
        .map_err(|e| format!("非法 Master 地址 {url}: {e}"))?
        .connect_timeout(Duration::from_secs(5))
        .tcp_nodelay(true);
    let Some(tls) = tls.filter(|t| t.enabled()) else {
        return endpoint
            .connect()
            .await
            .map_err(|e| format!("连接 Master {url} 失败: {e}"));
    };
    let config = Arc::new(build_client_config(tls, ALPN_H2)?);
    let server_name_override = non_empty(&tls.server_name).map(|s| s.to_string());
    let connector = service_fn(move |uri: axum::http::Uri| {
        let config = config.clone();
        let override_name = server_name_override.clone();
        async move {
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL 缺少主机名"))?
                .to_string();
            let port = uri.port_u16().unwrap_or(443);
            let tcp = TcpStream::connect((host.as_str(), port)).await?;
            let _ = tcp.set_nodelay(true);
            let name = override_name.unwrap_or(host);
            let server_name = ServerName::try_from(name.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS server_name {name} 非法: {e}")))?;
            let stream = TlsStream::connect(tcp, config, server_name).await?;
            Ok::<_, io::Error>(TokioIo::new(stream))
        }
    });
    endpoint
        .connect_with_connector(connector)
        .await
        .map_err(|e| format!("TLS 连接 Master {url} 失败: {e}"))
}

/// 生成带 CA 的 ureq Agent（供测试 / 演示 / Panel 访问自签 HTTPS Control）
pub fn ureq_agent_with_ca(ca_pem: &[u8], timeout_secs: u64) -> Result<ureq::Agent, String> {
    let cert = ureq::tls::Certificate::from_pem(ca_pem)
        .map_err(|e| format!("解析 CA 证书失败: {e}"))?;
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
        .build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .new_agent())
}

fn ensure_url(addr: &str) -> String {
    let raw = addr.trim();
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn large_payload_roundtrip_over_tls() {
        let dir = std::env::temp_dir().join(format!("rg-tls-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ca = pki::generate_ca("RansomGuard TLS Test CA", 1).unwrap();
        let leaf = pki::issue_leaf(
            &ca.cert_pem,
            &ca.key_pem,
            "localhost",
            true,
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            1,
        )
        .unwrap();
        let ca_path = dir.join("ca.crt");
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        std::fs::write(&ca_path, &ca.cert_pem).unwrap();
        std::fs::write(&cert_path, &leaf.cert_pem).unwrap();
        std::fs::write(&key_path, &leaf.key_pem).unwrap();

        let acceptor = Arc::new(
            TlsAcceptor::new(
                TlsServerOptions {
                    cert: Some(cert_path.display().to_string()),
                    key: Some(key_path.display().to_string()),
                    ca: None,
                    revoked_file: None,
                },
                ALPN_H2,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = vec![7u8; 200_000];
        let expect = payload.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut io = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; expect.len()];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expect);
            io.write_all(&buf).await.unwrap();
            io.flush().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let config = Arc::new(
            build_client_config(
                &TlsClientOptions {
                    ca: Some(ca_path.display().to_string()),
                    cert: None,
                    key: None,
                    server_name: None,
                },
                ALPN_H2,
            )
            .unwrap(),
        );
        let name = ServerName::try_from("localhost".to_string()).unwrap();
        let mut io = TlsStream::connect(tcp, config, name).await.unwrap();
        io.write_all(&payload).await.unwrap();
        io.flush().await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

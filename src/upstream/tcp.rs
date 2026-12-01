use super::bootstrap::BootstrapResolver;
use super::proxy::connect_tcp;
use crate::config::ProxyConfig;
use crate::dns::wire::{build_upstream_query, inspect_response};
use crate::netutil::random_u16;
use anyhow::{anyhow, bail, Result};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_IDLE_CONNS: usize = 4;
const IDLE_TTL: Duration = Duration::from_secs(50);

enum StreamKind {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

struct PooledConn {
    stream: StreamKind,
    last_used: Instant,
}

/// Reusable connection-pooled client for both plain TCP DNS and DNS-over-TLS (DoT, RFC 7858).
pub struct TcpOrDotUpstream {
    host: String,
    port: u16,
    pinned_ip: Option<IpAddr>,
    tls_config: Option<Arc<ClientConfig>>,
    proxy: Option<ProxyConfig>,
    bootstrap: Arc<BootstrapResolver>,
    timeout: Duration,
    idle_pool: Mutex<Vec<PooledConn>>,
}

impl TcpOrDotUpstream {
    pub fn new_tcp(
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
        proxy: Option<ProxyConfig>,
        bootstrap: Arc<BootstrapResolver>,
        timeout: Duration,
    ) -> Self {
        Self {
            host,
            port,
            pinned_ip,
            tls_config: None,
            proxy,
            bootstrap,
            timeout,
            idle_pool: Mutex::new(Vec::new()),
        }
    }

    pub fn new_dot(
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
        tls_config: Arc<ClientConfig>,
        proxy: Option<ProxyConfig>,
        bootstrap: Arc<BootstrapResolver>,
        timeout: Duration,
    ) -> Self {
        Self {
            host,
            port,
            pinned_ip,
            tls_config: Some(tls_config),
            proxy,
            bootstrap,
            timeout,
            idle_pool: Mutex::new(Vec::new()),
        }
    }

    pub async fn query(
        &self,
        norm_qname: &str,
        qtype: u16,
        qclass: u16,
        cd_bit: bool,
        edns_do: bool,
        edns_udp_size: u16,
    ) -> Result<Vec<u8>> {
        let txid = random_u16();
        let req = build_upstream_query(
            norm_qname,
            qtype,
            qclass,
            txid,
            cd_bit,
            edns_do,
            edns_udp_size,
        )?;

        // Try a pooled idle connection first; if it fails (e.g. server closed idle conn), dial fresh once
        if let Some(mut conn) = self.pop_idle() {
            match timeout(self.timeout, exchange_framed(&mut conn, &req)).await {
                Ok(Ok(resp)) => {
                    inspect_response(&resp, Some(txid), Some(norm_qname), Some(qtype))?;
                    self.push_idle(conn);
                    return Ok(resp);
                }
                _ => {
                    // Drop dead connection and retry on a fresh connection
                }
            }
        }

        let mut conn = self.dial().await?;
        let resp = timeout(self.timeout, exchange_framed(&mut conn, &req))
            .await
            .map_err(|_| anyhow!("TCP/DoT upstream {}:{} timed out", self.host, self.port))??;
        inspect_response(&resp, Some(txid), Some(norm_qname), Some(qtype))?;
        self.push_idle(conn);
        Ok(resp)
    }

    async fn dial(&self) -> Result<StreamKind> {
        let tcp = connect_tcp(
            &self.host,
            self.port,
            self.pinned_ip,
            self.proxy.as_ref(),
            &self.bootstrap,
            self.timeout,
        )
        .await?;

        if let Some(ref tls_cfg) = self.tls_config {
            let server_name = ServerName::try_from(self.host.clone())
                .map_err(|_| anyhow!("invalid TLS SNI host '{}'", self.host))?;
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let tls_stream = timeout(self.timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("DoT TLS handshake to {}:{} timed out", self.host, self.port))?
                .map_err(|e| anyhow!("DoT TLS handshake to {}:{} failed: {e}", self.host, self.port))?;
            Ok(StreamKind::Tls(Box::new(tls_stream)))
        } else {
            Ok(StreamKind::Plain(tcp))
        }
    }

    fn pop_idle(&self) -> Option<StreamKind> {
        let mut pool = self.idle_pool.lock().ok()?;
        let now = Instant::now();
        while let Some(item) = pool.pop() {
            if now.duration_since(item.last_used) < IDLE_TTL {
                return Some(item.stream);
            }
        }
        None
    }

    fn push_idle(&self, stream: StreamKind) {
        if let Ok(mut pool) = self.idle_pool.lock() {
            if pool.len() < MAX_IDLE_CONNS {
                pool.push(PooledConn {
                    stream,
                    last_used: Instant::now(),
                });
            }
        }
    }
}

async fn exchange_framed(conn: &mut StreamKind, req: &[u8]) -> Result<Vec<u8>> {
    match conn {
        StreamKind::Plain(s) => write_read_dns_tcp(s, req).await,
        StreamKind::Tls(s) => write_read_dns_tcp(s.as_mut(), req).await,
    }
}

/// One-shot TCP DNS exchange (used by UDP TC=1 fallback).
pub async fn exchange_tcp_once(
    target: SocketAddr,
    req: &[u8],
    txid: u16,
    norm_qname: &str,
    qtype: u16,
    io_timeout: Duration,
) -> Result<Vec<u8>> {
    let mut stream = timeout(io_timeout, TcpStream::connect(target))
        .await
        .map_err(|_| anyhow!("TCP fallback connect to {target} timed out"))??;
    let _ = stream.set_nodelay(true);
    let resp = timeout(io_timeout, write_read_dns_tcp(&mut stream, req))
        .await
        .map_err(|_| anyhow!("TCP fallback read from {target} timed out"))??;
    inspect_response(&resp, Some(txid), Some(norm_qname), Some(qtype))?;
    Ok(resp)
}

async fn write_read_dns_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
) -> Result<Vec<u8>> {
    if req.len() > u16::MAX as usize {
        bail!("DNS TCP query exceeds 65535 bytes");
    }
    let len_prefix = (req.len() as u16).to_be_bytes();
    let mut frame = Vec::with_capacity(2 + req.len());
    frame.extend_from_slice(&len_prefix);
    frame.extend_from_slice(req);
    stream.write_all(&frame).await?;
    stream.flush().await?;

    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).await?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len < 12 {
        bail!("DNS TCP response shorter than 12 bytes ({resp_len})");
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

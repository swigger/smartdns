use super::bootstrap::BootstrapResolver;
use super::proxy::connect_tcp;
use crate::config::ProxyConfig;
use crate::dns::wire::{build_upstream_query, inspect_response};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_DOH_RESPONSE_BYTES: usize = 65536;
const H1_IDLE_TTL: Duration = Duration::from_secs(50);
const H1_MAX_IDLE: usize = 4;

struct PooledH1 {
    sender: http1::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

/// RFC 8484 DNS-over-HTTPS client with persistent HTTP/2 multiplexing and HTTP/1.1 connection pool fallback.
pub struct DohUpstream {
    host: String,
    port: u16,
    path: String,
    authority: String,
    pinned_ip: Option<IpAddr>,
    tls_config: Arc<ClientConfig>,
    proxy: Option<ProxyConfig>,
    bootstrap: Arc<BootstrapResolver>,
    timeout: Duration,
    /// Shared multiplexed HTTP/2 handle (cheaply cloneable for concurrent requests).
    h2_sender: AsyncMutex<Option<http2::SendRequest<Full<Bytes>>>>,
    /// Fallback HTTP/1.1 idle pool if remote server negotiates http/1.1 instead of h2.
    h1_pool: Mutex<Vec<PooledH1>>,
}

impl DohUpstream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: String,
        port: u16,
        path: String,
        pinned_ip: Option<IpAddr>,
        tls_config: Arc<ClientConfig>,
        proxy: Option<ProxyConfig>,
        bootstrap: Arc<BootstrapResolver>,
        timeout: Duration,
    ) -> Self {
        let authority = if port == 443 {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self {
            host,
            port,
            path,
            authority,
            pinned_ip,
            tls_config,
            proxy,
            bootstrap,
            timeout,
            h2_sender: AsyncMutex::new(None),
            h1_pool: Mutex::new(Vec::new()),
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
        // RFC 8484 Section 4.1 recommends TXID=0 for DoH requests
        let query_wire = build_upstream_query(
            norm_qname,
            qtype,
            qclass,
            0,
            cd_bit,
            edns_do,
            edns_udp_size,
        )?;
        let body = Bytes::from(query_wire);

        // 1. Try existing multiplexed HTTP/2 connection if open
        if let Some(mut sender) = self.get_ready_h2().await {
            if let Ok(resp) = self.send_h2(&mut sender, body.clone()).await {
                inspect_response(&resp, Some(0), Some(norm_qname), Some(qtype))?;
                return Ok(resp);
            }
            // Invalidate broken h2 handle
            let mut guard = self.h2_sender.lock().await;
            *guard = None;
        }

        // 2. Try pooled HTTP/1.1 connection if available
        if let Some(mut sender) = self.pop_h1() {
            if let Ok(resp) = self.send_h1(&mut sender, body.clone()).await {
                inspect_response(&resp, Some(0), Some(norm_qname), Some(qtype))?;
                self.push_h1(sender);
                return Ok(resp);
            }
        }

        // 3. Dial fresh TLS connection and negotiate ALPN (h2 vs http/1.1)
        let resp = self.dial_and_send(body).await?;
        inspect_response(&resp, Some(0), Some(norm_qname), Some(qtype))?;
        Ok(resp)
    }

    async fn get_ready_h2(&self) -> Option<http2::SendRequest<Full<Bytes>>> {
        let mut guard = self.h2_sender.lock().await;
        if let Some(ref sender) = *guard {
            if !sender.is_closed() {
                return Some(sender.clone());
            }
            *guard = None;
        }
        None
    }

    async fn dial_and_send(&self, body: Bytes) -> Result<Vec<u8>> {
        let tcp = connect_tcp(
            &self.host,
            self.port,
            self.pinned_ip,
            self.proxy.as_ref(),
            &self.bootstrap,
            self.timeout,
        )
        .await?;

        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| anyhow!("invalid DoH TLS SNI host '{}'", self.host))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = timeout(self.timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("DoH TLS handshake to {} timed out", self.authority))?
            .map_err(|e| anyhow!("DoH TLS handshake to {} failed: {e}", self.authority))?;

        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(tls_stream);

        if is_h2 {
            let (mut sender, conn) = timeout(
                self.timeout,
                http2::handshake(TokioExecutor::new(), io),
            )
            .await
            .map_err(|_| anyhow!("DoH HTTP/2 handshake to {} timed out", self.authority))?
            .map_err(|e| anyhow!("DoH HTTP/2 handshake to {} failed: {e}", self.authority))?;

            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    log::debug!("DoH HTTP/2 connection closed: {e}");
                }
            });

            {
                let mut guard = self.h2_sender.lock().await;
                *guard = Some(sender.clone());
            }
            self.send_h2(&mut sender, body).await
        } else {
            let (mut sender, conn) = timeout(self.timeout, http1::handshake(io))
                .await
                .map_err(|_| anyhow!("DoH HTTP/1.1 handshake to {} timed out", self.authority))?
                .map_err(|e| anyhow!("DoH HTTP/1.1 handshake to {} failed: {e}", self.authority))?;

            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    log::debug!("DoH HTTP/1.1 connection closed: {e}");
                }
            });

            let resp = self.send_h1(&mut sender, body).await?;
            self.push_h1(sender);
            Ok(resp)
        }
    }

    fn build_request(&self, body: Bytes, is_h2: bool) -> Result<Request<Full<Bytes>>> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::ACCEPT, "application/dns-message")
            .header(header::USER_AGENT, "smartdns/0.1");

        if is_h2 {
            let uri = format!("https://{}{}", self.authority, self.path);
            builder = builder.uri(uri);
        } else {
            builder = builder
                .uri(&self.path)
                .header(header::HOST, &self.authority);
        }

        builder
            .body(Full::new(body))
            .map_err(|e| anyhow!("failed to build DoH request: {e}"))
    }

    async fn send_h2(
        &self,
        sender: &mut http2::SendRequest<Full<Bytes>>,
        body: Bytes,
    ) -> Result<Vec<u8>> {
        let req = self.build_request(body, true)?;
        let resp = timeout(self.timeout, sender.send_request(req))
            .await
            .map_err(|_| anyhow!("DoH H2 request to {} timed out", self.authority))?
            .map_err(|e| anyhow!("DoH H2 request to {} failed: {e}", self.authority))?;
        self.read_doh_response(resp).await
    }

    async fn send_h1(
        &self,
        sender: &mut http1::SendRequest<Full<Bytes>>,
        body: Bytes,
    ) -> Result<Vec<u8>> {
        let req = self.build_request(body, false)?;
        let resp = timeout(self.timeout, sender.send_request(req))
            .await
            .map_err(|_| anyhow!("DoH H1 request to {} timed out", self.authority))?
            .map_err(|e| anyhow!("DoH H1 request to {} failed: {e}", self.authority))?;
        self.read_doh_response(resp).await
    }

    async fn read_doh_response(
        &self,
        resp: http::Response<hyper::body::Incoming>,
    ) -> Result<Vec<u8>> {
        if resp.status() != StatusCode::OK {
            bail!(
                "DoH server {} returned HTTP {}",
                self.authority,
                resp.status()
            );
        }
        let mut body = resp.into_body();
        let mut out = Vec::with_capacity(512);
        timeout(self.timeout, async {
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|e| anyhow!("DoH body read error: {e}"))?;
                if let Some(chunk) = frame.data_ref() {
                    if out.len() + chunk.len() > MAX_DOH_RESPONSE_BYTES {
                        bail!("DoH response exceeded {MAX_DOH_RESPONSE_BYTES} bytes");
                    }
                    out.extend_from_slice(chunk);
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow!("DoH response body timed out from {}", self.authority))??;

        Ok(out)
    }

    fn pop_h1(&self) -> Option<http1::SendRequest<Full<Bytes>>> {
        let mut pool = self.h1_pool.lock().ok()?;
        let now = Instant::now();
        while let Some(item) = pool.pop() {
            if now.duration_since(item.last_used) < H1_IDLE_TTL && !item.sender.is_closed() {
                return Some(item.sender);
            }
        }
        None
    }

    fn push_h1(&self, sender: http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        if let Ok(mut pool) = self.h1_pool.lock() {
            if pool.len() < H1_MAX_IDLE {
                pool.push(PooledH1 {
                    sender,
                    last_used: Instant::now(),
                });
            }
        }
    }
}

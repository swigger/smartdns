use super::bootstrap::BootstrapResolver;
use crate::config::ProxyConfig;
use crate::netutil::base64_encode;
use anyhow::{anyhow, bail, Result};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Open a TCP stream to `(target_host, target_port)` directly or via SOCKS5 / HTTP CONNECT proxy.
pub async fn connect_tcp(
    target_host: &str,
    target_port: u16,
    pinned_ip: Option<IpAddr>,
    proxy: Option<&ProxyConfig>,
    bootstrap: &BootstrapResolver,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let stream = match proxy {
        None => {
            connect_direct(target_host, target_port, pinned_ip, bootstrap, connect_timeout).await?
        }
        Some(ProxyConfig::Socks5 { host, port, auth }) => {
            timeout(
                connect_timeout,
                connect_via_socks5(
                    host,
                    *port,
                    auth.as_ref(),
                    target_host,
                    target_port,
                    pinned_ip,
                    bootstrap,
                    connect_timeout,
                ),
            )
            .await
            .map_err(|_| anyhow!("SOCKS5 proxy handshake timed out"))??
        }
        Some(ProxyConfig::Http { host, port, auth }) => {
            timeout(
                connect_timeout,
                connect_via_http_connect(
                    host,
                    *port,
                    auth.as_ref(),
                    target_host,
                    target_port,
                    pinned_ip,
                    bootstrap,
                    connect_timeout,
                ),
            )
            .await
            .map_err(|_| anyhow!("HTTP CONNECT proxy handshake timed out"))??
        }
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_direct(
    host: &str,
    port: u16,
    pinned_ip: Option<IpAddr>,
    bootstrap: &BootstrapResolver,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let ips = if let Some(ip) = pinned_ip {
        vec![ip]
    } else {
        bootstrap.resolve(host).await?
    };

    let mut last_err = anyhow!("failed to connect to {host}:{port}");
    for ip in ips {
        let sa = SocketAddr::new(ip, port);
        match timeout(connect_timeout, TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = anyhow!("TCP connect to {sa} failed: {e}"),
            Err(_) => last_err = anyhow!("TCP connect to {sa} timed out"),
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn connect_via_socks5(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<&(String, String)>,
    target_host: &str,
    target_port: u16,
    pinned_ip: Option<IpAddr>,
    bootstrap: &BootstrapResolver,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let mut stream =
        connect_direct(proxy_host, proxy_port, None, bootstrap, connect_timeout).await?;

    // 1. Greeting
    if auth.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("invalid SOCKS5 version byte 0x{:02x}", resp[0]);
    }
    match resp[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = auth.ok_or_else(|| anyhow!("SOCKS5 proxy requires authentication"))?;
            if user.len() > 255 || pass.len() > 255 {
                bail!("SOCKS5 username/password exceeds 255 bytes");
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth_req).await?;
            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                bail!("SOCKS5 username/password authentication rejected");
            }
        }
        0xFF => bail!("SOCKS5 proxy rejected all authentication methods"),
        m => bail!("SOCKS5 proxy selected unsupported auth method 0x{m:02x}"),
    }

    // 2. CONNECT command (uses ATYP=0x03 domain for remote DNS resolution when target is a hostname)
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Some(ip) = pinned_ip.or_else(|| target_host.parse::<IpAddr>().ok()) {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if target_host.len() > 255 {
            bail!("SOCKS5 target hostname too long");
        }
        req.push(0x03);
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    // 3. Reply header
    let mut rep = [0u8; 4];
    stream.read_exact(&mut rep).await?;
    if rep[0] != 0x05 {
        bail!("invalid SOCKS5 reply version 0x{:02x}", rep[0]);
    }
    if rep[1] != 0x00 {
        bail!("SOCKS5 CONNECT to {target_host}:{target_port} failed with code 0x{:02x}", rep[1]);
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        atyp => bail!("invalid SOCKS5 reply ATYP 0x{atyp:02x}"),
    }

    Ok(stream)
}

#[allow(clippy::too_many_arguments)]
async fn connect_via_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<&(String, String)>,
    target_host: &str,
    target_port: u16,
    pinned_ip: Option<IpAddr>,
    bootstrap: &BootstrapResolver,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let mut stream =
        connect_direct(proxy_host, proxy_port, None, bootstrap, connect_timeout).await?;

    let authority = match pinned_ip {
        Some(IpAddr::V6(v6)) => format!("[{v6}]:{target_port}"),
        Some(IpAddr::V4(v4)) => format!("{v4}:{target_port}"),
        None => {
            if target_host.contains(':') && !target_host.starts_with('[') {
                format!("[{target_host}]:{target_port}")
            } else {
                format!("{target_host}:{target_port}")
            }
        }
    };

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, pass)) = auth {
        let token = base64_encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    // Read response header up to 8 KB
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        stream.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let code_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);
    if !code_ok {
        bail!("HTTP CONNECT proxy returned '{status_line}' for {authority}");
    }

    Ok(stream)
}

use crate::config::{ProxyConfig, ValidatedConfig};
use crate::geo::geosite::GeoSiteDb;
use crate::netutil::{build_tls_client_config, hex_encode, parse_host_port};
use crate::upstream::bootstrap::BootstrapResolver;
use crate::upstream::proxy::connect_tcp;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{header, Method, Request};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ring::digest::{Context as Sha256Context, SHA256};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 10;
const MAX_GEOSITE_BYTES: usize = 128 * 1024 * 1024; // 128 MiB safety cap
const MAX_SHA256_BYTES: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub struct UpdateOptions {
    pub url_override: Option<String>,
    pub sha256_url_override: Option<String>,
    pub proxy_override: Option<String>,
    pub verify_sha256: bool,
}

pub struct UpdateSummary {
    pub target_path: PathBuf,
    pub bytes_written: usize,
    pub sha256_hex: String,
    pub sha256_verified: bool,
    pub total_tags: usize,
    pub verified_referenced_tags: usize,
}

struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    authority: String,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let (is_https, rest, default_port) = if let Some(r) = s.strip_prefix("https://") {
            (true, r, 443)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r, 80)
        } else {
            bail!("unsupported download URL scheme in '{raw}' (expected https:// or http://)");
        };

        let (auth_raw, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = parse_host_port(auth_raw, default_port)?;
        let authority = if port == default_port {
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
        Ok(Self {
            is_https,
            host,
            port,
            authority,
            path_and_query,
        })
    }

    fn resolve_redirect(&self, location: &str) -> Result<Self> {
        let loc = location.trim();
        if loc.starts_with("https://") || loc.starts_with("http://") {
            Self::parse(loc)
        } else if let Some(rest) = loc.strip_prefix("//") {
            let scheme = if self.is_https { "https://" } else { "http://" };
            Self::parse(&format!("{scheme}{rest}"))
        } else {
            let path = if loc.starts_with('/') {
                loc.to_string()
            } else {
                format!("/{loc}")
            };
            Ok(Self {
                is_https: self.is_https,
                host: self.host.clone(),
                port: self.port,
                authority: self.authority.clone(),
                path_and_query: path,
            })
        }
    }
}

/// Download, verify (SHA256 + protobuf + referenced tags), and atomically replace `geosite.dat`.
pub async fn update_geosite(cfg: &ValidatedConfig, opts: UpdateOptions) -> Result<UpdateSummary> {
    let tls_cfg = build_tls_client_config(&[b"h2", b"http/1.1"])?;
    update_geosite_with_tls(cfg, opts, tls_cfg).await
}

pub async fn update_geosite_with_tls(
    cfg: &ValidatedConfig,
    opts: UpdateOptions,
    tls_cfg: Arc<ClientConfig>,
) -> Result<UpdateSummary> {
    let url = opts
        .url_override
        .unwrap_or_else(|| cfg.geo_update_url.clone());
    if url.trim().is_empty() {
        bail!("geosite update URL is empty; set [geo].update_url or pass --url");
    }

    let sha256_url = opts
        .sha256_url_override
        .unwrap_or_else(|| cfg.geo_sha256_url.clone());

    let proxy = match opts.proxy_override {
        Some(ref p) if !p.trim().is_empty() => Some(ProxyConfig::parse(p)?),
        _ => cfg.geo_proxy.clone(),
    };

    let bootstrap = BootstrapResolver::new(cfg.bootstrap_servers.clone(), cfg.bootstrap_timeout_ms);

    // 1. Fetch expected SHA256 checksum if verification is enabled
    let expected_sha256 = if opts.verify_sha256 && !sha256_url.trim().is_empty() {
        log::info!("fetching geosite SHA256 checksum from {sha256_url}");
        let body = fetch_small_bytes(
            &sha256_url,
            MAX_SHA256_BYTES,
            proxy.as_ref(),
            &bootstrap,
            &tls_cfg,
        )
        .await
        .with_context(|| format!("failed to fetch SHA256 checksum from '{sha256_url}'"))?;
        let text = String::from_utf8_lossy(&body);
        Some(parse_sha256_hex(&text)?)
    } else {
        None
    };

    // 2. Prepare temporary file alongside target path for atomic replacement
    let target_path = cfg.geosite_path.clone();
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = temp_path_for(&target_path);
    let _ = fs::remove_file(&tmp_path);

    // 3. Stream download to temp file while computing SHA256
    log::info!("downloading geosite.dat from {url}");
    let download_res = stream_download_to_file(
        &url,
        &tmp_path,
        MAX_GEOSITE_BYTES,
        proxy.as_ref(),
        &bootstrap,
        &tls_cfg,
    )
    .await;

    let (bytes_written, actual_sha256) = match download_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    // 4. Verify SHA256 digest
    let sha256_verified = if let Some(ref expected) = expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(expected) {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "SHA256 mismatch for downloaded geosite.dat: expected {expected}, got {actual_sha256}"
            );
        }
        true
    } else {
        false
    };

    // 5. Pre-flight validate protobuf integrity and confirm all config-referenced tags exist
    let db = match GeoSiteDb::load_from_file(&tmp_path, &cfg.referenced_geosites, true) {
        Ok(db) if db.total_tags_in_file() > 0 => db,
        Ok(_) => {
            let _ = fs::remove_file(&tmp_path);
            bail!("downloaded geosite.dat contains zero entries; aborting update");
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e).context("downloaded geosite.dat failed pre-flight validation");
        }
    };

    // 6. Atomically swap into place
    atomic_replace(&tmp_path, &target_path)?;

    Ok(UpdateSummary {
        target_path,
        bytes_written,
        sha256_hex: actual_sha256,
        sha256_verified,
        total_tags: db.total_tags_in_file(),
        verified_referenced_tags: cfg.referenced_geosites.len(),
    })
}

fn temp_path_for(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

fn atomic_replace(tmp_path: &Path, target_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        if target_path.exists() {
            let mut bak_name = target_path.as_os_str().to_os_string();
            bak_name.push(".bak");
            let bak_path = PathBuf::from(bak_name);
            let _ = fs::remove_file(&bak_path);
            fs::rename(target_path, &bak_path).with_context(|| {
                format!(
                    "failed to move existing '{}' to backup",
                    target_path.display()
                )
            })?;
            if let Err(e) = fs::rename(tmp_path, target_path) {
                // Attempt rollback
                let _ = fs::rename(&bak_path, target_path);
                return Err(e).with_context(|| {
                    format!("failed to replace '{}' with new file", target_path.display())
                });
            }
            let _ = fs::remove_file(&bak_path);
            return Ok(());
        }
    }

    fs::rename(tmp_path, target_path).with_context(|| {
        format!(
            "failed to rename '{}' to '{}'",
            tmp_path.display(),
            target_path.display()
        )
    })
}

fn parse_sha256_hex(text: &str) -> Result<String> {
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty SHA256 checksum response"))?
        .trim();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid SHA256 checksum format: '{token}'");
    }
    Ok(token.to_ascii_lowercase())
}

async fn fetch_small_bytes(
    raw_url: &str,
    max_bytes: usize,
    proxy: Option<&ProxyConfig>,
    bootstrap: &BootstrapResolver,
    tls_cfg: &Arc<ClientConfig>,
) -> Result<Vec<u8>> {
    let mut body = open_http_get_with_redirects(raw_url, proxy, bootstrap, tls_cfg).await?;
    let mut out = Vec::new();
    while let Some(frame_res) = timeout(IO_TIMEOUT, body.frame())
        .await
        .map_err(|_| anyhow!("timeout reading response body"))?
    {
        let frame = frame_res.map_err(|e| anyhow!("HTTP body read error: {e}"))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len() + chunk.len() > max_bytes {
                bail!("response exceeded limit of {max_bytes} bytes");
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

async fn stream_download_to_file(
    raw_url: &str,
    dest: &Path,
    max_bytes: usize,
    proxy: Option<&ProxyConfig>,
    bootstrap: &BootstrapResolver,
    tls_cfg: &Arc<ClientConfig>,
) -> Result<(usize, String)> {
    let mut body = open_http_get_with_redirects(raw_url, proxy, bootstrap, tls_cfg).await?;
    let mut file = File::create(dest)
        .with_context(|| format!("failed to create temporary file '{}'", dest.display()))?;
    let mut hasher = Sha256Context::new(&SHA256);
    let mut total = 0usize;

    while let Some(frame_res) = timeout(IO_TIMEOUT, body.frame())
        .await
        .map_err(|_| anyhow!("timeout while downloading geosite.dat"))?
    {
        let frame = frame_res.map_err(|e| anyhow!("download stream error: {e}"))?;
        if let Some(chunk) = frame.data_ref() {
            total += chunk.len();
            if total > max_bytes {
                bail!("download exceeded safety limit of {max_bytes} bytes");
            }
            hasher.update(chunk);
            file.write_all(chunk)?;
        }
    }
    file.flush()?;
    file.sync_all()?;

    let digest = hasher.finish();
    Ok((total, hex_encode(digest.as_ref())))
}

async fn open_http_get_with_redirects(
    raw_url: &str,
    proxy: Option<&ProxyConfig>,
    bootstrap: &BootstrapResolver,
    tls_cfg: &Arc<ClientConfig>,
) -> Result<hyper::body::Incoming> {
    let mut current = ParsedUrl::parse(raw_url)?;

    for hop in 0..=MAX_REDIRECTS {
        let resp = send_single_get(&current, proxy, bootstrap, tls_cfg).await?;
        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                bail!("too many HTTP redirects (>{MAX_REDIRECTS}) downloading '{raw_url}'");
            }
            let loc = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("HTTP {status} redirect missing Location header"))?;
            current = current.resolve_redirect(loc)?;
            continue;
        }
        if !status.is_success() {
            bail!(
                "HTTP request to {}://{}{} failed with status {status}",
                if current.is_https { "https" } else { "http" },
                current.authority,
                current.path_and_query
            );
        }
        return Ok(resp.into_body());
    }
    unreachable!()
}

async fn send_single_get(
    url: &ParsedUrl,
    proxy: Option<&ProxyConfig>,
    bootstrap: &BootstrapResolver,
    tls_cfg: &Arc<ClientConfig>,
) -> Result<http::Response<hyper::body::Incoming>> {
    let tcp = connect_tcp(&url.host, url.port, None, proxy, bootstrap, IO_TIMEOUT).await?;

    if url.is_https {
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|_| anyhow!("invalid TLS host '{}'", url.host))?;
        let connector = TlsConnector::from(Arc::clone(tls_cfg));
        let tls_stream = timeout(IO_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake timed out for '{}'", url.authority))?
            .map_err(|e| anyhow!("TLS handshake failed for '{}': {e}", url.authority))?;

        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(tls_stream);

        if is_h2 {
            let (mut sender, conn) =
                timeout(IO_TIMEOUT, http2::handshake(TokioExecutor::new(), io))
                    .await
                    .map_err(|_| anyhow!("HTTP/2 handshake timed out"))??;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let full_uri = format!("https://{}{}", url.authority, url.path_and_query);
            let req = Request::builder()
                .method(Method::GET)
                .uri(full_uri)
                .header(header::USER_AGENT, "smartdns/0.1")
                .body(Empty::<Bytes>::new())?;
            return timeout(IO_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| anyhow!("HTTP/2 GET timed out"))?
                .map_err(|e| anyhow!("HTTP/2 GET failed: {e}"));
        } else {
            let (mut sender, conn) = timeout(IO_TIMEOUT, http1::handshake(io))
                .await
                .map_err(|_| anyhow!("HTTP/1.1 handshake timed out"))??;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::GET)
                .uri(&url.path_and_query)
                .header(header::HOST, &url.authority)
                .header(header::USER_AGENT, "smartdns/0.1")
                .body(Empty::<Bytes>::new())?;
            return timeout(IO_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| anyhow!("HTTP/1.1 GET timed out"))?
                .map_err(|e| anyhow!("HTTP/1.1 GET failed: {e}"));
        }
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = timeout(IO_TIMEOUT, http1::handshake(io))
            .await
            .map_err(|_| anyhow!("HTTP/1.1 handshake timed out"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url.path_and_query)
            .header(header::HOST, &url.authority)
            .header(header::USER_AGENT, "smartdns/0.1")
            .body(Empty::<Bytes>::new())?;
        timeout(IO_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| anyhow!("HTTP/1.1 GET timed out"))?
            .map_err(|e| anyhow!("HTTP/1.1 GET failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sha256_sum() {
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(parse_sha256_hex(&format!("{hex}  geosite.dat\n")).unwrap(), hex);
        assert_eq!(parse_sha256_hex(&hex.to_uppercase()).unwrap(), hex);
        assert!(parse_sha256_hex("not-a-hash").is_err());
    }
}

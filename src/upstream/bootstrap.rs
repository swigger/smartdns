use crate::dns::types::{CLASS_IN, QTYPE_A, QTYPE_AAAA};
use crate::dns::wire::{build_upstream_query, inspect_response};
use crate::netutil::random_u16;
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

struct CachedIps {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Pure-IP bootstrap DNS resolver used to resolve DoH/DoT/proxy hostnames
/// without depending on the OS resolver (avoiding self-recursion deadlocks).
pub struct BootstrapResolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
    cache: Mutex<HashMap<String, CachedIps>>,
}

impl BootstrapResolver {
    pub fn new(servers: Vec<SocketAddr>, timeout_ms: u64) -> Self {
        Self {
            servers,
            timeout: Duration::from_millis(timeout_ms.max(200)),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve a hostname (or parse an IP literal directly) into one or more IP addresses.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(cache) = self.cache.lock() {
            if let Some(entry) = cache.get(&norm) {
                if Instant::now() < entry.expires_at && !entry.ips.is_empty() {
                    return Ok(entry.ips.clone());
                }
            }
        }

        if self.servers.is_empty() {
            // Fallback to OS resolver only if user configured no bootstrap servers
            let addrs: Vec<IpAddr> = tokio::net::lookup_host((norm.as_str(), 0))
                .await
                .map_err(|e| anyhow!("OS lookup for '{norm}' failed: {e}"))?
                .map(|sa| sa.ip())
                .collect();
            if addrs.is_empty() {
                bail!("OS lookup returned no IPs for '{norm}'");
            }
            return Ok(addrs);
        }

        // Try A first, then AAAA if A yields no addresses
        let mut last_err = anyhow!("no bootstrap servers succeeded for '{norm}'");
        for qtype in [QTYPE_A, QTYPE_AAAA] {
            for &server in &self.servers {
                match self.query_single(server, &norm, qtype).await {
                    Ok((ips, ttl)) if !ips.is_empty() => {
                        let clamped = ttl.clamp(60, 3600);
                        if let Ok(mut cache) = self.cache.lock() {
                            cache.insert(
                                norm,
                                CachedIps {
                                    ips: ips.clone(),
                                    expires_at: Instant::now() + Duration::from_secs(clamped as u64),
                                },
                            );
                        }
                        return Ok(ips);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
        }

        Err(last_err)
    }

    async fn query_single(
        &self,
        server: SocketAddr,
        norm_host: &str,
        qtype: u16,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let txid = random_u16();
        let req = build_upstream_query(norm_host, qtype, CLASS_IN, txid, false, false, 1232)?;
        let bind_addr: SocketAddr = match server {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(server).await?;
        sock.send(&req).await?;

        let mut buf = [0u8; 1500];
        let n = timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("bootstrap DNS {server} timed out resolving '{norm_host}'"))??;

        let meta = inspect_response(&buf[..n], Some(txid), Some(norm_host), Some(qtype))?;
        let ttl = meta.min_ttl.unwrap_or(300);
        Ok((meta.ips, ttl))
    }
}

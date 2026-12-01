use super::bootstrap::BootstrapResolver;
use super::tcp::exchange_tcp_once;
use crate::dns::wire::{build_upstream_query, inspect_response};
use crate::netutil::random_u16;
use anyhow::{anyhow, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub struct UdpUpstream {
    host: String,
    port: u16,
    pinned_ip: Option<IpAddr>,
    bootstrap: Arc<BootstrapResolver>,
    timeout: Duration,
}

impl UdpUpstream {
    pub fn new(
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
        bootstrap: Arc<BootstrapResolver>,
        timeout: Duration,
    ) -> Self {
        Self {
            host,
            port,
            pinned_ip,
            bootstrap,
            timeout,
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
        let ip = if let Some(ip) = self.pinned_ip {
            ip
        } else {
            let ips = self.bootstrap.resolve(&self.host).await?;
            *ips.first()
                .ok_or_else(|| anyhow!("no IP resolved for UDP upstream '{}'", self.host))?
        };
        let target = SocketAddr::new(ip, self.port);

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

        let bind_addr: SocketAddr = match target {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(target).await?;
        sock.send(&req).await?;

        let mut buf = vec![0u8; (edns_udp_size as usize).max(1500).min(4096)];
        let n = timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("UDP upstream {target} timed out"))??;
        buf.truncate(n);

        let meta = inspect_response(&buf, Some(txid), Some(norm_qname), Some(qtype))?;

        // Automatic RFC 1035 TCP retry when UDP response is truncated (TC=1)
        if meta.is_truncated {
            log::debug!("UDP upstream {target} returned TC=1 for {norm_qname}, retrying over TCP");
            return exchange_tcp_once(target, &req, txid, norm_qname, qtype, self.timeout).await;
        }

        Ok(buf)
    }
}

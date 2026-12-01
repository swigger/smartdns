use super::{handle_dns_packet, read_state, SharedState};
use anyhow::{anyhow, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub fn bind_udp(addr: SocketAddr) -> Result<Arc<UdpSocket>> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)?;
    if let Err(e) = sock.bind(&addr.into()) {
        return Err(enrich_bind_error("UDP", addr, e));
    }
    let std_sock: std::net::UdpSocket = sock.into();
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    Ok(Arc::new(tokio_sock))
}

pub async fn serve_udp(
    sock: Arc<UdpSocket>,
    shared: SharedState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = sock.recv_from(&mut buf) => {
                match recv_res {
                    Ok((len, peer)) => {
                        if len < 12 {
                            continue;
                        }
                        let pkt = buf[..len].to_vec();
                        let state = read_state(&shared);
                        let send_sock = Arc::clone(&sock);
                        tokio::spawn(async move {
                            if let Some(reply) = handle_dns_packet(state, &pkt, peer.ip(), false).await {
                                if let Err(e) = send_sock.send_to(&reply, peer).await {
                                    log::debug!("UDP send_to {peer} failed: {e}");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        // On Windows, ICMP Port Unreachable can surface as ConnectionReset on UDP recv_from
                        if e.kind() == ErrorKind::ConnectionReset {
                            continue;
                        }
                        log::warn!("UDP recv_from error: {e}");
                    }
                }
            }
        }
    }
}

pub(crate) fn enrich_bind_error(proto: &str, addr: SocketAddr, err: std::io::Error) -> anyhow::Error {
    match err.kind() {
        ErrorKind::AddrNotAvailable => {
            if let IpAddr::V4(v4) = addr.ip() {
                if v4.is_loopback() && v4 != std::net::Ipv4Addr::LOCALHOST {
                    return anyhow!(
                        "failed to bind {proto} {addr}: {err}. On macOS, non-127.0.0.1 loopback addresses require adding an alias first: `sudo ifconfig lo0 alias {v4} up`"
                    );
                }
            }
            anyhow!("failed to bind {proto} {addr}: {err}")
        }
        ErrorKind::PermissionDenied => {
            anyhow!(
                "failed to bind {proto} {addr}: {err}. Binding port {} typically requires elevated privileges (root / CAP_NET_BIND_SERVICE / Administrator)",
                addr.port()
            )
        }
        ErrorKind::AddrInUse => {
            anyhow!(
                "failed to bind {proto} {addr}: {err}. Another DNS service (e.g. systemd-resolved, dnsmasq, or ICS) may already be listening on this address; consider using a dedicated loopback IP such as 127.0.35.53:53"
            )
        }
        _ => anyhow!("failed to bind {proto} {addr}: {err}"),
    }
}

use super::udp::enrich_bind_error;
use super::{handle_dns_packet, read_state, SharedState};
use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;

const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_MAX_QUERIES_PER_CONN: usize = 64;

pub fn bind_tcp(addr: SocketAddr) -> Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)?;
    if let Err(e) = sock.bind(&addr.into()) {
        return Err(enrich_bind_error("TCP", addr, e));
    }
    sock.listen(128)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

pub async fn serve_tcp(
    listener: TcpListener,
    shared: SharedState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let max_conns = read_state(&shared).config.max_inflight.clamp(32, 512);
    let conn_sem = Arc::new(Semaphore::new(max_conns));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer)) => {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            log::warn!("TCP connection limit ({max_conns}) reached, dropping {peer}");
                            continue;
                        };
                        let st = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_tcp_connection(stream, peer, st).await;
                        });
                    }
                    Err(e) => {
                        log::warn!("TCP accept error: {e}");
                    }
                }
            }
        }
    }
}

async fn handle_tcp_connection(mut stream: TcpStream, peer: SocketAddr, shared: SharedState) {
    let _ = stream.set_nodelay(true);

    for _ in 0..TCP_MAX_QUERIES_PER_CONN {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < 12 {
            break;
        }
        let mut msg = vec![0u8; msg_len];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut msg)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let state = read_state(&shared);
        let Some(reply) = handle_dns_packet(state, &msg, peer.ip(), true).await else {
            continue;
        };
        if reply.len() > u16::MAX as usize {
            break;
        }
        let mut frame = Vec::with_capacity(2 + reply.len());
        frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        frame.extend_from_slice(&reply);
        if timeout(TCP_IDLE_TIMEOUT, stream.write_all(&frame))
            .await
            .is_err()
        {
            break;
        }
    }
}

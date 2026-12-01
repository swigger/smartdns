use crate::config::ValidatedConfig;
use crate::dns::types::*;
use crate::dns::wire::{
    build_static_response, build_upstream_query, inspect_response, parse_query,
};
use crate::geo::geosite::GeoSiteDb;
use crate::geo::protobuf::encode::*;
use crate::geo::updater::{update_geosite_with_tls, UpdateOptions};
use crate::netutil::hex_encode;
use crate::server::{handle_dns_packet, run_server, RuntimeState};
use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ring::digest::{digest, SHA256};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

fn make_geosite_bytes() -> Vec<u8> {
    let mut list = Vec::new();

    // CN: baidu.com, qq.com
    let mut cn = Vec::new();
    write_bytes_field(&mut cn, 1, b"CN");
    for dom in ["baidu.com", "qq.com"] {
        let mut d = Vec::new();
        write_varint_field(&mut d, 1, 2); // suffix
        write_bytes_field(&mut d, 2, dom.as_bytes());
        write_bytes_field(&mut cn, 2, &d);
    }
    write_bytes_field(&mut list, 1, &cn);

    // ADS: doubleclick.net
    let mut ads = Vec::new();
    write_bytes_field(&mut ads, 1, b"ADS");
    let mut d = Vec::new();
    write_varint_field(&mut d, 1, 2);
    write_bytes_field(&mut d, 2, b"doubleclick.net");
    write_bytes_field(&mut ads, 2, &d);
    write_bytes_field(&mut list, 1, &ads);

    list
}

fn generate_test_tls() -> (Arc<ServerConfig>, Arc<ClientConfig>, Arc<ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
        .expect("rcgen cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut srv_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"dot".to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();

    let mut dot_cli = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    dot_cli.alpn_protocols = vec![b"dot".to_vec()];

    let mut doh_cli = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    doh_cli.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    (Arc::new(srv_cfg), Arc::new(dot_cli), Arc::new(doh_cli))
}

async fn spawn_mock_udp_dns(reply_ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            if let Ok(q) = parse_query(&buf[..n]) {
                let resp = build_static_response(&q, RCODE_NOERROR, &[IpAddr::V4(reply_ip)], 120, 1232);
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    });

    (addr, hits)
}

async fn spawn_mock_dot_dns(
    srv_tls: Arc<ServerConfig>,
    reply_ip: Ipv4Addr,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(srv_tls);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let counter = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                loop {
                    let mut len_buf = [0u8; 2];
                    if tls.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; len];
                    if tls.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    if let Ok(q) = parse_query(&req) {
                        let resp =
                            build_static_response(&q, RCODE_NOERROR, &[IpAddr::V4(reply_ip)], 180, 1232);
                        let mut frame = Vec::with_capacity(2 + resp.len());
                        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&resp);
                        if tls.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    (addr, hits)
}

async fn spawn_mock_doh_dns(
    srv_tls: Arc<ServerConfig>,
    reply_ip: Ipv4Addr,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(srv_tls);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let counter = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let c = Arc::clone(&counter);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        c.fetch_add(1, Ordering::SeqCst);
                        let q = parse_query(&body).unwrap();
                        let resp = build_static_response(
                            &q,
                            RCODE_NOERROR,
                            &[IpAddr::V4(reply_ip)],
                            240,
                            1232,
                        );
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/dns-message")
                                .body(Full::new(Bytes::from(resp)))
                                .unwrap(),
                        )
                    }
                });
                if is_h2 {
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                }
            });
        }
    });

    (addr, hits)
}

async fn udp_query(server: SocketAddr, domain: &str, qtype: u16) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let txid = 0x4242;
    let req = build_upstream_query(domain, qtype, CLASS_IN, txid, false, false, 1232).unwrap();
    sock.send_to(&req, server).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    buf[..n].to_vec()
}

async fn tcp_query(server: SocketAddr, domain: &str, qtype: u16) -> Vec<u8> {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let req = build_upstream_query(domain, qtype, CLASS_IN, 0x5151, false, false, 1232).unwrap();
    let mut frame = Vec::with_capacity(2 + req.len());
    frame.extend_from_slice(&(req.len() as u16).to_be_bytes());
    frame.extend_from_slice(&req);
    stream.write_all(&frame).await.unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await.unwrap();
    resp
}

#[tokio::test]
async fn test_e2e_routing_zero_leak_doh_dot_cache_singleflight_and_qtype() {
    let (srv_tls, dot_tls, doh_tls) = generate_test_tls();

    let (cn_udp_addr, cn_hits) = spawn_mock_udp_dns(Ipv4Addr::new(114, 114, 1, 1)).await;
    let (overseas_doh_addr, doh_hits) =
        spawn_mock_doh_dns(Arc::clone(&srv_tls), Ipv4Addr::new(8, 8, 8, 8)).await;
    let (dot_addr, dot_hits) =
        spawn_mock_dot_dns(Arc::clone(&srv_tls), Ipv4Addr::new(1, 1, 1, 1)).await;

    // Pick free loopback port for SmartDNS server
    let tmp_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = tmp_udp.local_addr().unwrap();
    drop(tmp_udp);

    let toml_cfg = format!(
        r#"
[server]
listen = ["{listen_addr}"]
protocols = ["udp", "tcp"]
allow_clients = ["127.0.0.0/8"]
static_ttl = 300

[cache]
enabled = true
max_entries = 128
min_ttl = 60
max_ttl = 3600

[upstreams.CN_UP]
strategy = "fastest"
timeout_ms = 2000
servers = ["udp://{cn_udp_addr}"]

[upstreams.DOT_UP]
strategy = "fastest"
timeout_ms = 2000
servers = ["tls://127.0.0.1:{dot_port}"]

[upstreams.DEFAULT]
strategy = "fastest"
timeout_ms = 2000
servers = ["https://127.0.0.1:{doh_port}/dns-query"]

[routing]
rules = [
    "name,localhost,[127.0.0.1,::1]",
    "qtype,AAAA,NODATA",
    "name,testserver.com,[192.168.2.2,192.168.2.3]",
    "suffix,google.com,[192.168.2.4]",
    'regex,/.*magic\.app\.run/,NXDOMAIN',
    "wildcard,*app.google.com,NODATA",
    "GeoSite,ADS,NXDOMAIN",
    "GeoSite,CN,CN_UP",
    "suffix,dot-only.example,DOT_UP",
    ",,DEFAULT",
]
"#,
        dot_port = dot_addr.port(),
        doh_port = overseas_doh_addr.port(),
    );

    let cfg = ValidatedConfig::parse_toml(
        &toml_cfg,
        PathBuf::from("test.toml"),
        PathBuf::from("."),
    )
    .unwrap();
    let geosite = GeoSiteDb::load_from_bytes(&make_geosite_bytes(), &cfg.referenced_geosites, true).unwrap();
    let state = Arc::new(RuntimeState::build_with_tls(cfg, geosite, dot_tls, doh_tls).unwrap());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(run_server(state, PathBuf::from("test.toml"), shutdown_rx));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 1. Static localhost A & AAAA (before `qtype,AAAA,NODATA`)
    let r = udp_query(listen_addr, "localhost", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x4242), Some("localhost"), Some(QTYPE_A)).unwrap();
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let r = udp_query(listen_addr, "localhost", QTYPE_AAAA).await;
    let m = inspect_response(&r, Some(0x4242), Some("localhost"), Some(QTYPE_AAAA)).unwrap();
    assert_eq!(m.ips, vec!["::1".parse::<IpAddr>().unwrap()]);

    // 2. Non-localhost AAAA blocked with NODATA (no upstream leakage!)
    let r = udp_query(listen_addr, "www.baidu.com", QTYPE_AAAA).await;
    let m = inspect_response(&r, Some(0x4242), Some("www.baidu.com"), Some(QTYPE_AAAA)).unwrap();
    assert_eq!(m.rcode, RCODE_NOERROR);
    assert_eq!(m.answer_count, 0);
    assert_eq!(cn_hits.load(Ordering::SeqCst), 0);

    // 3. Static multi-IP rule via TCP
    let r = tcp_query(listen_addr, "testserver.com", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x5151), Some("testserver.com"), Some(QTYPE_A)).unwrap();
    assert_eq!(
        m.ips,
        vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 2)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 3)),
        ]
    );

    // 4. Regex -> NXDOMAIN & GeoSite ADS -> NXDOMAIN
    let r = udp_query(listen_addr, "sub.magic.app.run", QTYPE_A).await;
    assert_eq!(
        inspect_response(&r, Some(0x4242), None, None).unwrap().rcode,
        RCODE_NXDOMAIN
    );
    let r = udp_query(listen_addr, "ad.doubleclick.net", QTYPE_A).await;
    assert_eq!(
        inspect_response(&r, Some(0x4242), None, None).unwrap().rcode,
        RCODE_NXDOMAIN
    );

    // 5. GeoSite CN -> hits domestic UDP upstream
    let r = udp_query(listen_addr, "www.baidu.com", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x4242), Some("www.baidu.com"), Some(QTYPE_A)).unwrap();
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 1, 1))]);
    assert_eq!(cn_hits.load(Ordering::SeqCst), 1);

    // 6. Unknown domain -> goes ONLY to encrypted DoH DEFAULT (ZERO leak to CN_UP!)
    let r = udp_query(listen_addr, "secret.example.org", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x4242), Some("secret.example.org"), Some(QTYPE_A)).unwrap();
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    assert_eq!(doh_hits.load(Ordering::SeqCst), 1);
    assert_eq!(cn_hits.load(Ordering::SeqCst), 1); // ZERO leak!

    // 7. Cache hit does NOT hit DoH upstream again
    let r = udp_query(listen_addr, "secret.example.org", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x4242), Some("secret.example.org"), Some(QTYPE_A)).unwrap();
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    assert_eq!(doh_hits.load(Ordering::SeqCst), 1);

    // 8. DoT upstream works over TLS
    let r = udp_query(listen_addr, "api.dot-only.example", QTYPE_A).await;
    let m = inspect_response(&r, Some(0x4242), Some("api.dot-only.example"), Some(QTYPE_A)).unwrap();
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(dot_hits.load(Ordering::SeqCst), 1);

    // 9. Singleflight coalescing: 8 concurrent uncached queries hit DoH only ONCE
    let mut futs = Vec::new();
    for _ in 0..8 {
        futs.push(tokio::spawn(udp_query(
            listen_addr,
            "coalesce.example.org",
            QTYPE_A,
        )));
    }
    for f in futs {
        let r = f.await.unwrap();
        let m = inspect_response(&r, Some(0x4242), Some("coalesce.example.org"), Some(QTYPE_A)).unwrap();
        assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    }
    assert_eq!(doh_hits.load(Ordering::SeqCst), 2);

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_acl_and_rebind_protection() {
    let (mock_addr, _) = spawn_mock_udp_dns(Ipv4Addr::new(10, 0, 0, 5)).await;
    let toml_cfg = format!(
        r#"
[server]
listen = ["127.0.0.1:5353"]
allow_clients = ["127.0.0.0/8"]
rebind_protection = true

[cache]
enabled = false

[upstreams.UP]
servers = ["udp://{mock_addr}"]

[routing]
rules = [
    "name,internal.local,[10.0.0.1]",
    ",,UP",
]
"#
    );
    let cfg = ValidatedConfig::parse_toml(&toml_cfg, PathBuf::from("t.toml"), PathBuf::from(".")).unwrap();
    let state = Arc::new(RuntimeState::build(cfg).unwrap());

    // Unauthorized client IP -> REFUSED
    let q = build_upstream_query("internal.local", QTYPE_A, CLASS_IN, 0x1111, false, false, 1232).unwrap();
    let reply = handle_dns_packet(Arc::clone(&state), &q, IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), false)
        .await
        .unwrap();
    assert_eq!(DnsHeader::parse(&reply).unwrap().rcode(), RCODE_REFUSED);

    // Static private IP rule from allowed client -> SUCCEEDS even with rebind_protection=true
    let reply = handle_dns_packet(Arc::clone(&state), &q, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
        .await
        .unwrap();
    let m = inspect_response(&reply, Some(0x1111), None, None).unwrap();
    assert_eq!(m.rcode, RCODE_NOERROR);
    assert_eq!(m.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);

    // Upstream returning private IP (10.0.0.5) -> REFUSED by rebind protection!
    let q2 = build_upstream_query("evil-rebind.example", QTYPE_A, CLASS_IN, 0x2222, false, false, 1232).unwrap();
    let reply2 = handle_dns_packet(Arc::clone(&state), &q2, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
        .await
        .unwrap();
    assert_eq!(DnsHeader::parse(&reply2).unwrap().rcode(), RCODE_REFUSED);
}

#[tokio::test]
async fn test_builtin_update_geo_with_redirect_and_sha256() {
    let payload = Arc::new(make_geosite_bytes());
    let sha256_hex = hex_encode(digest(&SHA256, &payload).as_ref());
    let sha256_body = Arc::new(format!("{sha256_hex}  geosite.dat\n"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let payload_srv = Arc::clone(&payload);
    let sha_srv = Arc::clone(&sha256_body);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let p = Arc::clone(&payload_srv);
            let s = Arc::clone(&sha_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let p = Arc::clone(&p);
                    let s = Arc::clone(&s);
                    async move {
                        let resp = match req.uri().path() {
                            "/latest/geosite.dat" => Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "/files/geosite.dat")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            "/files/geosite.dat" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from((*p).clone())))
                                .unwrap(),
                            "/latest/geosite.dat.sha256sum" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(s.as_bytes().to_vec())))
                                .unwrap(),
                            "/bad.sha256sum" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(
                                    "0000000000000000000000000000000000000000000000000000000000000000  geosite.dat\n"
                                        .as_bytes()
                                        .to_vec(),
                                )))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, hyper::Error>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "smartdns_update_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let toml_cfg = format!(
        r#"
[geo]
geosite = "geosite.dat"
update_url = "http://{addr}/latest/geosite.dat"
sha256_url = "http://{addr}/latest/geosite.dat.sha256sum"

[upstreams.DEFAULT]
servers = ["udp://1.1.1.1:53"]

[routing]
rules = [
    "GeoSite,CN,DEFAULT",
    ",,DEFAULT",
]
"#
    );
    let cfg = ValidatedConfig::parse_toml(
        &toml_cfg,
        tmp_dir.join("config.toml"),
        tmp_dir.clone(),
    )
    .unwrap();

    let (_, _, tls_cli) = generate_test_tls();
    let summary = update_geosite_with_tls(
        &cfg,
        UpdateOptions {
            url_override: None,
            sha256_url_override: None,
            proxy_override: None,
            verify_sha256: true,
        },
        Arc::clone(&tls_cli),
    )
    .await
    .unwrap();

    assert!(summary.sha256_verified);
    assert_eq!(summary.bytes_written, payload.len());
    assert_eq!(summary.total_tags, 2);
    assert_eq!(summary.verified_referenced_tags, 1);
    assert!(cfg.geosite_path.exists());

    // Bad SHA256 must fail and preserve the existing valid geosite.dat!
    let bad_res = update_geosite_with_tls(
        &cfg,
        UpdateOptions {
            url_override: None,
            sha256_url_override: Some(format!("http://{addr}/bad.sha256sum")),
            proxy_override: None,
            verify_sha256: true,
        },
        tls_cli,
    )
    .await;
    assert!(bad_res.is_err());
    assert_eq!(std::fs::read(&cfg.geosite_path).unwrap(), *payload);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_dot_via_socks5_and_http_connect_proxies() {
    use crate::config::ProxyConfig;
    use crate::upstream::bootstrap::BootstrapResolver;
    use crate::upstream::tcp::TcpOrDotUpstream;
    use std::time::Duration;

    let (srv_tls, dot_tls, _) = generate_test_tls();
    let (dot_addr, dot_hits) = spawn_mock_dot_dns(srv_tls, Ipv4Addr::new(9, 9, 9, 9)).await;

    // 1. Minimal mock SOCKS5 proxy forwarding to dot_addr
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut client, _)) = socks_listener.accept().await {
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 4];
            client.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr[1], 0x01); // CONNECT
            assert_eq!(req_hdr[3], 0x01); // IPv4 (127.0.0.1)
            let mut addr_port = [0u8; 6];
            client.read_exact(&mut addr_port).await.unwrap();
            let ip = Ipv4Addr::new(addr_port[0], addr_port[1], addr_port[2], addr_port[3]);
            let port = u16::from_be_bytes([addr_port[4], addr_port[5]]);

            let mut remote = TcpStream::connect((ip, port)).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
        }
    });

    // 2. Minimal mock HTTP CONNECT proxy forwarding to dot_addr
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut client, _)) = http_listener.accept().await {
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).await.unwrap();
                buf.push(b[0]);
            }
            let req_text = String::from_utf8_lossy(&buf);
            assert!(req_text.starts_with(&format!("CONNECT 127.0.0.1:{}", dot_addr.port())));
            assert!(req_text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));

            let mut remote = TcpStream::connect(dot_addr).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
        }
    });

    let bootstrap = Arc::new(BootstrapResolver::new(vec![], 1000));

    let via_socks = TcpOrDotUpstream::new_dot(
        "127.0.0.1".to_string(),
        dot_addr.port(),
        None,
        Arc::clone(&dot_tls),
        Some(ProxyConfig::parse(&format!("socks5://{socks_addr}")).unwrap()),
        Arc::clone(&bootstrap),
        Duration::from_secs(3),
    );
    let r1 = via_socks
        .query("socks.example.com", QTYPE_A, CLASS_IN, false, false, 1232)
        .await
        .unwrap();
    let m1 = inspect_response(&r1, None, Some("socks.example.com"), Some(QTYPE_A)).unwrap();
    assert_eq!(m1.ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    let via_http = TcpOrDotUpstream::new_dot(
        "127.0.0.1".to_string(),
        dot_addr.port(),
        None,
        dot_tls,
        Some(ProxyConfig::parse(&format!("http://user:pass@{http_addr}")).unwrap()),
        bootstrap,
        Duration::from_secs(3),
    );
    let r2 = via_http
        .query("http-proxy.example.com", QTYPE_A, CLASS_IN, false, false, 1232)
        .await
        .unwrap();
    let m2 = inspect_response(&r2, None, Some("http-proxy.example.com"), Some(QTYPE_A)).unwrap();
    assert_eq!(m2.ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    assert_eq!(dot_hits.load(Ordering::SeqCst), 2);
}

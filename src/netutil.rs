use anyhow::{anyhow, bail, Result};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConfig, RootCertStore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};

/// IPv4 / IPv6 CIDR block for fast ACL matching without extra dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| anyhow!("invalid IP in CIDR '{s}'"))?;
            let prefix: u32 = prefix_str
                .parse()
                .map_err(|_| anyhow!("invalid prefix length in CIDR '{s}'"))?;
            Self::from_ip_prefix(ip, prefix)
        } else {
            let ip: IpAddr = s.parse().map_err(|_| anyhow!("invalid IP/CIDR '{s}'"))?;
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Self::from_ip_prefix(ip, prefix)
        }
    }

    fn from_ip_prefix(ip: IpAddr, prefix: u32) -> Result<Self> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    bail!("IPv4 CIDR prefix /{prefix} exceeds 32");
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    bail!("IPv6 CIDR prefix /{prefix} exceeds 128");
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

/// Unwrap IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Returns true if an IP belongs to private, loopback, link-local, CGNAT, or unspecified space.
/// Used for optional DNS rebinding protection.
pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || o[0] == 0 // 0.0.0.0/8
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
}

/// Parse `host`, `host:port`, `[ipv6]`, `[ipv6]:port`, or bare `ipv6` (when default port applies).
pub fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty host:port");
    }

    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("missing closing ']' in '{s}'"))?;
        if host.is_empty() {
            bail!("empty IPv6 host in '{s}'");
        }
        if after.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("invalid port suffix in '{s}'"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("invalid port '{port_str}' in '{s}'"))?;
        return Ok((host.to_string(), port));
    }

    // Bare IPv6 address without brackets (contains multiple colons)
    if s.parse::<Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }

    if let Some((host, port_str)) = s.rsplit_once(':') {
        if host.is_empty() {
            bail!("empty host in '{s}'");
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("invalid port '{port_str}' in '{s}'"))?;
        return Ok((host.to_string(), port));
    }

    Ok((s.to_string(), default_port))
}

/// Parse a pure-IP socket address (with optional default port). Rejects hostnames.
pub fn parse_ip_socket_addr(input: &str, default_port: u16) -> Result<SocketAddr> {
    let (host, port) = parse_host_port(input, default_port)?;
    let ip: IpAddr = host
        .parse()
        .map_err(|_| anyhow!("expected IP address (not hostname) in '{input}'"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Cryptographically strong random 16-bit integer for DNS Transaction IDs.
pub fn random_u16() -> u16 {
    static RNG: OnceLock<SystemRandom> = OnceLock::new();
    static FALLBACK: AtomicU16 = AtomicU16::new(0x5A3C);

    let rng = RNG.get_or_init(SystemRandom::new);
    let mut buf = [0u8; 2];
    if rng.fill(&mut buf).is_ok() {
        u16::from_be_bytes(buf)
    } else {
        FALLBACK.fetch_add(0x9E37, Ordering::Relaxed)
    }
}

/// Lowercase hex encoding without extra dependencies.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Standard RFC 4648 base64 encoding for HTTP Basic Auth headers.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Build a rustls ClientConfig using built-in Mozilla root certificates (webpki-roots)
/// so bare routers / containers without system CA bundles work out of the box.
pub fn build_tls_client_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("failed to configure TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_v4_and_v6() {
        let v4 = IpCidr::parse("192.168.0.0/16").unwrap();
        assert!(v4.contains("192.168.1.5".parse().unwrap()));
        assert!(!v4.contains("192.169.1.5".parse().unwrap()));
        // IPv4-mapped IPv6 should match v4 CIDR
        assert!(v4.contains("::ffff:192.168.2.3".parse().unwrap()));

        let v6 = IpCidr::parse("fe80::/10").unwrap();
        assert!(v6.contains("fe80::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8::1".parse().unwrap()));

        let single = IpCidr::parse("127.0.35.53").unwrap();
        assert!(single.contains("127.0.35.53".parse().unwrap()));
        assert!(!single.contains("127.0.35.54".parse().unwrap()));
    }

    #[test]
    fn test_private_ip_detection() {
        assert!(is_private_or_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback("10.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback("100.64.0.1".parse().unwrap()));
        assert!(is_private_or_loopback("192.168.1.1".parse().unwrap()));
        assert!(is_private_or_loopback("::1".parse().unwrap()));
        assert!(is_private_or_loopback("fc00::1".parse().unwrap()));
        assert!(is_private_or_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_private_or_loopback("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_loopback("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn test_parse_host_port() {
        assert_eq!(parse_host_port("8.8.8.8", 53).unwrap(), ("8.8.8.8".into(), 53));
        assert_eq!(parse_host_port("8.8.8.8:5353", 53).unwrap(), ("8.8.8.8".into(), 5353));
        assert_eq!(parse_host_port("[::1]:53", 853).unwrap(), ("::1".into(), 53));
        assert_eq!(parse_host_port("[::1]", 853).unwrap(), ("::1".into(), 853));
        assert_eq!(parse_host_port("::1", 53).unwrap(), ("::1".into(), 53));
        assert_eq!(
            parse_host_port("dns.google:853", 53).unwrap(),
            ("dns.google".into(), 853)
        );
    }

    #[test]
    fn test_base64_and_hex() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(hex_encode(&[0x01, 0xab, 0xff]), "01abff");
    }
}

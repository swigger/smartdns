use super::types::*;
use anyhow::{anyhow, bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_DOMAIN_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_POINTER_JUMPS: usize = 64;

#[derive(Debug, Clone)]
pub struct ParsedQuery {
    pub header: DnsHeader,
    /// Original case preserved (for RFC 0x20-bit compatibility), without trailing dot.
    pub raw_qname: String,
    /// Lowercased domain name without trailing dot (empty string for root `.`).
    pub norm_qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// EDNS0 UDP payload size announced by client (None if no OPT RR).
    pub edns_udp_size: Option<u16>,
    /// Client EDNS0 DNSSEC OK bit.
    pub edns_do: bool,
}

#[derive(Debug, Clone)]
pub struct ResponseMeta {
    pub rcode: u8,
    pub is_truncated: bool,
    pub answer_count: u16,
    pub min_ttl: Option<u32>,
    pub soa_min_ttl: Option<u32>,
    pub ips: Vec<IpAddr>,
}

/// Safely decode a DNS wire-format domain name with compression pointer loop protection.
/// Returns `(raw_name_without_trailing_dot, next_offset_after_encoded_name)`.
pub fn decode_name(packet: &[u8], start_offset: usize) -> Result<(String, usize)> {
    let mut offset = start_offset;
    let mut jumped = false;
    let mut next_offset = start_offset;
    let mut jumps = 0usize;
    let mut total_wire = 0usize;
    let mut out = String::new();

    loop {
        if offset >= packet.len() {
            bail!("DNS name truncated at offset {offset}");
        }
        let len = packet[offset];

        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }

        let tag = len & 0xC0;
        if tag == 0xC0 {
            if offset + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if ptr >= packet.len() {
                bail!("DNS compression pointer out of bounds: {ptr}");
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                bail!("DNS compression pointer loop detected");
            }
            offset = ptr;
            continue;
        } else if tag != 0 {
            bail!("unsupported DNS label type bits 0x{tag:02x}");
        }

        let label_len = len as usize;
        if label_len > MAX_LABEL_LEN {
            bail!("DNS label exceeds 63 bytes");
        }
        total_wire += 1 + label_len;
        if total_wire > MAX_DOMAIN_LEN {
            bail!("DNS domain name exceeds 255 bytes");
        }

        let label_start = offset + 1;
        let label_end = label_start + label_len;
        if label_end > packet.len() {
            bail!("DNS label truncated");
        }

        if !out.is_empty() {
            out.push('.');
        }
        for &b in &packet[label_start..label_end] {
            // Preserve ASCII printable characters; reject control characters / embedded NUL safely
            if b.is_ascii() && b != 0 {
                out.push(b as char);
            } else {
                // Escape non-ASCII bytes cleanly as RFC 1035 decimal escape
                out.push('\\');
                out.push_str(&format!("{b:03}"));
            }
        }
        offset = label_end;
    }

    Ok((out, next_offset))
}

/// Skip a DNS wire-format name and return the offset immediately following it.
pub fn skip_name(packet: &[u8], start_offset: usize) -> Result<usize> {
    let mut offset = start_offset;
    let mut jumps = 0usize;
    loop {
        if offset >= packet.len() {
            bail!("DNS name truncated while skipping");
        }
        let len = packet[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        let tag = len & 0xC0;
        if tag == 0xC0 {
            if offset + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(offset + 2);
        } else if tag != 0 {
            bail!("invalid DNS label tag 0x{tag:02x}");
        }
        let label_len = len as usize;
        offset += 1 + label_len;
        jumps += 1;
        if offset > packet.len() || jumps > 128 {
            bail!("malformed DNS name while skipping");
        }
    }
}

/// Encode a domain name (without compression) in RFC 1035 wire format.
pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut wire_len = 1usize; // final root zero byte
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            bail!("invalid DNS label '{label}' in '{name}'");
        }
        wire_len += 1 + label.len();
        if wire_len > MAX_DOMAIN_LEN {
            bail!("DNS name exceeds 255 bytes: '{name}'");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Parse an incoming DNS query packet.
pub fn parse_query(packet: &[u8]) -> Result<ParsedQuery> {
    let header = DnsHeader::parse(packet).ok_or_else(|| anyhow!("DNS packet shorter than 12 bytes"))?;
    if header.is_response() {
        bail!("expected DNS query (QR=0), got response");
    }
    if header.qdcount == 0 {
        bail!("DNS query has zero questions");
    }

    let (raw_qname, mut pos) = decode_name(packet, 12)?;
    if pos + 4 > packet.len() {
        bail!("truncated DNS question section");
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    pos += 4;

    // Skip any extra questions if qdcount > 1
    for _ in 1..header.qdcount {
        pos = skip_name(packet, pos)?;
        if pos + 4 > packet.len() {
            bail!("truncated additional question");
        }
        pos += 4;
    }

    // Skip answer & authority records (usually 0 in standard queries)
    let skip_rrs = (header.ancount as usize) + (header.nscount as usize);
    for _ in 0..skip_rrs {
        pos = skip_rr(packet, pos)?;
    }

    // Inspect additional records for EDNS0 OPT (type 41)
    let mut edns_udp_size = None;
    let mut edns_do = false;
    for _ in 0..header.arcount {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == QTYPE_OPT {
            edns_udp_size = Some(rclass.max(512));
            edns_do = (ttl & 0x0000_8000) != 0;
        }
        pos += rdlen;
    }

    let norm_qname = raw_qname.to_ascii_lowercase();
    Ok(ParsedQuery {
        header,
        raw_qname,
        norm_qname,
        qtype,
        qclass,
        edns_udp_size,
        edns_do,
    })
}

fn skip_rr(packet: &[u8], start: usize) -> Result<usize> {
    let mut pos = skip_name(packet, start)?;
    if pos + 10 > packet.len() {
        bail!("truncated DNS RR header");
    }
    let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
    pos += 10;
    if pos + rdlen > packet.len() {
        bail!("truncated DNS RR rdata");
    }
    Ok(pos + rdlen)
}

/// Build a canonical DNS query packet for forwarding to an upstream server.
pub fn build_upstream_query(
    qname: &str,
    qtype: u16,
    qclass: u16,
    txid: u16,
    cd_bit: bool,
    edns_do: bool,
    edns_udp_size: u16,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    let mut flags: u16 = 0x0100; // RD=1
    if cd_bit {
        flags |= 0x0010;
    }
    let header = DnsHeader {
        id: txid,
        flags,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 1, // OPT record
    };
    header.write_to(&mut out);
    encode_name(qname, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    append_opt(&mut out, edns_udp_size.max(512), edns_do);
    Ok(out)
}

/// Build a static DNS response (fixed A/AAAA records, NXDOMAIN, NODATA, REFUSED, SERVFAIL, FORMERR).
pub fn build_static_response(
    query: &ParsedQuery,
    rcode: u8,
    ips: &[IpAddr],
    ttl: u32,
    server_edns_size: u16,
) -> Vec<u8> {
    let mut matching_v4: Vec<Ipv4Addr> = Vec::new();
    let mut matching_v6: Vec<Ipv6Addr> = Vec::new();
    if rcode == RCODE_NOERROR {
        match query.qtype {
            QTYPE_A => {
                for &ip in ips {
                    if let IpAddr::V4(v4) = ip {
                        matching_v4.push(v4);
                    }
                }
            }
            QTYPE_AAAA => {
                for &ip in ips {
                    if let IpAddr::V6(v6) = ip {
                        matching_v6.push(v6);
                    }
                }
            }
            _ => {}
        }
    }

    let ancount = (matching_v4.len() + matching_v6.len()) as u16;
    let include_opt = query.edns_udp_size.is_some();

    let mut flags: u16 = 0x8080 | (rcode as u16 & 0x000f); // QR=1, RA=1
    if query.header.rd() {
        flags |= 0x0100;
    }
    // Preserve opcode
    flags |= query.header.flags & 0x7800;

    let mut out = Vec::with_capacity(64 + (ancount as usize) * 28);
    let header = DnsHeader {
        id: query.header.id,
        flags,
        qdcount: 1,
        ancount,
        nscount: 0,
        arcount: if include_opt { 1 } else { 0 },
    };
    header.write_to(&mut out);
    let _ = encode_name(&query.raw_qname, &mut out);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());

    // Answer records point back to QNAME at offset 12 (0xC00C)
    for v4 in matching_v4 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&v4.octets());
    }
    for v6 in matching_v6 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&v6.octets());
    }

    if include_opt {
        append_opt(&mut out, server_edns_size.max(512), false);
    }

    out
}

/// Build a minimal error response (e.g. FORMERR / REFUSED) when only raw header bytes are available.
pub fn build_minimal_error(raw_request: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let req = DnsHeader::parse(raw_request)?;
    let mut flags: u16 = 0x8080 | (rcode as u16 & 0x000f);
    if req.rd() {
        flags |= 0x0100;
    }
    flags |= req.flags & 0x7800;
    let resp = DnsHeader {
        id: req.id,
        flags,
        qdcount: 0,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    };
    let mut out = Vec::with_capacity(12);
    resp.write_to(&mut out);
    Some(out)
}

fn append_opt(out: &mut Vec<u8>, udp_size: u16, do_bit: bool) {
    out.push(0x00); // root name
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_size.to_be_bytes());
    let flags: u32 = if do_bit { 0x0000_8000 } else { 0 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN=0
}

/// Validate and inspect an upstream DNS response packet.
pub fn inspect_response(
    packet: &[u8],
    expected_id: Option<u16>,
    expected_norm_qname: Option<&str>,
    expected_qtype: Option<u16>,
) -> Result<ResponseMeta> {
    let header = DnsHeader::parse(packet).ok_or_else(|| anyhow!("upstream response < 12 bytes"))?;
    if !header.is_response() {
        bail!("upstream packet is not a DNS response (QR=0)");
    }
    if let Some(id) = expected_id {
        if header.id != id {
            bail!(
                "upstream TXID mismatch: expected 0x{id:04x}, got 0x{:04x}",
                header.id
            );
        }
    }

    let mut pos = 12usize;
    if header.qdcount > 0 {
        let (qname, next) = decode_name(packet, pos)?;
        if next + 4 > packet.len() {
            bail!("truncated question in upstream response");
        }
        let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        if let Some(exp_qname) = expected_norm_qname {
            if !qname.eq_ignore_ascii_case(exp_qname) {
                bail!("upstream QNAME mismatch: expected '{exp_qname}', got '{qname}'");
            }
        }
        if let Some(exp_qtype) = expected_qtype {
            if qtype != exp_qtype {
                bail!("upstream QTYPE mismatch: expected {exp_qtype}, got {qtype}");
            }
        }
        pos = next + 4;
        for _ in 1..header.qdcount {
            pos = skip_name(packet, pos)?;
            if pos + 4 > packet.len() {
                bail!("truncated extra question in upstream response");
            }
            pos += 4;
        }
    }

    let mut min_ttl: Option<u32> = None;
    let mut soa_min_ttl: Option<u32> = None;
    let mut ips: Vec<IpAddr> = Vec::new();

    // Answer section
    for _ in 0..header.ancount {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            bail!("truncated answer RR");
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            bail!("truncated answer RDATA");
        }
        min_ttl = Some(match min_ttl {
            Some(cur) => cur.min(ttl),
            None => ttl,
        });
        if rtype == QTYPE_A && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            )));
        } else if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[pos..pos + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }

    // Authority section (inspect SOA for RFC 2308 negative caching TTL)
    for _ in 0..header.nscount {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == QTYPE_SOA {
            // SOA: MNAME (name) + RNAME (name) + 5*u32 (SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM)
            if let Ok(p1) = skip_name(packet, pos) {
                if let Ok(p2) = skip_name(packet, p1) {
                    if p2 + 20 <= pos + rdlen {
                        let minimum = u32::from_be_bytes([
                            packet[p2 + 16],
                            packet[p2 + 17],
                            packet[p2 + 18],
                            packet[p2 + 19],
                        ]);
                        let neg = ttl.min(minimum);
                        soa_min_ttl = Some(match soa_min_ttl {
                            Some(cur) => cur.min(neg),
                            None => neg,
                        });
                    }
                }
            }
        }
        pos += rdlen;
    }

    Ok(ResponseMeta {
        rcode: header.rcode(),
        is_truncated: header.is_truncated(),
        answer_count: header.ancount,
        min_ttl,
        soa_min_ttl,
        ips,
    })
}

/// Prepare a cached/upstream raw response for a specific client query:
/// - Rewrites TXID and RD/RA flags
/// - Preserves client's 0x20 original QNAME casing if lengths match
/// - Decrements or forces all non-OPT RR TTLs
/// - Optionally truncates (setting TC=1) if UDP response exceeds `max_udp_size`
pub fn prepare_reply_from_raw(
    raw_resp: &[u8],
    client_query: &ParsedQuery,
    ttl_subtract: u32,
    force_ttl: Option<u32>,
    max_udp_size: Option<usize>,
    server_edns_size: u16,
) -> Result<Vec<u8>> {
    let header = DnsHeader::parse(raw_resp).ok_or_else(|| anyhow!("cached response < 12 bytes"))?;
    let mut buf = raw_resp.to_vec();

    // Rewrite TXID
    buf[0..2].copy_from_slice(&client_query.header.id.to_be_bytes());
    // Set QR=1, RA=1; copy RD from client
    let mut flags = header.flags | 0x8080;
    if client_query.header.rd() {
        flags |= 0x0100;
    } else {
        flags &= !0x0100;
    }
    buf[2..4].copy_from_slice(&flags.to_be_bytes());

    // Restore original client QNAME case in Question 1 (RFC 0x20 compliance)
    let mut pos = 12usize;
    if header.qdcount > 0 {
        let mut encoded_client_qname = Vec::new();
        if encode_name(&client_query.raw_qname, &mut encoded_client_qname).is_ok() {
            if let Ok(qname_end) = skip_name(&buf, pos) {
                if qname_end - pos == encoded_client_qname.len()
                    && buf[pos..qname_end].eq_ignore_ascii_case(&encoded_client_qname)
                {
                    buf[pos..qname_end].copy_from_slice(&encoded_client_qname);
                }
                pos = qname_end;
            }
        } else {
            pos = skip_name(&buf, pos)?;
        }
        if pos + 4 <= buf.len() {
            pos += 4;
        }
        for _ in 1..header.qdcount {
            pos = skip_name(&buf, pos)?;
            if pos + 4 > buf.len() {
                break;
            }
            pos += 4;
        }
    }

    // Rewrite TTLs for Answer, Authority, Additional (skip OPT type 41)
    if ttl_subtract > 0 || force_ttl.is_some() {
        let total_rrs =
            (header.ancount as usize) + (header.nscount as usize) + (header.arcount as usize);
        let mut cursor = pos;
        for _ in 0..total_rrs {
            let Ok(rr_meta_pos) = skip_name(&buf, cursor) else {
                break;
            };
            if rr_meta_pos + 10 > buf.len() {
                break;
            }
            let rtype = u16::from_be_bytes([buf[rr_meta_pos], buf[rr_meta_pos + 1]]);
            let rdlen = u16::from_be_bytes([buf[rr_meta_pos + 8], buf[rr_meta_pos + 9]]) as usize;
            if rtype != QTYPE_OPT {
                let old_ttl = u32::from_be_bytes([
                    buf[rr_meta_pos + 4],
                    buf[rr_meta_pos + 5],
                    buf[rr_meta_pos + 6],
                    buf[rr_meta_pos + 7],
                ]);
                let new_ttl = match force_ttl {
                    Some(forced) => forced,
                    None => {
                        if old_ttl == 0 {
                            0
                        } else {
                            old_ttl.saturating_sub(ttl_subtract).max(1)
                        }
                    }
                };
                buf[rr_meta_pos + 4..rr_meta_pos + 8].copy_from_slice(&new_ttl.to_be_bytes());
            }
            cursor = rr_meta_pos + 10 + rdlen;
            if cursor > buf.len() {
                break;
            }
        }
    }

    // Enforce UDP truncation limit if needed
    if let Some(limit) = max_udp_size {
        if buf.len() > limit {
            return Ok(build_truncated_response(
                client_query,
                header.rcode(),
                server_edns_size,
            ));
        }
    }

    Ok(buf)
}

fn build_truncated_response(query: &ParsedQuery, rcode: u8, server_edns_size: u16) -> Vec<u8> {
    let include_opt = query.edns_udp_size.is_some();
    let mut flags: u16 = 0x8280 | (rcode as u16 & 0x000f); // QR=1, TC=1, RA=1
    if query.header.rd() {
        flags |= 0x0100;
    }
    let mut out = Vec::with_capacity(64);
    let header = DnsHeader {
        id: query.header.id,
        flags,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: if include_opt { 1 } else { 0 },
    };
    header.write_to(&mut out);
    let _ = encode_name(&query.raw_qname, &mut out);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    if include_opt {
        append_opt(&mut out, server_edns_size.max(512), false);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_roundtrip_and_static_reply() {
        let raw = build_upstream_query("WwW.ExAmPlE.CoM", QTYPE_A, CLASS_IN, 0x1234, false, true, 1232)
            .unwrap();
        let parsed = parse_query(&raw).unwrap();
        assert_eq!(parsed.header.id, 0x1234);
        assert_eq!(parsed.raw_qname, "WwW.ExAmPlE.CoM");
        assert_eq!(parsed.norm_qname, "www.example.com");
        assert_eq!(parsed.qtype, QTYPE_A);
        assert_eq!(parsed.edns_udp_size, Some(1232));
        assert!(parsed.edns_do);

        let ips = vec![
            "192.168.2.2".parse::<IpAddr>().unwrap(),
            "192.168.2.3".parse::<IpAddr>().unwrap(),
            "::1".parse::<IpAddr>().unwrap(),
        ];
        let resp = build_static_response(&parsed, RCODE_NOERROR, &ips, 300, 1232);
        let meta = inspect_response(&resp, Some(0x1234), Some("www.example.com"), Some(QTYPE_A)).unwrap();
        assert_eq!(meta.rcode, RCODE_NOERROR);
        assert_eq!(meta.answer_count, 2);
        assert_eq!(meta.min_ttl, Some(300));
        assert_eq!(meta.ips.len(), 2);

        // Verify TTL subtraction on reply preparation
        let mut q2 = parsed.clone();
        q2.header.id = 0xABCD;
        let cached = prepare_reply_from_raw(&resp, &q2, 100, None, Some(1232), 1232).unwrap();
        let meta2 = inspect_response(&cached, Some(0xABCD), Some("www.example.com"), Some(QTYPE_A)).unwrap();
        assert_eq!(meta2.min_ttl, Some(200));
    }

    #[test]
    fn test_static_v4_only_returns_nodata_for_aaaa() {
        let raw = build_upstream_query("localhost", QTYPE_AAAA, CLASS_IN, 0x0042, false, false, 1232).unwrap();
        let parsed = parse_query(&raw).unwrap();
        let ips = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
        let resp = build_static_response(&parsed, RCODE_NOERROR, &ips, 300, 1232);
        let meta = inspect_response(&resp, Some(0x0042), Some("localhost"), Some(QTYPE_AAAA)).unwrap();
        assert_eq!(meta.rcode, RCODE_NOERROR);
        assert_eq!(meta.answer_count, 0);
    }

    #[test]
    fn test_compression_pointer_loop_rejected() {
        // Header + pointer at offset 12 pointing back to offset 12 (infinite loop)
        let mut bad = vec![0u8; 14];
        bad[5] = 1; // qdcount = 1
        bad[12] = 0xC0;
        bad[13] = 0x0C;
        assert!(parse_query(&bad).is_err());
    }

    #[test]
    fn test_truncation_sets_tc_flag() {
        let raw = build_upstream_query("big.example.com", QTYPE_A, CLASS_IN, 0x0099, false, false, 512).unwrap();
        let parsed = parse_query(&raw).unwrap();
        let ips: Vec<IpAddr> = (1..=40)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)))
            .collect();
        let big_resp = build_static_response(&parsed, RCODE_NOERROR, &ips, 60, 1232);
        assert!(big_resp.len() > 512);
        let truncated = prepare_reply_from_raw(&big_resp, &parsed, 0, None, Some(512), 1232).unwrap();
        let meta = inspect_response(&truncated, Some(0x0099), Some("big.example.com"), Some(QTYPE_A)).unwrap();
        assert!(meta.is_truncated);
        assert!(truncated.len() <= 512);
    }
}

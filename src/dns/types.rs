use anyhow::{anyhow, Result};
use std::borrow::Cow;

pub const CLASS_IN: u16 = 1;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_DS: u16 = 43;
pub const QTYPE_RRSIG: u16 = 46;
pub const QTYPE_NSEC: u16 = 47;
pub const QTYPE_DNSKEY: u16 = 48;
pub const QTYPE_NSEC3: u16 = 50;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_SPF: u16 = 99;
pub const QTYPE_ANY: u16 = 255;
pub const QTYPE_CAA: u16 = 257;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

pub fn parse_qtype(s: &str) -> Result<u16> {
    let upper = s.trim().to_ascii_uppercase();
    let code = match upper.as_str() {
        "A" => QTYPE_A,
        "NS" => QTYPE_NS,
        "CNAME" => QTYPE_CNAME,
        "SOA" => QTYPE_SOA,
        "PTR" => QTYPE_PTR,
        "MX" => QTYPE_MX,
        "TXT" => QTYPE_TXT,
        "AAAA" => QTYPE_AAAA,
        "SRV" => QTYPE_SRV,
        "OPT" => QTYPE_OPT,
        "DS" => QTYPE_DS,
        "RRSIG" => QTYPE_RRSIG,
        "NSEC" => QTYPE_NSEC,
        "DNSKEY" => QTYPE_DNSKEY,
        "NSEC3" => QTYPE_NSEC3,
        "SVCB" => QTYPE_SVCB,
        "HTTPS" => QTYPE_HTTPS,
        "SPF" => QTYPE_SPF,
        "ANY" | "*" => QTYPE_ANY,
        "CAA" => QTYPE_CAA,
        other => {
            if let Some(num) = other.strip_prefix("TYPE") {
                num.parse::<u16>()
                    .map_err(|_| anyhow!("invalid QTYPE '{s}'"))?
            } else if let Ok(num) = other.parse::<u16>() {
                num
            } else {
                return Err(anyhow!("unknown DNS QTYPE '{s}'"));
            }
        }
    };
    Ok(code)
}

pub fn qtype_name(code: u16) -> Cow<'static, str> {
    match code {
        QTYPE_A => Cow::Borrowed("A"),
        QTYPE_NS => Cow::Borrowed("NS"),
        QTYPE_CNAME => Cow::Borrowed("CNAME"),
        QTYPE_SOA => Cow::Borrowed("SOA"),
        QTYPE_PTR => Cow::Borrowed("PTR"),
        QTYPE_MX => Cow::Borrowed("MX"),
        QTYPE_TXT => Cow::Borrowed("TXT"),
        QTYPE_AAAA => Cow::Borrowed("AAAA"),
        QTYPE_SRV => Cow::Borrowed("SRV"),
        QTYPE_OPT => Cow::Borrowed("OPT"),
        QTYPE_DS => Cow::Borrowed("DS"),
        QTYPE_RRSIG => Cow::Borrowed("RRSIG"),
        QTYPE_NSEC => Cow::Borrowed("NSEC"),
        QTYPE_DNSKEY => Cow::Borrowed("DNSKEY"),
        QTYPE_NSEC3 => Cow::Borrowed("NSEC3"),
        QTYPE_SVCB => Cow::Borrowed("SVCB"),
        QTYPE_HTTPS => Cow::Borrowed("HTTPS"),
        QTYPE_SPF => Cow::Borrowed("SPF"),
        QTYPE_ANY => Cow::Borrowed("ANY"),
        QTYPE_CAA => Cow::Borrowed("CAA"),
        other => Cow::Owned(format!("TYPE{other}")),
    }
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        RCODE_NOERROR => "NOERROR",
        RCODE_FORMERR => "FORMERR",
        RCODE_SERVFAIL => "SERVFAIL",
        RCODE_NXDOMAIN => "NXDOMAIN",
        RCODE_NOTIMP => "NOTIMP",
        RCODE_REFUSED => "REFUSED",
        _ => "OTHER",
    }
}

/// 12-byte RFC 1035 DNS Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 {
            return None;
        }
        Some(Self {
            id: u16::from_be_bytes([buf[0], buf[1]]),
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            qdcount: u16::from_be_bytes([buf[4], buf[5]]),
            ancount: u16::from_be_bytes([buf[6], buf[7]]),
            nscount: u16::from_be_bytes([buf[8], buf[9]]),
            arcount: u16::from_be_bytes([buf[10], buf[11]]),
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.qdcount.to_be_bytes());
        out.extend_from_slice(&self.ancount.to_be_bytes());
        out.extend_from_slice(&self.nscount.to_be_bytes());
        out.extend_from_slice(&self.arcount.to_be_bytes());
    }

    pub fn is_response(&self) -> bool {
        (self.flags & 0x8000) != 0
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    pub fn is_truncated(&self) -> bool {
        (self.flags & 0x0200) != 0
    }

    pub fn rd(&self) -> bool {
        (self.flags & 0x0100) != 0
    }

    pub fn cd(&self) -> bool {
        (self.flags & 0x0010) != 0
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
}

/// Normalize a domain name: ASCII lowercase, strip trailing dot(s).
pub fn normalize_domain(name: &str) -> String {
    name.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

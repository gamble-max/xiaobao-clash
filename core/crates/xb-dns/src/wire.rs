//! Minimal, zero-panic RFC 1035 DNS wire parser and response builder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::DnsError;

const DNS_HEADER_LEN: usize = 12;
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_POINTER_JUMPS: usize = 16;

/// Common DNS record types (`QTYPE` / `TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsRecordType {
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Mx,
    Txt,
    Aaaa,
    Srv,
    Opt,
    Svcb,
    Https,
    Any,
    Other(u16),
}

impl DnsRecordType {
    pub fn from_u16(raw: u16) -> Self {
        match raw {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            64 => Self::Svcb,
            65 => Self::Https,
            255 => Self::Any,
            other => Self::Other(other),
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Any => 255,
            Self::Other(v) => v,
        }
    }
}

/// RFC 1035 response code (`RCODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DnsRcode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

/// Parsed 12-byte RFC 1035 DNS message header.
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
    pub fn is_response(&self) -> bool {
        (self.flags & 0x8000) != 0
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    pub fn rd(&self) -> bool {
        (self.flags & 0x0100) != 0
    }

    pub fn ra(&self) -> bool {
        (self.flags & 0x0080) != 0
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
}

/// Parsed DNS question record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Lowercased domain name without trailing dot (`""` for root `.`).
    pub name: String,
    pub qtype: DnsRecordType,
    pub qclass: u16,
    /// Byte offset immediately following this question in the original wire buffer.
    pub end_offset: usize,
}

/// Parsed DNS query message (header + primary question).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub header: DnsHeader,
    pub question: DnsQuestion,
}

/// Parses a 12-byte DNS message header.
pub fn parse_dns_header(packet: &[u8]) -> Result<DnsHeader, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket(
            "DNS packet shorter than 12 bytes",
        ));
    }
    Ok(DnsHeader {
        id: u16::from_be_bytes([packet[0], packet[1]]),
        flags: u16::from_be_bytes([packet[2], packet[3]]),
        qdcount: u16::from_be_bytes([packet[4], packet[5]]),
        ancount: u16::from_be_bytes([packet[6], packet[7]]),
        nscount: u16::from_be_bytes([packet[8], packet[9]]),
        arcount: u16::from_be_bytes([packet[10], packet[11]]),
    })
}

/// Safely decodes an RFC 1035 domain name with compression-pointer bounds & loop protection.
///
/// Returns `(lowercased_domain_without_trailing_dot, next_offset_after_name_in_stream)`.
pub fn parse_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    if start >= packet.len() {
        return Err(DnsError::MalformedPacket("DNS name offset out of bounds"));
    }

    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut out = String::new();
    let mut wire_len = 0usize;

    loop {
        let len_byte = *packet
            .get(pos)
            .ok_or(DnsError::MalformedPacket("truncated DNS name"))?;

        match len_byte & 0xc0 {
            0x00 => {
                let label_len = len_byte as usize;
                pos += 1;
                if label_len == 0 {
                    let final_next = end_offset.unwrap_or(pos);
                    return Ok((out, final_next));
                }
                if label_len > MAX_LABEL_LEN {
                    return Err(DnsError::MalformedPacket("DNS label exceeds 63 bytes"));
                }
                wire_len = wire_len.saturating_add(1 + label_len);
                if wire_len >= MAX_DNS_NAME_LEN {
                    return Err(DnsError::MalformedPacket("DNS name exceeds 255 bytes"));
                }
                let label_bytes = packet
                    .get(pos..pos + label_len)
                    .ok_or(DnsError::MalformedPacket("truncated DNS label"))?;
                let label_str = std::str::from_utf8(label_bytes)
                    .map_err(|_| DnsError::MalformedPacket("non-UTF8 DNS label"))?;
                if !out.is_empty() {
                    out.push('.');
                }
                for ch in label_str.chars() {
                    if ch.is_control() {
                        return Err(DnsError::MalformedPacket("control byte in DNS label"));
                    }
                    out.push(ch.to_ascii_lowercase());
                }
                pos += label_len;
            }
            0xc0 => {
                let next_byte = *packet.get(pos + 1).ok_or(DnsError::MalformedPacket(
                    "truncated DNS compression pointer",
                ))?;
                let target = (((len_byte & 0x3f) as usize) << 8) | (next_byte as usize);
                if target >= packet.len() || target == pos {
                    return Err(DnsError::MalformedPacket("invalid DNS pointer target"));
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(DnsError::MalformedPacket("DNS pointer loop detected"));
                }
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                pos = target;
            }
            _ => {
                return Err(DnsError::MalformedPacket("reserved DNS label prefix"));
            }
        }
    }
}

/// Parses an RFC 1035 DNS query packet (header + first question).
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQuery, DnsError> {
    let header = parse_dns_header(packet)?;
    if header.is_response() {
        return Err(DnsError::MalformedPacket(
            "expected DNS query, got response",
        ));
    }
    if header.qdcount == 0 {
        return Err(DnsError::MalformedPacket("DNS query has zero questions"));
    }
    let (name, after_name) = parse_dns_name(packet, DNS_HEADER_LEN)?;
    if after_name + 4 > packet.len() {
        return Err(DnsError::MalformedPacket("truncated DNS question trailer"));
    }
    let qtype = DnsRecordType::from_u16(u16::from_be_bytes([
        packet[after_name],
        packet[after_name + 1],
    ]));
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Ok(DnsQuery {
        header,
        question: DnsQuestion {
            name,
            qtype,
            qclass,
            end_offset: after_name + 4,
        },
    })
}

/// Encodes a domain name into canonical uncompressed RFC 1035 wire labels.
pub fn encode_dns_name(domain: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut total = 1usize; // terminating 0 byte
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0 || len > MAX_LABEL_LEN {
            return Err(DnsError::MalformedPacket("invalid DNS label length"));
        }
        total += 1 + len;
        if total > MAX_DNS_NAME_LEN {
            return Err(DnsError::MalformedPacket("DNS name exceeds 255 bytes"));
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Builds a minimal RFC 1035 standard DNS query packet (`RD=1`).
pub fn build_dns_query(id: u16, domain: &str, qtype: DnsRecordType) -> Result<Vec<u8>, DnsError> {
    let mut buf = Vec::with_capacity(DNS_HEADER_LEN + domain.len() + 6);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    encode_dns_name(domain, &mut buf)?;
    buf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(buf)
}

fn write_response_header_and_question(query: &DnsQuery, ancount: u16, rcode: DnsRcode) -> Vec<u8> {
    let mut flags = 0x8000u16; // QR=1
    flags |= query.header.flags & 0x7800; // preserve OPCODE
    flags |= query.header.flags & 0x0100; // preserve RD
    flags |= 0x0080; // RA=1
    flags |= (rcode as u16) & 0x000f;

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + query.question.name.len() + 32);
    out.extend_from_slice(&query.header.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    // Encode canonical QNAME at offset 12 so answers can safely point to 0xC00C.
    if encode_dns_name(&query.question.name, &mut out).is_err() {
        out.push(0);
    }
    out.extend_from_slice(&query.question.qtype.to_u16().to_be_bytes());
    out.extend_from_slice(&query.question.qclass.to_be_bytes());
    out
}

/// Builds a valid DNS response carrying a single `A` record (used for Fake-IP replies).
pub fn build_a_response(query: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = write_response_header_and_question(query, 1, DnsRcode::NoError);
    // Answer RR: pointer to offset 12 (QNAME), TYPE=A, CLASS=IN, TTL, RDLEN=4, IPv4
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&DnsRecordType::A.to_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

/// Builds a valid DNS response carrying a single `AAAA` record.
pub fn build_aaaa_response(query: &DnsQuery, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    let mut out = write_response_header_and_question(query, 1, DnsRcode::NoError);
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&DnsRecordType::Aaaa.to_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

/// Builds an empty NOERROR (NODATA) response (used for `AAAA`/`HTTPS`/`SVCB` in Fake-IP v4 mode).
pub fn build_nodata_response(query: &DnsQuery) -> Vec<u8> {
    write_response_header_and_question(query, 0, DnsRcode::NoError)
}

/// Builds a DNS error response (e.g. `ServFail`, `NxDomain`, `Refused`).
pub fn build_error_response(query: &DnsQuery, rcode: DnsRcode) -> Vec<u8> {
    write_response_header_and_question(query, 0, rcode)
}

/// Extracts all `A` and `AAAA` IP addresses from the answer section of a DNS response packet.
pub fn parse_dns_answer_ips(packet: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
    let header = parse_dns_header(packet)?;
    let mut pos = DNS_HEADER_LEN;

    for _ in 0..header.qdcount {
        let (_, next) = parse_dns_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question in response"));
        }
        pos = next + 4;
    }

    let mut ips = Vec::new();
    for _ in 0..header.ancount {
        let (_, next) = parse_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated answer header"));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err(DnsError::MalformedPacket("truncated answer rdata"));
        }
        let rdata = &packet[rdata_start..rdata_end];
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos = rdata_end;
    }

    Ok(ips)
}

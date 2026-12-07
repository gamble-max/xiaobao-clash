//! Zero-copy L3 IPv4/IPv6 packet parsing and zero-panic raw UDP packet construction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::TunError;

/// Maximum UDP payload length for a single non-fragmented IPv4 packet (`65535 - 20 - 8`).
pub const MAX_IPV4_UDP_PAYLOAD: usize = 65_507;

/// Maximum UDP payload length for a single IPv6 packet without jumbograms (`65535 - 8`).
pub const MAX_IPV6_UDP_PAYLOAD: usize = 65_527;

/// Transport protocol inside an L3 IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// Zero-copy parsed view of an IPv4/IPv6 packet from a TUN device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPacketView<'a> {
    pub version: u8,
    pub proto: TransportProto,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub transport_payload: &'a [u8],
}

/// Parses an L3 IPv4 or IPv6 packet without heap allocation.
pub fn parse_ip_packet(pkt: &[u8]) -> Result<IpPacketView<'_>, TunError> {
    let first = *pkt.first().ok_or(TunError::MalformedPacket)?;
    let version = first >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return Err(TunError::MalformedPacket);
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return Err(TunError::MalformedPacket);
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return Err(TunError::MalformedPacket);
            }
            let proto_num = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let l4 = &pkt[ihl..total_len];
            parse_l4(4, proto_num, src_ip, dst_ip, l4)
        }
        6 => {
            if pkt.len() < 40 {
                return Err(TunError::MalformedPacket);
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + payload_len > pkt.len() {
                return Err(TunError::MalformedPacket);
            }
            let proto_num = pkt[6];
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            let l4 = &pkt[40..40 + payload_len];
            parse_l4(
                6,
                proto_num,
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                l4,
            )
        }
        _ => Err(TunError::MalformedPacket),
    }
}

fn parse_l4(
    version: u8,
    proto_num: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    l4: &[u8],
) -> Result<IpPacketView<'_>, TunError> {
    let proto = match proto_num {
        6 => TransportProto::Tcp,
        17 => TransportProto::Udp,
        1 | 58 => TransportProto::Icmp,
        other => TransportProto::Other(other),
    };
    let (src_port, dst_port, transport_payload) = match proto {
        TransportProto::Tcp => {
            if l4.len() < 20 {
                return Err(TunError::MalformedPacket);
            }
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > l4.len() {
                return Err(TunError::MalformedPacket);
            }
            (
                Some(u16::from_be_bytes([l4[0], l4[1]])),
                Some(u16::from_be_bytes([l4[2], l4[3]])),
                &l4[data_off..],
            )
        }
        TransportProto::Udp => {
            if l4.len() < 8 {
                return Err(TunError::MalformedPacket);
            }
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 || udp_len > l4.len() {
                return Err(TunError::MalformedPacket);
            }
            (
                Some(u16::from_be_bytes([l4[0], l4[1]])),
                Some(u16::from_be_bytes([l4[2], l4[3]])),
                &l4[8..udp_len],
            )
        }
        _ => (None, None, l4),
    };
    Ok(IpPacketView {
        version,
        proto,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        transport_payload,
    })
}

/// Computes RFC 1071 16-bit one's complement Internet checksum with an initial accumulator.
pub fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&byte) = rem.first() {
        sum += (byte as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&byte) = rem.first() {
        sum += (byte as u32) << 8;
    }
    sum
}

/// Builds a valid IPv4 or IPv6 raw L3 UDP packet with RFC 768 / RFC 8200 checksums.
///
/// Returns `Err(TunError::MalformedPacket)` on IPv4/IPv6 family mismatch or payload overflow;
/// never panics.
pub fn try_build_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, TunError> {
    match (src, dst) {
        (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) => {
            if payload.len() > MAX_IPV4_UDP_PAYLOAD {
                return Err(TunError::MalformedPacket);
            }
            let udp_len = (8 + payload.len()) as u16;
            let total_len = 20u16 + udp_len;
            let mut pkt = vec![0u8; total_len as usize];

            // IPv4 header (20 bytes)
            pkt[0] = 0x45; // Version=4, IHL=5
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
            pkt[8] = 64; // TTL
            pkt[9] = 17; // Protocol = UDP
            let src_octets = src_v4.ip().octets();
            let dst_octets = dst_v4.ip().octets();
            pkt[12..16].copy_from_slice(&src_octets);
            pkt[16..20].copy_from_slice(&dst_octets);
            let ip_chk = internet_checksum(0, &pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_chk.to_be_bytes());

            // UDP header + payload
            let udp = &mut pkt[20..];
            udp[0..2].copy_from_slice(&src_v4.port().to_be_bytes());
            udp[2..4].copy_from_slice(&dst_v4.port().to_be_bytes());
            udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
            udp[8..].copy_from_slice(payload);

            let pseudo_sum =
                sum_bytes(&src_octets) + sum_bytes(&dst_octets) + 17u32 + (udp_len as u32);
            let raw_chk = internet_checksum(pseudo_sum, udp);
            // RFC 768: transmitted checksum of 0x0000 is sent as 0xFFFF.
            let udp_chk = if raw_chk == 0 { 0xffff } else { raw_chk };
            udp[6..8].copy_from_slice(&udp_chk.to_be_bytes());

            Ok(pkt)
        }
        (SocketAddr::V6(src_v6), SocketAddr::V6(dst_v6)) => {
            if payload.len() > MAX_IPV6_UDP_PAYLOAD {
                return Err(TunError::MalformedPacket);
            }
            let udp_len = (8 + payload.len()) as u16;
            let total_len = 40usize + udp_len as usize;
            let mut pkt = vec![0u8; total_len];

            // IPv6 header (40 bytes)
            pkt[0] = 0x60; // Version=6, TC=0, Flow=0
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = 17; // Next Header = UDP
            pkt[7] = 64; // Hop Limit
            let src_octets = src_v6.ip().octets();
            let dst_octets = dst_v6.ip().octets();
            pkt[8..24].copy_from_slice(&src_octets);
            pkt[24..40].copy_from_slice(&dst_octets);

            // UDP header + payload
            let udp = &mut pkt[40..];
            udp[0..2].copy_from_slice(&src_v6.port().to_be_bytes());
            udp[2..4].copy_from_slice(&dst_v6.port().to_be_bytes());
            udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
            udp[8..].copy_from_slice(payload);

            let pseudo_sum =
                sum_bytes(&src_octets) + sum_bytes(&dst_octets) + (udp_len as u32) + 17u32;
            let raw_chk = internet_checksum(pseudo_sum, udp);
            // RFC 8200 Section 8.1: zero checksum MUST be transmitted as 0xFFFF.
            let udp_chk = if raw_chk == 0 { 0xffff } else { raw_chk };
            udp[6..8].copy_from_slice(&udp_chk.to_be_bytes());

            Ok(pkt)
        }
        _ => Err(TunError::MalformedPacket),
    }
}

/// Zero-panic raw IPv4/IPv6 UDP packet builder for writing Fast-Path UDP & DNS replies back to TUN.
///
/// Returns an empty `Vec` if `src` and `dst` have mismatched IP versions or `payload` exceeds max L3 UDP size.
pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    try_build_udp_ip_packet(src, dst, payload).unwrap_or_default()
}

/// Verifies IPv4 header checksum (when IPv4) and UDP pseudo-header checksum (IPv4 or IPv6).
pub fn verify_udp_ip_checksum(pkt: &[u8]) -> bool {
    let Some(&first) = pkt.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if pkt.len() < 28 {
                return false;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return false;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl + 8 || total_len > pkt.len() {
                return false;
            }
            if internet_checksum(0, &pkt[..ihl]) != 0 {
                return false;
            }
            let udp = &pkt[ihl..total_len];
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp_len > udp.len() {
                return false;
            }
            let chk_field = u16::from_be_bytes([udp[6], udp[7]]);
            if chk_field == 0 {
                // Optional in IPv4, though our builder always populates it.
                return true;
            }
            let pseudo_sum =
                sum_bytes(&pkt[12..16]) + sum_bytes(&pkt[16..20]) + 17u32 + (udp_len as u32);
            internet_checksum(pseudo_sum, &udp[..udp_len]) == 0
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return false;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if payload_len < 8 || 40 + payload_len > pkt.len() {
                return false;
            }
            let udp = &pkt[40..40 + payload_len];
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp_len > udp.len() {
                return false;
            }
            let chk_field = u16::from_be_bytes([udp[6], udp[7]]);
            if chk_field == 0 {
                // RFC 8200 forbids zero UDP checksum in IPv6.
                return false;
            }
            let pseudo_sum =
                sum_bytes(&pkt[8..24]) + sum_bytes(&pkt[24..40]) + (udp_len as u32) + 17u32;
            internet_checksum(pseudo_sum, &udp[..udp_len]) == 0
        }
        _ => false,
    }
}

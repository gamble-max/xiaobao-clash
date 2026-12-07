//! Bounds-checked wire address codecs shared by Shadowsocks, Trojan, VLESS, VMess, and Hysteria2.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{DialTarget, ProtoError};

/// Encodes a [`DialTarget`] in SOCKS5 wire format:
/// `[ATYP (0x01=IPv4, 0x03=Domain, 0x04=IPv6), addr..., port_be_u16]`.
pub fn encode_socks5_addr(target: &DialTarget, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    match target {
        DialTarget::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        DialTarget::Ip(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        DialTarget::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProtoError::InvalidConfig(format!(
                    "invalid domain length for SOCKS5 addr: {}",
                    bytes.len()
                )));
            }
            out.push(0x03);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Decodes a SOCKS5 wire address from a byte slice, returning `(target, bytes_consumed)`.
pub fn decode_socks5_addr(buf: &[u8]) -> Result<(DialTarget, usize), ProtoError> {
    if buf.is_empty() {
        return Err(ProtoError::Protocol("truncated SOCKS5 address".into()));
    }
    match buf[0] {
        0x01 => {
            if buf.len() < 7 {
                return Err(ProtoError::Protocol("truncated IPv4 SOCKS5 address".into()));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((DialTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x03 => {
            if buf.len() < 2 {
                return Err(ProtoError::Protocol("truncated domain length".into()));
            }
            let len = buf[1] as usize;
            let total = 2 + len + 2;
            if len == 0 || buf.len() < total {
                return Err(ProtoError::Protocol(
                    "truncated domain SOCKS5 address".into(),
                ));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| ProtoError::Protocol("non-UTF8 domain in SOCKS5 address".into()))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((DialTarget::Domain { host, port }, total))
        }
        0x04 => {
            if buf.len() < 19 {
                return Err(ProtoError::Protocol("truncated IPv6 SOCKS5 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((DialTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => Err(ProtoError::Protocol(format!(
            "unsupported SOCKS5 ATYP: 0x{other:02x}"
        ))),
    }
}

/// Reads a SOCKS5 wire address asynchronously from any reader.
pub async fn read_socks5_addr_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<DialTarget, ProtoError> {
    let atyp = reader.read_u8().await?;
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(DialTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x03 => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                return Err(ProtoError::Protocol(
                    "empty domain in SOCKS5 address".into(),
                ));
            }
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| ProtoError::Protocol("non-UTF8 domain in SOCKS5 address".into()))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(DialTarget::Domain { host, port })
        }
        0x04 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(DialTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        other => Err(ProtoError::Protocol(format!(
            "unsupported SOCKS5 ATYP: 0x{other:02x}"
        ))),
    }
}

/// Encodes `[port_be_u16, atyp (0x01=IPv4, 0x02=Domain, 0x03=IPv6), addr...]`
/// used by both VLESS and VMess request headers.
pub fn encode_v2ray_port_addr(target: &DialTarget, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        DialTarget::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        DialTarget::Domain { host, .. } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProtoError::InvalidConfig(format!(
                    "invalid domain length for V2Ray addr: {}",
                    bytes.len()
                )));
            }
            out.push(0x02);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        DialTarget::Ip(SocketAddr::V6(v6)) => {
            out.push(0x03);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    Ok(())
}

/// Decodes `[port_be_u16, atyp (1/2/3), addr...]`, returning `(target, bytes_consumed)`.
pub fn decode_v2ray_port_addr(buf: &[u8]) -> Result<(DialTarget, usize), ProtoError> {
    if buf.len() < 3 {
        return Err(ProtoError::Protocol("truncated V2Ray port+addr".into()));
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    match buf[2] {
        0x01 => {
            if buf.len() < 7 {
                return Err(ProtoError::Protocol("truncated V2Ray IPv4 addr".into()));
            }
            let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            Ok((DialTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x02 => {
            if buf.len() < 4 {
                return Err(ProtoError::Protocol("truncated V2Ray domain len".into()));
            }
            let len = buf[3] as usize;
            if len == 0 || buf.len() < 4 + len {
                return Err(ProtoError::Protocol("truncated V2Ray domain".into()));
            }
            let host = std::str::from_utf8(&buf[4..4 + len])
                .map_err(|_| ProtoError::Protocol("non-UTF8 V2Ray domain".into()))?
                .to_string();
            Ok((DialTarget::Domain { host, port }, 4 + len))
        }
        0x03 => {
            if buf.len() < 19 {
                return Err(ProtoError::Protocol("truncated V2Ray IPv6 addr".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            let ip = Ipv6Addr::from(octets);
            Ok((DialTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => Err(ProtoError::Protocol(format!(
            "unsupported V2Ray ATYP: 0x{other:02x}"
        ))),
    }
}

/// Formats a [`DialTarget`] as `host:port` (bracketed for IPv6), e.g. for Hysteria2.
pub fn format_host_port(target: &DialTarget) -> String {
    match target {
        DialTarget::Ip(addr) => addr.to_string(),
        DialTarget::Domain { host, port } => format!("{host}:{port}"),
    }
}

/// Parses a `host:port` (or `[ipv6]:port`) string into a [`DialTarget`].
pub fn parse_host_port(raw: &str) -> Result<DialTarget, ProtoError> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(DialTarget::Ip(addr));
    }
    let (host, port_s) = raw
        .rsplit_once(':')
        .ok_or_else(|| ProtoError::Protocol(format!("missing port in address: {raw}")))?;
    let port: u16 = port_s
        .parse()
        .map_err(|_| ProtoError::Protocol(format!("invalid port in address: {raw}")))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        Ok(DialTarget::Ip(SocketAddr::new(ip, port)))
    } else if host_clean.is_empty() {
        Err(ProtoError::Protocol("empty host in address".into()))
    } else {
        Ok(DialTarget::Domain {
            host: host_clean.to_string(),
            port,
        })
    }
}

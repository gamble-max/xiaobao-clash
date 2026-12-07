//! Trojan outbound connector over TLS supporting TCP stream and UDP packet relay.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use xb_tls_abi::{TlsProvider, TlsSessionSpec};

use crate::addr::{decode_socks5_addr, encode_socks5_addr, read_socks5_addr_async};
use crate::{
    dial_tcp_protected, BoxedStream, DialTarget, IpVersionPreference, OutboundConnector,
    OutboundPlan, OutboundUdpSocket, ProtoError, SecretString, SocketProtectFn,
};

pub const TROJAN_CMD_CONNECT: u8 = 0x01;
pub const TROJAN_CMD_UDP_ASSOCIATE: u8 = 0x03;

/// Computes the 56-byte lowercase ASCII hex SHA-224 Trojan password hash.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Encodes a Trojan request header: `hex(SHA224(password)) + "\r\n" + cmd + SOCKS5_addr + "\r\n"`.
pub fn encode_trojan_request(
    password_hash: &[u8; 56],
    cmd: u8,
    target: &DialTarget,
) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(password_hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    encode_socks5_addr(target, &mut out)?;
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Decodes a Trojan request header (for server-side verification / tests).
pub fn decode_trojan_request(buf: &[u8]) -> Result<([u8; 56], u8, DialTarget, usize), ProtoError> {
    if buf.len() < 61 {
        return Err(ProtoError::Protocol("truncated Trojan header".into()));
    }
    if &buf[56..58] != b"\r\n" {
        return Err(ProtoError::Protocol(
            "missing CRLF after Trojan hash".into(),
        ));
    }
    let mut hash = [0u8; 56];
    hash.copy_from_slice(&buf[..56]);
    let cmd = buf[58];
    let (target, addr_len) = decode_socks5_addr(&buf[59..])?;
    let crlf_pos = 59 + addr_len;
    if buf.len() < crlf_pos + 2 || &buf[crlf_pos..crlf_pos + 2] != b"\r\n" {
        return Err(ProtoError::Protocol(
            "missing trailing CRLF in Trojan header".into(),
        ));
    }
    Ok((hash, cmd, target, crlf_pos + 2))
}

/// Encodes one Trojan UDP packet frame: `SOCKS5_addr + length(u16 BE) + "\r\n" + payload`.
pub fn encode_trojan_udp_packet(
    target: &DialTarget,
    payload: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > u16::MAX as usize {
        return Err(ProtoError::Protocol(
            "Trojan UDP payload exceeds 65535 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(32 + payload.len());
    encode_socks5_addr(target, &mut out)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(out)
}

/// Trojan outbound configuration.
#[derive(Clone)]
pub struct TrojanConfig {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub password: SecretString,
    pub tls: TlsSessionSpec,
    pub ip_version: IpVersionPreference,
    pub udp: bool,
}

impl fmt::Debug for TrojanConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanConfig")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("password", &"[REDACTED]")
            .field("udp", &self.udp)
            .finish()
    }
}

/// Trojan outbound connector.
pub struct TrojanConnector {
    config: TrojanConfig,
    password_hash: [u8; 56],
    tls_provider: Arc<dyn TlsProvider>,
    protect: Option<SocketProtectFn>,
}

impl Drop for TrojanConnector {
    fn drop(&mut self) {
        for b in &mut self.password_hash {
            // SAFETY: volatile write clears sensitive credential digest before deallocation.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl TrojanConnector {
    pub fn new(
        config: TrojanConfig,
        tls_provider: Arc<dyn TlsProvider>,
        protect: Option<SocketProtectFn>,
    ) -> Result<Self, ProtoError> {
        if config.server.trim().is_empty() || config.port == 0 {
            return Err(ProtoError::InvalidConfig(
                "Trojan server and port must be specified".into(),
            ));
        }
        if config.password.is_empty() {
            return Err(ProtoError::InvalidConfig(
                "Trojan password cannot be empty".into(),
            ));
        }
        let password_hash = trojan_password_hash(config.password.expose());
        Ok(Self {
            config,
            password_hash,
            tls_provider,
            protect,
        })
    }

    async fn dial_tls(&self) -> Result<BoxedStream, ProtoError> {
        let server_target = DialTarget::Domain {
            host: self.config.server.clone(),
            port: self.config.port,
        };
        let tcp = dial_tcp_protected(
            &server_target,
            self.config.ip_version,
            self.protect.as_ref(),
        )
        .await?;
        let mut tls_spec = self.config.tls.clone();
        if tls_spec.server_name.trim().is_empty() {
            tls_spec.server_name = self.config.server.clone();
        }
        let (tls_stream, _) = self
            .tls_provider
            .connect_tls(Box::new(tcp), &tls_spec)
            .await?;
        Ok(tls_stream)
    }
}

/// Trojan UDP packet relay socket multiplexed over a single Trojan TLS connection.
pub struct TrojanUdpSocket {
    reader: Mutex<ReadHalf<BoxedStream>>,
    writer: Mutex<WriteHalf<BoxedStream>>,
}

#[async_trait]
impl OutboundUdpSocket for TrojanUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        let frame = encode_trojan_udp_packet(target, payload)?;
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        let mut r = self.reader.lock().await;
        let target = read_socks5_addr_async(&mut *r).await?;
        let len = r.read_u16().await? as usize;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(ProtoError::Protocol(
                "invalid CRLF delimiter in Trojan UDP frame".into(),
            ));
        }
        if len > buf.len() {
            let mut full = vec![0u8; len];
            r.read_exact(&mut full).await?;
            buf.copy_from_slice(&full[..buf.len()]);
            return Ok((buf.len(), target));
        }
        r.read_exact(&mut buf[..len]).await?;
        Ok((len, target))
    }
}

#[async_trait]
impl OutboundConnector for TrojanConnector {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn protocol_name(&self) -> &'static str {
        "trojan"
    }

    fn supports_udp(&self) -> bool {
        self.config.udp
    }

    async fn plan_connect(&self, target: &DialTarget) -> Result<OutboundPlan, ProtoError> {
        Ok(OutboundPlan {
            protocol_name: self.protocol_name(),
            target: target.clone(),
            ip_version: self.config.ip_version,
        })
    }

    async fn connect_tcp(&self, target: &DialTarget) -> Result<BoxedStream, ProtoError> {
        let mut stream = self.dial_tls().await?;
        let req = encode_trojan_request(&self.password_hash, TROJAN_CMD_CONNECT, target)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.config.udp {
            return Err(ProtoError::Unsupported("UDP disabled on Trojan outbound"));
        }
        let mut stream = self.dial_tls().await?;
        let dummy = DialTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let req = encode_trojan_request(&self.password_hash, TROJAN_CMD_UDP_ASSOCIATE, &dummy)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Box::new(TrojanUdpSocket {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trojan_udp_socket_full_duplex_no_deadlock() {
        let (client_end, mut server_end) = tokio::io::duplex(4096);
        let boxed: BoxedStream = Box::new(client_end);
        let (r, w) = tokio::io::split(boxed);
        let sock = Arc::new(TrojanUdpSocket {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
        });

        let dst = DialTarget::Ip("1.1.1.1:53".parse().unwrap());
        let sock_recv = sock.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            sock_recv
                .recv_from(&mut buf)
                .await
                .map(|(n, _)| buf[..n].to_vec())
        });

        // Wait until recv_from has acquired reader lock and blocked on ReadHalf.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Concurrent send_to must proceed immediately without deadlocking on reader.
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sock.send_to(b"ping", &dst),
        )
        .await
        .expect("send_to deadlocked while recv_from blocked")
        .unwrap();

        let reply = encode_trojan_udp_packet(&dst, b"pong").unwrap();
        server_end.write_all(&reply).await.unwrap();
        server_end.flush().await.unwrap();

        let got = recv_task.await.unwrap().unwrap();
        assert_eq!(got, b"pong");
    }
}

//! Direct TCP & UDP outbound honoring `IpVersionPreference` and `protect_fd` hooks.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use tokio::net::UdpSocket;

use crate::{
    bind_tokio_udp_protected, dial_tcp_protected, resolve_target_addrs, BoxedStream, DialTarget,
    IpVersionPreference, OutboundConnector, OutboundPlan, OutboundUdpSocket, ProtoError,
    SocketProtectFn,
};

/// Direct outbound handler honoring `ipv6-prefer` address selection and Android `protect_fd`.
pub struct DirectConnector {
    tag: String,
    ip_version: IpVersionPreference,
    udp: bool,
    protect: Option<SocketProtectFn>,
}

impl DirectConnector {
    pub fn new(tag: impl Into<String>, ip_version: IpVersionPreference, udp: bool) -> Self {
        Self {
            tag: tag.into(),
            ip_version,
            udp,
            protect: None,
        }
    }

    pub fn with_protect(mut self, protect: Option<SocketProtectFn>) -> Self {
        self.protect = protect;
        self
    }
}

/// Protected direct UDP socket supporting both IPv4 and IPv6 targets.
pub struct DirectUdpSocket {
    socket: UdpSocket,
    is_v6: bool,
    ip_version: IpVersionPreference,
}

impl DirectUdpSocket {
    pub fn local_addr(&self) -> Result<SocketAddr, ProtoError> {
        Ok(self.socket.local_addr()?)
    }
}

#[async_trait]
impl OutboundUdpSocket for DirectUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        let addrs = resolve_target_addrs(target, self.ip_version).await?;
        let mut last_err = None;
        for addr in addrs {
            let send_addr = match (self.is_v6, addr) {
                (true, SocketAddr::V4(v4)) => {
                    // Send IPv4 destination through dual-stack IPv6 socket as IPv4-mapped IPv6.
                    SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
                }
                (false, SocketAddr::V6(_)) => continue,
                (_, other) => other,
            };
            match self.socket.send_to(payload, send_addr).await {
                Ok(n) => return Ok(n),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.map(ProtoError::Io).unwrap_or_else(|| {
            ProtoError::Protocol("no compatible address family for UDP send".into())
        }))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        let (n, mut from) = self.socket.recv_from(buf).await?;
        // Normalize IPv4-mapped IPv6 addresses back to canonical IPv4 SocketAddr.
        if let SocketAddr::V6(v6) = from {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                from = SocketAddr::new(IpAddr::V4(v4), v6.port());
            } else if *v6.ip() == Ipv6Addr::LOCALHOST {
                from = SocketAddr::V6(v6);
            }
        }
        Ok((n, DialTarget::Ip(from)))
    }
}

#[async_trait]
impl OutboundConnector for DirectConnector {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &'static str {
        "direct"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn plan_connect(&self, target: &DialTarget) -> Result<OutboundPlan, ProtoError> {
        Ok(OutboundPlan {
            protocol_name: self.protocol_name(),
            target: target.clone(),
            ip_version: self.ip_version,
        })
    }

    async fn connect_tcp(&self, target: &DialTarget) -> Result<BoxedStream, ProtoError> {
        let stream = dial_tcp_protected(target, self.ip_version, self.protect.as_ref()).await?;
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.udp {
            return Err(ProtoError::Unsupported("UDP disabled on direct outbound"));
        }
        let want_v6 = !matches!(self.ip_version, IpVersionPreference::Ipv4Only);
        let (socket, is_v6) = if want_v6 {
            match bind_tokio_udp_protected(true, self.protect.as_ref()) {
                Ok(s) => (s, true),
                Err(_) if !matches!(self.ip_version, IpVersionPreference::Ipv6Only) => (
                    bind_tokio_udp_protected(false, self.protect.as_ref())?,
                    false,
                ),
                Err(e) => return Err(e),
            }
        } else {
            (
                bind_tokio_udp_protected(false, self.protect.as_ref())?,
                false,
            )
        };

        Ok(Box::new(DirectUdpSocket {
            socket,
            is_v6,
            ip_version: self.ip_version,
        }))
    }
}

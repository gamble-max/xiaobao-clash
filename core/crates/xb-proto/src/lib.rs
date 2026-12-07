//! Full Phase 1 protocol stack (`xb-proto`):
//! Direct (IPv6-prefer + `protect_fd`), Reject, pure-Rust RFC 6455 WebSocket,
//! VLESS v0 (+ TLS / REALITY / WS / Vision), Trojan (+ TLS TCP/UDP),
//! Shadowsocks AEAD & SS-2022 (TCP/UDP), VMess AEAD (TCP/TLS/WS/UDP),
//! and Hysteria2 QUIC (`quinn` + HTTP/3 `POST /auth` + `0x401` TCP + UDP datagrams + port hopping).

pub mod addr;
pub mod direct;
pub mod hysteria2;
pub mod reject;
pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod vmess;
pub mod ws;

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use xb_tls_abi::{TlsAbiError, TlsProvider, TlsSessionSpec};

pub use direct::{DirectConnector, DirectUdpSocket};
pub use hysteria2::{Hysteria2Config, Hysteria2Connector, Hysteria2UdpSocket};
pub use reject::RejectConnector;
pub use shadowsocks::{
    ShadowsocksConfig, ShadowsocksConnector, ShadowsocksUdpSocket, SsAeadStream, SsCipherKind,
};
pub use trojan::{TrojanConfig, TrojanConnector, TrojanUdpSocket};
pub use vless::{VisionStream, VlessConfig, VlessConnector, VlessStream, VlessUdpSocket};
pub use vmess::{VmessConfig, VmessConnector, VmessSecurity, VmessStream, VmessUdpSocket};
pub use ws::{WsConfig, WsStream};
pub use xb_tls_abi::{AsyncTlsStream as AsyncStream, TlsStream as BoxedStream};

/// Optional socket protection callback (e.g., Android `VpnService.protect(fd)`).
/// Invoked on Unix raw file descriptors BEFORE `connect()` or `bind()`.
pub type SocketProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

static GLOBAL_SOCKET_PROTECT: RwLock<Option<SocketProtectFn>> = RwLock::new(None);

/// Installs or clears the global socket protection callback (e.g., from JNI on Android).
pub fn set_global_socket_protect(hook: Option<SocketProtectFn>) {
    let mut guard = GLOBAL_SOCKET_PROTECT
        .write()
        .expect("GLOBAL_SOCKET_PROTECT lock poisoned");
    *guard = hook;
}

/// Returns a clone of the currently registered global socket protection callback, if any.
pub fn global_socket_protect() -> Option<SocketProtectFn> {
    GLOBAL_SOCKET_PROTECT
        .read()
        .expect("GLOBAL_SOCKET_PROTECT lock poisoned")
        .clone()
}

#[cfg(unix)]
pub(crate) fn apply_socket_protect(
    fd: i32,
    protect: Option<&SocketProtectFn>,
) -> Result<(), ProtoError> {
    if let Some(cb) = protect {
        if !cb(fd) {
            return Err(ProtoError::SocketProtectFailed);
        }
        return Ok(());
    }
    if let Some(cb) = global_socket_protect() {
        if !cb(fd) {
            return Err(ProtoError::SocketProtectFailed);
        }
    }
    Ok(())
}

/// Redacted wrapper for sensitive proxy credentials (passwords, UUIDs, PSKs).
///
/// Guarantees credentials never appear in [`fmt::Debug`], [`fmt::Display`], or error strings,
/// and best-effort zeroizes memory on [`Drop`].
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(val: impl Into<String>) -> Self {
        Self(val.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: clearing owned UTF-8 buffer with zero bytes maintains valid UTF-8.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// Address family selection policy compatible with Clash/Mihomo `ip-version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IpVersionPreference {
    #[default]
    DualStack,
    Ipv4Only,
    Ipv6Only,
    Ipv4Prefer,
    Ipv6Prefer,
}

impl IpVersionPreference {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ipv4" | "ipv4-only" => Self::Ipv4Only,
            "ipv6" | "ipv6-only" => Self::Ipv6Only,
            "ipv4-prefer" => Self::Ipv4Prefer,
            "ipv6-prefer" => Self::Ipv6Prefer,
            _ => Self::DualStack,
        }
    }

    /// Orders candidate resolved IPs according to preference and filters disallowed families.
    pub fn order_addrs(&self, addrs: &[IpAddr]) -> Vec<IpAddr> {
        let mut v4: Vec<IpAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
        let mut v6: Vec<IpAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
        match self {
            Self::Ipv4Only => v4,
            Self::Ipv6Only => v6,
            Self::Ipv6Prefer => {
                v6.extend(v4);
                v6
            }
            Self::Ipv4Prefer | Self::DualStack => {
                v4.extend(v6);
                v4
            }
        }
    }
}

/// Destination endpoint passed into outbound connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DialTarget {
    Domain { host: String, port: u16 },
    Ip(SocketAddr),
}

impl DialTarget {
    pub fn port(&self) -> u16 {
        match self {
            Self::Domain { port, .. } => *port,
            Self::Ip(addr) => addr.port(),
        }
    }
}

/// Parsed Hysteria2 port-hopping specification (e.g. `"20000-50000,60000"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortHoppingSpec {
    pub ranges: Vec<RangeInclusive<u16>>,
    pub hop_interval_secs: u64,
}

impl PortHoppingSpec {
    pub fn parse(expr: &str, hop_interval_secs: u64) -> Result<Self, ProtoError> {
        let mut ranges = Vec::new();
        for part in expr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((start_s, end_s)) = part.split_once('-') {
                let start: u16 = start_s
                    .trim()
                    .parse()
                    .map_err(|_| ProtoError::InvalidConfig(format!("bad port range: {part}")))?;
                let end: u16 = end_s
                    .trim()
                    .parse()
                    .map_err(|_| ProtoError::InvalidConfig(format!("bad port range: {part}")))?;
                if start == 0 || start > end {
                    return Err(ProtoError::InvalidConfig(format!(
                        "invalid port range bounds: {part}"
                    )));
                }
                ranges.push(start..=end);
            } else {
                let single: u16 = part
                    .parse()
                    .map_err(|_| ProtoError::InvalidConfig(format!("bad port: {part}")))?;
                if single == 0 {
                    return Err(ProtoError::InvalidConfig("port 0 not allowed".into()));
                }
                ranges.push(single..=single);
            }
        }
        if ranges.is_empty() {
            return Err(ProtoError::InvalidConfig("empty port hopping spec".into()));
        }
        Ok(Self {
            ranges,
            hop_interval_secs: hop_interval_secs.max(5),
        })
    }

    pub fn total_ports(&self) -> usize {
        self.ranges
            .iter()
            .map(|r| (*r.end() as usize) - (*r.start() as usize) + 1)
            .sum()
    }

    /// Deterministically picks a port from the configured range pool given a seed index.
    pub fn pick_port(&self, index: usize) -> u16 {
        let total = self.total_ports();
        let mut offset = index % total;
        for r in &self.ranges {
            let len = (*r.end() as usize) - (*r.start() as usize) + 1;
            if offset < len {
                return *r.start() + offset as u16;
            }
            offset -= len;
        }
        *self.ranges[0].start()
    }
}

/// Parses Clash/Hysteria2 bandwidth strings (`"100 mbps"`, `"1 gbps"`, `"50000000"`).
pub fn parse_bandwidth_bps(raw: &str) -> Result<u64, ProtoError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(ProtoError::InvalidConfig("empty bandwidth string".into()));
    }
    let split_idx = normalized
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(normalized.len());
    let num: f64 = normalized[..split_idx]
        .trim()
        .parse()
        .map_err(|_| ProtoError::InvalidConfig(format!("invalid bandwidth number: {raw}")))?;
    let unit = normalized[split_idx..].trim();
    let mult = match unit {
        "" | "bps" => 1.0,
        "kbps" | "k" => 1_000.0,
        "mbps" | "m" => 1_000_000.0,
        "gbps" | "g" => 1_000_000_000.0,
        _ => {
            return Err(ProtoError::InvalidConfig(format!(
                "unsupported bandwidth unit: {unit}"
            )));
        }
    };
    if num <= 0.0 {
        return Err(ProtoError::InvalidConfig(
            "bandwidth must be positive".into(),
        ));
    }
    Ok((num * mult) as u64)
}

/// Phase 1 supported outbound protocol configurations.
///
/// Kept structurally backwards-compatible with `xb-rules`; sensitive passwords for
/// `Shadowsocks`, `Trojan`, and `Hysteria2` are supplied separately via
/// [`build_connector_from_protocol`] (from `xb_rules::ProxySecretMap`) so secrets
/// never serialize or leak through [`Debug`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "kebab-case")]
pub enum OutboundProtocol {
    Direct {
        ip_version: IpVersionPreference,
        udp: bool,
    },
    Reject {
        drop: bool,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        flow: Option<String>,
        network: String,
        ws_path: Option<String>,
        ws_host: Option<String>,
        tls: Option<TlsSessionSpec>,
        ip_version: IpVersionPreference,
        udp: bool,
    },
    Hysteria2 {
        server: String,
        port: u16,
        ports: Option<String>,
        hop_interval_secs: Option<u64>,
        up_bps: Option<u64>,
        down_bps: Option<u64>,
        sni: Option<String>,
        alpn: Vec<String>,
        skip_cert_verify: bool,
        ip_version: IpVersionPreference,
        udp: bool,
    },
    Shadowsocks {
        server: String,
        port: u16,
        cipher: String,
        udp: bool,
    },
    Trojan {
        server: String,
        port: u16,
        tls: TlsSessionSpec,
        udp: bool,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        alter_id: u16,
        cipher: String,
        tls: Option<TlsSessionSpec>,
        udp: bool,
    },
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid protocol config: {0}")]
    InvalidConfig(String),
    #[error("connection rejected by policy")]
    Rejected,
    #[error("protocol feature not supported: {0}")]
    Unsupported(&'static str),
    #[error("protocol not yet implemented in this milestone: {0}")]
    NotImplemented(&'static str),
    #[error("socket protection hook rejected fd")]
    SocketProtectFailed,
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("TLS error: {0}")]
    Tls(#[from] TlsAbiError),
    #[error("i/o failure: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPlan {
    pub protocol_name: &'static str,
    pub target: DialTarget,
    pub ip_version: IpVersionPreference,
}

/// Async UDP socket interface implemented by direct and proxied outbound connectors.
#[async_trait]
pub trait OutboundUdpSocket: Send + Sync {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError>;
}

/// Common interface implemented by all Phase 1 protocol handlers.
#[async_trait]
pub trait OutboundConnector: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol_name(&self) -> &'static str;
    fn supports_udp(&self) -> bool;
    async fn plan_connect(&self, target: &DialTarget) -> Result<OutboundPlan, ProtoError>;
    async fn connect_tcp(&self, target: &DialTarget) -> Result<BoxedStream, ProtoError>;
    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError>;
}

/// TTL for in-memory domain-to-IP resolution cache in `resolve_target_addrs`.
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_MAX_ENTRIES: usize = 512;

type DnsCacheMap = HashMap<String, (Instant, Vec<IpAddr>)>;

static DNS_ADDR_CACHE: OnceLock<StdMutex<DnsCacheMap>> = OnceLock::new();

fn dns_addr_cache() -> &'static StdMutex<DnsCacheMap> {
    DNS_ADDR_CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// Clears the global proxy-outbound DNS resolution cache (e.g. on Wi-Fi <-> cellular handover).
pub fn clear_dns_cache() {
    if let Ok(mut cache) = dns_addr_cache().lock() {
        cache.clear();
    }
}

/// Resolves a [`DialTarget`] to candidate [`SocketAddr`]s ordered by [`IpVersionPreference`].
pub async fn resolve_target_addrs(
    target: &DialTarget,
    ip_version: IpVersionPreference,
) -> Result<Vec<SocketAddr>, ProtoError> {
    match target {
        DialTarget::Ip(addr) => {
            let ordered = ip_version.order_addrs(&[addr.ip()]);
            if ordered.is_empty() {
                return Err(ProtoError::Protocol(format!(
                    "target IP family disallowed by {:?}",
                    ip_version
                )));
            }
            Ok(vec![*addr])
        }
        DialTarget::Domain { host, port } => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                let ordered = ip_version.order_addrs(&[ip]);
                if ordered.is_empty() {
                    return Err(ProtoError::Protocol(format!(
                        "target IP family disallowed by {:?}",
                        ip_version
                    )));
                }
                return Ok(vec![SocketAddr::new(ip, *port)]);
            }

            let cache_key = host.trim().to_ascii_lowercase();
            let now = Instant::now();
            let cached_ips = dns_addr_cache().lock().ok().and_then(|mut cache| {
                if let Some((expires_at, ips)) = cache.get(&cache_key) {
                    if *expires_at > now {
                        return Some(ips.clone());
                    }
                    cache.remove(&cache_key);
                }
                None
            });

            let ips = if let Some(hit) = cached_ips {
                hit
            } else {
                let raw = tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::lookup_host((host.as_str(), *port)),
                )
                .await
                .map_err(|_| {
                    ProtoError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("DNS lookup timed out for {host}"),
                    ))
                })??;
                let mut resolved = Vec::new();
                for sa in raw {
                    if !resolved.contains(&sa.ip()) {
                        resolved.push(sa.ip());
                    }
                }
                if !resolved.is_empty() {
                    if let Ok(mut cache) = dns_addr_cache().lock() {
                        let exp = Instant::now();
                        cache.retain(|_, (until, _)| *until > exp);
                        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                            cache.clear();
                        }
                        cache.insert(cache_key, (exp + DNS_CACHE_TTL, resolved.clone()));
                    }
                }
                resolved
            };

            let ordered = ip_version.order_addrs(&ips);
            if ordered.is_empty() {
                return Err(ProtoError::Protocol(format!(
                    "DNS lookup returned no usable addresses for {host}"
                )));
            }
            Ok(ordered
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect())
        }
    }
}

/// Dials a TCP connection honoring [`IpVersionPreference`] and applying `protect_fd` before `connect()`.
pub async fn dial_tcp_protected(
    target: &DialTarget,
    ip_version: IpVersionPreference,
    protect: Option<&SocketProtectFn>,
) -> Result<TcpStream, ProtoError> {
    let addrs = resolve_target_addrs(target, ip_version).await?;
    let mut last_err: Option<ProtoError> = None;

    for addr in addrs {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            apply_socket_protect(socket.as_raw_fd(), protect)?;
        }
        #[cfg(not(unix))]
        let _ = protect;

        match tokio::time::timeout(Duration::from_secs(5), socket.connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = Some(ProtoError::Io(e));
            }
            Err(_) => {
                last_err = Some(ProtoError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("TCP connect to {addr} timed out (5s)"),
                )));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| ProtoError::Protocol("no addresses available to dial".into())))
}

/// Creates and binds a non-blocking standard UDP socket, invoking `protect_fd` BEFORE `bind()` on Unix.
pub fn bind_std_udp_protected(
    ipv6: bool,
    protect: Option<&SocketProtectFn>,
) -> Result<std::net::UdpSocket, ProtoError> {
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let domain = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
        // SAFETY: valid POSIX socket call; return value checked immediately.
        let raw_fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
        if raw_fd < 0 {
            return Err(ProtoError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw_fd is a newly created owned socket descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        if ipv6 {
            let zero: libc::c_int = 0;
            // Best-effort dual-stack IPV6_V6ONLY = 0.
            unsafe {
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&zero as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        apply_socket_protect(owned.as_raw_fd(), protect)?;

        let bind_rc = if ipv6 {
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = 0;
            unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        } else {
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = 0;
            unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        };
        if bind_rc < 0 {
            return Err(ProtoError::Io(std::io::Error::last_os_error()));
        }

        let std_sock = std::net::UdpSocket::from(owned);
        std_sock.set_nonblocking(true)?;
        Ok(std_sock)
    }

    #[cfg(not(unix))]
    {
        let _ = protect;
        let bind_addr = if ipv6 { "[::]:0" } else { "0.0.0.0:0" };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        Ok(std_sock)
    }
}

/// Creates and binds a non-blocking Tokio [`UdpSocket`], invoking `protect_fd` BEFORE `bind()` on Unix.
pub fn bind_tokio_udp_protected(
    ipv6: bool,
    protect: Option<&SocketProtectFn>,
) -> Result<UdpSocket, ProtoError> {
    let std_sock = bind_std_udp_protected(ipv6, protect)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

/// Optional extra parameters when instantiating a connector from [`OutboundProtocol`].
pub struct ConnectorBuildOptions {
    /// Proxy password/PSK/UUID secret (required for Shadowsocks, Trojan, Hysteria2;
    /// optionally overrides VLESS/VMess UUID if non-empty).
    pub secret: Option<SecretString>,
    /// Active TLS provider (typically from `TlsProviderRegistry::current()`).
    pub tls_provider: Arc<dyn TlsProvider>,
    /// Optional per-connector socket protection hook (falls back to global hook when `None`).
    pub protect: Option<SocketProtectFn>,
    /// Optional VMess transport override (`"tcp"` or `"ws"`).
    pub vmess_network: Option<String>,
    /// Optional VMess WebSocket path.
    pub vmess_ws_path: Option<String>,
    /// Optional VMess WebSocket Host header.
    pub vmess_ws_host: Option<String>,
}

/// Primary factory building a live [`OutboundConnector`] from a parsed [`OutboundProtocol`].
pub fn build_connector_from_protocol(
    tag: impl Into<String>,
    protocol: &OutboundProtocol,
    secret: Option<&str>,
    tls_provider: Arc<dyn TlsProvider>,
    protect: Option<SocketProtectFn>,
) -> Result<Arc<dyn OutboundConnector>, ProtoError> {
    build_connector_with_options(
        tag,
        protocol,
        ConnectorBuildOptions {
            secret: secret.map(SecretString::from),
            tls_provider,
            protect,
            vmess_network: None,
            vmess_ws_path: None,
            vmess_ws_host: None,
        },
    )
}

/// Extended factory building a live [`OutboundConnector`] with full [`ConnectorBuildOptions`].
pub fn build_connector_with_options(
    tag: impl Into<String>,
    protocol: &OutboundProtocol,
    options: ConnectorBuildOptions,
) -> Result<Arc<dyn OutboundConnector>, ProtoError> {
    let tag = tag.into();
    match protocol {
        OutboundProtocol::Direct { ip_version, udp } => Ok(Arc::new(
            DirectConnector::new(tag, *ip_version, *udp).with_protect(options.protect),
        )),
        OutboundProtocol::Reject { .. } => Ok(Arc::new(RejectConnector::new(tag))),
        OutboundProtocol::Vless {
            server,
            port,
            uuid,
            flow,
            network,
            ws_path,
            ws_host,
            tls,
            ip_version,
            udp,
        } => {
            let effective_uuid = options
                .secret
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| SecretString::new(uuid.clone()));
            let conn = VlessConnector::new(
                VlessConfig {
                    tag,
                    server: server.clone(),
                    port: *port,
                    uuid: effective_uuid,
                    flow: flow.clone(),
                    network: network.clone(),
                    ws_path: ws_path.clone(),
                    ws_host: ws_host.clone(),
                    tls: tls.clone(),
                    ip_version: *ip_version,
                    udp: *udp,
                },
                options.tls_provider,
                options.protect,
            )?;
            Ok(Arc::new(conn))
        }
        OutboundProtocol::Trojan {
            server,
            port,
            tls,
            udp,
        } => {
            let password = options.secret.ok_or_else(|| {
                ProtoError::InvalidConfig("Trojan connector requires a password secret".into())
            })?;
            let conn = TrojanConnector::new(
                TrojanConfig {
                    tag,
                    server: server.clone(),
                    port: *port,
                    password,
                    tls: tls.clone(),
                    ip_version: IpVersionPreference::DualStack,
                    udp: *udp,
                },
                options.tls_provider,
                options.protect,
            )?;
            Ok(Arc::new(conn))
        }
        OutboundProtocol::Shadowsocks {
            server,
            port,
            cipher,
            udp,
        } => {
            let password = options.secret.ok_or_else(|| {
                ProtoError::InvalidConfig("Shadowsocks connector requires a password/PSK".into())
            })?;
            let conn = ShadowsocksConnector::new(
                ShadowsocksConfig {
                    tag,
                    server: server.clone(),
                    port: *port,
                    cipher: cipher.clone(),
                    password,
                    ip_version: IpVersionPreference::DualStack,
                    udp: *udp,
                },
                options.protect,
            )?;
            Ok(Arc::new(conn))
        }
        OutboundProtocol::Vmess {
            server,
            port,
            uuid,
            alter_id,
            cipher,
            tls,
            udp,
        } => {
            let effective_uuid = options
                .secret
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| SecretString::new(uuid.clone()));
            let conn = VmessConnector::new(
                VmessConfig {
                    tag,
                    server: server.clone(),
                    port: *port,
                    uuid: effective_uuid,
                    alter_id: *alter_id,
                    cipher: cipher.clone(),
                    network: options.vmess_network.unwrap_or_else(|| "tcp".to_string()),
                    ws_path: options.vmess_ws_path,
                    ws_host: options.vmess_ws_host,
                    tls: tls.clone(),
                    ip_version: IpVersionPreference::DualStack,
                    udp: *udp,
                },
                options.tls_provider,
                options.protect,
            )?;
            Ok(Arc::new(conn))
        }
        OutboundProtocol::Hysteria2 {
            server,
            port,
            ports,
            hop_interval_secs,
            up_bps,
            down_bps,
            sni,
            alpn,
            skip_cert_verify,
            ip_version,
            udp,
        } => {
            let password = options.secret.ok_or_else(|| {
                ProtoError::InvalidConfig("Hysteria2 connector requires a password secret".into())
            })?;
            let conn = Hysteria2Connector::new(
                Hysteria2Config {
                    tag,
                    server: server.clone(),
                    port: *port,
                    ports: ports.clone(),
                    hop_interval_secs: *hop_interval_secs,
                    password,
                    up_bps: *up_bps,
                    down_bps: *down_bps,
                    sni: sni.clone(),
                    alpn: alpn.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    extra_roots: Vec::new(),
                    ip_version: *ip_version,
                    udp: *udp,
                },
                options.protect,
            )?;
            Ok(Arc::new(conn))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use bytes::{Bytes, BytesMut};
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::crypto::ring::default_provider as ring_provider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use uuid::Uuid;
    use xb_tls_abi::{RealityOptions, RustlsTlsProvider, TlsFingerprintProfile};

    // TEST-ONLY CA + leaf ECDSA P-256 fixture for CN=localhost / 127.0.0.1 (valid 2020-2099).
    const TEST_CA_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x6a, 0x30, 0x82, 0x01, 0x11, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
        0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1c,
        0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11, 0x58, 0x69, 0x61, 0x6f,
        0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74, 0x43, 0x41, 0x30, 0x20,
        0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x5a, 0x30, 0x1c, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11,
        0x58, 0x69, 0x61, 0x6f, 0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74,
        0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x55,
        0x86, 0xd3, 0xe0, 0x94, 0x7a, 0x6c, 0x07, 0x9a, 0xbb, 0x4e, 0xf5, 0x0f, 0xbf, 0xed, 0x53,
        0x90, 0x90, 0x89, 0x33, 0xc3, 0x7d, 0x27, 0xc7, 0xd1, 0x7c, 0x27, 0x51, 0xa5, 0x43, 0x0e,
        0x99, 0x09, 0x61, 0xe3, 0x24, 0xac, 0x64, 0x68, 0x2f, 0x2c, 0x94, 0x60, 0x70, 0xf4, 0x08,
        0xfb, 0x40, 0x21, 0x37, 0x16, 0xa4, 0x16, 0x16, 0x24, 0xf8, 0x11, 0x1b, 0xdb, 0xa8, 0x07,
        0xd6, 0xd0, 0x5b, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
        0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55,
        0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x6f, 0x19, 0xe1, 0x91, 0x99, 0x93, 0x05, 0x5f, 0x33,
        0x9c, 0x16, 0xb2, 0x59, 0x1b, 0x3c, 0x0a, 0x83, 0x53, 0x03, 0x44, 0x30, 0x0a, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20,
        0x3a, 0x9d, 0xcc, 0x29, 0x1e, 0xfb, 0xa5, 0x33, 0x85, 0x87, 0x91, 0xcf, 0x3a, 0xa9, 0x15,
        0xd9, 0x41, 0x37, 0xeb, 0x9e, 0x9f, 0x9a, 0x6d, 0xe6, 0xf2, 0x15, 0x55, 0x0c, 0xb5, 0x67,
        0x57, 0x68, 0x02, 0x20, 0x46, 0x50, 0x81, 0xa4, 0x56, 0x1b, 0x78, 0x70, 0x00, 0x3b, 0x5a,
        0x62, 0x97, 0x4a, 0x78, 0xdf, 0xc7, 0x13, 0xd3, 0x8a, 0xe2, 0x46, 0xe7, 0xb6, 0x4b, 0x87,
        0xd0, 0x31, 0xe8, 0xa3, 0x68, 0xe1,
    ];

    const TEST_LEAF_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0xb4, 0x30, 0x82, 0x01, 0x5a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
        0x02, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1c,
        0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11, 0x58, 0x69, 0x61, 0x6f,
        0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74, 0x43, 0x41, 0x30, 0x20,
        0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09,
        0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
        0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x43, 0x7f, 0x14, 0x6a, 0x06, 0x76, 0x14, 0x3a, 0xa5,
        0x9e, 0x48, 0x27, 0xb8, 0x3e, 0x05, 0x6d, 0xa7, 0x0c, 0x96, 0x1a, 0xf0, 0x39, 0x6f, 0x9e,
        0x42, 0x65, 0x5c, 0x3b, 0xe4, 0xb6, 0xc6, 0xcd, 0xe5, 0xdc, 0x68, 0x91, 0x24, 0x73, 0x8e,
        0xdc, 0xee, 0x40, 0xbc, 0xb9, 0x7f, 0xc0, 0x77, 0x40, 0x36, 0xbc, 0x08, 0x53, 0x0f, 0xc9,
        0x36, 0x0a, 0x0e, 0xb7, 0xce, 0x1c, 0xa7, 0x50, 0x48, 0xcb, 0xa3, 0x81, 0x92, 0x30, 0x81,
        0x8f, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07,
        0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b,
        0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04,
        0x13, 0x30, 0x11, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87,
        0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
        0x14, 0x7a, 0x6d, 0xeb, 0xfd, 0x18, 0x8a, 0x9d, 0x63, 0xc9, 0x71, 0x02, 0x9c, 0x6f, 0x66,
        0xd7, 0x47, 0xce, 0xbf, 0x7e, 0x31, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
        0x30, 0x16, 0x80, 0x14, 0x6f, 0x19, 0xe1, 0x91, 0x99, 0x93, 0x05, 0x5f, 0x33, 0x9c, 0x16,
        0xb2, 0x59, 0x1b, 0x3c, 0x0a, 0x83, 0x53, 0x03, 0x44, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xca,
        0x36, 0x47, 0x40, 0x2b, 0x12, 0xcc, 0x1d, 0x79, 0x74, 0x18, 0xa3, 0x2a, 0xe1, 0x36, 0xa9,
        0xd7, 0xe4, 0x13, 0xdf, 0xac, 0x6c, 0x09, 0xc2, 0x91, 0x19, 0x1f, 0x02, 0x91, 0x36, 0xb1,
        0xef, 0x02, 0x20, 0x54, 0x6f, 0x30, 0x7c, 0x25, 0x3b, 0xae, 0x8c, 0xa6, 0x01, 0x12, 0x98,
        0x69, 0x00, 0xfa, 0x28, 0x5c, 0x6a, 0x72, 0x7f, 0x7e, 0xed, 0x30, 0xe1, 0x89, 0xd1, 0x22,
        0x34, 0x13, 0xdf, 0xc1, 0xd5,
    ];

    const TEST_KEY_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xa6, 0x14, 0x61, 0x66, 0x96, 0x12, 0x15, 0x1b, 0xac,
        0x3d, 0xf8, 0xfb, 0x0f, 0xcd, 0x63, 0xae, 0xc2, 0x2d, 0x8f, 0x5d, 0xc7, 0x14, 0xf2, 0x5f,
        0x29, 0x1f, 0xc6, 0xdb, 0x06, 0x8b, 0x54, 0x00, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x43,
        0x7f, 0x14, 0x6a, 0x06, 0x76, 0x14, 0x3a, 0xa5, 0x9e, 0x48, 0x27, 0xb8, 0x3e, 0x05, 0x6d,
        0xa7, 0x0c, 0x96, 0x1a, 0xf0, 0x39, 0x6f, 0x9e, 0x42, 0x65, 0x5c, 0x3b, 0xe4, 0xb6, 0xc6,
        0xcd, 0xe5, 0xdc, 0x68, 0x91, 0x24, 0x73, 0x8e, 0xdc, 0xee, 0x40, 0xbc, 0xb9, 0x7f, 0xc0,
        0x77, 0x40, 0x36, 0xbc, 0x08, 0x53, 0x0f, 0xc9, 0x36, 0x0a, 0x0e, 0xb7, 0xce, 0x1c, 0xa7,
        0x50, 0x48, 0xcb,
    ];

    fn make_test_tls_acceptor(alpn: Vec<Vec<u8>>) -> TlsAcceptor {
        let ca = CertificateDer::from(TEST_CA_DER.to_vec());
        let leaf = CertificateDer::from(TEST_LEAF_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf, ca], key)
            .unwrap();
        cfg.alpn_protocols = alpn;
        TlsAcceptor::from(Arc::new(cfg))
    }

    fn make_test_tls_provider() -> Arc<dyn TlsProvider> {
        Arc::new(RustlsTlsProvider::with_extra_roots(vec![
            CertificateDer::from(TEST_CA_DER.to_vec()),
        ]))
    }

    #[test]
    fn ipv6_prefer_port_hopping_bandwidth_and_secret_redaction() {
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(
            IpVersionPreference::Ipv6Prefer.order_addrs(&[v4, v6]),
            vec![v6, v4]
        );
        assert_eq!(
            IpVersionPreference::Ipv6Only.order_addrs(&[v4, v6]),
            vec![v6]
        );

        let spec = PortHoppingSpec::parse("20000-20002,30000", 20).unwrap();
        assert_eq!(spec.total_ports(), 4);
        assert_eq!(spec.pick_port(0), 20000);
        assert_eq!(spec.pick_port(2), 20002);
        assert_eq!(spec.pick_port(3), 30000);
        assert_eq!(spec.pick_port(4), 20000);

        assert_eq!(parse_bandwidth_bps("100 mbps").unwrap(), 100_000_000);
        assert_eq!(parse_bandwidth_bps("1.5 gbps").unwrap(), 1_500_000_000);

        let secret = SecretString::new("super-secret-token-xyz");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains("super-secret"));
    }

    #[tokio::test]
    async fn direct_tcp_udp_protect_hook_and_reject_connectors() {
        // Reject
        let reject = RejectConnector::new("REJECT");
        let target = DialTarget::Domain {
            host: "ads.example".into(),
            port: 443,
        };
        assert!(matches!(
            reject.plan_connect(&target).await,
            Err(ProtoError::Rejected)
        ));
        assert!(matches!(
            reject.connect_tcp(&target).await,
            Err(ProtoError::Rejected)
        ));
        assert!(matches!(reject.bind_udp().await, Err(ProtoError::Rejected)));

        // Direct TCP loopback + protect_fd callback count
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let protected_calls = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&protected_calls);
        let protect: SocketProtectFn = Arc::new(move |fd| {
            assert!(fd >= 0);
            counter_clone.fetch_add(1, Ordering::SeqCst);
            true
        });

        let direct = DirectConnector::new("DIRECT", IpVersionPreference::Ipv4Only, true)
            .with_protect(Some(protect));
        let mut stream = direct.connect_tcp(&DialTarget::Ip(addr)).await.unwrap();
        stream.write_all(b"direct-tcp-ok").await.unwrap();
        let mut out = [0u8; 13];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"direct-tcp-ok");
        echo.await.unwrap();

        // Direct UDP loopback
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_srv_addr = udp_srv.local_addr().unwrap();
        let udp_echo = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            udp_srv.send_to(&buf[..n], peer).await.unwrap();
        });
        let client_udp = direct.bind_udp().await.unwrap();
        client_udp
            .send_to(b"direct-udp-ok", &DialTarget::Ip(udp_srv_addr))
            .await
            .unwrap();
        let mut ubuf = [0u8; 64];
        let (un, from) = client_udp.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"direct-udp-ok");
        assert_eq!(from, DialTarget::Ip(udp_srv_addr));
        udp_echo.await.unwrap();

        #[cfg(unix)]
        assert_eq!(protected_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn websocket_rfc6455_upgrade_mask_ping_pong_and_close() {
        let (client_io, mut server_io) = tokio::io::duplex(32 * 1024);

        let srv = tokio::spawn(async move {
            // Read HTTP Upgrade request
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                server_io.read_exact(&mut b).await.unwrap();
                req_buf.push(b[0]);
            }
            let req_text = String::from_utf8(req_buf).unwrap();
            let key = req_text
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap()
                .trim();
            let accept = ws::compute_ws_accept_key(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(resp.as_bytes()).await.unwrap();

            // Send server Ping frame (unmasked): FIN+Ping (0x89), len 4, "ping"
            server_io
                .write_all(&[0x89, 0x04, b'p', b'i', b'n', b'g'])
                .await
                .unwrap();
            // Send server Binary frame (unmasked): FIN+Binary (0x82), len 5, "hello"
            server_io
                .write_all(&[0x82, 0x05, b'h', b'e', b'l', b'l', b'o'])
                .await
                .unwrap();
            server_io.flush().await.unwrap();

            // Read frames from client: expect Pong + Binary ("world")
            let mut got_pong = false;
            let mut got_world = false;
            while !(got_pong && got_world) {
                let mut hdr = [0u8; 2];
                server_io.read_exact(&mut hdr).await.unwrap();
                let opcode = hdr[0] & 0x0f;
                assert_ne!(hdr[1] & 0x80, 0, "client frames MUST be masked");
                let len = (hdr[1] & 0x7f) as usize;
                let mut mask = [0u8; 4];
                server_io.read_exact(&mut mask).await.unwrap();
                let mut payload = vec![0u8; len];
                server_io.read_exact(&mut payload).await.unwrap();
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i & 3];
                }
                if opcode == 0x0a && payload == b"ping" {
                    got_pong = true;
                } else if opcode == 0x02 && payload == b"world" {
                    got_world = true;
                }
            }
            // Send server Close frame
            server_io.write_all(&[0x88, 0x00]).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut ws_stream = WsStream::connect(
            Box::new(client_io),
            &WsConfig::new("/ws-tunnel", "edge.example.com"),
        )
        .await
        .unwrap();

        let mut buf = [0u8; 5];
        ws_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        ws_stream.write_all(b"world").await.unwrap();
        ws_stream.flush().await.unwrap();

        // After server sends Close, read should return 0 (EOF)
        let mut eof_buf = [0u8; 8];
        let n = ws_stream.read(&mut eof_buf).await.unwrap();
        assert_eq!(n, 0);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vless_tcp_tls_ws_vision_and_udp_loopback() {
        let uuid_str = "11223344-5566-7788-99aa-bbccddeeff00";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();

        // 1. Vision block codec roundtrip + VisionStream roundtrip
        let mut padded = BytesMut::new();
        vless::encode_vision_block(
            Some(&uuid_bytes),
            vless::VISION_CMD_CONTINUE,
            b"tls-ch",
            64,
            &mut padded,
        )
        .unwrap();
        let (cmd, content, used) = vless::decode_vision_block(&padded, Some(&uuid_bytes))
            .unwrap()
            .unwrap();
        assert_eq!(cmd, vless::VISION_CMD_CONTINUE);
        assert_eq!(content, b"tls-ch");
        assert_eq!(used, padded.len());

        // 2. VLESS + TLS loopback TCP echo
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = make_test_tls_acceptor(vec![]);
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = acceptor.accept(tcp).await.unwrap();
            let mut hdr_buf = [0u8; 128];
            let n = s.read(&mut hdr_buf).await.unwrap();
            let decoded = vless::decode_vless_request_header(&hdr_buf[..n]).unwrap();
            assert_eq!(decoded.uuid, uuid_bytes);
            assert!(decoded.addons.is_empty());
            assert_eq!(decoded.command, vless::VLESS_CMD_TCP);
            assert_eq!(
                decoded.target,
                DialTarget::Domain {
                    host: "example.com".into(),
                    port: 443
                }
            );
            // Send VLESS response header [0x00, 0x00] + echo payload
            s.write_all(&[0x00, 0x00]).await.unwrap();
            let mut payload = hdr_buf[decoded.consumed..n].to_vec();
            if payload.is_empty() {
                let mut tmp = [0u8; 32];
                let m = s.read(&mut tmp).await.unwrap();
                payload.extend_from_slice(&tmp[..m]);
            }
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
        });

        let conn = VlessConnector::new(
            VlessConfig {
                tag: "vless-tls".into(),
                server: "127.0.0.1".into(),
                port: addr.port(),
                uuid: SecretString::new(uuid_str),
                flow: None,
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: Some(TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::Chrome131,
                    reality: None,
                }),
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let mut stream = conn
            .connect_tcp(&DialTarget::Domain {
                host: "example.com".into(),
                port: 443,
            })
            .await
            .unwrap();
        stream.write_all(b"vless-tls-data").await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = [0u8; 14];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"vless-tls-data");
        srv.await.unwrap();

        // 3. VLESS + Vision + REALITY config validation & Vision stream loopback
        let server_secret = x25519_dalek::StaticSecret::from([0x33u8; 32]);
        let server_pub_b64 =
            URL_SAFE_NO_PAD.encode(x25519_dalek::PublicKey::from(&server_secret).as_bytes());
        let listener_v = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v = listener_v.local_addr().unwrap();
        let acceptor_v = make_test_tls_acceptor(vec![]);
        let srv_v = tokio::spawn(async move {
            let (tcp, _) = listener_v.accept().await.unwrap();
            let mut s = acceptor_v.accept(tcp).await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let decoded = vless::decode_vless_request_header(&buf[..n]).unwrap();
            assert_eq!(decoded.uuid, uuid_bytes);
            assert_eq!(decoded.command, vless::VLESS_CMD_TCP);
            assert!(String::from_utf8_lossy(&decoded.addons).contains("xtls-rprx-vision"));

            let mut vis_buf = buf[decoded.consumed..n].to_vec();
            while vless::decode_vision_block(&vis_buf, Some(&uuid_bytes))
                .unwrap()
                .is_none()
            {
                let mut tmp = [0u8; 256];
                let m = s.read(&mut tmp).await.unwrap();
                vis_buf.extend_from_slice(&tmp[..m]);
            }
            let (vcmd, vcontent, _) = vless::decode_vision_block(&vis_buf, Some(&uuid_bytes))
                .unwrap()
                .unwrap();
            assert_eq!(vcmd, vless::VISION_CMD_END);
            assert_eq!(vcontent, b"vision-hello");

            // Reply: VLESS resp [0x00, 0x00] + Vision END block with payload
            let mut reply = BytesMut::new();
            reply.extend_from_slice(&[0x00, 0x00]);
            vless::encode_vision_block(
                Some(&uuid_bytes),
                vless::VISION_CMD_END,
                b"vision-ack",
                16,
                &mut reply,
            )
            .unwrap();
            s.write_all(&reply).await.unwrap();
            s.flush().await.unwrap();
        });

        let vision_conn = VlessConnector::new(
            VlessConfig {
                tag: "vless-vision-tls".into(),
                server: "127.0.0.1".into(),
                port: addr_v.port(),
                uuid: SecretString::new(uuid_str),
                flow: Some("xtls-rprx-vision".into()),
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: Some(TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                }),
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let mut vstream = vision_conn
            .connect_tcp(&DialTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
            )))
            .await
            .unwrap();
        vstream.write_all(b"vision-hello").await.unwrap();
        vstream.flush().await.unwrap();
        let mut vack = [0u8; 10];
        vstream.read_exact(&mut vack).await.unwrap();
        assert_eq!(&vack, b"vision-ack");
        srv_v.await.unwrap();

        // 3b. REALITY rejects a plain non-REALITY TLS server (prevents camouflage-site bypass)
        let listener_fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_fake = listener_fake.local_addr().unwrap();
        let acc_fake = make_test_tls_acceptor(vec![]);
        let srv_fake = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener_fake.accept().await {
                let _ = acc_fake.accept(tcp).await;
            }
        });
        let reality_reject = VlessConnector::new(
            VlessConfig {
                tag: "vless-reality-reject".into(),
                server: "127.0.0.1".into(),
                port: addr_fake.port(),
                uuid: SecretString::new(uuid_str),
                flow: Some("xtls-rprx-vision".into()),
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: Some(TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: Some(RealityOptions {
                        public_key: server_pub_b64,
                        short_id: "a1b2c3d4".into(),
                        spider_x: None,
                    }),
                }),
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();
        let err = reality_reject
            .connect_tcp(&DialTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
            )))
            .await
            .err()
            .expect("REALITY must reject non-REALITY server cert");
        assert!(err.to_string().contains("REALITY"));
        let _ = srv_fake.await;

        // 4. VLESS UDP loopback
        let listener_u = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_u = listener_u.local_addr().unwrap();
        let srv_u = tokio::spawn(async move {
            let (mut s, _) = listener_u.accept().await.unwrap();
            let mut hdr = [0u8; 128];
            let n = s.read(&mut hdr).await.unwrap();
            let decoded = vless::decode_vless_request_header(&hdr[..n]).unwrap();
            assert_eq!(decoded.command, vless::VLESS_CMD_UDP);
            let mut rest = hdr[decoded.consumed..n].to_vec();
            while rest.len() < 2 {
                let mut tmp = [0u8; 64];
                let m = s.read(&mut tmp).await.unwrap();
                rest.extend_from_slice(&tmp[..m]);
            }
            let plen = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            while rest.len() < 2 + plen {
                let mut tmp = [0u8; 64];
                let m = s.read(&mut tmp).await.unwrap();
                rest.extend_from_slice(&tmp[..m]);
            }
            let pkt = &rest[2..2 + plen];
            s.write_all(&[0x00, 0x00]).await.unwrap();
            s.write_all(&(pkt.len() as u16).to_be_bytes())
                .await
                .unwrap();
            s.write_all(pkt).await.unwrap();
            s.flush().await.unwrap();
        });
        let plain_vless = VlessConnector::new(
            VlessConfig {
                tag: "vless-plain".into(),
                server: "127.0.0.1".into(),
                port: addr_u.port(),
                uuid: SecretString::new(uuid_str),
                flow: None,
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: None,
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();
        let vudp = plain_vless.bind_udp().await.unwrap();
        let dns_target = DialTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        vudp.send_to(b"dns-query-bytes", &dns_target).await.unwrap();
        let mut uresp = [0u8; 64];
        let (un, from) = vudp.recv_from(&mut uresp).await.unwrap();
        assert_eq!(&uresp[..un], b"dns-query-bytes");
        assert_eq!(from, dns_target);
        srv_u.await.unwrap();
    }

    #[tokio::test]
    async fn trojan_tls_tcp_and_udp_loopback() {
        let password = "trojan-test-password-2026";
        let expected_hash = trojan::trojan_password_hash(password);
        let acceptor = make_test_tls_acceptor(vec![]);

        // TCP loopback
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc_tcp = acceptor.clone();
        let srv_tcp = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = acc_tcp.accept(tcp).await.unwrap();
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.unwrap();
            let (hash, cmd, target, consumed) = trojan::decode_trojan_request(&buf[..n]).unwrap();
            assert_eq!(hash, expected_hash);
            assert_eq!(cmd, trojan::TROJAN_CMD_CONNECT);
            assert_eq!(
                target,
                DialTarget::Domain {
                    host: "api.github.com".into(),
                    port: 443
                }
            );
            let mut payload = buf[consumed..n].to_vec();
            if payload.is_empty() {
                let mut tmp = [0u8; 32];
                let m = s.read(&mut tmp).await.unwrap();
                payload.extend_from_slice(&tmp[..m]);
            }
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
        });

        let conn = TrojanConnector::new(
            TrojanConfig {
                tag: "trojan-1".into(),
                server: "127.0.0.1".into(),
                port: addr.port(),
                password: SecretString::new(password),
                tls: TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                },
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let mut stream = conn
            .connect_tcp(&DialTarget::Domain {
                host: "api.github.com".into(),
                port: 443,
            })
            .await
            .unwrap();
        stream.write_all(b"trojan-tcp-echo").await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = [0u8; 15];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"trojan-tcp-echo");
        srv_tcp.await.unwrap();

        // UDP loopback
        let listener_u = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_u = listener_u.local_addr().unwrap();
        let srv_udp = tokio::spawn(async move {
            let (tcp, _) = listener_u.accept().await.unwrap();
            let mut s = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 128];
            let n = s.read(&mut buf).await.unwrap();
            let (hash, cmd, _, consumed) = trojan::decode_trojan_request(&buf[..n]).unwrap();
            assert_eq!(hash, expected_hash);
            assert_eq!(cmd, trojan::TROJAN_CMD_UDP_ASSOCIATE);

            // Read UDP frame
            let mut frame = buf[consumed..n].to_vec();
            if frame.is_empty() {
                let mut tmp = [0u8; 128];
                let m = s.read(&mut tmp).await.unwrap();
                frame.extend_from_slice(&tmp[..m]);
            }
            let (target, alen) = addr::decode_socks5_addr(&frame).unwrap();
            let plen = u16::from_be_bytes([frame[alen], frame[alen + 1]]) as usize;
            assert_eq!(&frame[alen + 2..alen + 4], b"\r\n");
            let payload = &frame[alen + 4..alen + 4 + plen];
            let reply = trojan::encode_trojan_udp_packet(&target, payload).unwrap();
            s.write_all(&reply).await.unwrap();
            s.flush().await.unwrap();
        });

        let conn_u = TrojanConnector::new(
            TrojanConfig {
                tag: "trojan-udp".into(),
                server: "127.0.0.1".into(),
                port: addr_u.port(),
                password: SecretString::new(password),
                tls: TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                },
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let udp = conn_u.bind_udp().await.unwrap();
        let tgt = DialTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        udp.send_to(b"trojan-udp-ping", &tgt).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (rn, rfrom) = udp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..rn], b"trojan-udp-ping");
        assert_eq!(rfrom, tgt);
        srv_udp.await.unwrap();
    }

    #[tokio::test]
    async fn shadowsocks_legacy_aead_and_ss2022_tcp_and_udp_roundtrip() {
        // 1. Legacy AEAD TCP + UDP (`aes-256-gcm` and `chacha20-ietf-poly1305`)
        for cipher_name in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let kind = SsCipherKind::parse(cipher_name).unwrap();
            let pass = "ss-legacy-pass";
            let mkey = shadowsocks::evp_bytes_to_key(pass.as_bytes(), kind.key_len());

            // UDP codec roundtrip
            let tgt = DialTarget::Domain {
                host: "dns.google".into(),
                port: 53,
            };
            let wire_udp =
                shadowsocks::encode_ss_udp_packet(kind, &mkey, 0, 0, &tgt, b"hello-udp").unwrap();
            let (dtgt, dpay) =
                shadowsocks::decode_ss_udp_packet(kind, &mkey, &wire_udp, None).unwrap();
            assert_eq!(dtgt, tgt);
            assert_eq!(dpay, b"hello-udp");

            // TCP loopback
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mkey_srv = mkey.clone();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut client_salt = vec![0u8; kind.salt_len()];
                s.read_exact(&mut client_salt).await.unwrap();
                let rsub =
                    shadowsocks::derive_legacy_subkey(&mkey_srv, &client_salt, kind.key_len())
                        .unwrap();
                let mut dec = shadowsocks::SsAeadCipher::new(kind, &rsub).unwrap();

                // Read target address chunk
                let mut enc_len = [0u8; 18];
                s.read_exact(&mut enc_len).await.unwrap();
                let lplain = dec.open_next(&enc_len).unwrap();
                let alen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
                let mut enc_addr = vec![0u8; alen + 16];
                s.read_exact(&mut enc_addr).await.unwrap();
                let aplain = dec.open_next(&enc_addr).unwrap();
                let (target, _) = addr::decode_socks5_addr(&aplain).unwrap();
                assert_eq!(
                    target,
                    DialTarget::Domain {
                        host: "example.org".into(),
                        port: 80
                    }
                );

                // Read payload chunk
                s.read_exact(&mut enc_len).await.unwrap();
                let lplain2 = dec.open_next(&enc_len).unwrap();
                let plen = u16::from_be_bytes([lplain2[0], lplain2[1]]) as usize;
                let mut enc_pay = vec![0u8; plen + 16];
                s.read_exact(&mut enc_pay).await.unwrap();
                let pplain = dec.open_next(&enc_pay).unwrap();

                // Echo back with fresh server salt
                let server_salt = vec![0x55u8; kind.salt_len()];
                let wsub =
                    shadowsocks::derive_legacy_subkey(&mkey_srv, &server_salt, kind.key_len())
                        .unwrap();
                let mut enc = shadowsocks::SsAeadCipher::new(kind, &wsub).unwrap();
                let mut out = BytesMut::new();
                out.extend_from_slice(&server_salt);
                enc.seal_chunk(&pplain, &mut out).unwrap();
                s.write_all(&out).await.unwrap();
                s.flush().await.unwrap();
            });

            let conn = ShadowsocksConnector::new(
                ShadowsocksConfig {
                    tag: "ss-legacy".into(),
                    server: "127.0.0.1".into(),
                    port: addr.port(),
                    cipher: cipher_name.into(),
                    password: SecretString::new(pass),
                    ip_version: IpVersionPreference::Ipv4Only,
                    udp: true,
                },
                None,
            )
            .unwrap();
            let mut stream = conn
                .connect_tcp(&DialTarget::Domain {
                    host: "example.org".into(),
                    port: 80,
                })
                .await
                .unwrap();
            stream.write_all(b"ss-aead-echo").await.unwrap();
            stream.flush().await.unwrap();
            let mut r = [0u8; 12];
            stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"ss-aead-echo");
            srv.await.unwrap();
        }

        // 2. Shadowsocks-2022 (`2022-blake3-*`) TCP & UDP roundtrip
        for (cipher_name, psk_bytes) in [
            ("2022-blake3-aes-128-gcm", vec![0x11u8; 16]),
            ("2022-blake3-aes-256-gcm", vec![0x22u8; 32]),
            ("2022-blake3-chacha20-poly1305", vec![0x33u8; 32]),
        ] {
            let kind = SsCipherKind::parse(cipher_name).unwrap();
            let psk_b64 = STANDARD.encode(&psk_bytes);

            // SS-2022 UDP roundtrip
            let tgt = DialTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
            let wire_udp =
                shadowsocks::encode_ss_udp_packet(kind, &psk_bytes, 42, 7, &tgt, b"ss2022-udp")
                    .unwrap();
            let (dtgt, dpay) = shadowsocks::decode_ss_udp_packet(
                kind,
                &psk_bytes,
                &wire_udp,
                Some(shadowsocks::SS2022_TYPE_CLIENT),
            )
            .unwrap();
            assert_eq!(dtgt, tgt);
            assert_eq!(dpay, b"ss2022-udp");

            // SS-2022 TCP loopback
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let psk_srv = psk_bytes.clone();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req_salt = vec![0u8; kind.salt_len()];
                s.read_exact(&mut req_salt).await.unwrap();
                let rsub = shadowsocks::derive_ss2022_subkey(&psk_srv, &req_salt, kind.key_len());
                let mut dec = shadowsocks::SsAeadCipher::new(kind, &rsub).unwrap();

                // Fixed header (11 + 16 = 27B)
                let mut enc_fixed = [0u8; 27];
                s.read_exact(&mut enc_fixed).await.unwrap();
                let fixed = dec.open_next(&enc_fixed).unwrap();
                assert_eq!(fixed[0], shadowsocks::SS2022_TYPE_CLIENT);
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                let mut enc_var = vec![0u8; var_len + 16];
                s.read_exact(&mut enc_var).await.unwrap();
                let var_plain = dec.open_next(&enc_var).unwrap();
                let (target, _) = addr::decode_socks5_addr(&var_plain).unwrap();
                assert_eq!(
                    target,
                    DialTarget::Domain {
                        host: "ss2022.example".into(),
                        port: 443
                    }
                );

                // Read 1 payload chunk
                let mut enc_len = [0u8; 18];
                s.read_exact(&mut enc_len).await.unwrap();
                let lplain = dec.open_next(&enc_len).unwrap();
                let plen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
                let mut enc_pay = vec![0u8; plen + 16];
                s.read_exact(&mut enc_pay).await.unwrap();
                let pplain = dec.open_next(&enc_pay).unwrap();

                // Reply with SS-2022 response header + initial payload
                let resp_salt = vec![0x77u8; kind.salt_len()];
                let wsub = shadowsocks::derive_ss2022_subkey(&psk_srv, &resp_salt, kind.key_len());
                let mut enc = shadowsocks::SsAeadCipher::new(kind, &wsub).unwrap();
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut resp_fixed = Vec::new();
                resp_fixed.push(shadowsocks::SS2022_TYPE_SERVER);
                resp_fixed.extend_from_slice(&ts.to_be_bytes());
                resp_fixed.extend_from_slice(&req_salt);
                resp_fixed.extend_from_slice(&(pplain.len() as u16).to_be_bytes());
                let ef = enc.seal_next(&resp_fixed).unwrap();
                let ep = enc.seal_next(&pplain).unwrap();
                s.write_all(&resp_salt).await.unwrap();
                s.write_all(&ef).await.unwrap();
                s.write_all(&ep).await.unwrap();
                s.flush().await.unwrap();
            });

            let conn = ShadowsocksConnector::new(
                ShadowsocksConfig {
                    tag: "ss-2022".into(),
                    server: "127.0.0.1".into(),
                    port: addr.port(),
                    cipher: cipher_name.into(),
                    password: SecretString::new(psk_b64),
                    ip_version: IpVersionPreference::Ipv4Only,
                    udp: true,
                },
                None,
            )
            .unwrap();
            let mut stream = conn
                .connect_tcp(&DialTarget::Domain {
                    host: "ss2022.example".into(),
                    port: 443,
                })
                .await
                .unwrap();
            stream.write_all(b"ss2022-echo-ok").await.unwrap();
            stream.flush().await.unwrap();
            let mut r = [0u8; 14];
            stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"ss2022-echo-ok");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_aead_header_kdf_and_chunked_stream_loopback() {
        let uuid_str = "aabbccdd-1122-3344-5566-778899aabbcc";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let cmd_key = vmess::vmess_cmd_key(&uuid_bytes);

        // AuthID + AEAD request seal/open roundtrip
        let req = vmess::VmessRequestHeader {
            body_iv: [0x12; 16],
            body_key: [0x34; 16],
            resp_v: 0x7b,
            security: VmessSecurity::Aes128Gcm,
            command: vmess::VMESS_CMD_TCP,
            target: DialTarget::Domain {
                host: "example.com".into(),
                port: 443,
            },
        };
        let wire = vmess::seal_vmess_aead_request(&cmd_key, &req, 1_730_000_000).unwrap();
        let (opened, used) = vmess::open_vmess_aead_request(&cmd_key, &wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(opened, req);

        // Full VMess AEAD + TLS loopback echo
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = make_test_tls_acceptor(vec![]);
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let (hdr, consumed) = vmess::open_vmess_aead_request(&cmd_key, &buf[..n]).unwrap();
            assert_eq!(hdr.command, vmess::VMESS_CMD_TCP);

            // Read first encrypted body chunk
            let mut rem = buf[consumed..n].to_vec();
            while rem.len() < 2 {
                let mut tmp = [0u8; 128];
                let m = s.read(&mut tmp).await.unwrap();
                rem.extend_from_slice(&tmp[..m]);
            }
            let clen = u16::from_be_bytes([rem[0], rem[1]]) as usize;
            while rem.len() < 2 + clen {
                let mut tmp = [0u8; 128];
                let m = s.read(&mut tmp).await.unwrap();
                rem.extend_from_slice(&tmp[..m]);
            }
            let mut req_nonce = [0u8; 12];
            req_nonce[..2].copy_from_slice(&0u16.to_be_bytes());
            req_nonce[2..12].copy_from_slice(&hdr.body_iv[2..12]);
            let plain = Aes128Gcm::new_from_slice(&hdr.body_key)
                .unwrap()
                .decrypt(Nonce::from_slice(&req_nonce), &rem[2..2 + clen])
                .unwrap();
            assert_eq!(plain, b"vmess-aead-hello");

            // Send AEAD response header + encrypted echo chunk
            let resp_hdr =
                vmess::seal_vmess_aead_response(&hdr.body_key, &hdr.body_iv, hdr.resp_v).unwrap();
            let rk = Sha256::digest(hdr.body_key);
            let ri = Sha256::digest(hdr.body_iv);
            let mut rnonce = [0u8; 12];
            rnonce[..2].copy_from_slice(&0u16.to_be_bytes());
            rnonce[2..12].copy_from_slice(&ri[2..12]);
            let ct = Aes128Gcm::new_from_slice(&rk[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rnonce), plain.as_ref())
                .unwrap();
            s.write_all(&resp_hdr).await.unwrap();
            s.write_all(&(ct.len() as u16).to_be_bytes()).await.unwrap();
            s.write_all(&ct).await.unwrap();
            s.flush().await.unwrap();
        });

        let conn = VmessConnector::new(
            VmessConfig {
                tag: "vmess-tls".into(),
                server: "127.0.0.1".into(),
                port: addr.port(),
                uuid: SecretString::new(uuid_str),
                alter_id: 0,
                cipher: "aes-128-gcm".into(),
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: Some(TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                }),
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let mut stream = conn
            .connect_tcp(&DialTarget::Domain {
                host: "example.com".into(),
                port: 443,
            })
            .await
            .unwrap();
        stream.write_all(b"vmess-aead-hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut r = [0u8; 16];
        stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"vmess-aead-hello");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn hysteria2_quic_auth_tcp_and_udp_loopback() {
        // Build real localhost QUIC server speaking Hysteria2 H3 /auth + 0x401 TCP + UDP datagrams
        let ca = CertificateDer::from(TEST_CA_DER.to_vec());
        let leaf = CertificateDer::from(TEST_LEAF_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf, ca.clone()], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv_cfg = QuicServerConfig::try_from(srv_tls).unwrap();
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv_cfg));
        let mut tcfg = quinn::TransportConfig::default();
        tcfg.datagram_receive_buffer_size(Some(65536));
        tcfg.datagram_send_buffer_size(65536);
        server_cfg.transport_config(Arc::new(tcfg));

        let srv_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();

            // 1. Accept H3 POST /auth stream
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let ftype = hysteria2::read_quic_varint_async(&mut recv).await.unwrap();
            assert_eq!(ftype, hysteria2::H3_FRAME_HEADERS);
            let flen = hysteria2::read_quic_varint_async(&mut recv).await.unwrap() as usize;
            let mut hblock = vec![0u8; flen];
            recv.read_exact(&mut hblock).await.unwrap();
            let hdrs = hysteria2::decode_qpack_headers(&hblock).unwrap();
            assert!(hdrs.iter().any(|(k, v)| k == ":path" && v == "/auth"));
            assert!(hdrs
                .iter()
                .any(|(k, v)| k == "hysteria-auth" && v == "hy2-secret-pass"));
            assert!(hdrs
                .iter()
                .any(|(k, v)| k == "hysteria-cc-rx" && v == "12500000"));

            let resp_frame =
                hysteria2::encode_hy2_response_headers_frame(233, true, 12_500_000).unwrap();
            send.write_all(&resp_frame).await.unwrap();
            send.finish().unwrap();

            // 2. Accept 0x401 TCP stream
            let conn_udp = conn.clone();
            let udp_task = tokio::spawn(async move {
                let dgram = conn_udp.read_datagram().await.unwrap();
                let parsed = hysteria2::decode_hy2_udp_datagram(&dgram).unwrap();
                assert_eq!(parsed.payload, b"hy2-udp-hello");
                let echo = hysteria2::encode_hy2_udp_datagram(
                    parsed.session_id,
                    parsed.packet_id,
                    0,
                    1,
                    &parsed.target,
                    &parsed.payload,
                )
                .unwrap();
                conn_udp.send_datagram(Bytes::from(echo)).unwrap();
            });

            let (mut tsend, mut trecv) = conn.accept_bi().await.unwrap();
            let req_id = hysteria2::read_quic_varint_async(&mut trecv).await.unwrap();
            assert_eq!(req_id, hysteria2::HY2_TCP_REQUEST_ID);
            let alen = hysteria2::read_quic_varint_async(&mut trecv).await.unwrap() as usize;
            let mut abuf = vec![0u8; alen];
            trecv.read_exact(&mut abuf).await.unwrap();
            assert_eq!(std::str::from_utf8(&abuf).unwrap(), "echo.example:443");
            let pad_len = hysteria2::read_quic_varint_async(&mut trecv).await.unwrap() as usize;
            let mut pad = vec![0u8; pad_len];
            trecv.read_exact(&mut pad).await.unwrap();

            // Reply OK: [status=0x00, msg_len=0, pad_len=0]
            tsend.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
            let mut payload = [0u8; 13];
            trecv.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"hy2-tcp-hello");
            tsend.write_all(&payload).await.unwrap();
            tsend.finish().unwrap();

            udp_task.await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let hy2 = Hysteria2Connector::new(
            Hysteria2Config {
                tag: "hy2-test".into(),
                server: "127.0.0.1".into(),
                port: srv_addr.port(),
                ports: Some(format!("{}", srv_addr.port())),
                hop_interval_secs: Some(30),
                password: SecretString::new("hy2-secret-pass"),
                up_bps: Some(50_000_000),
                down_bps: Some(100_000_000), // 12,500,000 bytes/sec
                sni: Some("localhost".into()),
                alpn: vec!["h3".into()],
                skip_cert_verify: false,
                extra_roots: vec![ca],
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            None,
        )
        .unwrap();

        assert_eq!(hy2.select_server_port(100), srv_addr.port());

        // TCP echo over Hysteria2 QUIC
        let mut tstream = hy2
            .connect_tcp(&DialTarget::Domain {
                host: "echo.example".into(),
                port: 443,
            })
            .await
            .unwrap();
        tstream.write_all(b"hy2-tcp-hello").await.unwrap();
        tstream.flush().await.unwrap();
        let mut tresp = [0u8; 13];
        tstream.read_exact(&mut tresp).await.unwrap();
        assert_eq!(&tresp, b"hy2-tcp-hello");

        // UDP datagram echo over Hysteria2 QUIC
        let udp = hy2.bind_udp().await.unwrap();
        let utgt = DialTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 53));
        udp.send_to(b"hy2-udp-hello", &utgt).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, ufrom) = udp.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"hy2-udp-hello");
        assert_eq!(ufrom, utgt);

        srv_task.await.unwrap();
    }

    #[test]
    fn factory_builds_all_phase1_protocols() {
        let tls = make_test_tls_provider();
        let direct = build_connector_from_protocol(
            "DIRECT",
            &OutboundProtocol::Direct {
                ip_version: IpVersionPreference::Ipv6Prefer,
                udp: true,
            },
            None,
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(direct.protocol_name(), "direct");

        let reject = build_connector_from_protocol(
            "REJECT",
            &OutboundProtocol::Reject { drop: true },
            None,
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(reject.protocol_name(), "reject");

        let vless = build_connector_from_protocol(
            "VLESS",
            &OutboundProtocol::Vless {
                server: "1.2.3.4".into(),
                port: 443,
                uuid: "11223344-5566-7788-99aa-bbccddeeff00".into(),
                flow: Some("xtls-rprx-vision".into()),
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: None,
                ip_version: IpVersionPreference::Ipv6Prefer,
                udp: true,
            },
            None,
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(vless.protocol_name(), "vless");

        let trojan = build_connector_from_protocol(
            "TROJAN",
            &OutboundProtocol::Trojan {
                server: "1.2.3.4".into(),
                port: 443,
                tls: TlsSessionSpec {
                    server_name: "example.com".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                },
                udp: true,
            },
            Some("my-trojan-pass"),
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(trojan.protocol_name(), "trojan");

        let ss = build_connector_from_protocol(
            "SS",
            &OutboundProtocol::Shadowsocks {
                server: "1.2.3.4".into(),
                port: 8388,
                cipher: "2022-blake3-aes-128-gcm".into(),
                udp: true,
            },
            Some(&STANDARD.encode([0x11u8; 16])),
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(ss.protocol_name(), "shadowsocks-2022");

        let vmess = build_connector_from_protocol(
            "VMESS",
            &OutboundProtocol::Vmess {
                server: "1.2.3.4".into(),
                port: 443,
                uuid: "11223344-5566-7788-99aa-bbccddeeff00".into(),
                alter_id: 0,
                cipher: "auto".into(),
                tls: None,
                udp: true,
            },
            None,
            Arc::clone(&tls),
            None,
        )
        .unwrap();
        assert_eq!(vmess.protocol_name(), "vmess");

        let hy2 = build_connector_from_protocol(
            "HY2",
            &OutboundProtocol::Hysteria2 {
                server: "1.2.3.4".into(),
                port: 443,
                ports: Some("20000-30000".into()),
                hop_interval_secs: Some(30),
                up_bps: Some(50_000_000),
                down_bps: Some(100_000_000),
                sni: Some("example.com".into()),
                alpn: vec!["h3".into()],
                skip_cert_verify: false,
                ip_version: IpVersionPreference::Ipv6Prefer,
                udp: true,
            },
            Some("my-hy2-pass"),
            tls,
            None,
        )
        .unwrap();
        assert_eq!(hy2.protocol_name(), "hysteria2");
    }

    #[test]
    fn hysteria2_qpack_huffman_decodes_rfc7541_vectors() {
        let ex = hysteria2::decode_qpack_huffman(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ])
        .unwrap();
        assert_eq!(ex, b"www.example.com");
        let nc = hysteria2::decode_qpack_huffman(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]).unwrap();
        assert_eq!(nc, b"no-cache");
    }

    #[tokio::test]
    async fn vision_direct_bypass_handles_coalesced_outer_and_raw_records() {
        let uuid_str = "11223344-5566-7788-99aa-bbccddeeff00";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = make_test_tls_acceptor(vec![]);

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let decoded = vless::decode_vless_request_header(&buf[..n]).unwrap();
            assert_eq!(decoded.uuid, uuid_bytes);
            assert_eq!(decoded.command, vless::VLESS_CMD_TCP);

            let mut vis_buf = buf[decoded.consumed..n].to_vec();
            while vless::decode_vision_block(&vis_buf, Some(&uuid_bytes))
                .unwrap()
                .is_none()
            {
                let mut tmp = [0u8; 256];
                let m = s.read(&mut tmp).await.unwrap();
                vis_buf.extend_from_slice(&tmp[..m]);
            }
            let (vcmd, vcontent, _) = vless::decode_vision_block(&vis_buf, Some(&uuid_bytes))
                .unwrap()
                .unwrap();
            assert_eq!(vcmd, vless::VISION_CMD_END);
            assert_eq!(vcontent, b"client-hello");

            // Write outer TLS Record carrying VLESS response + VISION_CMD_DIRECT (0x02),
            // then immediately unwrap TLS and write raw bypass bytes back-to-back so both
            // arrive coalesced in one TCP read on the client side.
            let mut reply = BytesMut::new();
            reply.extend_from_slice(&[0x00, 0x00]);
            vless::encode_vision_block(
                Some(&uuid_bytes),
                vless::VISION_CMD_DIRECT,
                b"INNER-TLS-HEAD",
                32,
                &mut reply,
            )
            .unwrap();
            s.write_all(&reply).await.unwrap();
            s.flush().await.unwrap();

            let (mut raw_tcp, _) = s.into_inner();
            raw_tcp
                .write_all(b"RAW-BYPASS-PAYLOAD-AFTER-0x02")
                .await
                .unwrap();
            raw_tcp.flush().await.unwrap();
            raw_tcp.shutdown().await.unwrap();
        });

        let vision_conn = VlessConnector::new(
            VlessConfig {
                tag: "vless-vision-coalesced".into(),
                server: "127.0.0.1".into(),
                port: addr.port(),
                uuid: SecretString::new(uuid_str),
                flow: Some("xtls-rprx-vision".into()),
                network: "tcp".into(),
                ws_path: None,
                ws_host: None,
                tls: Some(TlsSessionSpec {
                    server_name: "localhost".into(),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: TlsFingerprintProfile::ChromeAuto,
                    reality: None,
                }),
                ip_version: IpVersionPreference::Ipv4Only,
                udp: true,
            },
            make_test_tls_provider(),
            None,
        )
        .unwrap();

        let mut vstream = vision_conn
            .connect_tcp(&DialTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
            )))
            .await
            .unwrap();
        vstream.write_all(b"client-hello").await.unwrap();
        vstream.flush().await.unwrap();

        // Give the server a brief moment to send both the outer TLS record and the
        // unencrypted bypass bytes into the kernel socket buffer together.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let mut received = Vec::new();
        let mut chunk = [0u8; 128];
        loop {
            let n = vstream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(received, b"INNER-TLS-HEADRAW-BYPASS-PAYLOAD-AFTER-0x02");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn dns_cache_populates_and_clear_dns_cache_resets_it() {
        clear_dns_cache();
        let addrs = resolve_target_addrs(
            &DialTarget::Domain {
                host: "localhost".into(),
                port: 8443,
            },
            IpVersionPreference::Ipv4Only,
        )
        .await
        .unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.port() == 8443 && a.is_ipv4()));
        assert!(!dns_addr_cache().lock().unwrap().is_empty());
        clear_dns_cache();
        assert!(dns_addr_cache().lock().unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "live smoke test against local sing-box (set XB_LIVE_TEST_JSON env)"]
    async fn live_singbox_protocols_smoke_test() {
        let tls = Arc::new(RustlsTlsProvider::new());

        async fn probe_http_204(conn: &dyn OutboundConnector, label: &str) {
            let mut s = conn
                .connect_tcp(&DialTarget::Domain {
                    host: "cp.cloudflare.com".into(),
                    port: 80,
                })
                .await
                .unwrap_or_else(|e| panic!("[{label}] HTTP connect failed: {e}"));
            s.write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap_or_else(|e| panic!("[{label}] HTTP write failed: {e}"));
            s.flush().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = s
                .read(&mut buf)
                .await
                .unwrap_or_else(|e| panic!("[{label}] HTTP read failed: {e}"));
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(
                head.starts_with("HTTP/1.1 204") || head.starts_with("HTTP/1.0 204"),
                "[{label}] unexpected HTTP response ({n}B): {head}"
            );
            eprintln!("[{label}] HTTP 204 OK ({n} bytes)");
        }

        async fn probe_https_204(
            conn: &dyn OutboundConnector,
            tls: &Arc<RustlsTlsProvider>,
            label: &str,
        ) {
            let raw = conn
                .connect_tcp(&DialTarget::Domain {
                    host: "www.google.com".into(),
                    port: 443,
                })
                .await
                .unwrap_or_else(|e| panic!("[{label}] HTTPS connect failed: {e}"));
            let (mut s, _) = tls
                .connect_tls(
                    raw,
                    &TlsSessionSpec {
                        server_name: "www.google.com".into(),
                        alpn: vec!["http/1.1".into()],
                        insecure: false,
                        fingerprint: TlsFingerprintProfile::ChromeAuto,
                        reality: None,
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("[{label}] inner TLS handshake failed: {e}"));
            s.write_all(b"GET / HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n")
                .await
                .unwrap_or_else(|e| panic!("[{label}] HTTPS write failed: {e}"));
            s.flush().await.unwrap();
            let mut body = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap_or_else(|e| {
                    panic!("[{label}] HTTPS read failed after {}B: {e}", body.len())
                });
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
                if body.len() >= 20000 {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&body[..body.len().min(64)]);
            assert!(
                head.starts_with("HTTP/1.1 200")
                    || head.starts_with("HTTP/1.1 301")
                    || head.starts_with("HTTP/1.1 204"),
                "[{label}] unexpected HTTPS response ({}B): {head}",
                body.len()
            );
            eprintln!("[{label}] HTTPS multi-record OK ({} bytes)", body.len());
        }

        if let (Ok(port), Ok(uuid), Ok(sni), Ok(pbk), Ok(sid)) = (
            std::env::var("XB_LIVE_REALITY_PORT"),
            std::env::var("XB_LIVE_REALITY_UUID"),
            std::env::var("XB_LIVE_REALITY_SNI"),
            std::env::var("XB_LIVE_REALITY_PBK"),
            std::env::var("XB_LIVE_REALITY_SID"),
        ) {
            let conn = VlessConnector::new(
                VlessConfig {
                    tag: "live-reality".into(),
                    server: "127.0.0.1".into(),
                    port: port.parse().unwrap(),
                    uuid: SecretString::new(uuid),
                    flow: Some("xtls-rprx-vision".into()),
                    network: "tcp".into(),
                    ws_path: None,
                    ws_host: None,
                    tls: Some(TlsSessionSpec {
                        server_name: sni,
                        alpn: vec![],
                        insecure: false,
                        fingerprint: TlsFingerprintProfile::ChromeAuto,
                        reality: Some(RealityOptions {
                            public_key: pbk,
                            short_id: sid,
                            spider_x: None,
                        }),
                    }),
                    ip_version: IpVersionPreference::Ipv4Only,
                    udp: true,
                },
                tls.clone(),
                None,
            )
            .unwrap();
            probe_http_204(&conn, "VLESS+REALITY+Vision").await;
            probe_https_204(&conn, &tls, "VLESS+REALITY+Vision").await;
        }

        if let (Ok(port), Ok(uuid), Ok(sni)) = (
            std::env::var("XB_LIVE_VLESSTLS_PORT"),
            std::env::var("XB_LIVE_VLESSTLS_UUID"),
            std::env::var("XB_LIVE_VLESSTLS_SNI"),
        ) {
            let conn = VlessConnector::new(
                VlessConfig {
                    tag: "live-vless-tls".into(),
                    server: "127.0.0.1".into(),
                    port: port.parse().unwrap(),
                    uuid: SecretString::new(uuid),
                    flow: None,
                    network: "tcp".into(),
                    ws_path: None,
                    ws_host: None,
                    tls: Some(TlsSessionSpec {
                        server_name: sni,
                        alpn: vec![],
                        insecure: false,
                        fingerprint: TlsFingerprintProfile::ChromeAuto,
                        reality: None,
                    }),
                    ip_version: IpVersionPreference::Ipv4Only,
                    udp: true,
                },
                tls.clone(),
                None,
            )
            .unwrap();
            probe_http_204(&conn, "VLESS+TLS").await;
            probe_https_204(&conn, &tls, "VLESS+TLS").await;
        }

        if let (Ok(port), Ok(pass), Ok(sni)) = (
            std::env::var("XB_LIVE_HY2_PORT"),
            std::env::var("XB_LIVE_HY2_PASS"),
            std::env::var("XB_LIVE_HY2_SNI"),
        ) {
            let conn = Hysteria2Connector::new(
                Hysteria2Config {
                    tag: "live-hy2".into(),
                    server: "127.0.0.1".into(),
                    port: port.parse().unwrap(),
                    ports: None,
                    hop_interval_secs: None,
                    password: SecretString::new(pass),
                    up_bps: Some(50_000_000),
                    down_bps: Some(100_000_000),
                    sni: Some(sni),
                    alpn: vec!["h3".into()],
                    skip_cert_verify: false,
                    extra_roots: vec![],
                    ip_version: IpVersionPreference::Ipv4Only,
                    udp: true,
                },
                None,
            )
            .unwrap();
            probe_http_204(&conn, "Hysteria2").await;
            probe_https_204(&conn, &tls, "Hysteria2").await;
        }
    }
}

//! M1 Data-Plane orchestration: TUN UDP Fast-Path (DNS port-53 + FullCone NAT direct/proxy relay)
//! and TCP connection metadata resolution (Fake-IP reverse lookup + first-packet sniff + rule matching).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::timeout;
use tracing::{debug, warn};
use xb_dns::{sniff_domain, sniff_quic_initial_sni};
use xb_proto::DialTarget;
use xb_rules::{CompiledConfig, MatchContext};
use xb_tun_lwip::{build_udp_ip_packet, LwipTcpStream, UdpNatTable};

use crate::dns_server::{DnsResponder, SocketProtectFn};

/// Callback used by data-plane tasks to write raw L3 IPv4/IPv6 packets back into the TUN device.
pub type TunPacketWriter = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Optional hook invoked for non-DIRECT UDP datagrams so coordinator/M2 can forward via proxy outbounds.
pub type UdpProxyForwardFn = Arc<dyn Fn(UdpOutboundPacket) + Send + Sync>;

/// Outbound UDP datagram envelope handed to proxy UDP relay backends.
#[derive(Debug, Clone)]
pub struct UdpOutboundPacket {
    pub nat_id: u64,
    pub client_addr: SocketAddr,
    pub original_dst: SocketAddr,
    pub dial_target: DialTarget,
    pub rule_target: String,
    pub payload: Vec<u8>,
}

/// Resolved metadata and routing decision for an accepted TCP flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFlowMetadata {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub is_fake_ip: bool,
    pub resolved_domain: Option<String>,
    pub sniffed_domain: Option<String>,
    pub dial_target: DialTarget,
    pub rule_target: String,
    /// Bytes read during optional first-packet sniffing that must be replayed to the outbound stream.
    pub initial_payload: Vec<u8>,
}

/// Resolved metadata and routing decision for a TUN UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFlowMetadata {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub is_fake_ip: bool,
    pub resolved_domain: Option<String>,
    pub dial_target: DialTarget,
    pub rule_target: String,
}

/// Outcome of dispatching a single TUN UDP datagram through [`DataplaneContext::dispatch_tun_udp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpDispatchAction {
    DnsHandled,
    Rejected,
    DirectForwarded { nat_id: u64, remote: SocketAddr },
    ProxyForwarded { nat_id: u64, rule_target: String },
    Dropped(&'static str),
}

struct DirectUdpNatSession {
    nat_id: u64,
    client_addr: SocketAddr,
    socket_v4: Mutex<Option<Arc<UdpSocket>>>,
    socket_v6: Mutex<Option<Arc<UdpSocket>>>,
    /// Maps real resolved remote peer -> original Fake-IP destination so replies match client expectations.
    fake_ip_reverse: Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>,
    last_active_secs: Arc<AtomicU64>,
}

/// Shared data-plane coordinator bridging TUN UDP packets, DNS responder, FullCone NAT, and TCP routing.
pub struct DataplaneContext {
    dns: Arc<DnsResponder>,
    config: Arc<RwLock<Option<CompiledConfig>>>,
    udp_nat: Arc<Mutex<UdpNatTable>>,
    tun_writer: TunPacketWriter,
    protect_fd: RwLock<Option<SocketProtectFn>>,
    udp_proxy_hook: RwLock<Option<UdpProxyForwardFn>>,
    direct_udp_sessions: Arc<Mutex<HashMap<u64, Arc<DirectUdpNatSession>>>>,
    udp_idle_timeout: Duration,
}

impl DataplaneContext {
    pub fn new(
        dns: Arc<DnsResponder>,
        config: Arc<RwLock<Option<CompiledConfig>>>,
        udp_nat: Arc<Mutex<UdpNatTable>>,
        tun_writer: TunPacketWriter,
    ) -> Self {
        Self {
            dns,
            config,
            udp_nat,
            tun_writer,
            protect_fd: RwLock::new(None),
            udp_proxy_hook: RwLock::new(None),
            direct_udp_sessions: Arc::new(Mutex::new(HashMap::new())),
            udp_idle_timeout: Duration::from_secs(120),
        }
    }

    pub fn with_udp_idle_timeout(mut self, idle: Duration) -> Self {
        self.udp_idle_timeout = idle;
        self
    }

    pub fn set_protect_fd(&self, protect: Option<SocketProtectFn>) {
        self.dns.set_protect_fd(protect.clone());
        *self.protect_fd.write().unwrap() = protect;
    }

    pub fn set_udp_proxy_hook(&self, hook: Option<UdpProxyForwardFn>) {
        *self.udp_proxy_hook.write().unwrap() = hook;
    }

    pub fn dns_responder(&self) -> &Arc<DnsResponder> {
        &self.dns
    }

    /// Writes a UDP reply packet from `src` to `dst` directly back into the TUN device.
    pub fn write_udp_reply_to_tun(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> bool {
        let pkt = build_udp_ip_packet(src, dst, payload);
        if pkt.is_empty() {
            return false;
        }
        (self.tun_writer)(&pkt);
        true
    }

    /// Resolves TCP connection metadata (Fake-IP reverse lookup + optional first-packet TLS/HTTP sniff
    /// + `CompiledConfig::match_target`).
    pub fn resolve_tcp_metadata(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        first_packet: Option<&[u8]>,
    ) -> TcpFlowMetadata {
        let (is_fake_ip, fake_domain) = match dst.ip() {
            IpAddr::V4(v4) => {
                let is_fake = self.dns.is_fake_ip(v4);
                let dom = if is_fake {
                    self.dns.lookup_fake_ip_domain(v4)
                } else {
                    None
                };
                (is_fake, dom)
            }
            IpAddr::V6(_) => (false, None),
        };

        let sniffed_domain = first_packet.and_then(sniff_domain);
        let resolved_domain = sniffed_domain.clone().or(fake_domain);

        // Avoid passing Fake-IP `198.18.x.x` as `dst_ip` so IP-CIDR rules never misclassify Fake-IPs.
        let match_dst_ip = if is_fake_ip { None } else { Some(dst.ip()) };
        let rule_target = self.match_rule(
            resolved_domain.as_deref(),
            match_dst_ip,
            Some(src.ip()),
            dst.port(),
            src.port(),
            "tcp",
        );

        let dial_target = match &resolved_domain {
            Some(host) => DialTarget::Domain {
                host: host.clone(),
                port: dst.port(),
            },
            None => DialTarget::Ip(dst),
        };

        TcpFlowMetadata {
            src,
            dst,
            is_fake_ip,
            resolved_domain,
            sniffed_domain,
            dial_target,
            rule_target,
            initial_payload: first_packet.map(|b| b.to_vec()).unwrap_or_default(),
        }
    }

    /// Reads the optional first client packet from `stream` (bounded by `sniff_timeout`) to perform
    /// TLS SNI / HTTP Host sniffing when needed, preserving all read bytes in `initial_payload`.
    pub async fn peek_and_resolve_tcp(
        &self,
        stream: &mut LwipTcpStream,
        src: SocketAddr,
        dst: SocketAddr,
        sniff_timeout: Duration,
    ) -> io::Result<TcpFlowMetadata> {
        let need_sniff = match dst.ip() {
            IpAddr::V4(v4) => {
                let has_fake =
                    self.dns.is_fake_ip(v4) && self.dns.lookup_fake_ip_domain(v4).is_some();
                let sniffer_override = self
                    .config
                    .read()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|c| c.sniffer.enable && c.sniffer.override_destination);
                !has_fake || sniffer_override
            }
            IpAddr::V6(_) => true,
        };

        if !need_sniff || sniff_timeout.is_zero() {
            return Ok(self.resolve_tcp_metadata(src, dst, None));
        }

        let mut buf = vec![0u8; 2048];
        let first_pkt = match timeout(sniff_timeout, stream.read(&mut buf)).await {
            Ok(Ok(0)) => None,
            Ok(Ok(n)) => {
                buf.truncate(n);
                Some(buf)
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => None, // Timed out waiting for client-first data (e.g. server-speaks-first SSH/SMTP).
        };

        Ok(self.resolve_tcp_metadata(src, dst, first_pkt.as_deref()))
    }

    /// Resolves UDP packet metadata (Fake-IP reverse lookup + QUIC Initial SNI sniff + rule match).
    pub fn resolve_udp_metadata(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> UdpFlowMetadata {
        let (is_fake_ip, fake_domain) = match dst.ip() {
            IpAddr::V4(v4) => {
                let is_fake = self.dns.is_fake_ip(v4);
                let dom = if is_fake {
                    self.dns.lookup_fake_ip_domain(v4)
                } else {
                    None
                };
                (is_fake, dom)
            }
            IpAddr::V6(_) => (false, None),
        };

        let sniffed_quic = sniff_quic_initial_sni(payload);
        let resolved_domain = sniffed_quic.or(fake_domain);
        let match_dst_ip = if is_fake_ip { None } else { Some(dst.ip()) };
        let rule_target = self.match_rule(
            resolved_domain.as_deref(),
            match_dst_ip,
            Some(src.ip()),
            dst.port(),
            src.port(),
            "udp",
        );

        let dial_target = match &resolved_domain {
            Some(host) => DialTarget::Domain {
                host: host.clone(),
                port: dst.port(),
            },
            None => DialTarget::Ip(dst),
        };

        UdpFlowMetadata {
            src,
            dst,
            is_fake_ip,
            resolved_domain,
            dial_target,
            rule_target,
        }
    }

    /// Dispatches a raw TUN UDP datagram:
    /// - Destination port 53 -> [`DnsResponder`] (Fake-IP / upstream DNS) writing reply to TUN.
    /// - Other ports -> Rule evaluation + [`UdpNatTable`] FullCone NAT direct or proxy relay.
    pub async fn dispatch_tun_udp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> UdpDispatchAction {
        if dst.port() == 53 {
            if let Some(reply_pkt) = self.dns.handle_tun_dns_packet(src, dst, payload).await {
                (self.tun_writer)(&reply_pkt);
            }
            return UdpDispatchAction::DnsHandled;
        }

        let meta = self.resolve_udp_metadata(src, dst, payload);
        if is_reject_target(&meta.rule_target) {
            debug!(%src, %dst, target = %meta.rule_target, "UDP flow rejected by rule");
            return UdpDispatchAction::Rejected;
        }

        let now = unix_now_secs();
        let nat_entry = {
            let mut nat = self.udp_nat.lock().unwrap();
            nat.get_or_create(src, now)
        };

        if !is_direct_target(&meta.rule_target) {
            let proxy_hook = self.udp_proxy_hook.read().unwrap().clone();
            if let Some(hook) = proxy_hook {
                hook(UdpOutboundPacket {
                    nat_id: nat_entry.nat_id,
                    client_addr: src,
                    original_dst: dst,
                    dial_target: meta.dial_target,
                    rule_target: meta.rule_target.clone(),
                    payload: payload.to_vec(),
                });
                return UdpDispatchAction::ProxyForwarded {
                    nat_id: nat_entry.nat_id,
                    rule_target: meta.rule_target,
                };
            }
        }

        // Direct FullCone NAT path
        let remote = match resolve_direct_udp_target(&meta.dial_target, src.is_ipv6()).await {
            Some(addr) => addr,
            None => return UdpDispatchAction::Dropped("failed to resolve UDP direct destination"),
        };

        let session = self.get_or_create_direct_udp_session(nat_entry.nat_id, src, now);
        session.last_active_secs.store(now, Ordering::Relaxed);
        if meta.is_fake_ip {
            session.fake_ip_reverse.lock().unwrap().insert(remote, dst);
        }

        let sock = match self.ensure_direct_udp_socket(&session, remote.is_ipv6()) {
            Ok(s) => s,
            Err(err) => {
                warn!(
                    nat_id = nat_entry.nat_id,
                    ?err,
                    "failed to bind direct UDP NAT socket"
                );
                return UdpDispatchAction::Dropped("failed to bind direct UDP socket");
            }
        };

        if let Err(err) = sock.send_to(payload, remote).await {
            warn!(nat_id = nat_entry.nat_id, %remote, ?err, "direct UDP send_to failed");
            return UdpDispatchAction::Dropped("direct UDP send failed");
        }

        UdpDispatchAction::DirectForwarded {
            nat_id: nat_entry.nat_id,
            remote,
        }
    }

    /// Evicts idle UDP NAT sessions and tears down their background direct sockets.
    pub fn evict_idle_udp_sessions(&self, now_secs: u64, ttl_secs: u64) -> usize {
        let evicted = {
            let mut nat = self.udp_nat.lock().unwrap();
            nat.evict_expired(now_secs, ttl_secs)
        };
        let mut sessions = self.direct_udp_sessions.lock().unwrap();
        sessions.retain(|_, s| {
            now_secs.saturating_sub(s.last_active_secs.load(Ordering::Relaxed)) < ttl_secs
        });
        evicted
    }

    fn match_rule(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        src_ip: Option<IpAddr>,
        dst_port: u16,
        src_port: u16,
        network: &str,
    ) -> String {
        let guard = self.config.read().unwrap();
        let Some(cfg) = guard.as_ref() else {
            return "DIRECT".to_string();
        };
        let ctx = MatchContext {
            domain,
            dst_ip,
            src_ip,
            dst_port,
            src_port,
            network,
            ..Default::default()
        };
        cfg.match_target(&ctx).to_string()
    }

    fn get_or_create_direct_udp_session(
        &self,
        nat_id: u64,
        client_addr: SocketAddr,
        now_secs: u64,
    ) -> Arc<DirectUdpNatSession> {
        let mut guard = self.direct_udp_sessions.lock().unwrap();
        guard
            .entry(nat_id)
            .or_insert_with(|| {
                Arc::new(DirectUdpNatSession {
                    nat_id,
                    client_addr,
                    socket_v4: Mutex::new(None),
                    socket_v6: Mutex::new(None),
                    fake_ip_reverse: Arc::new(Mutex::new(HashMap::new())),
                    last_active_secs: Arc::new(AtomicU64::new(now_secs)),
                })
            })
            .clone()
    }

    fn ensure_direct_udp_socket(
        &self,
        session: &Arc<DirectUdpNatSession>,
        ipv6: bool,
    ) -> io::Result<Arc<UdpSocket>> {
        let slot = if ipv6 {
            &session.socket_v6
        } else {
            &session.socket_v4
        };
        if let Some(existing) = slot.lock().unwrap().as_ref() {
            return Ok(existing.clone());
        }

        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        let protect = self.protect_fd.read().unwrap().clone();
        #[cfg(unix)]
        if let Some(protect_fn) = protect {
            use std::os::unix::io::AsRawFd;
            if !protect_fn(std_sock.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "protect_fd rejected direct UDP socket",
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = protect;

        std_sock.set_nonblocking(true)?;
        let sock = Arc::new(UdpSocket::from_std(std_sock)?);

        // Store socket if another concurrent packet didn't beat us to it.
        {
            let mut guard = slot.lock().unwrap();
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone());
            }
            *guard = Some(sock.clone());
        }

        // Spawn FullCone inbound reply loop writing directly back into TUN via `build_udp_ip_packet`.
        let recv_sock = sock.clone();
        let tun_writer = self.tun_writer.clone();
        let client_addr = session.client_addr;
        let fake_ip_reverse = session.fake_ip_reverse.clone();
        let last_active = session.last_active_secs.clone();
        let idle_timeout = self.udp_idle_timeout;
        let sessions_map = self.direct_udp_sessions.clone();
        let nat_id = session.nat_id;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok(Ok((n, remote_peer))) =
                timeout(idle_timeout, recv_sock.recv_from(&mut buf)).await
            {
                last_active.store(unix_now_secs(), Ordering::Relaxed);
                let reply_src = fake_ip_reverse
                    .lock()
                    .unwrap()
                    .get(&remote_peer)
                    .copied()
                    .unwrap_or(remote_peer);
                let pkt = build_udp_ip_packet(reply_src, client_addr, &buf[..n]);
                if !pkt.is_empty() {
                    (tun_writer)(&pkt);
                }
            }
            sessions_map.lock().unwrap().remove(&nat_id);
        });

        Ok(sock)
    }
}

/// Outcome of a bidirectional TCP relay session.
///
/// Always reports exact `tx_bytes` and `rx_bytes` transferred before termination,
/// even if one half ends with an error.
#[derive(Debug)]
pub struct RelayOutcome {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub error: Option<io::Error>,
}

fn is_benign_relay_error(err: &io::Error, tx_bytes: u64, rx_bytes: u64, peer_eof: bool) -> bool {
    let benign_kind = matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    );
    if !benign_kind {
        return false;
    }
    // Never swallow UnexpectedEof when zero response bytes arrived from upstream
    // (indicates silent proxy drop / broken handshake even if client subsequently EOFs).
    if err.kind() == io::ErrorKind::UnexpectedEof && rx_bytes == 0 {
        return false;
    }
    if tx_bytes > 0 && rx_bytes > 0 {
        return true;
    }
    peer_eof && (rx_bytes > 0 || err.kind() != io::ErrorKind::UnexpectedEof)
}

/// Relays any `AsyncRead + AsyncWrite + Unpin` client stream bidirectionally against an outbound
/// stream, replaying & flushing `initial_payload` first and invoking `on_delta(rx_delta, tx_delta)`
/// live as bytes flow in either direction.
pub async fn relay_duplex_with_prefix_observed<C, S, F>(
    client: &mut C,
    upstream: &mut S,
    initial_payload: &[u8],
    on_delta: F,
) -> RelayOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(u64, u64) + Send + Sync,
{
    let tx_total = AtomicU64::new(0);
    let rx_total = AtomicU64::new(0);
    let last_active_secs = AtomicU64::new(unix_now_secs());

    if !initial_payload.is_empty() {
        if let Err(e) = upstream.write_all(initial_payload).await {
            return RelayOutcome {
                tx_bytes: 0,
                rx_bytes: 0,
                error: Some(e),
            };
        }
        if let Err(e) = upstream.flush().await {
            return RelayOutcome {
                tx_bytes: 0,
                rx_bytes: 0,
                error: Some(e),
            };
        }
        let init_len = initial_payload.len() as u64;
        tx_total.store(init_len, Ordering::Relaxed);
        on_delta(0, init_len);
    }

    let (mut c_rx, mut c_tx) = tokio::io::split(client);
    let (mut u_rx, mut u_tx) = tokio::io::split(upstream);

    let c2u = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match c_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = u_tx.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                Ok(n) => {
                    if let Err(e) = u_tx.write_all(&buf[..n]).await {
                        let _ = u_tx.shutdown().await;
                        return Err(e);
                    }
                    if let Err(e) = u_tx.flush().await {
                        let _ = u_tx.shutdown().await;
                        return Err(e);
                    }
                    let delta = n as u64;
                    last_active_secs.store(unix_now_secs(), Ordering::Relaxed);
                    tx_total.fetch_add(delta, Ordering::Relaxed);
                    on_delta(0, delta);
                }
                Err(e) => {
                    let _ = u_tx.shutdown().await;
                    return Err(e);
                }
            }
        }
    };

    let u2c = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match u_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = c_tx.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                Ok(n) => {
                    if let Err(e) = c_tx.write_all(&buf[..n]).await {
                        let _ = c_tx.shutdown().await;
                        return Err(e);
                    }
                    let delta = n as u64;
                    last_active_secs.store(unix_now_secs(), Ordering::Relaxed);
                    rx_total.fetch_add(delta, Ordering::Relaxed);
                    on_delta(delta, 0);
                }
                Err(e) => {
                    let _ = c_tx.shutdown().await;
                    return Err(e);
                }
            }
        }
    };

    let watchdog = async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let idle = unix_now_secs().saturating_sub(last_active_secs.load(Ordering::Relaxed));
            if idle >= 300 {
                break;
            }
        }
    };

    tokio::pin!(c2u);
    tokio::pin!(u2c);
    tokio::pin!(watchdog);

    let mut peer_eof = false;
    let (c2u_res, u2c_res): (io::Result<()>, io::Result<()>);

    tokio::select! {
        res = &mut c2u => {
            peer_eof |= res.is_ok();
            let drain_limit = if res.is_ok() {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(250)
            };
            let second = match timeout(drain_limit, &mut u2c).await {
                Ok(r) => {
                    peer_eof |= r.is_ok();
                    r
                }
                Err(_) => Ok(()),
            };
            c2u_res = res;
            u2c_res = second;
        }
        res = &mut u2c => {
            peer_eof |= res.is_ok();
            let drain_limit = if res.is_ok() {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(250)
            };
            let second = match timeout(drain_limit, &mut c2u).await {
                Ok(r) => {
                    peer_eof |= r.is_ok();
                    r
                }
                Err(_) => Ok(()),
            };
            u2c_res = res;
            c2u_res = second;
        }
        _ = &mut watchdog => {
            peer_eof = true;
            c2u_res = Ok(());
            u2c_res = Ok(());
        }
    }

    let tx_bytes = tx_total.load(Ordering::Relaxed);
    let rx_bytes = rx_total.load(Ordering::Relaxed);

    let mut error = None;
    for res in [u2c_res, c2u_res] {
        if let Err(err) = res {
            if !is_benign_relay_error(&err, tx_bytes, rx_bytes, peer_eof) {
                error = Some(err);
                break;
            }
        }
    }

    RelayOutcome {
        tx_bytes,
        rx_bytes,
        error,
    }
}

/// Relays an accepted [`LwipTcpStream`] bidirectionally against any outbound async stream,
/// replaying & flushing `initial_payload` first and invoking `on_delta(rx_delta, tx_delta)` live.
pub async fn relay_tcp_with_prefix_observed<S, F>(
    client: &mut LwipTcpStream,
    upstream: &mut S,
    initial_payload: &[u8],
    on_delta: F,
) -> RelayOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(u64, u64) + Send + Sync,
{
    relay_duplex_with_prefix_observed(client, upstream, initial_payload, on_delta).await
}

/// Relays an accepted [`LwipTcpStream`] bidirectionally against any outbound async stream,
/// replaying `initial_payload` (captured during first-packet sniffing) first so zero bytes are lost.
pub async fn relay_tcp_with_prefix<S>(
    client: &mut LwipTcpStream,
    upstream: &mut S,
    initial_payload: &[u8],
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome =
        relay_tcp_with_prefix_observed(client, upstream, initial_payload, |_, _| {}).await;
    if let Some(err) = outcome.error {
        Err(err)
    } else {
        Ok((outcome.tx_bytes, outcome.rx_bytes))
    }
}

fn is_direct_target(target: &str) -> bool {
    target.eq_ignore_ascii_case("DIRECT") || target.to_ascii_uppercase().starts_with("DIRECT-")
}

fn is_reject_target(target: &str) -> bool {
    target.eq_ignore_ascii_case("REJECT") || target.eq_ignore_ascii_case("REJECT-DROP")
}

async fn resolve_direct_udp_target(target: &DialTarget, prefer_v6: bool) -> Option<SocketAddr> {
    match target {
        DialTarget::Ip(addr) => Some(*addr),
        DialTarget::Domain { host, port } => {
            let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), *port)).await.ok()?.collect();
            if prefer_v6 {
                addrs
                    .iter()
                    .copied()
                    .find(SocketAddr::is_ipv6)
                    .or_else(|| addrs.first().copied())
            } else {
                addrs
                    .iter()
                    .copied()
                    .find(SocketAddr::is_ipv4)
                    .or_else(|| addrs.first().copied())
            }
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xb_dns::{build_dns_query, DnsRecordType, FakeIpFilter, FakeIpPool, NameserverPolicy};
    use xb_tun_lwip::{parse_ip_packet, verify_udp_ip_checksum, TransportProto};

    use crate::dns_server::DnsServerConfig;

    fn sample_config() -> CompiledConfig {
        let yaml = r#"
mode: rule
rules:
  - AND,((DOMAIN-SUFFIX,googlevideo.com),(DST-PORT,443),(NETWORK,udp)),REJECT
  - DOMAIN-SUFFIX,openai.com,ProxyGroup
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,DIRECT
"#;
        CompiledConfig::from_yaml_str(yaml).unwrap()
    }

    #[tokio::test]
    async fn tcp_metadata_resolves_fake_ip_and_http_sniff_against_rules() {
        let pool = Arc::new(RwLock::new(FakeIpPool::new("198.18.0.0/16", 64).unwrap()));
        let fake_ip = pool.write().unwrap().allocate("api.openai.com");
        let dns = Arc::new(DnsResponder::new(
            pool,
            Arc::new(RwLock::new(FakeIpFilter::default())),
            Arc::new(RwLock::new(NameserverPolicy::default())),
            DnsServerConfig::default(),
        ));
        let ctx = DataplaneContext::new(
            dns,
            Arc::new(RwLock::new(Some(sample_config()))),
            Arc::new(Mutex::new(UdpNatTable::default())),
            Arc::new(|_| {}),
        );

        let src: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let dst = SocketAddr::new(IpAddr::V4(fake_ip), 443);
        let meta = ctx.resolve_tcp_metadata(src, dst, None);
        assert!(meta.is_fake_ip);
        assert_eq!(meta.resolved_domain.as_deref(), Some("api.openai.com"));
        assert_eq!(meta.rule_target, "ProxyGroup");
        assert_eq!(
            meta.dial_target,
            DialTarget::Domain {
                host: "api.openai.com".into(),
                port: 443
            }
        );

        // Direct IP with first-packet HTTP Host sniffing overrides to domain routing
        let raw_ip_dst: SocketAddr = "1.2.3.4:80".parse().unwrap();
        let http_req = b"GET / HTTP/1.1\r\nHost: chat.openai.com\r\n\r\n";
        let sniffed = ctx.resolve_tcp_metadata(src, raw_ip_dst, Some(http_req));
        assert!(!sniffed.is_fake_ip);
        assert_eq!(sniffed.sniffed_domain.as_deref(), Some("chat.openai.com"));
        assert_eq!(sniffed.rule_target, "ProxyGroup");
        assert_eq!(sniffed.initial_payload, http_req);
    }

    #[tokio::test]
    async fn tun_udp_dispatches_dns_and_fullcone_direct_echo_back_to_tun() {
        // Local UDP echo peer acting as remote server
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = echo_sock.recv_from(&mut buf).await.unwrap();
            echo_sock.send_to(&buf[..n], peer).await.unwrap();
        });

        let tun_out: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let tun_out_clone = tun_out.clone();
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

        let pool = Arc::new(RwLock::new(FakeIpPool::new("198.18.0.0/16", 64).unwrap()));
        let dns = Arc::new(DnsResponder::new(
            pool,
            Arc::new(RwLock::new(FakeIpFilter::default())),
            Arc::new(RwLock::new(NameserverPolicy::default())),
            DnsServerConfig::default(),
        ));
        let ctx = DataplaneContext::new(
            dns,
            Arc::new(RwLock::new(Some(sample_config()))),
            Arc::new(Mutex::new(UdpNatTable::default())),
            Arc::new(move |pkt| {
                tun_out_clone.lock().unwrap().push(pkt.to_vec());
                let _ = reply_tx.send(pkt.to_vec());
            }),
        )
        .with_udp_idle_timeout(Duration::from_secs(2));

        let client: SocketAddr = "10.0.0.2:41234".parse().unwrap();

        // 1. Port-53 DNS query routed to DnsResponder
        let q = build_dns_query(0x4242, "example.com", DnsRecordType::A).unwrap();
        let act_dns = ctx
            .dispatch_tun_udp(client, "10.0.0.1:53".parse().unwrap(), &q)
            .await;
        assert_eq!(act_dns, UdpDispatchAction::DnsHandled);
        let dns_pkt = reply_rx.recv().await.unwrap();
        assert!(verify_udp_ip_checksum(&dns_pkt));

        // 2. Non-DNS UDP packet routed via FullCone NAT direct socket and echoed back into TUN
        let act_udp = ctx
            .dispatch_tun_udp(client, echo_addr, b"UDP-ECHO-OK")
            .await;
        assert!(matches!(
            act_udp,
            UdpDispatchAction::DirectForwarded { remote, .. } if remote == echo_addr
        ));
        let echoed_pkt = timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(verify_udp_ip_checksum(&echoed_pkt));
        let view = parse_ip_packet(&echoed_pkt).unwrap();
        assert_eq!(view.proto, TransportProto::Udp);
        assert_eq!(view.src_ip, echo_addr.ip());
        assert_eq!(view.src_port, Some(echo_addr.port()));
        assert_eq!(view.dst_ip, client.ip());
        assert_eq!(view.dst_port, Some(client.port()));
        assert_eq!(view.transport_payload, b"UDP-ECHO-OK");

        echo_task.await.unwrap();
        assert!(tun_out.lock().unwrap().len() >= 2);
    }

    #[tokio::test]
    async fn relay_duplex_observed_reports_live_deltas_and_preserves_bytes_on_reset() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct AbruptUpstream {
            incoming: Vec<u8>,
            response: Vec<u8>,
            resp_pos: usize,
            eof_error_kind: io::ErrorKind,
        }

        impl AsyncRead for AbruptUpstream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.resp_pos < self.response.len() {
                    let n = (self.response.len() - self.resp_pos).min(buf.remaining());
                    buf.put_slice(&self.response[self.resp_pos..self.resp_pos + n]);
                    self.resp_pos += n;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(
                    self.eof_error_kind,
                    "simulated abrupt termination",
                )))
            }
        }

        impl AsyncWrite for AbruptUpstream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.incoming.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // Case 1: Benign UnexpectedEof AFTER real data was exchanged -> bytes preserved, error suppressed.
        let (mut client_end, mut app_side) = tokio::io::duplex(4096);
        let mut upstream = AbruptUpstream {
            incoming: Vec::new(),
            response: b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong".to_vec(),
            resp_pos: 0,
            eof_error_kind: io::ErrorKind::UnexpectedEof,
        };

        let live_rx = Arc::new(AtomicU64::new(0));
        let live_tx = Arc::new(AtomicU64::new(0));
        let live_rx_c = live_rx.clone();
        let live_tx_c = live_tx.clone();

        let app_task = tokio::spawn(async move {
            app_side.write_all(b"MORE-BODY").await.unwrap();
            let mut got = Vec::new();
            app_side.read_to_end(&mut got).await.unwrap();
            got
        });

        let outcome = relay_duplex_with_prefix_observed(
            &mut client_end,
            &mut upstream,
            b"GET / HTTP/1.1\r\n",
            move |rx_d, tx_d| {
                live_rx_c.fetch_add(rx_d, Ordering::Relaxed);
                live_tx_c.fetch_add(tx_d, Ordering::Relaxed);
            },
        )
        .await;

        let got = app_task.await.unwrap();
        assert_eq!(got, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
        assert!(
            outcome.error.is_none(),
            "unexpected err: {:?}",
            outcome.error
        );
        assert_eq!(outcome.rx_bytes, got.len() as u64);
        assert_eq!(
            outcome.tx_bytes,
            (b"GET / HTTP/1.1\r\nMORE-BODY").len() as u64
        );
        assert_eq!(live_rx.load(Ordering::Relaxed), outcome.rx_bytes);
        assert_eq!(live_tx.load(Ordering::Relaxed), outcome.tx_bytes);

        // Case 2: Zero response bytes received + UnexpectedEof -> tx_bytes preserved AND error surfaced.
        let (mut client_end2, mut app_side2) = tokio::io::duplex(4096);
        let mut silent_drop = AbruptUpstream {
            incoming: Vec::new(),
            response: Vec::new(),
            resp_pos: 0,
            eof_error_kind: io::ErrorKind::UnexpectedEof,
        };
        let app2 = tokio::spawn(async move {
            let mut tmp = [0u8; 32];
            let _ = app_side2.read(&mut tmp).await;
        });
        let outcome2 = relay_duplex_with_prefix_observed(
            &mut client_end2,
            &mut silent_drop,
            b"CLIENT-HELLO",
            |_, _| {},
        )
        .await;
        let _ = app2.await;
        assert_eq!(outcome2.tx_bytes, 12);
        assert_eq!(outcome2.rx_bytes, 0);
        assert!(outcome2.error.is_some());
    }
}

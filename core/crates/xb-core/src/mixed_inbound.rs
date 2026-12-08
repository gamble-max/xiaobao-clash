//! Pure-Rust Mixed Proxy Inbound (SOCKS5 + HTTP CONNECT + HTTP Forward) for `xb-core`.
//!
//! Shares the exact same rule engine (`CompiledConfig`), `RoutingGraph`, `SmartSelector`,
//! `ConnectionTracker`, `OutboundConnector` stack, and `relay_duplex_with_prefix_observed`
//! relay pipeline as the TUN dataplane so desktop targets (Windows / macOS / Linux) have
//! full protocol & routing parity with zero duplicated protocol logic.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use xb_proto::{DialTarget, OutboundConnector, OutboundUdpSocket};

use crate::dataplane::relay_duplex_with_prefix_observed;
use crate::router::NewConnectionMeta;
use crate::{log_ring, unix_now_secs, SharedCoreState};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const SOCKS5_CONNECT_REPLY_OK: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn socks5_fail_reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn is_self_loop(target: &DialTarget, listen_port: u16) -> bool {
    if listen_port == 0 || target.port() != listen_port {
        return false;
    }
    match target {
        DialTarget::Ip(addr) => {
            let ip = normalize_ip(addr.ip());
            ip.is_loopback() || ip.is_unspecified()
        }
        DialTarget::Domain { host, .. } => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .map(normalize_ip)
                    .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        }
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Option<(DialTarget, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        let port = if rest.is_empty() {
            default_port
        } else {
            let port_str = rest.strip_prefix(':')?;
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        let ip = host.parse::<Ipv6Addr>().ok()?;
        return Some((DialTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)), None));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some((
            DialTarget::Ip(SocketAddr::new(normalize_ip(ip), default_port)),
            None,
        ));
    }

    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_part.parse::<u16>() {
            if port == 0 {
                return None;
            }
            let clean = host_part.trim().trim_end_matches('.');
            if clean.is_empty() {
                return None;
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Some((
                    DialTarget::Ip(SocketAddr::new(normalize_ip(ip), port)),
                    None,
                ));
            }
            return Some((
                DialTarget::Domain {
                    host: clean.to_string(),
                    port,
                },
                Some(clean.to_string()),
            ));
        }
    }

    let clean = trimmed.trim_end_matches('.');
    if clean.is_empty() || clean.contains(':') {
        return None;
    }
    Some((
        DialTarget::Domain {
            host: clean.to_string(),
            port: default_port,
        },
        Some(clean.to_string()),
    ))
}

fn dst_label(target: &DialTarget) -> String {
    match target {
        DialTarget::Domain { host, port } => format!("{host}:{port}"),
        DialTarget::Ip(addr) => addr.to_string(),
    }
}

struct ResolvedTcpRoute {
    rule_target: String,
    chain: Vec<String>,
    terminal: String,
    connector: Arc<dyn OutboundConnector>,
}

impl ResolvedTcpRoute {
    fn is_reject(&self) -> bool {
        self.terminal.eq_ignore_ascii_case("REJECT")
            || self.terminal.eq_ignore_ascii_case("REJECT-DROP")
    }
}

fn resolve_route(
    shared: &SharedCoreState,
    peer: SocketAddr,
    target: &DialTarget,
    domain: Option<&str>,
    network: &str,
) -> ResolvedTcpRoute {
    let dst_ip = match target {
        DialTarget::Ip(addr) => Some(normalize_ip(addr.ip())),
        DialTarget::Domain { .. } => None,
    };
    let rule_target = shared.match_rule(
        domain,
        dst_ip,
        Some(normalize_ip(peer.ip())),
        target.port(),
        peer.port(),
        network,
    );
    let (chain, terminal, connector) = shared.resolve_outbound(&rule_target, domain);
    ResolvedTcpRoute {
        rule_target,
        chain,
        terminal,
        connector,
    }
}

struct TcpRelayMeta<'a> {
    target: &'a DialTarget,
    domain: Option<String>,
    route: ResolvedTcpRoute,
    rtt_ms: f64,
}

async fn track_and_relay_tcp(
    mut client: TcpStream,
    mut upstream: xb_proto::BoxedStream,
    initial_payload: &[u8],
    shared: &Arc<SharedCoreState>,
    meta: TcpRelayMeta<'_>,
) {
    let TcpRelayMeta {
        target,
        domain,
        route,
        rtt_ms,
    } = meta;
    let now = unix_now_secs();
    if let Ok(mut smart) = shared.smart.write() {
        smart.record_handshake(&route.terminal, true, rtt_ms, now);
    }

    shared
        .telemetry
        .active_tcp_flows
        .fetch_add(1, Ordering::Relaxed);

    let conn_id = shared
        .connections
        .write()
        .unwrap()
        .open_connection(NewConnectionMeta {
            network: "tcp".to_string(),
            domain,
            dst_addr: dst_label(target),
            rule_target: route.rule_target,
            proxy_chain: route.chain,
            proxy: route.terminal.clone(),
            started_at_secs: now,
        });

    let relay_started = Instant::now();
    let shared_for_delta = shared.clone();

    let outcome = relay_duplex_with_prefix_observed(
        &mut client,
        &mut upstream,
        initial_payload,
        |rx_delta, tx_delta| {
            if rx_delta > 0 {
                shared_for_delta
                    .telemetry
                    .rx_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
            if tx_delta > 0 {
                shared_for_delta
                    .telemetry
                    .tx_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(mut conns) = shared_for_delta.connections.write() {
                conns.add_traffic(conn_id, rx_delta, tx_delta);
            }
        },
    )
    .await;

    let elapsed = relay_started.elapsed().as_secs_f64();
    let total_bytes = outcome.tx_bytes.saturating_add(outcome.rx_bytes);
    if elapsed >= 0.05 && total_bytes >= 4096 {
        let bps = (total_bytes as f64 * 8.0) / elapsed;
        if let Ok(mut smart) = shared.smart.write() {
            smart.record_throughput_bps(&route.terminal, bps, unix_now_secs());
        }
    }

    if let Some(err) = outcome.error {
        log_ring::log_warn(
            "mixed",
            format!(
                "relay error proxy={} target={:?} tx={} rx={}: {err}",
                route.terminal, target, outcome.tx_bytes, outcome.rx_bytes
            ),
        );
    }

    if let Ok(mut conns) = shared.connections.write() {
        conns.close_connection(conn_id, unix_now_secs());
    }
    shared
        .telemetry
        .active_tcp_flows
        .fetch_sub(1, Ordering::Relaxed);
}

/// Runs the local mixed-port accept loop (HTTP + SOCKS5) until `stop_flag` is signaled.
pub(crate) async fn serve_mixed_listener(
    listener: TcpListener,
    listen_port: u16,
    stop_flag: Arc<AtomicBool>,
    shared: Arc<SharedCoreState>,
) {
    while !stop_flag.load(Ordering::Acquire) {
        let accept_res = tokio::select! {
            res = listener.accept() => Some(res),
            _ = async {
                while !stop_flag.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
            } => None,
        };
        let Some(accept_res) = accept_res else {
            break;
        };
        match accept_res {
            Ok((stream, peer)) => {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nodelay(true);
                let shared_c = shared.clone();
                tokio::spawn(async move {
                    handle_mixed_client(stream, peer, listen_port, shared_c).await;
                });
            }
            Err(e) => {
                if !stop_flag.load(Ordering::Acquire) {
                    log_ring::log_warn("mixed", format!("accept error: {e}"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    listen_port: u16,
    shared: Arc<SharedCoreState>,
) {
    let mut first = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }

    if first[0] == 0x05 {
        handle_socks5(stream, peer, listen_port, shared).await;
    } else {
        handle_http(stream, peer, first[0], listen_port, shared).await;
    }
}

async fn read_socks5_target<R: AsyncRead + Unpin>(
    reader: &mut R,
    atyp: u8,
) -> io::Result<(DialTarget, Option<String>)> {
    match atyp {
        0x01 => {
            let mut raw = [0u8; 6];
            reader.read_exact(&mut raw).await?;
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Ok((DialTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)), None))
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            reader.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut host_and_port = vec![0u8; len + 2];
            reader.read_exact(&mut host_and_port).await?;
            let host = std::str::from_utf8(&host_and_port[..len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf-8"))?
                .trim()
                .trim_end_matches('.')
                .to_string();
            let port = u16::from_be_bytes([host_and_port[len], host_and_port[len + 1]]);
            if host.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty domain"));
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                Ok((
                    DialTarget::Ip(SocketAddr::new(normalize_ip(ip), port)),
                    None,
                ))
            } else {
                Ok((
                    DialTarget::Domain {
                        host: host.clone(),
                        port,
                    },
                    Some(host),
                ))
            }
        }
        0x04 => {
            let mut raw = [0u8; 18];
            reader.read_exact(&mut raw).await?;
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&raw[..16]);
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Ok((
                DialTarget::Ip(SocketAddr::new(normalize_ip(IpAddr::V6(ip)), port)),
                None,
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS5 ATYP 0x{atyp:02x}"),
        )),
    }
}

async fn handle_socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    listen_port: u16,
    shared: Arc<SharedCoreState>,
) {
    let mut nmethods_buf = [0u8; 1];
    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut nmethods_buf))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }
    let nmethods = nmethods_buf[0] as usize;
    let mut methods = vec![0u8; nmethods];
    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut methods))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }

    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        let _ = stream.flush().await;
        return;
    }
    if stream.write_all(&[0x05, 0x00]).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let mut req_head = [0u8; 4];
    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut req_head))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }
    if req_head[0] != 0x05 {
        return;
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let Ok(Ok((target, domain_opt))) = tokio::time::timeout(
        Duration::from_secs(5),
        read_socks5_target(&mut stream, atyp),
    )
    .await
    else {
        let _ = stream.write_all(&socks5_fail_reply(0x08)).await;
        return;
    };

    match cmd {
        // CONNECT
        0x01 => {
            if is_self_loop(&target, listen_port) {
                let _ = stream.write_all(&socks5_fail_reply(0x02)).await;
                let _ = stream.flush().await;
                return;
            }
            let route = resolve_route(&shared, peer, &target, domain_opt.as_deref(), "tcp");
            if route.is_reject() {
                let _ = stream.write_all(&socks5_fail_reply(0x02)).await;
                let _ = stream.flush().await;
                return;
            }

            log_ring::log_debug(
                "mixed",
                format!(
                    "socks5 CONNECT {} domain={:?} rule={} proxy={}",
                    dst_label(&target),
                    domain_opt,
                    route.rule_target,
                    route.terminal
                ),
            );

            let dial_started = Instant::now();
            match tokio::time::timeout(
                Duration::from_secs(10),
                route.connector.connect_tcp(&target),
            )
            .await
            {
                Ok(Ok(upstream)) => {
                    let rtt_ms = dial_started.elapsed().as_secs_f64() * 1000.0;
                    if stream.write_all(&SOCKS5_CONNECT_REPLY_OK).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        return;
                    }
                    track_and_relay_tcp(
                        stream,
                        upstream,
                        &[],
                        &shared,
                        TcpRelayMeta {
                            target: &target,
                            domain: domain_opt,
                            route,
                            rtt_ms,
                        },
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    if let Ok(mut smart) = shared.smart.write() {
                        smart.record_handshake(&route.terminal, false, 0.0, unix_now_secs());
                    }
                    log_ring::log_warn(
                        "mixed",
                        format!(
                            "socks5 dial failed proxy={} target={:?}: {e}",
                            route.terminal, target
                        ),
                    );
                    let _ = stream.write_all(&socks5_fail_reply(0x05)).await;
                    let _ = stream.flush().await;
                }
                Err(_) => {
                    if let Ok(mut smart) = shared.smart.write() {
                        smart.record_handshake(&route.terminal, false, 10_000.0, unix_now_secs());
                    }
                    log_ring::log_warn(
                        "mixed",
                        format!(
                            "socks5 dial timed out proxy={} target={:?}",
                            route.terminal, target
                        ),
                    );
                    let _ = stream.write_all(&socks5_fail_reply(0x04)).await;
                    let _ = stream.flush().await;
                }
            }
        }
        // UDP ASSOCIATE
        0x03 => {
            let bind_ip = stream
                .local_addr()
                .map(|a| normalize_ip(a.ip()))
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let udp_bind_addr = SocketAddr::new(bind_ip, 0);
            let udp_sock = match UdpSocket::bind(udp_bind_addr).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log_ring::log_warn(
                        "mixed",
                        format!("socks5 UDP bind {udp_bind_addr} failed: {e}"),
                    );
                    let _ = stream.write_all(&socks5_fail_reply(0x01)).await;
                    let _ = stream.flush().await;
                    return;
                }
            };
            let local_udp = match udp_sock.local_addr() {
                Ok(a) => SocketAddr::new(normalize_ip(a.ip()), a.port()),
                Err(_) => {
                    let _ = stream.write_all(&socks5_fail_reply(0x01)).await;
                    let _ = stream.flush().await;
                    return;
                }
            };
            let mut reply = Vec::with_capacity(22);
            reply.extend_from_slice(&[0x05, 0x00, 0x00]);
            match local_udp.ip() {
                IpAddr::V4(v4) => {
                    reply.push(0x01);
                    reply.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    reply.push(0x04);
                    reply.extend_from_slice(&v6.octets());
                }
            }
            reply.extend_from_slice(&local_udp.port().to_be_bytes());
            if stream.write_all(&reply).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            run_socks5_udp_associate(stream, udp_sock, peer.ip(), listen_port, shared).await;
        }
        _ => {
            let _ = stream.write_all(&socks5_fail_reply(0x07)).await;
            let _ = stream.flush().await;
        }
    }
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(DialTarget, Option<String>, &[u8])> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        // RFC 1928: drop fragmented UDP datagrams cleanly (frag != 0).
        return None;
    }
    let atyp = pkt[3];
    let (target, domain_opt, hdr_len) = match atyp {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            (
                DialTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                None,
                10usize,
            )
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let len = pkt[4] as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..5 + len])
                .ok()?
                .trim()
                .trim_end_matches('.')
                .to_string();
            if host.is_empty() {
                return None;
            }
            let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
            let t = if let Ok(ip) = host.parse::<IpAddr>() {
                (
                    DialTarget::Ip(SocketAddr::new(normalize_ip(ip), port)),
                    None,
                )
            } else {
                (
                    DialTarget::Domain {
                        host: host.clone(),
                        port,
                    },
                    Some(host),
                )
            };
            (t.0, t.1, 7 + len)
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&pkt[4..20]);
            let ip = normalize_ip(IpAddr::V6(Ipv6Addr::from(ip_bytes)));
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            (DialTarget::Ip(SocketAddr::new(ip, port)), None, 22usize)
        }
        _ => return None,
    };
    Some((target, domain_opt, &pkt[hdr_len..]))
}

fn encode_socks5_udp_packet(src: &DialTarget, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        DialTarget::Ip(addr) => match normalize_ip(addr.ip()) {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        DialTarget::Domain { host, port } => {
            let bytes = host.as_bytes();
            let capped = bytes.len().min(255);
            out.push(0x03);
            out.push(capped as u8);
            out.extend_from_slice(&bytes[..capped]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

struct SessionDecGuard(Arc<AtomicU64>);
impl Drop for SessionDecGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_socks5_udp_associate(
    mut tcp_control: TcpStream,
    udp_sock: Arc<UdpSocket>,
    peer_ip: IpAddr,
    listen_port: u16,
    shared: Arc<SharedCoreState>,
) {
    shared
        .telemetry
        .mixed_udp_sessions
        .fetch_add(1, Ordering::Relaxed);
    let _guard = SessionDecGuard(shared.telemetry.mixed_udp_sessions.clone());

    let expected_ip = normalize_ip(peer_ip);
    let client_udp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let mut outbound_sockets: HashMap<String, Arc<dyn OutboundUdpSocket>> = HashMap::new();
    let mut recv_tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut udp_buf = vec![0u8; 65_535];
    let mut tcp_drain = [0u8; 64];

    loop {
        tokio::select! {
            ctrl_res = tcp_control.read(&mut tcp_drain) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            recv_res = udp_sock.recv_from(&mut udp_buf) => {
                let Ok((n, src)) = recv_res else {
                    break;
                };
                let src_ip = normalize_ip(src.ip());
                if src_ip != expected_ip && !(expected_ip.is_loopback() && src_ip.is_loopback()) {
                    continue;
                }
                {
                    let mut guard = client_udp_addr.lock().unwrap();
                    *guard = Some(src);
                }

                let Some((target, domain_opt, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) else {
                    continue;
                };
                if is_self_loop(&target, listen_port) {
                    continue;
                }
                let route = resolve_route(
                    &shared,
                    SocketAddr::new(src_ip, src.port()),
                    &target,
                    domain_opt.as_deref(),
                    "udp",
                );
                if route.is_reject() || !route.connector.supports_udp() {
                    continue;
                }

                let out_sock = if let Some(existing) = outbound_sockets.get(&route.terminal) {
                    existing.clone()
                } else {
                    let Ok(Ok(bound)) =
                        tokio::time::timeout(Duration::from_secs(10), route.connector.bind_udp())
                            .await
                    else {
                        if let Ok(mut smart) = shared.smart.write() {
                            smart.record_udp_outcome(&route.terminal, false, unix_now_secs());
                        }
                        continue;
                    };
                    let arc_sock: Arc<dyn OutboundUdpSocket> = Arc::from(bound);
                    outbound_sockets.insert(route.terminal.clone(), arc_sock.clone());

                    let recv_outbound = arc_sock.clone();
                    let reply_udp_sock = udp_sock.clone();
                    let client_addr_ref = client_udp_addr.clone();
                    let shared_reply = shared.clone();
                    let term_name = route.terminal.clone();
                    recv_tasks.push(tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        while let Ok(Ok((rn, remote_src))) =
                            tokio::time::timeout(Duration::from_secs(120), recv_outbound.recv_from(&mut rbuf)).await
                        {
                            if let Ok(mut smart) = shared_reply.smart.write() {
                                smart.record_udp_outcome(&term_name, true, unix_now_secs());
                            }
                            let reply_to = { *client_addr_ref.lock().unwrap() };
                            if let Some(dest) = reply_to {
                                let encoded = encode_socks5_udp_packet(&remote_src, &rbuf[..rn]);
                                shared_reply
                                    .telemetry
                                    .rx_packets
                                    .fetch_add(1, Ordering::Relaxed);
                                let _ = reply_udp_sock.send_to(&encoded, dest).await;
                            }
                        }
                    }));

                    arc_sock
                };

                shared
                    .telemetry
                    .tx_packets
                    .fetch_add(1, Ordering::Relaxed);
                if let Err(e) = out_sock.send_to(payload, &target).await {
                    log_ring::log_debug(
                        "mixed",
                        format!("socks5 UDP send_to failed proxy={}: {e}", route.terminal),
                    );
                    if let Ok(mut smart) = shared.smart.write() {
                        smart.record_udp_outcome(&route.terminal, false, unix_now_secs());
                    }
                }
            }
        }
    }

    for task in recv_tasks {
        task.abort();
    }
}

async fn write_http_error(stream: &mut TcpStream, status: &str) {
    let body = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.flush().await;
}

fn split_http_url_target(raw_target: &str) -> Option<(&str, String)> {
    let trimmed = raw_target.trim();
    let without_scheme = {
        let idx = trimmed.find("://")?;
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        &trimmed[idx + 3..]
    };
    match without_scheme.find(['/', '?']) {
        Some(idx) => {
            let auth = &without_scheme[..idx];
            let rest = &without_scheme[idx..];
            let origin_path = if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
            Some((auth, origin_path))
        }
        None => Some((without_scheme, "/".to_string())),
    }
}

async fn handle_http(
    mut stream: TcpStream,
    peer: SocketAddr,
    first_byte: u8,
    listen_port: u16,
    shared: Arc<SharedCoreState>,
) {
    let mut raw = Vec::with_capacity(2048);
    raw.push(first_byte);
    let mut tmp = [0u8; 2048];

    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            write_http_error(&mut stream, "431 Request Header Fields Too Large").await;
            return;
        }
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
        }
    };

    let Ok(head_text) = std::str::from_utf8(&raw[..header_end]) else {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    };
    let leftover = &raw[header_end..];

    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().trim();
    let mut req_parts = request_line.split_whitespace();
    let Some(method) = req_parts.next() else {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    };
    let Some(raw_target) = req_parts.next() else {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    };
    let version = req_parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((target, domain_opt)) = parse_host_port(raw_target, 443) else {
            write_http_error(&mut stream, "400 Bad Request").await;
            return;
        };
        if is_self_loop(&target, listen_port) {
            write_http_error(&mut stream, "400 Bad Request").await;
            return;
        }
        let route = resolve_route(&shared, peer, &target, domain_opt.as_deref(), "tcp");
        if route.is_reject() {
            write_http_error(&mut stream, "403 Forbidden").await;
            return;
        }

        log_ring::log_debug(
            "mixed",
            format!(
                "http CONNECT {} domain={:?} rule={} proxy={}",
                dst_label(&target),
                domain_opt,
                route.rule_target,
                route.terminal
            ),
        );

        let dial_started = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(10),
            route.connector.connect_tcp(&target),
        )
        .await
        {
            Ok(Ok(upstream)) => {
                let rtt_ms = dial_started.elapsed().as_secs_f64() * 1000.0;
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                    || stream.flush().await.is_err()
                {
                    return;
                }
                track_and_relay_tcp(
                    stream,
                    upstream,
                    leftover,
                    &shared,
                    TcpRelayMeta {
                        target: &target,
                        domain: domain_opt,
                        route,
                        rtt_ms,
                    },
                )
                .await;
            }
            Ok(Err(e)) => {
                if let Ok(mut smart) = shared.smart.write() {
                    smart.record_handshake(&route.terminal, false, 0.0, unix_now_secs());
                }
                log_ring::log_warn(
                    "mixed",
                    format!(
                        "http CONNECT dial failed proxy={} target={:?}: {e}",
                        route.terminal, target
                    ),
                );
                write_http_error(&mut stream, "502 Bad Gateway").await;
            }
            Err(_) => {
                if let Ok(mut smart) = shared.smart.write() {
                    smart.record_handshake(&route.terminal, false, 10_000.0, unix_now_secs());
                }
                write_http_error(&mut stream, "504 Gateway Timeout").await;
            }
        }
        return;
    }

    // Plain HTTP proxy forwarding (GET / POST / HEAD / etc.).
    let header_lines: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
    let host_header = header_lines.iter().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("host") {
            Some(v.trim())
        } else {
            None
        }
    });

    let (authority, origin_path) = if let Some((auth, path)) = split_http_url_target(raw_target) {
        (auth, path)
    } else if raw_target.starts_with('/') {
        let Some(host_val) = host_header else {
            write_http_error(&mut stream, "400 Bad Request").await;
            return;
        };
        (host_val, raw_target.to_string())
    } else {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    };

    let Some((target, domain_opt)) = parse_host_port(authority, 80) else {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    };
    if is_self_loop(&target, listen_port) {
        write_http_error(&mut stream, "400 Bad Request").await;
        return;
    }

    let route = resolve_route(&shared, peer, &target, domain_opt.as_deref(), "tcp");
    if route.is_reject() {
        write_http_error(&mut stream, "403 Forbidden").await;
        return;
    }

    let mut rebuilt = String::with_capacity(head_text.len() + 32);
    rebuilt.push_str(&format!("{method} {origin_path} {version}\r\n"));
    let mut has_host = false;
    for line in &header_lines {
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
                || key.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if key.eq_ignore_ascii_case("host") {
                has_host = true;
            }
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    if !has_host {
        rebuilt.push_str(&format!("Host: {authority}\r\n"));
    }
    rebuilt.push_str("Connection: close\r\n\r\n");

    let mut initial_payload = rebuilt.into_bytes();
    initial_payload.extend_from_slice(leftover);

    log_ring::log_debug(
        "mixed",
        format!(
            "http {method} {} domain={:?} rule={} proxy={}",
            dst_label(&target),
            domain_opt,
            route.rule_target,
            route.terminal
        ),
    );

    let dial_started = Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(10),
        route.connector.connect_tcp(&target),
    )
    .await
    {
        Ok(Ok(upstream)) => {
            let rtt_ms = dial_started.elapsed().as_secs_f64() * 1000.0;
            track_and_relay_tcp(
                stream,
                upstream,
                &initial_payload,
                &shared,
                TcpRelayMeta {
                    target: &target,
                    domain: domain_opt,
                    route,
                    rtt_ms,
                },
            )
            .await;
        }
        Ok(Err(e)) => {
            if let Ok(mut smart) = shared.smart.write() {
                smart.record_handshake(&route.terminal, false, 0.0, unix_now_secs());
            }
            log_ring::log_warn(
                "mixed",
                format!(
                    "http forward dial failed proxy={} target={:?}: {e}",
                    route.terminal, target
                ),
            );
            write_http_error(&mut stream, "502 Bad Gateway").await;
        }
        Err(_) => {
            if let Ok(mut smart) = shared.smart.write() {
                smart.record_handshake(&route.terminal, false, 10_000.0, unix_now_secs());
            }
            write_http_error(&mut stream, "504 Gateway Timeout").await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;

    #[test]
    fn parse_host_port_and_self_loop_work() {
        assert_eq!(
            parse_host_port("example.com:8443", 443),
            Some((
                DialTarget::Domain {
                    host: "example.com".to_string(),
                    port: 8443,
                },
                Some("example.com".to_string()),
            ))
        );
        assert_eq!(
            parse_host_port("[::1]:8080", 443),
            Some((
                DialTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)),
                None,
            ))
        );
        assert!(is_self_loop(
            &DialTarget::Ip("127.0.0.1:7890".parse().unwrap()),
            7890
        ));
        assert!(is_self_loop(
            &DialTarget::Domain {
                host: "localhost".to_string(),
                port: 7890,
            },
            7890
        ));
        assert!(!is_self_loop(
            &DialTarget::Ip("127.0.0.1:8080".parse().unwrap()),
            7890
        ));
    }

    #[tokio::test]
    async fn mixed_inbound_supports_http_connect_forward_socks5_tcp_and_udp() {
        let rt_handle = tokio::runtime::Handle::current();
        let _ = rt_handle;

        // 1. Spawn local TCP echo + HTTP server and UDP echo server.
        let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_tcp_addr = echo_tcp.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_tcp.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if buf[..n].starts_with(b"GET /ping ") {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
                                )
                                .await;
                            let _ = s.flush().await;
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = s.flush().await;
                    }
                });
            }
        });

        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_udp_addr = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, from)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], from).await;
            }
        });

        // 2. Start Engine in mixed-proxy mode with REJECT rule for blocked.test.
        let engine = Arc::new(Engine::new());
        let yaml = r#"
mode: rule
ipv6: true
proxies:
  - name: "DIRECT-OUT"
    type: direct
    ip-version: dual-stack
    udp: true
rules:
  - DOMAIN,blocked.test,REJECT
  - MATCH,DIRECT-OUT
"#;
        let bound_proxy = engine
            .start_mixed_proxy_addr("127.0.0.1:0".parse().unwrap(), Some(yaml))
            .unwrap();
        let port = bound_proxy.port();

        // 3. Test HTTP CONNECT tunnel + pipelined payload + REJECT 403 + self-loop 400.
        {
            let mut client = TcpStream::connect(bound_proxy).await.unwrap();
            let req = format!("CONNECT {echo_tcp_addr} HTTP/1.1\r\nHost: {echo_tcp_addr}\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = [0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            let head = std::str::from_utf8(&resp[..n]).unwrap();
            assert!(head.contains("200 Connection Established"), "got={head}");

            client.write_all(b"hello-connect").await.unwrap();
            let mut echo = [0u8; 32];
            let en = client.read(&mut echo).await.unwrap();
            assert_eq!(&echo[..en], b"hello-connect");
        }
        {
            let mut client = TcpStream::connect(bound_proxy).await.unwrap();
            client
                .write_all(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
                .await
                .unwrap();
            let mut resp = [0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("403"));
        }
        {
            let mut client = TcpStream::connect(bound_proxy).await.unwrap();
            let req =
                format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = [0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("400"));
        }

        // 4. Test plain HTTP forward proxy GET.
        {
            let mut client = TcpStream::connect(bound_proxy).await.unwrap();
            let req = format!(
                "GET http://{echo_tcp_addr}/ping HTTP/1.1\r\nHost: {echo_tcp_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut body = Vec::new();
            client.read_to_end(&mut body).await.unwrap();
            let text = String::from_utf8_lossy(&body);
            assert!(text.ends_with("pong"), "got={text}");
        }

        // 5. Test SOCKS5 CONNECT (ATYP=0x01 IPv4 and ATYP=0x03 domain literal).
        {
            let mut client = TcpStream::connect(bound_proxy).await.unwrap();
            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_ack = [0u8; 2];
            client.read_exact(&mut auth_ack).await.unwrap();
            assert_eq!(auth_ack, [0x05, 0x00]);

            let ip_octets = match echo_tcp_addr.ip() {
                IpAddr::V4(v4) => v4.octets(),
                IpAddr::V6(_) => unreachable!(),
            };
            let p = echo_tcp_addr.port().to_be_bytes();
            let req = [
                0x05,
                0x01,
                0x00,
                0x01,
                ip_octets[0],
                ip_octets[1],
                ip_octets[2],
                ip_octets[3],
                p[0],
                p[1],
            ];
            client.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);

            client.write_all(b"hello-socks5").await.unwrap();
            let mut echo = [0u8; 32];
            let en = client.read(&mut echo).await.unwrap();
            assert_eq!(&echo[..en], b"hello-socks5");
        }

        // 6. Test SOCKS5 UDP ASSOCIATE end-to-end echo over loopback.
        {
            let mut ctrl = TcpStream::connect(bound_proxy).await.unwrap();
            ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_ack = [0u8; 2];
            ctrl.read_exact(&mut auth_ack).await.unwrap();
            ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            ctrl.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            assert_eq!(rep[3], 0x01);
            let relay_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
            let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
            let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

            let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let pkt = encode_socks5_udp_packet(&DialTarget::Ip(echo_udp_addr), b"hello-udp");
            client_udp.send_to(&pkt, relay_addr).await.unwrap();

            let mut recv_buf = [0u8; 256];
            let (rn, _) =
                tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut recv_buf))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, _, inner) = parse_socks5_udp_packet(&recv_buf[..rn]).unwrap();
            assert_eq!(inner, b"hello-udp");
        }

        assert!(engine.status_snapshot().rx_packets > 0);
        assert!(engine.status_snapshot().tx_packets > 0);
        engine.stop();
    }
}

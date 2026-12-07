//! Native TUN port-53 DNS responder with Fake-IP allocation, `fake-ip-filter`, `nameserver-policy`,
//! and dual-stack async UDP upstream forwarding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{debug, warn};
use xb_dns::{
    build_a_response, build_error_response, build_nodata_response, parse_dns_query, DnsError,
    DnsRcode, DnsRecordType, DnsRuntimeSettings, FakeIpFilter, FakeIpPool, NameserverPolicy,
};
use xb_rules::CompiledConfig;
use xb_tun_lwip::build_udp_ip_packet;

/// Optional platform callback (e.g. Android `VpnService.protect(fd)`) invoked on raw sockets before I/O.
pub type SocketProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Runtime configuration for [`DnsResponder`].
#[derive(Debug, Clone)]
pub struct DnsServerConfig {
    pub fake_ip_enabled: bool,
    pub fake_ip_ttl_secs: u32,
    pub ipv6_enabled: bool,
    pub default_upstreams: Vec<SocketAddr>,
    pub upstream_timeout: Duration,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            fake_ip_enabled: true,
            fake_ip_ttl_secs: 5,
            ipv6_enabled: true,
            default_upstreams: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), 53),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1)),
                    53,
                ),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ],
            upstream_timeout: Duration::from_secs(2),
        }
    }
}

impl DnsServerConfig {
    /// Builds a [`DnsServerConfig`] from Clash [`DnsRuntimeSettings`] and optional `enhanced-mode`.
    pub fn from_runtime_settings(
        settings: &DnsRuntimeSettings,
        enhanced_mode: Option<&str>,
    ) -> Self {
        let mut upstreams: Vec<SocketAddr> = settings
            .nameservers
            .iter()
            .filter_map(|raw| parse_udp_upstream(raw))
            .collect();
        if upstreams.is_empty() {
            upstreams = Self::default().default_upstreams;
        }
        let fake_ip_enabled = match enhanced_mode {
            Some(mode) => !mode.eq_ignore_ascii_case("redir-host"),
            None => true,
        };
        Self {
            fake_ip_enabled: settings.enable && fake_ip_enabled,
            fake_ip_ttl_secs: 5,
            ipv6_enabled: settings.ipv6,
            default_upstreams: upstreams,
            upstream_timeout: Duration::from_secs(2),
        }
    }
}

/// Parses a Clash DNS upstream string into a UDP [`SocketAddr`].
///
/// Accepts formats like `"223.5.5.5"`, `"8.8.8.8:53"`, `"udp://1.1.1.1:53"`, `"[2606:4700:4700::1111]:53"`,
/// `"2400:3200::1"`, and strips optional Clash `#tag` / `?param` suffixes. Non-UDP schemes
/// (`https://`, `tls://`, `quic://`, `system`, `dhcp://`) return `None`.
pub fn parse_udp_upstream(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("tls://")
        || lower.starts_with("quic://")
        || lower.starts_with("h3://")
        || lower.starts_with("dhcp://")
        || lower == "system"
    {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("udp://")
        .or_else(|| trimmed.strip_prefix("UDP://"))
        .unwrap_or(trimmed);
    let core = without_scheme
        .split(['#', '?'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if core.is_empty() {
        return None;
    }
    if let Ok(addr) = core.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = core.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

/// Result of handling a single raw DNS query payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsResolutionOutcome {
    /// Answered locally with an allocated Fake-IPv4 `A` record.
    FakeIp {
        domain: String,
        ip: Ipv4Addr,
        response: Vec<u8>,
    },
    /// Answered locally with empty NOERROR/NODATA (e.g. `AAAA`/`HTTPS`/`SVCB` in Fake-IP mode).
    FakeIpNoData {
        domain: String,
        qtype: DnsRecordType,
        response: Vec<u8>,
    },
    /// Forwarded to an upstream UDP DNS server and received a valid wire response.
    Forwarded {
        domain: String,
        upstream: SocketAddr,
        response: Vec<u8>,
    },
    /// Generated a local DNS error packet (e.g. `SERVFAIL` when all upstreams failed/timed out).
    ErrorResponse { response: Vec<u8> },
}

impl DnsResolutionOutcome {
    pub fn response_bytes(&self) -> &[u8] {
        match self {
            Self::FakeIp { response, .. }
            | Self::FakeIpNoData { response, .. }
            | Self::Forwarded { response, .. }
            | Self::ErrorResponse { response } => response,
        }
    }
}

/// Native DNS responder handling raw TUN port-53 UDP payloads.
pub struct DnsResponder {
    fake_ip_pool: Arc<RwLock<FakeIpPool>>,
    fake_ip_filter: Arc<RwLock<FakeIpFilter>>,
    policy: Arc<RwLock<NameserverPolicy>>,
    config: Arc<RwLock<DnsServerConfig>>,
    protect_fd: RwLock<Option<SocketProtectFn>>,
}

impl DnsResponder {
    pub fn new(
        fake_ip_pool: Arc<RwLock<FakeIpPool>>,
        fake_ip_filter: Arc<RwLock<FakeIpFilter>>,
        policy: Arc<RwLock<NameserverPolicy>>,
        config: DnsServerConfig,
    ) -> Self {
        Self {
            fake_ip_pool,
            fake_ip_filter,
            policy,
            config: Arc::new(RwLock::new(config)),
            protect_fd: RwLock::new(None),
        }
    }

    pub fn set_protect_fd(&self, protect: Option<SocketProtectFn>) {
        *self.protect_fd.write().unwrap() = protect;
    }

    pub fn set_fake_ip_enabled(&self, enabled: bool) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.fake_ip_enabled = enabled;
        }
    }

    /// Hot-reloads Fake-IP pool, filter, `nameserver-policy`, and default upstreams from [`CompiledConfig`].
    pub fn update_from_compiled_config(&self, compiled: &CompiledConfig) {
        let new_pool = FakeIpPool::new(&compiled.dns.fake_ip_range, 8192)
            .unwrap_or_else(|_| FakeIpPool::new("198.18.0.0/16", 4096).unwrap());
        let new_filter = FakeIpFilter::new(compiled.dns.fake_ip_filter.clone());
        let new_policy = NameserverPolicy::from_pairs(
            compiled
                .dns_nameserver_policy
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone())),
        );
        let new_cfg = DnsServerConfig::from_runtime_settings(
            &compiled.dns,
            compiled.dns_enhanced_mode.as_deref(),
        );

        *self.fake_ip_pool.write().unwrap() = new_pool;
        *self.fake_ip_filter.write().unwrap() = new_filter;
        *self.policy.write().unwrap() = new_policy;
        *self.config.write().unwrap() = new_cfg;
    }

    /// Reverse-looks up a Fake-IPv4 address back to its original queried domain.
    pub fn lookup_fake_ip_domain(&self, ip: Ipv4Addr) -> Option<String> {
        self.fake_ip_pool
            .read()
            .unwrap()
            .lookup_domain(ip)
            .map(str::to_string)
    }

    /// Returns `true` if `ip` lies inside the active Fake-IP CIDR range.
    pub fn is_fake_ip(&self, ip: Ipv4Addr) -> bool {
        self.fake_ip_pool.read().unwrap().contains(ip)
    }

    /// Resolves a raw RFC 1035 DNS query payload via Fake-IP or async UDP upstream forwarding.
    pub async fn handle_query(
        &self,
        query_payload: &[u8],
    ) -> Result<DnsResolutionOutcome, DnsError> {
        let query = parse_dns_query(query_payload)?;
        let domain = query.question.name.clone();
        let qtype = query.question.qtype;

        let (fake_ip_enabled, fake_ip_ttl, ipv6_enabled, default_upstreams, upstream_timeout) = {
            let cfg = self.config.read().unwrap();
            (
                cfg.fake_ip_enabled,
                cfg.fake_ip_ttl_secs,
                cfg.ipv6_enabled,
                cfg.default_upstreams.clone(),
                cfg.upstream_timeout,
            )
        };

        let bypass_fake_ip =
            domain.is_empty() || self.fake_ip_filter.read().unwrap().should_bypass(&domain);

        if fake_ip_enabled && !bypass_fake_ip {
            match qtype {
                DnsRecordType::A => {
                    let ip = self.fake_ip_pool.write().unwrap().allocate(&domain);
                    let response = build_a_response(&query, ip, fake_ip_ttl);
                    debug!(%domain, %ip, "DNS Fake-IP A response");
                    return Ok(DnsResolutionOutcome::FakeIp {
                        domain,
                        ip,
                        response,
                    });
                }
                DnsRecordType::Aaaa | DnsRecordType::Https | DnsRecordType::Svcb => {
                    // Return immediate NODATA so dual-stack apps connect right away via Fake-IP A.
                    let response = build_nodata_response(&query);
                    debug!(%domain, ?qtype, "DNS Fake-IP NODATA response");
                    return Ok(DnsResolutionOutcome::FakeIpNoData {
                        domain,
                        qtype,
                        response,
                    });
                }
                _ => {}
            }
        }

        // Select upstream list: `nameserver-policy` match first, else default upstreams.
        let mut candidates: Vec<SocketAddr> = {
            let pol = self.policy.read().unwrap();
            pol.match_domain(&domain)
                .map(|list| list.iter().filter_map(|s| parse_udp_upstream(s)).collect())
                .unwrap_or_default()
        };
        if candidates.is_empty() {
            candidates = default_upstreams;
        }
        if !ipv6_enabled {
            candidates.retain(|addr| addr.is_ipv4());
        }

        let protect = self.protect_fd.read().unwrap().clone();
        // Race up to 3 upstreams concurrently per wave so one blackholed DNS server
        // (e.g. Wi-Fi dropping 223.5.5.5 while [2400:3200::1] responds in 6ms) never stalls.
        for chunk in candidates.chunks(3) {
            let mut race_set = tokio::task::JoinSet::new();
            for &upstream in chunk {
                let payload_vec = query_payload.to_vec();
                let tx_id = query.header.id;
                let protect_c = protect.clone();
                race_set.spawn(async move {
                    let res = forward_udp_dns_query(
                        &payload_vec,
                        tx_id,
                        upstream,
                        upstream_timeout,
                        protect_c.as_ref(),
                    )
                    .await;
                    (upstream, res)
                });
            }
            while let Some(joined) = race_set.join_next().await {
                if let Ok((upstream, Ok(response))) = joined {
                    race_set.abort_all();
                    debug!(%domain, %upstream, bytes = response.len(), "DNS raced upstream won");
                    return Ok(DnsResolutionOutcome::Forwarded {
                        domain,
                        upstream,
                        response,
                    });
                } else if let Ok((upstream, Err(err))) = joined {
                    warn!(%domain, %upstream, ?err, "DNS upstream forward failed");
                }
            }
        }

        let response = build_error_response(&query, DnsRcode::ServFail);
        Ok(DnsResolutionOutcome::ErrorResponse { response })
    }

    /// Handles a raw TUN UDP port-53 datagram and returns a complete L3 IPv4/IPv6 UDP reply packet
    /// ready to be written back to the TUN fd.
    pub async fn handle_tun_dns_packet(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        udp_payload: &[u8],
    ) -> Option<Vec<u8>> {
        let outcome = self.handle_query(udp_payload).await.ok()?;
        let pkt = build_udp_ip_packet(dst, src, outcome.response_bytes());
        if pkt.is_empty() {
            None
        } else {
            Some(pkt)
        }
    }
}

async fn forward_udp_dns_query(
    query_payload: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    io_timeout: Duration,
    protect_fd: Option<&SocketProtectFn>,
) -> std::io::Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };

    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    #[cfg(unix)]
    if let Some(protect) = protect_fd {
        use std::os::unix::io::AsRawFd;
        if !protect(std_sock.as_raw_fd()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "protect_fd rejected DNS upstream socket",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = protect_fd;

    std_sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(upstream).await?;
    sock.send(query_payload).await?;

    let mut buf = vec![0u8; 4096];
    let recv_fut = async {
        loop {
            let n = sock.recv(&mut buf).await?;
            if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == expected_tx_id {
                buf.truncate(n);
                return Ok::<Vec<u8>, std::io::Error>(buf);
            }
        }
    };

    match timeout(io_timeout, recv_fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DNS upstream query timed out",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xb_dns::{build_dns_query, parse_dns_answer_ips, parse_dns_header};
    use xb_tun_lwip::{parse_ip_packet, verify_udp_ip_checksum, TransportProto};

    #[test]
    fn parses_clash_udp_upstream_formats() {
        assert_eq!(
            parse_udp_upstream("223.5.5.5"),
            Some("223.5.5.5:53".parse().unwrap())
        );
        assert_eq!(
            parse_udp_upstream("udp://1.1.1.1:53#DIRECT"),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_udp_upstream("[2606:4700:4700::1111]:53"),
            Some("[2606:4700:4700::1111]:53".parse().unwrap())
        );
        assert_eq!(
            parse_udp_upstream("2400:3200::1"),
            Some("[2400:3200::1]:53".parse().unwrap())
        );
        assert_eq!(parse_udp_upstream("https://dns.google/dns-query"), None);
        assert_eq!(parse_udp_upstream("tls://1.1.1.1:853"), None);
        assert_eq!(parse_udp_upstream("system"), None);
    }

    #[tokio::test]
    async fn fake_ip_a_aaaa_nodata_and_bypass_upstream_forward() {
        // Spin up a local mock UDP DNS upstream on loopback.
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_sock.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = upstream_sock.recv_from(&mut buf).await.unwrap();
            let q = parse_dns_query(&buf[..n]).unwrap();
            let reply = build_a_response(&q, Ipv4Addr::new(192, 168, 1, 1), 60);
            upstream_sock.send_to(&reply, peer).await.unwrap();
        });

        let pool = Arc::new(RwLock::new(FakeIpPool::new("198.18.0.0/16", 64).unwrap()));
        let filter = Arc::new(RwLock::new(FakeIpFilter::new(vec!["+.lan".into()])));
        let mut pol = NameserverPolicy::default();
        pol.add_rule("+.lan", vec![upstream_addr.to_string()]);
        let responder = DnsResponder::new(
            pool,
            filter,
            Arc::new(RwLock::new(pol)),
            DnsServerConfig {
                default_upstreams: vec![upstream_addr],
                upstream_timeout: Duration::from_secs(2),
                ..DnsServerConfig::default()
            },
        );

        // 1. Fake-IP A query -> returns allocated 198.18.x.x inside valid TUN IPv4/UDP packet
        let q_a = build_dns_query(0x1111, "api.openai.com", DnsRecordType::A).unwrap();
        let client: SocketAddr = "10.0.0.2:55555".parse().unwrap();
        let dns_dst: SocketAddr = "10.0.0.1:53".parse().unwrap();
        let l3_reply = responder
            .handle_tun_dns_packet(client, dns_dst, &q_a)
            .await
            .expect("must build TUN DNS reply");
        assert!(verify_udp_ip_checksum(&l3_reply));
        let view = parse_ip_packet(&l3_reply).unwrap();
        assert_eq!(view.proto, TransportProto::Udp);
        assert_eq!(view.src_ip, dns_dst.ip());
        assert_eq!(view.dst_ip, client.ip());
        assert_eq!(view.src_port, Some(53));
        assert_eq!(view.dst_port, Some(55555));
        let ips = parse_dns_answer_ips(view.transport_payload).unwrap();
        assert_eq!(ips.len(), 1);
        let IpAddr::V4(fake_ip) = ips[0] else {
            panic!("expected Fake-IPv4");
        };
        assert!(responder.is_fake_ip(fake_ip));
        assert_eq!(
            responder.lookup_fake_ip_domain(fake_ip).as_deref(),
            Some("api.openai.com")
        );

        // 2. Fake-IP AAAA query -> immediate NODATA
        let q_aaaa = build_dns_query(0x2222, "api.openai.com", DnsRecordType::Aaaa).unwrap();
        let out_aaaa = responder.handle_query(&q_aaaa).await.unwrap();
        assert!(matches!(
            out_aaaa,
            DnsResolutionOutcome::FakeIpNoData { .. }
        ));
        assert_eq!(
            parse_dns_header(out_aaaa.response_bytes()).unwrap().ancount,
            0
        );

        // 3. Bypassed `.lan` domain -> forwarded to policy upstream UDP server
        let q_lan = build_dns_query(0x3333, "router.lan", DnsRecordType::A).unwrap();
        let out_lan = responder.handle_query(&q_lan).await.unwrap();
        assert!(matches!(out_lan, DnsResolutionOutcome::Forwarded { .. }));
        assert_eq!(
            parse_dns_answer_ips(out_lan.response_bytes()).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]
        );

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn dns_responder_races_upstreams_and_ignores_blackhole() {
        // Upstream 1: blackhole socket that binds but never replies
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();

        // Upstream 2: live fast responder
        let fast_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast_sock.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = fast_sock.recv_from(&mut buf).await.unwrap();
            let q = parse_dns_query(&buf[..n]).unwrap();
            let reply = build_a_response(&q, Ipv4Addr::new(10, 20, 30, 40), 60);
            fast_sock.send_to(&reply, peer).await.unwrap();
        });

        let responder = DnsResponder::new(
            Arc::new(RwLock::new(FakeIpPool::new("198.18.0.0/16", 64).unwrap())),
            Arc::new(RwLock::new(FakeIpFilter::default())),
            Arc::new(RwLock::new(NameserverPolicy::default())),
            DnsServerConfig {
                fake_ip_enabled: false,
                default_upstreams: vec![dead_addr, fast_addr],
                upstream_timeout: Duration::from_secs(2),
                ..DnsServerConfig::default()
            },
        );

        let started = std::time::Instant::now();
        let q = build_dns_query(0x7777, "fast.example.com", DnsRecordType::A).unwrap();
        let out = responder.handle_query(&q).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "DNS racing should return fast upstream immediately without waiting for dead upstream"
        );
        assert!(matches!(
            out,
            DnsResolutionOutcome::Forwarded { upstream, .. } if upstream == fast_addr
        ));
        assert_eq!(
            parse_dns_answer_ips(out.response_bytes()).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
        );
        drop(dead_sock);
        srv.await.unwrap();
    }
}

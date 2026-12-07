//! Built-in pure-tokio self-diagnostics engine (`DiagEngine`) for one-click Flutter UI体检.
//!
//! Performs direct TCP/HTTP reachability checks, native IPv6 reachability probing,
//! and Fake-IP pool sanity verification without spawning external `curl`/`dig` binaries.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xb_dns::FakeIpPool;
use xb_proto::{
    dial_tcp_protected, global_socket_protect, resolve_target_addrs, DialTarget,
    IpVersionPreference,
};

const MAX_DIAG_HTTP_HEADER_BYTES: usize = 4096;

/// Tunable targets and timeouts for [`DiagEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagConfig {
    pub direct_tcp_target: String,
    pub direct_http_url: String,
    pub ipv6_tcp_target: String,
    pub fake_ip_cidr: String,
    pub timeout_ms: u64,
}

impl Default for DiagConfig {
    fn default() -> Self {
        Self {
            direct_tcp_target: "www.baidu.com:443".to_string(),
            direct_http_url: "http://connect.rom.miui.com/generate_204".to_string(),
            ipv6_tcp_target: "[2400:3200::1]:53".to_string(),
            fake_ip_cidr: "198.18.0.0/16".to_string(),
            timeout_ms: 2_500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagCheckStatus {
    Ok,
    Degraded,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagCheckItem {
    pub name: String,
    pub ok: bool,
    pub status: DiagCheckStatus,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

/// Structured JSON diagnostic report ready for Flutter UI one-click health check (`DIAG`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagReport {
    pub ok: bool,
    pub timestamp_secs: u64,
    pub direct_ok: bool,
    pub direct_tcp_ok: bool,
    pub direct_http_ok: bool,
    pub direct_latency_ms: Option<u64>,
    pub ipv6_ok: bool,
    pub ipv6_available: bool,
    pub ipv6_latency_ms: Option<u64>,
    pub fake_ip_ok: bool,
    pub fake_ip_pool_ok: bool,
    pub fake_ip_sample: Option<String>,
    pub summary: String,
    pub checks: Vec<DiagCheckItem>,
}

impl DiagReport {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Pure-tokio self-diagnostics engine (zero external subprocesses).
#[derive(Debug, Clone)]
pub struct DiagEngine {
    config: DiagConfig,
}

impl Default for DiagEngine {
    fn default() -> Self {
        Self::new(DiagConfig::default())
    }
}

impl DiagEngine {
    pub fn new(config: DiagConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &DiagConfig {
        &self.config
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.clamp(200, 15_000))
    }

    /// Checks direct TCP reachability to `config.direct_tcp_target` (honoring `protect_fd`).
    /// DNS resolution runs first so reported latency reflects TCP handshake RTT alone.
    pub async fn check_direct_tcp(&self) -> DiagCheckItem {
        let timeout = self.timeout();
        let target = &self.config.direct_tcp_target;
        let Some(dial_target) = parse_host_port_target(target) else {
            return DiagCheckItem {
                name: "direct-tcp".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: format!("invalid tcp target: {target}"),
            };
        };
        let protect = global_socket_protect();
        let fut = async move {
            let addrs = resolve_target_addrs(&dial_target, IpVersionPreference::Ipv4Prefer)
                .await
                .map_err(|e| e.to_string())?;
            let mut last_err = "no resolved addresses".to_string();
            for addr in addrs {
                let started = Instant::now();
                match dial_tcp_protected(
                    &DialTarget::Ip(addr),
                    IpVersionPreference::Ipv4Prefer,
                    protect.as_ref(),
                )
                .await
                {
                    Ok(_stream) => return Ok::<u64, String>(started.elapsed().as_millis() as u64),
                    Err(e) => last_err = e.to_string(),
                }
            }
            Err(last_err)
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(latency_ms)) => DiagCheckItem {
                name: "direct-tcp".to_string(),
                ok: true,
                status: DiagCheckStatus::Ok,
                latency_ms: Some(latency_ms),
                detail: format!("connected to {target}"),
            },
            Ok(Err(e)) => DiagCheckItem {
                name: "direct-tcp".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: format!("tcp connect to {target} failed: {e}"),
            },
            Err(_) => DiagCheckItem {
                name: "direct-tcp".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: format!(
                    "tcp connect to {target} timed out ({}ms)",
                    timeout.as_millis()
                ),
            },
        }
    }

    /// Checks direct HTTP/1.1 GET reachability without any external HTTP crate or curl binary.
    /// Measures pure HTTP request->response RTT after DNS + TCP connect complete.
    pub async fn check_direct_http(&self) -> DiagCheckItem {
        let timeout = self.timeout();
        let url = &self.config.direct_http_url;
        let Some((host, port, host_header, path)) = parse_http_url(url) else {
            return DiagCheckItem {
                name: "direct-http".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: format!("invalid http url: {url}"),
            };
        };

        let protect = global_socket_protect();
        let dial_target = DialTarget::Domain { host, port };
        let fut = async move {
            let mut stream = dial_tcp_protected(
                &dial_target,
                IpVersionPreference::Ipv4Prefer,
                protect.as_ref(),
            )
            .await
            .map_err(|e| format!("connect failed: {e}"))?;
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: XiaobaoClash-Diag/0.1\r\nConnection: close\r\n\r\n"
            );
            let started = Instant::now();
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush failed: {e}"))?;

            let mut buf = [0u8; 1024];
            let mut received = Vec::with_capacity(1024);
            while received.len() < MAX_DIAG_HTTP_HEADER_BYTES {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                let take = (MAX_DIAG_HTTP_HEADER_BYTES - received.len()).min(n);
                received.extend_from_slice(&buf[..take]);
                if received.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let status = parse_http_status(&received)
                .ok_or_else(|| "missing valid HTTP status line".to_string())?;
            let latency_ms = started.elapsed().as_millis() as u64;
            Ok::<(u16, u64), String>((status, latency_ms))
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok((status, latency_ms))) if (200..400).contains(&status) => DiagCheckItem {
                name: "direct-http".to_string(),
                ok: true,
                status: DiagCheckStatus::Ok,
                latency_ms: Some(latency_ms),
                detail: format!("HTTP {status} from {url}"),
            },
            Ok(Ok((status, latency_ms))) => DiagCheckItem {
                name: "direct-http".to_string(),
                ok: false,
                status: DiagCheckStatus::Degraded,
                latency_ms: Some(latency_ms),
                detail: format!("unexpected HTTP {status} from {url}"),
            },
            Ok(Err(err)) => DiagCheckItem {
                name: "direct-http".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: err,
            },
            Err(_) => DiagCheckItem {
                name: "direct-http".to_string(),
                ok: false,
                status: DiagCheckStatus::Fail,
                latency_ms: None,
                detail: format!("http probe timed out ({}ms)", timeout.as_millis()),
            },
        }
    }

    /// Probes native IPv6 TCP reachability (explicitly restricted to IPv6, honoring `protect_fd`).
    /// Unavailable IPv6 is reported as `Degraded` so IPv4-only environments remain healthy.
    pub async fn check_ipv6_reachability(&self) -> DiagCheckItem {
        let timeout = self.timeout();
        let target = &self.config.ipv6_tcp_target;
        let Some(dial_target) = parse_host_port_target(target) else {
            return DiagCheckItem {
                name: "ipv6-reachability".to_string(),
                ok: false,
                status: DiagCheckStatus::Degraded,
                latency_ms: None,
                detail: format!("invalid ipv6 target: {target}"),
            };
        };
        let protect = global_socket_protect();

        let fut = async move {
            let addrs = resolve_target_addrs(&dial_target, IpVersionPreference::Ipv6Only)
                .await
                .map_err(|e| format!("ipv6 resolve failed: {e}"))?;
            let mut last_err = "no IPv6 addresses".to_string();
            for addr in addrs {
                let started = Instant::now();
                match dial_tcp_protected(
                    &DialTarget::Ip(addr),
                    IpVersionPreference::Ipv6Only,
                    protect.as_ref(),
                )
                .await
                {
                    Ok(stream) => {
                        let peer = stream
                            .peer_addr()
                            .map_err(|e| format!("peer_addr failed: {e}"))?;
                        return Ok::<(SocketAddr, u64), String>((
                            peer,
                            started.elapsed().as_millis() as u64,
                        ));
                    }
                    Err(e) => last_err = format!("ipv6 connect failed: {e}"),
                }
            }
            Err(last_err)
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok((v6_addr, latency_ms))) => DiagCheckItem {
                name: "ipv6-reachability".to_string(),
                ok: true,
                status: DiagCheckStatus::Ok,
                latency_ms: Some(latency_ms),
                detail: format!("IPv6 reachable via {v6_addr}"),
            },
            Ok(Err(err)) => DiagCheckItem {
                name: "ipv6-reachability".to_string(),
                ok: false,
                status: DiagCheckStatus::Degraded,
                latency_ms: None,
                detail: format!("IPv6 unavailable (auto-degrade to IPv4): {err}"),
            },
            Err(_) => DiagCheckItem {
                name: "ipv6-reachability".to_string(),
                ok: false,
                status: DiagCheckStatus::Degraded,
                latency_ms: None,
                detail: format!(
                    "IPv6 probe timed out ({}ms); auto-degrade to IPv4",
                    timeout.as_millis()
                ),
            },
        }
    }

    /// Verifies Fake-IP pool CIDR validity, allocation uniqueness, and reverse domain lookup.
    pub fn check_fake_ip_pool(&self) -> (DiagCheckItem, Option<String>) {
        let cidr = &self.config.fake_ip_cidr;
        let mut pool = match FakeIpPool::new(cidr, 64) {
            Ok(p) => p,
            Err(e) => {
                return (
                    DiagCheckItem {
                        name: "fake-ip-pool".to_string(),
                        ok: false,
                        status: DiagCheckStatus::Fail,
                        latency_ms: None,
                        detail: format!("invalid fake-ip range `{cidr}`: {e}"),
                    },
                    None,
                );
            }
        };

        let ip_a = pool.allocate("diag-a.xiaobaoclash.internal");
        let ip_b = pool.allocate("diag-b.xiaobaoclash.internal");
        let reverse_ok = pool.contains(ip_a)
            && pool.contains(ip_b)
            && ip_a != ip_b
            && pool.lookup_domain(ip_a) == Some("diag-a.xiaobaoclash.internal")
            && pool.lookup_domain(ip_b) == Some("diag-b.xiaobaoclash.internal");

        if reverse_ok {
            (
                DiagCheckItem {
                    name: "fake-ip-pool".to_string(),
                    ok: true,
                    status: DiagCheckStatus::Ok,
                    latency_ms: Some(0),
                    detail: format!("pool `{cidr}` healthy (sample {ip_a}, {ip_b})"),
                },
                Some(ip_a.to_string()),
            )
        } else {
            (
                DiagCheckItem {
                    name: "fake-ip-pool".to_string(),
                    ok: false,
                    status: DiagCheckStatus::Fail,
                    latency_ms: None,
                    detail: format!("pool `{cidr}` reverse lookup self-test failed"),
                },
                None,
            )
        }
    }

    /// Runs all built-in health checks concurrently with per-probe panic isolation
    /// and produces a structured [`DiagReport`].
    pub async fn run_all(&self) -> DiagReport {
        let e_tcp = self.clone();
        let e_http = self.clone();
        let e_v6 = self.clone();

        let (tcp_res, http_res, ipv6_res) = tokio::join!(
            tokio::spawn(async move { e_tcp.check_direct_tcp().await }),
            tokio::spawn(async move { e_http.check_direct_http().await }),
            tokio::spawn(async move { e_v6.check_ipv6_reachability().await }),
        );

        let mut tcp = tcp_res.unwrap_or_else(|e| DiagCheckItem {
            name: "direct-tcp".to_string(),
            ok: false,
            status: DiagCheckStatus::Fail,
            latency_ms: None,
            detail: format!("probe task error: {e}"),
        });
        let http = http_res.unwrap_or_else(|e| DiagCheckItem {
            name: "direct-http".to_string(),
            ok: false,
            status: DiagCheckStatus::Fail,
            latency_ms: None,
            detail: format!("probe task error: {e}"),
        });
        let ipv6 = ipv6_res.unwrap_or_else(|e| DiagCheckItem {
            name: "ipv6-reachability".to_string(),
            ok: false,
            status: DiagCheckStatus::Degraded,
            latency_ms: None,
            detail: format!("ipv6 probe task error: {e}"),
        });
        let (fake_ip, fake_ip_sample) = self.check_fake_ip_pool();

        let direct_tcp_ok = tcp.status == DiagCheckStatus::Ok;
        let direct_http_ok = http.status == DiagCheckStatus::Ok;
        let direct_ok = direct_http_ok || direct_tcp_ok;
        let direct_latency_ms = http.latency_ms.or(tcp.latency_ms);
        let ipv6_available = ipv6.status == DiagCheckStatus::Ok;
        let ipv6_latency_ms = ipv6.latency_ms;
        let fake_ip_pool_ok = fake_ip.status == DiagCheckStatus::Ok;

        if direct_http_ok && tcp.status == DiagCheckStatus::Fail {
            tcp.status = DiagCheckStatus::Degraded;
            tcp.detail = format!(
                "{} (HTTP direct reachable; port may be filtered by Wi-Fi)",
                tcp.detail
            );
        }

        let checks = vec![tcp, http, ipv6, fake_ip];
        let ok = checks.iter().all(|c| c.status != DiagCheckStatus::Fail);
        let summary = if ok && ipv6_available {
            "Dual-stack healthy (IPv4 + IPv6 + Fake-IP OK)".to_string()
        } else if ok {
            "IPv4 + Fake-IP healthy (IPv6 auto-degraded to IPv4)".to_string()
        } else {
            "Diagnostics detected connectivity or pool issues".to_string()
        };

        let timestamp_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        DiagReport {
            ok,
            timestamp_secs,
            direct_ok,
            direct_tcp_ok,
            direct_http_ok,
            direct_latency_ms,
            ipv6_ok: ipv6_available,
            ipv6_available,
            ipv6_latency_ms,
            fake_ip_ok: fake_ip_pool_ok,
            fake_ip_pool_ok,
            fake_ip_sample,
            summary,
            checks,
        }
    }
}

fn parse_host_port_target(raw: &str) -> Option<DialTarget> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(DialTarget::Ip(addr));
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let host = &after_bracket[..close];
        let port = after_bracket[close + 1..]
            .strip_prefix(':')?
            .parse::<u16>()
            .ok()?;
        return Some(DialTarget::Domain {
            host: host.to_string(),
            port,
        });
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some(DialTarget::Domain {
        host: host.to_string(),
        port,
    })
}

fn parse_http_url(raw: &str) -> Option<(String, u16, String, String)> {
    let rest = raw.trim().strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let host = &after_bracket[..close];
        let rem = &after_bracket[close + 1..];
        let port = if let Some(p) = rem.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if rem.is_empty() {
            80
        } else {
            return None;
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, authority.to_string(), path.to_string()))
}

fn parse_http_status(bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn diag_engine_runs_direct_http_tcp_ipv6_and_fake_ip_checks() {
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let engine = DiagEngine::new(DiagConfig {
            direct_tcp_target: http_addr.to_string(),
            direct_http_url: format!("http://{http_addr}/generate_204"),
            // Unreachable local IPv6 port -> degrades gracefully without failing overall ok
            ipv6_tcp_target: "[::1]:1".to_string(),
            fake_ip_cidr: "198.18.0.0/16".to_string(),
            timeout_ms: 1_500,
        });

        let report = engine.run_all().await;
        assert!(report.ok);
        assert!(report.direct_ok);
        assert!(report.direct_tcp_ok);
        assert!(report.direct_http_ok);
        assert!(report.direct_latency_ms.is_some());
        assert!(report.fake_ip_ok);
        assert!(report.fake_ip_pool_ok);
        assert!(report.fake_ip_sample.is_some());
        assert_eq!(report.checks.len(), 4);

        let json = report.to_json().unwrap();
        assert!(json.contains("\"direct_ok\":true"));
        assert!(json.contains("\"fake_ip_ok\":true"));
    }

    #[test]
    fn diag_engine_detects_invalid_fake_ip_cidr() {
        let engine = DiagEngine::new(DiagConfig {
            fake_ip_cidr: "not-a-cidr".to_string(),
            ..Default::default()
        });
        let (item, sample) = engine.check_fake_ip_pool();
        assert_eq!(item.status, DiagCheckStatus::Fail);
        assert!(!item.ok);
        assert!(sample.is_none());
    }
}

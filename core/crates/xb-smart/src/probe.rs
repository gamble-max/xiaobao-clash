//! Strictly gated async on-demand HTTP/1.1 probe runner (`OnDemandProbeRunner`).
//!
//! Uses pure `tokio::net::TcpStream` + minimal HTTP/1.1 GET with a strict 1–2 MB
//! download byte cap and hard timeout. Execution is ALWAYS gated by
//! `SmartSelector::check_probe_trigger` and a `>= 600s` per-group cooldown,
//! guaranteeing zero background data waste.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{ProbeTriggerReason, SmartError, SmartSelector, SwitchDecision};

/// Hard minimum cooldown per group (10 minutes = 600s) preventing background waste.
pub const MIN_PROBE_COOLDOWN_SECS: u64 = 600;
/// Default bounded download probe size (1 MiB).
pub const DEFAULT_PROBE_MAX_BYTES: usize = 1024 * 1024;
/// Hard ceiling on download probe size (2 MiB).
pub const HARD_PROBE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default probe timeout (8 seconds).
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 8_000;

/// Single probe target for a candidate node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTarget {
    pub node_name: String,
    pub probe_url: String,
}

/// Configuration for [`OnDemandProbeRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnDemandProbeConfig {
    /// Strict byte cap per probe (clamped to `1..=2 MiB`).
    pub max_bytes: usize,
    /// Strict wall-clock timeout per probe.
    pub timeout: Duration,
}

impl Default for OnDemandProbeConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_PROBE_MAX_BYTES,
            timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
        }
    }
}

impl OnDemandProbeConfig {
    pub fn clamped_max_bytes(&self) -> usize {
        self.max_bytes.clamp(1, HARD_PROBE_MAX_BYTES)
    }
}

/// Measured outcome of probing one candidate node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeProbeOutcome {
    pub node_name: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub connect_rtt_ms: f64,
    pub elapsed_ms: f64,
    pub bytes_read: usize,
    pub throughput_bps: f64,
    pub error: Option<String>,
}

/// Full report returned when an anomaly triggers an on-demand group probe.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeRunReport {
    pub group: String,
    pub trigger: ProbeTriggerReason,
    pub results: Vec<NodeProbeOutcome>,
    pub switch_decision: Option<SwitchDecision>,
}

/// Pure-tokio on-demand probe runner gated by `SmartSelector`.
#[derive(Debug, Clone)]
pub struct OnDemandProbeRunner {
    config: OnDemandProbeConfig,
}

impl Default for OnDemandProbeRunner {
    fn default() -> Self {
        Self::new(OnDemandProbeConfig::default())
    }
}

impl OnDemandProbeRunner {
    pub fn new(mut config: OnDemandProbeConfig) -> Self {
        config.max_bytes = config.clamped_max_bytes();
        if config.timeout.is_zero() {
            config.timeout = Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS);
        }
        Self { config }
    }

    pub fn config(&self) -> OnDemandProbeConfig {
        self.config
    }

    /// Executes an on-demand probe ONLY if:
    /// 1. `>= 600s` has elapsed since the last probe for `group`, AND
    /// 2. `SmartSelector::check_probe_trigger` reports a real active anomaly.
    ///
    /// Automatically updates EWMA RTT/throughput telemetry and evaluates
    /// hysteresis switch decisions. Returns `None` with 0 sockets opened if gated.
    pub async fn maybe_run_group_probe(
        &self,
        selector: &mut SmartSelector,
        group: &str,
        active_node: &str,
        candidates: &[ProbeTarget],
        has_queued_downloads: bool,
        now_secs: u64,
    ) -> Option<ProbeRunReport> {
        if let Some(last) = selector.last_probe_secs(group) {
            if now_secs.saturating_sub(last) < MIN_PROBE_COOLDOWN_SECS {
                return None;
            }
        }

        let trigger =
            selector.check_probe_trigger(group, active_node, has_queued_downloads, now_secs)?;
        selector.mark_probe_executed(group, now_secs);

        let mut results = Vec::with_capacity(candidates.len());
        let mut candidate_names = Vec::with_capacity(candidates.len());
        for target in candidates {
            candidate_names.push(target.node_name.clone());
            let outcome = probe_http_once(
                &target.node_name,
                &target.probe_url,
                self.config.clamped_max_bytes(),
                self.config.timeout,
            )
            .await;

            selector.record_handshake(
                &outcome.node_name,
                outcome.ok,
                outcome.connect_rtt_ms,
                now_secs,
            );
            if outcome.ok && outcome.bytes_read > 0 && outcome.throughput_bps > 0.0 {
                selector.record_throughput_bps(
                    &outcome.node_name,
                    outcome.throughput_bps,
                    now_secs,
                );
            }
            results.push(outcome);
        }

        let switch_decision = selector.evaluate_switch(active_node, &candidate_names);
        Some(ProbeRunReport {
            group: group.to_string(),
            trigger,
            results,
            switch_decision,
        })
    }
}

/// Runs a single bounded HTTP/1.1 GET probe over pure `tokio::net::TcpStream`.
pub async fn probe_http_once(
    node_name: &str,
    probe_url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> NodeProbeOutcome {
    let cap = max_bytes.clamp(1, HARD_PROBE_MAX_BYTES);
    let parsed = match parse_http_url(probe_url) {
        Ok(p) => p,
        Err(e) => {
            return NodeProbeOutcome {
                node_name: node_name.to_string(),
                ok: false,
                status_code: None,
                connect_rtt_ms: 0.0,
                elapsed_ms: 0.0,
                bytes_read: 0,
                throughput_bps: 0.0,
                error: Some(e.to_string()),
            };
        }
    };

    let started = Instant::now();
    let probe_fut = async move {
        let connect_start = Instant::now();
        let mut stream = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|e| format!("tcp connect failed: {e}"))?;
        let connect_rtt_ms = connect_start.elapsed().as_secs_f64() * 1000.0;

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: XiaobaoClash-Probe/0.1\r\nConnection: close\r\n\r\n",
            parsed.path, parsed.host_header
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("http write failed: {e}"))?;

        let mut buf = [0u8; 16 * 1024];
        let mut head_buf = Vec::with_capacity(512);
        let mut total_read = 0usize;

        while total_read < cap {
            let remaining = cap - total_read;
            let to_read = remaining.min(buf.len());
            let n = stream
                .read(&mut buf[..to_read])
                .await
                .map_err(|e| format!("http read failed: {e}"))?;
            if n == 0 {
                break;
            }
            if head_buf.len() < 512 {
                let take = (512 - head_buf.len()).min(n);
                head_buf.extend_from_slice(&buf[..take]);
            }
            total_read += n;
        }

        let status_code = parse_http_status_code(&head_buf);
        Ok::<_, String>((connect_rtt_ms, status_code, total_read))
    };

    match tokio::time::timeout(timeout, probe_fut).await {
        Ok(Ok((connect_rtt_ms, status_code, bytes_read))) => {
            let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
            let elapsed_ms = elapsed_secs * 1000.0;
            let throughput_bps = (bytes_read as f64 * 8.0) / elapsed_secs;
            let ok = status_code.is_some_and(|code| (200..400).contains(&code));
            let error = if ok {
                None
            } else {
                Some(match status_code {
                    Some(c) => format!("unexpected HTTP status {c}"),
                    None => "missing HTTP status line".to_string(),
                })
            };
            NodeProbeOutcome {
                node_name: node_name.to_string(),
                ok,
                status_code,
                connect_rtt_ms,
                elapsed_ms,
                bytes_read,
                throughput_bps,
                error,
            }
        }
        Ok(Err(err)) => NodeProbeOutcome {
            node_name: node_name.to_string(),
            ok: false,
            status_code: None,
            connect_rtt_ms: 0.0,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            bytes_read: 0,
            throughput_bps: 0.0,
            error: Some(err),
        },
        Err(_) => NodeProbeOutcome {
            node_name: node_name.to_string(),
            ok: false,
            status_code: None,
            connect_rtt_ms: 0.0,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            bytes_read: 0,
            throughput_bps: 0.0,
            error: Some(format!("probe timed out after {}ms", timeout.as_millis())),
        },
    }
}

struct ParsedHttpUrl {
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, SmartError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| SmartError::InvalidProbeUrl(raw.to_string()))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(SmartError::InvalidProbeUrl(raw.to_string()));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| SmartError::InvalidProbeUrl(raw.to_string()))?;
        let host = &after_bracket[..close];
        let rem = &after_bracket[close + 1..];
        let port = if let Some(port_s) = rem.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| SmartError::InvalidProbeUrl(raw.to_string()))?
        } else if rem.is_empty() {
            80
        } else {
            return Err(SmartError::InvalidProbeUrl(raw.to_string()));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| SmartError::InvalidProbeUrl(raw.to_string()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    if host.is_empty() {
        return Err(SmartError::InvalidProbeUrl(raw.to_string()));
    }

    Ok(ParsedHttpUrl {
        host,
        port,
        host_header: authority.to_string(),
        path: path.to_string(),
    })
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

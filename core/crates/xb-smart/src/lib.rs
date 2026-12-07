//! `SmartSelector` passive telemetry + gated on-demand probe runner + group routing state + adaptive dual-stack mobile handover FSM.

pub mod groups;
pub mod probe;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use xb_proto::IpVersionPreference;

pub use groups::{GroupConfigEntry, GroupMode, GroupRoutingState, GroupStateSummary, SmartError};
pub use probe::{
    probe_http_once, NodeProbeOutcome, OnDemandProbeConfig, OnDemandProbeRunner, ProbeRunReport,
    ProbeTarget, DEFAULT_PROBE_MAX_BYTES, DEFAULT_PROBE_TIMEOUT_MS, HARD_PROBE_MAX_BYTES,
    MIN_PROBE_COOLDOWN_SECS,
};

/// Per-node live telemetry maintained by passive observation (0 background data).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHealthSnapshot {
    pub node_name: String,
    pub ewma_throughput_bps: f64,
    pub ewma_rtt_ms: f64,
    pub rtt_jitter_ms: f64,
    pub handshake_ok: u64,
    pub handshake_fail: u64,
    pub consecutive_handshake_fails: u32,
    pub consecutive_udp_timeouts: u32,
    pub last_updated_secs: u64,
}

impl NodeHealthSnapshot {
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            ewma_throughput_bps: 0.0,
            ewma_rtt_ms: 0.0,
            rtt_jitter_ms: 0.0,
            handshake_ok: 0,
            handshake_fail: 0,
            consecutive_handshake_fails: 0,
            consecutive_udp_timeouts: 0,
            last_updated_secs: 0,
        }
    }

    pub fn success_rate(&self) -> f64 {
        let total = self.handshake_ok + self.handshake_fail;
        if total == 0 {
            1.0
        } else {
            self.handshake_ok as f64 / total as f64
        }
    }
}

/// Tunable policy thresholds preventing background data waste and route flapping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartSelectorConfig {
    /// Minimum throughput threshold (bps) during active queued flows before marking slow.
    pub slow_throughput_bps: f64,
    /// Minimum cooldown between active 1-2MB probes per proxy group (seconds).
    pub probe_cooldown_secs: u64,
    /// Consecutive handshake failures before triggering immediate probe/failover.
    pub handshake_fail_trigger: u32,
    /// Consecutive UDP silent timeouts indicating UDP QoS throttling.
    pub udp_timeout_trigger: u32,
    /// Hysteresis multiplier: candidate must beat current throughput by >= 1.5x.
    pub hysteresis_throughput_ratio: f64,
}

impl Default for SmartSelectorConfig {
    fn default() -> Self {
        Self {
            slow_throughput_bps: 1_500_000.0,
            probe_cooldown_secs: MIN_PROBE_COOLDOWN_SECS,
            handshake_fail_trigger: 3,
            udp_timeout_trigger: 4,
            hysteresis_throughput_ratio: 1.5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeTriggerReason {
    SlowActiveThroughput,
    HandshakeFailureSpike,
    UdpSilentLoss,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwitchDecision {
    pub from: String,
    pub to: String,
    pub reason: &'static str,
}

/// Passive-first smart proxy selector.
pub struct SmartSelector {
    config: SmartSelectorConfig,
    nodes: HashMap<String, NodeHealthSnapshot>,
    group_last_probe_secs: HashMap<String, u64>,
}

impl SmartSelector {
    pub fn new(config: SmartSelectorConfig) -> Self {
        Self {
            config,
            nodes: HashMap::new(),
            group_last_probe_secs: HashMap::new(),
        }
    }

    pub fn config(&self) -> &SmartSelectorConfig {
        &self.config
    }

    pub fn snapshot(&self, node: &str) -> Option<&NodeHealthSnapshot> {
        self.nodes.get(node)
    }

    pub fn all_snapshots(&self) -> Vec<NodeHealthSnapshot> {
        let mut out: Vec<NodeHealthSnapshot> = self.nodes.values().cloned().collect();
        out.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        out
    }

    pub fn last_probe_secs(&self, group: &str) -> Option<u64> {
        self.group_last_probe_secs.get(group).copied()
    }

    pub fn record_handshake(&mut self, node: &str, ok: bool, rtt_ms: f64, now_secs: u64) {
        let entry = self
            .nodes
            .entry(node.to_string())
            .or_insert_with(|| NodeHealthSnapshot::new(node));
        entry.last_updated_secs = now_secs;
        if ok {
            entry.handshake_ok += 1;
            entry.consecutive_handshake_fails = 0;
            if entry.ewma_rtt_ms == 0.0 {
                entry.ewma_rtt_ms = rtt_ms;
            } else {
                let delta = (rtt_ms - entry.ewma_rtt_ms).abs();
                entry.rtt_jitter_ms = entry.rtt_jitter_ms * 0.75 + delta * 0.25;
                entry.ewma_rtt_ms = entry.ewma_rtt_ms * 0.7 + rtt_ms * 0.3;
            }
        } else {
            entry.handshake_fail += 1;
            entry.consecutive_handshake_fails += 1;
        }
    }

    pub fn record_throughput_bps(&mut self, node: &str, sample_bps: f64, now_secs: u64) {
        let entry = self
            .nodes
            .entry(node.to_string())
            .or_insert_with(|| NodeHealthSnapshot::new(node));
        entry.last_updated_secs = now_secs;
        if entry.ewma_throughput_bps == 0.0 {
            entry.ewma_throughput_bps = sample_bps;
        } else {
            entry.ewma_throughput_bps = entry.ewma_throughput_bps * 0.7 + sample_bps * 0.3;
        }
    }

    pub fn record_udp_outcome(&mut self, node: &str, got_reply: bool, now_secs: u64) {
        let entry = self
            .nodes
            .entry(node.to_string())
            .or_insert_with(|| NodeHealthSnapshot::new(node));
        entry.last_updated_secs = now_secs;
        if got_reply {
            entry.consecutive_udp_timeouts = 0;
        } else {
            entry.consecutive_udp_timeouts += 1;
        }
    }

    /// Returns `Some(reason)` only when anomalies occur AND group cooldown has elapsed.
    pub fn check_probe_trigger(
        &self,
        group: &str,
        active_node: &str,
        has_queued_downloads: bool,
        now_secs: u64,
    ) -> Option<ProbeTriggerReason> {
        let snap = self.nodes.get(active_node)?;
        if let Some(&last_probe) = self.group_last_probe_secs.get(group) {
            if now_secs.saturating_sub(last_probe) < self.config.probe_cooldown_secs {
                return None;
            }
        }

        if snap.consecutive_handshake_fails >= self.config.handshake_fail_trigger {
            return Some(ProbeTriggerReason::HandshakeFailureSpike);
        }
        if snap.consecutive_udp_timeouts >= self.config.udp_timeout_trigger {
            return Some(ProbeTriggerReason::UdpSilentLoss);
        }
        if has_queued_downloads
            && snap.ewma_throughput_bps > 0.0
            && snap.ewma_throughput_bps < self.config.slow_throughput_bps
        {
            return Some(ProbeTriggerReason::SlowActiveThroughput);
        }
        None
    }

    pub fn mark_probe_executed(&mut self, group: &str, now_secs: u64) {
        self.group_last_probe_secs
            .insert(group.to_string(), now_secs);
    }

    /// Evaluates whether switching from `current` to a candidate satisfies hysteresis rules.
    pub fn evaluate_switch(&self, current: &str, candidates: &[String]) -> Option<SwitchDecision> {
        let cur = self.nodes.get(current)?;
        let cur_dead = cur.consecutive_handshake_fails >= self.config.handshake_fail_trigger;

        let best = candidates
            .iter()
            .filter(|c| c.as_str() != current)
            .filter_map(|c| self.nodes.get(c))
            .filter(|s| s.consecutive_handshake_fails == 0)
            .max_by(|a, b| {
                a.ewma_throughput_bps
                    .partial_cmp(&b.ewma_throughput_bps)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })?;

        if cur_dead {
            return Some(SwitchDecision {
                from: current.to_string(),
                to: best.node_name.clone(),
                reason: "active-node-dead",
            });
        }

        if cur.ewma_throughput_bps > 0.0
            && best.ewma_throughput_bps
                >= cur.ewma_throughput_bps * self.config.hysteresis_throughput_ratio
        {
            return Some(SwitchDecision {
                from: current.to_string(),
                to: best.node_name.clone(),
                reason: "hysteresis-throughput-advantage",
            });
        }
        None
    }
}

/// Physical network transport reported by Android `ConnectivityManager` or OS callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum NetworkKind {
    None = 0,
    Wifi = 1,
    Cellular = 2,
    Ethernet = 3,
    Other = 4,
}

impl NetworkKind {
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Self::Wifi,
            2 => Self::Cellular,
            3 => Self::Ethernet,
            4 => Self::Other,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobilityState {
    Disconnected,
    Stable,
    HandoverRecovering,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryActions {
    pub close_stale_sockets: bool,
    pub migrate_quic_conns: bool,
    pub refresh_udp_direct_nat: bool,
    pub fast_connectivity_check: bool,
}

/// Mobile anti-drop state machine reacting in milliseconds to Wi-Fi/5G/Doze transitions
/// and providing self-adaptive dual-stack IP version degradation/recovery.
pub struct NetworkResilienceFsm {
    state: MobilityState,
    current_kind: NetworkKind,
    has_ipv4: bool,
    has_ipv6: bool,
}

impl Default for NetworkResilienceFsm {
    fn default() -> Self {
        Self {
            state: MobilityState::Disconnected,
            current_kind: NetworkKind::None,
            has_ipv4: false,
            has_ipv6: false,
        }
    }
}

impl NetworkResilienceFsm {
    pub fn state(&self) -> MobilityState {
        self.state
    }

    pub fn current_kind(&self) -> NetworkKind {
        self.current_kind
    }

    pub fn has_ipv4(&self) -> bool {
        self.has_ipv4
    }

    pub fn has_ipv6(&self) -> bool {
        self.has_ipv6
    }

    /// Adaptive dual-stack awareness:
    /// - When OS reports `has_ipv6 == false` (and IPv4 is up), automatically degrades
    ///   `Ipv6Prefer`, `DualStack`, and `Ipv4Prefer` to `Ipv4Only` to avoid IPv6 stalls.
    /// - As soon as IPv6 returns (`has_ipv6 == true && has_ipv4 == true`), immediately
    ///   restores the caller's `preferred` policy (e.g. `Ipv6Prefer`).
    /// - Symmetrically adapts on IPv6-only networks (`!has_ipv4 && has_ipv6`).
    pub fn effective_ip_version(&self, preferred: IpVersionPreference) -> IpVersionPreference {
        if self.has_ipv4 && !self.has_ipv6 {
            match preferred {
                IpVersionPreference::Ipv6Only => IpVersionPreference::Ipv6Only,
                IpVersionPreference::Ipv6Prefer
                | IpVersionPreference::DualStack
                | IpVersionPreference::Ipv4Prefer
                | IpVersionPreference::Ipv4Only => IpVersionPreference::Ipv4Only,
            }
        } else if !self.has_ipv4 && self.has_ipv6 {
            match preferred {
                IpVersionPreference::Ipv4Only => IpVersionPreference::Ipv4Only,
                IpVersionPreference::Ipv4Prefer
                | IpVersionPreference::DualStack
                | IpVersionPreference::Ipv6Prefer
                | IpVersionPreference::Ipv6Only => IpVersionPreference::Ipv6Only,
            }
        } else {
            preferred
        }
    }

    pub fn on_network_change(
        &mut self,
        kind: NetworkKind,
        has_ipv4: bool,
        has_ipv6: bool,
    ) -> RecoveryActions {
        let changed =
            self.current_kind != kind || self.has_ipv4 != has_ipv4 || self.has_ipv6 != has_ipv6;
        self.current_kind = kind;
        self.has_ipv4 = has_ipv4;
        self.has_ipv6 = has_ipv6;

        if kind == NetworkKind::None || (!has_ipv4 && !has_ipv6) {
            self.state = MobilityState::Disconnected;
            return RecoveryActions {
                close_stale_sockets: true,
                migrate_quic_conns: false,
                refresh_udp_direct_nat: true,
                fast_connectivity_check: false,
            };
        }

        if changed {
            self.state = MobilityState::HandoverRecovering;
            RecoveryActions {
                close_stale_sockets: true,
                migrate_quic_conns: true,
                refresh_udp_direct_nat: true,
                fast_connectivity_check: true,
            }
        } else {
            self.state = MobilityState::Stable;
            RecoveryActions {
                close_stale_sockets: false,
                migrate_quic_conns: false,
                refresh_udp_direct_nat: false,
                fast_connectivity_check: false,
            }
        }
    }

    pub fn mark_recovered(&mut self) {
        if self.current_kind != NetworkKind::None {
            self.state = MobilityState::Stable;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn probe_trigger_respects_cooldown_and_hysteresis() {
        let mut sel = SmartSelector::new(SmartSelectorConfig::default());
        sel.record_throughput_bps("HK-1", 500_000.0, 1000);
        sel.record_handshake("HK-2", true, 42.0, 1000);
        sel.record_throughput_bps("HK-2", 600_000.0, 1000);

        // Slow queued download triggers probe when cooldown clear.
        assert_eq!(
            sel.check_probe_trigger("AI", "HK-1", true, 1000),
            Some(ProbeTriggerReason::SlowActiveThroughput)
        );
        sel.mark_probe_executed("AI", 1000);
        // Must NOT trigger again within 600s cooldown.
        assert_eq!(sel.check_probe_trigger("AI", "HK-1", true, 1200), None);

        // 600k vs 500k is 1.2x (< 1.5x hysteresis) -> no flap switch.
        assert!(sel
            .evaluate_switch("HK-1", &["HK-1".into(), "HK-2".into()])
            .is_none());

        // Once HK-2 reaches 20 Mbps, switch cleanly.
        sel.record_throughput_bps("HK-2", 20_000_000.0, 1300);
        sel.record_throughput_bps("HK-2", 20_000_000.0, 1301);
        let decision = sel
            .evaluate_switch("HK-1", &["HK-1".into(), "HK-2".into()])
            .expect("must switch when 1.5x advantage reached");
        assert_eq!(decision.to, "HK-2");
    }

    #[test]
    fn mobile_handover_fsm_and_adaptive_dual_stack() {
        let mut fsm = NetworkResilienceFsm::default();
        // Before OS report (disconnected): preserves preference
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::Ipv6Prefer),
            IpVersionPreference::Ipv6Prefer
        );

        // Dual-stack Wi-Fi: keeps Ipv6Prefer
        let a1 = fsm.on_network_change(NetworkKind::Wifi, true, true);
        assert!(a1.migrate_quic_conns);
        assert_eq!(fsm.state(), MobilityState::HandoverRecovering);
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::Ipv6Prefer),
            IpVersionPreference::Ipv6Prefer
        );
        fsm.mark_recovered();
        assert_eq!(fsm.state(), MobilityState::Stable);

        // IPv4-only Wi-Fi: auto-degrades Ipv6Prefer -> Ipv4Only
        let _ = fsm.on_network_change(NetworkKind::Wifi, true, false);
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::Ipv6Prefer),
            IpVersionPreference::Ipv4Only
        );
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::DualStack),
            IpVersionPreference::Ipv4Only
        );
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::Ipv6Only),
            IpVersionPreference::Ipv6Only
        );

        // Switch to dual-stack Cellular: immediately restores Ipv6Prefer!
        let a2 = fsm.on_network_change(NetworkKind::Cellular, true, true);
        assert!(a2.close_stale_sockets);
        assert!(a2.refresh_udp_direct_nat);
        assert_eq!(fsm.state(), MobilityState::HandoverRecovering);
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::Ipv6Prefer),
            IpVersionPreference::Ipv6Prefer
        );

        // IPv6-only cellular (NAT64): adapts DualStack -> Ipv6Only
        let _ = fsm.on_network_change(NetworkKind::Cellular, false, true);
        assert_eq!(
            fsm.effective_ip_version(IpVersionPreference::DualStack),
            IpVersionPreference::Ipv6Only
        );
    }

    #[test]
    fn group_routing_state_manages_manual_auto_hidden_and_json() {
        let mut state = GroupRoutingState::new();
        state.sync_groups(vec![
            GroupConfigEntry {
                name: "SceneMain".into(),
                mode: GroupMode::Select,
                hidden: false,
                proxies: vec!["AutoHidden".into(), "DIRECT-V6".into()],
                url: None,
                interval_secs: None,
                tolerance_ms: None,
                strategy: None,
            },
            GroupConfigEntry {
                name: "AutoHidden".into(),
                mode: GroupMode::UrlTest,
                hidden: true,
                proxies: vec!["HK-1".into(), "US-2".into()],
                url: Some("http://cp.cloudflare.com/generate_204".into()),
                interval_secs: Some(300),
                tolerance_ms: Some(50),
                strategy: None,
            },
            GroupConfigEntry {
                name: "Balanced".into(),
                mode: GroupMode::LoadBalance,
                hidden: true,
                proxies: vec!["N1".into(), "N2".into()],
                url: None,
                interval_secs: None,
                tolerance_ms: None,
                strategy: Some("round-robin".into()),
            },
        ]);

        assert_eq!(state.active_member("SceneMain"), Some("AutoHidden"));
        assert_eq!(state.active_member("AutoHidden"), Some("HK-1"));

        // Manual override + reload preservation
        state.select("SceneMain", "DIRECT-V6").unwrap();
        assert_eq!(state.active_member("SceneMain"), Some("DIRECT-V6"));
        assert!(matches!(
            state.select("SceneMain", "NoSuchNode"),
            Err(SmartError::UnknownMember { .. })
        ));

        // Smart switch on auto group
        let applied = state.apply_switch_decision(
            "AutoHidden",
            &SwitchDecision {
                from: "HK-1".into(),
                to: "US-2".into(),
                reason: "hysteresis-throughput-advantage",
            },
        );
        assert!(applied);
        assert_eq!(state.active_member("AutoHidden"), Some("US-2"));

        // Round-robin load balance
        let f1 = state.next_member_for_flow("Balanced", Some("a")).unwrap();
        let f2 = state.next_member_for_flow("Balanced", Some("b")).unwrap();
        assert_ne!(f1, f2);

        // Hidden filtering & JSON export
        let visible = state.summaries(false, None);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, "SceneMain");
        assert_eq!(visible[0].active.as_deref(), Some("DIRECT-V6"));

        let all = state.summaries(true, None);
        assert_eq!(all.len(), 3);
        let json = state.to_json(false, None).unwrap();
        assert!(json.contains("\"SceneMain\""));
        assert!(!json.contains("\"AutoHidden\",\"group_type\":\"url-test\""));
    }

    #[tokio::test]
    async fn on_demand_probe_runner_caps_bytes_enforces_cooldown_and_switches() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();

        // Spawn a tiny HTTP/1.1 server that streams 4 MiB body (exceeding probe cap!)
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 512];
                    let _ = sock.read(&mut req_buf).await;
                    let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
                    if sock.write_all(header).await.is_err() {
                        return;
                    }
                    let chunk = vec![0x41u8; 32 * 1024];
                    for _ in 0..128 {
                        if sock.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut sel = SmartSelector::new(SmartSelectorConfig::default());
        // Simulate dead/slow active node HK-1
        sel.record_handshake("HK-1", false, 0.0, 1000);
        sel.record_handshake("HK-1", false, 0.0, 1001);
        sel.record_handshake("HK-1", false, 0.0, 1002);

        let runner = OnDemandProbeRunner::new(OnDemandProbeConfig {
            max_bytes: 256 * 1024, // 256 KiB test cap (also strictly <= 2 MiB)
            timeout: std::time::Duration::from_secs(5),
        });
        let targets = vec![ProbeTarget {
            node_name: "US-FAST".into(),
            probe_url: format!("http://{addr}/probe"),
        }];

        // First trigger fires on HandshakeFailureSpike
        let report = runner
            .maybe_run_group_probe(&mut sel, "SceneAuto", "HK-1", &targets, true, 2000)
            .await
            .expect("probe must run on handshake failure spike");
        assert_eq!(report.trigger, ProbeTriggerReason::HandshakeFailureSpike);
        assert_eq!(report.results.len(), 1);
        assert!(report.results[0].ok);
        assert_eq!(report.results[0].status_code, Some(200));
        // Strictly capped at 256 KiB even though server attempted to send 4 MiB!
        assert_eq!(report.results[0].bytes_read, 256 * 1024);
        assert!(report.results[0].throughput_bps > 0.0);
        assert_eq!(
            report.switch_decision.as_ref().map(|d| d.to.as_str()),
            Some("US-FAST")
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Immediately retrying within 600s cooldown MUST do 0 network I/O!
        let gated = runner
            .maybe_run_group_probe(&mut sel, "SceneAuto", "HK-1", &targets, true, 2599)
            .await;
        assert!(gated.is_none());
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // At >= 600s later, probe is allowed again
        let second = runner
            .maybe_run_group_probe(&mut sel, "SceneAuto", "HK-1", &targets, true, 2600)
            .await;
        assert!(second.is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }
}

//! Routing graph resolution (`RoutingGraph`) and bounded connection tracker (`ConnectionTracker`).
//!
//! Resolves Clash rule targets through nested proxy group chains (e.g.
//! `SceneMain -> AutoHidden -> HK-VLESS`) with strict cycle detection, exposes
//! manual node switching and visibility filtering for Flutter UI, and tracks
//! active/recent flows in a bounded, zero-secret ring buffer.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use xb_rules::{CompiledConfig, MatchContext};
use xb_smart::{
    GroupConfigEntry, GroupMode, GroupRoutingState, GroupStateSummary, SmartError, SmartSelector,
    SwitchDecision,
};

/// Maximum hops allowed while following nested proxy groups.
pub const MAX_ROUTE_DEPTH: usize = 16;
/// Default ring buffer capacity for recently closed connections.
pub const DEFAULT_MAX_RECENT_CONNECTIONS: usize = 256;
/// Hard cap for simultaneously tracked active connections.
pub const DEFAULT_MAX_ACTIVE_CONNECTIONS: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RouterError {
    #[error("proxy group cycle detected: {}", chain.join(" -> "))]
    CycleDetected { chain: Vec<String> },
    #[error("proxy group depth exceeded limit ({max_depth}): {}", chain.join(" -> "))]
    MaxDepthExceeded {
        max_depth: usize,
        chain: Vec<String>,
    },
    #[error("unknown proxy group `{0}`")]
    UnknownGroup(String),
    #[error("node `{member}` is not a member of group `{group}`")]
    UnknownMember { group: String, member: String },
}

impl From<SmartError> for RouterError {
    fn from(value: SmartError) -> Self {
        match value {
            SmartError::UnknownGroup(g) => Self::UnknownGroup(g),
            SmartError::UnknownMember { group, member } => Self::UnknownMember { group, member },
            SmartError::InvalidProbeUrl(u) => Self::UnknownGroup(u),
        }
    }
}

/// Resolved routing decision from rule target through group chain to terminal outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRoute {
    pub initial_target: String,
    pub chain: Vec<String>,
    pub terminal: String,
}

impl ResolvedRoute {
    pub fn is_direct(&self) -> bool {
        self.terminal.eq_ignore_ascii_case("DIRECT")
    }

    pub fn is_reject(&self) -> bool {
        self.terminal.eq_ignore_ascii_case("REJECT")
            || self.terminal.eq_ignore_ascii_case("REJECT-DROP")
    }
}

/// Directed proxy group resolution graph built from [`CompiledConfig`].
#[derive(Debug, Clone, Default)]
pub struct RoutingGraph {
    group_state: GroupRoutingState,
    known_proxies: HashSet<String>,
    mode: String,
}

impl RoutingGraph {
    pub fn from_config(cfg: &CompiledConfig) -> Self {
        let mut graph = Self::default();
        graph.reload_from_config(cfg);
        graph
    }

    /// Hot-reloads groups and proxies from `cfg` while preserving valid manual node selections.
    pub fn reload_from_config(&mut self, cfg: &CompiledConfig) {
        self.mode = cfg.mode.clone();
        self.known_proxies.clear();
        self.known_proxies.insert("DIRECT".to_string());
        self.known_proxies.insert("REJECT".to_string());
        self.known_proxies.insert("REJECT-DROP".to_string());
        self.known_proxies.insert("PASS".to_string());
        for name in cfg.proxies.keys() {
            self.known_proxies.insert(name.clone());
        }

        let entries: Vec<GroupConfigEntry> = cfg
            .proxy_groups
            .iter()
            .map(|g| GroupConfigEntry {
                name: g.name.clone(),
                mode: GroupMode::parse(&g.group_type),
                hidden: g.hidden,
                proxies: g.proxies.clone(),
                url: g.url.clone(),
                interval_secs: g.interval,
                tolerance_ms: g.tolerance,
                strategy: g.strategy.clone(),
            })
            .collect();
        self.group_state.sync_groups(entries);
    }

    pub fn group_state(&self) -> &GroupRoutingState {
        &self.group_state
    }

    pub fn group_state_mut(&mut self) -> &mut GroupRoutingState {
        &mut self.group_state
    }

    /// Manually switches `group` to `node` (used by UDS `SELECT <group> <node>`).
    pub fn select_proxy(&mut self, group: &str, node: &str) -> Result<(), RouterError> {
        self.group_state.select(group, node)?;
        Ok(())
    }

    /// Clears a manual override on `group`, returning control to automatic selection.
    pub fn clear_manual_selection(&mut self, group: &str) -> bool {
        self.group_state.clear_manual_override(group)
    }

    /// Applies an automatic `SmartSelector` switch decision to `group`.
    pub fn apply_smart_switch(&mut self, group: &str, decision: &SwitchDecision) -> bool {
        self.group_state.apply_switch_decision(group, decision)
    }

    /// Returns group summaries for Flutter UI (`include_hidden = false` hides `hidden: true` groups).
    pub fn visible_groups(
        &self,
        include_hidden: bool,
        selector: Option<&SmartSelector>,
    ) -> Vec<GroupStateSummary> {
        self.group_state.summaries(include_hidden, selector)
    }

    /// Serializes visible (or all) proxy group summaries to JSON.
    pub fn visible_groups_json(
        &self,
        include_hidden: bool,
        selector: Option<&SmartSelector>,
    ) -> Result<String, serde_json::Error> {
        self.group_state.to_json(include_hidden, selector)
    }

    /// Resolves `target` through nested proxy groups with strict cycle detection.
    pub fn resolve_target(&self, target: &str) -> Result<ResolvedRoute, RouterError> {
        let mut chain = Vec::with_capacity(4);
        let mut visited: HashSet<&str> = HashSet::new();
        let mut current = target;

        loop {
            if chain.len() >= MAX_ROUTE_DEPTH {
                chain.push(current.to_string());
                return Err(RouterError::MaxDepthExceeded {
                    max_depth: MAX_ROUTE_DEPTH,
                    chain,
                });
            }
            if !visited.insert(current) {
                chain.push(current.to_string());
                return Err(RouterError::CycleDetected { chain });
            }
            chain.push(current.to_string());

            if is_builtin_terminal(current) || !self.group_state.contains_group(current) {
                return Ok(ResolvedRoute {
                    initial_target: target.to_string(),
                    terminal: current.to_string(),
                    chain,
                });
            }

            let Some(next) = self.group_state.active_member(current) else {
                chain.push("DIRECT".to_string());
                return Ok(ResolvedRoute {
                    initial_target: target.to_string(),
                    terminal: "DIRECT".to_string(),
                    chain,
                });
            };
            current = next;
        }
    }

    /// Resolves `target` for a specific flow, supporting `load-balance` groups.
    pub fn resolve_target_for_flow(
        &mut self,
        target: &str,
        flow_key: Option<&str>,
    ) -> Result<ResolvedRoute, RouterError> {
        let mut chain = Vec::with_capacity(4);
        let mut visited: HashSet<String> = HashSet::new();
        let mut current = target.to_string();

        loop {
            if chain.len() >= MAX_ROUTE_DEPTH {
                chain.push(current);
                return Err(RouterError::MaxDepthExceeded {
                    max_depth: MAX_ROUTE_DEPTH,
                    chain,
                });
            }
            if !visited.insert(current.clone()) {
                chain.push(current);
                return Err(RouterError::CycleDetected { chain });
            }
            chain.push(current.clone());

            if is_builtin_terminal(&current) || !self.group_state.contains_group(&current) {
                return Ok(ResolvedRoute {
                    initial_target: target.to_string(),
                    terminal: current,
                    chain,
                });
            }

            let Some(next) = self.group_state.next_member_for_flow(&current, flow_key) else {
                chain.push("DIRECT".to_string());
                return Ok(ResolvedRoute {
                    initial_target: target.to_string(),
                    terminal: "DIRECT".to_string(),
                    chain,
                });
            };
            current = next;
        }
    }

    /// Evaluates Clash rules on `cfg` and resolves the matched target into a full proxy chain.
    pub fn resolve_for_context(
        &self,
        cfg: &CompiledConfig,
        ctx: &MatchContext<'_>,
    ) -> Result<ResolvedRoute, RouterError> {
        if self.mode.eq_ignore_ascii_case("direct") {
            return Ok(ResolvedRoute {
                initial_target: "DIRECT".to_string(),
                chain: vec!["DIRECT".to_string()],
                terminal: "DIRECT".to_string(),
            });
        }
        if self.mode.eq_ignore_ascii_case("global") {
            if self.group_state.contains_group("GLOBAL") {
                return self.resolve_target("GLOBAL");
            }
            if let Some(first_visible) = self.visible_groups(false, None).first() {
                return self.resolve_target(&first_visible.name);
            }
            return Ok(ResolvedRoute {
                initial_target: "DIRECT".to_string(),
                chain: vec!["DIRECT".to_string()],
                terminal: "DIRECT".to_string(),
            });
        }

        let target = cfg.match_target(ctx);
        self.resolve_target(target)
    }

    /// Returns `true` if `name` is a known leaf proxy or built-in terminal (`DIRECT`/`REJECT`).
    pub fn is_known_terminal(&self, name: &str) -> bool {
        is_builtin_terminal(name) || self.known_proxies.contains(name)
    }
}

fn is_builtin_terminal(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT")
        || name.eq_ignore_ascii_case("REJECT")
        || name.eq_ignore_ascii_case("REJECT-DROP")
        || name.eq_ignore_ascii_case("PASS")
}

/// Metadata supplied when opening a tracked connection (strictly zero secrets).
#[derive(Debug, Clone)]
pub struct NewConnectionMeta {
    pub network: String,
    pub domain: Option<String>,
    pub dst_addr: String,
    pub rule_target: String,
    pub proxy_chain: Vec<String>,
    pub proxy: String,
    pub started_at_secs: u64,
}

/// Telemetry record for a single active or recently closed connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedConnection {
    pub id: u64,
    pub network: String,
    pub domain: Option<String>,
    pub dst_addr: String,
    pub rule_target: String,
    pub proxy_chain: Vec<String>,
    pub proxy: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub active: bool,
    pub started_at_secs: u64,
    pub closed_at_secs: Option<u64>,
}

/// Exportable snapshot for Flutter UI `CONNECTIONS` view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionsSnapshot {
    pub active_count: usize,
    pub recent_count: usize,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub active: Vec<TrackedConnection>,
    pub recent: Vec<TrackedConnection>,
}

/// Bounded ring-buffer connection tracker recording active and recent flows with zero secrets.
#[derive(Debug, Clone)]
pub struct ConnectionTracker {
    next_id: u64,
    max_active: usize,
    max_recent: usize,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
    active: HashMap<u64, TrackedConnection>,
    active_order: VecDeque<u64>,
    recent: VecDeque<TrackedConnection>,
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RECENT_CONNECTIONS)
    }
}

impl ConnectionTracker {
    pub fn new(max_recent: usize) -> Self {
        Self::with_limits(DEFAULT_MAX_ACTIVE_CONNECTIONS, max_recent)
    }

    pub fn with_limits(max_active: usize, max_recent: usize) -> Self {
        Self {
            next_id: 1,
            max_active: max_active.max(1),
            max_recent: max_recent.max(1),
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            active: HashMap::new(),
            active_order: VecDeque::new(),
            recent: VecDeque::new(),
        }
    }

    pub fn open_connection(&mut self, meta: NewConnectionMeta) -> u64 {
        if self.active.len() >= self.max_active {
            while let Some(oldest_id) = self.active_order.pop_front() {
                if let Some(mut evicted) = self.active.remove(&oldest_id) {
                    evicted.active = false;
                    evicted.closed_at_secs = Some(meta.started_at_secs);
                    self.push_recent(evicted);
                    break;
                }
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let conn = TrackedConnection {
            id,
            network: meta.network.to_ascii_lowercase(),
            domain: meta.domain.and_then(|d| sanitize_hostname(&d)),
            dst_addr: meta.dst_addr,
            rule_target: meta.rule_target,
            proxy_chain: meta.proxy_chain,
            proxy: meta.proxy,
            rx_bytes: 0,
            tx_bytes: 0,
            active: true,
            started_at_secs: meta.started_at_secs,
            closed_at_secs: None,
        };
        self.active.insert(id, conn);
        self.active_order.push_back(id);
        id
    }

    pub fn add_traffic(&mut self, id: u64, rx_delta: u64, tx_delta: u64) {
        self.total_rx_bytes = self.total_rx_bytes.saturating_add(rx_delta);
        self.total_tx_bytes = self.total_tx_bytes.saturating_add(tx_delta);
        if let Some(conn) = self.active.get_mut(&id) {
            conn.rx_bytes = conn.rx_bytes.saturating_add(rx_delta);
            conn.tx_bytes = conn.tx_bytes.saturating_add(tx_delta);
        }
    }

    pub fn close_connection(&mut self, id: u64, now_secs: u64) {
        if let Some(mut conn) = self.active.remove(&id) {
            conn.active = false;
            conn.closed_at_secs = Some(now_secs);
            self.push_recent(conn);
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn recent_count(&self) -> usize {
        self.recent.len()
    }

    pub fn snapshot(&self, limit: usize) -> ConnectionsSnapshot {
        let cap = limit.max(1);
        let mut active: Vec<TrackedConnection> = self.active.values().cloned().collect();
        active.sort_by_key(|a| std::cmp::Reverse(a.id));
        active.truncate(cap);

        let recent: Vec<TrackedConnection> = self.recent.iter().rev().take(cap).cloned().collect();

        ConnectionsSnapshot {
            active_count: self.active.len(),
            recent_count: self.recent.len(),
            total_rx_bytes: self.total_rx_bytes,
            total_tx_bytes: self.total_tx_bytes,
            active,
            recent,
        }
    }

    pub fn snapshot_json(&self, limit: usize) -> Result<String, serde_json::Error> {
        serde_json::to_string(&self.snapshot(limit))
    }

    fn push_recent(&mut self, conn: TrackedConnection) {
        if self.recent.len() >= self.max_recent {
            self.recent.pop_front();
        }
        self.recent.push_back(conn);
    }
}

/// Strips schemes, userinfo credentials (`user:pass@`), and URL path/query parameters
/// so connection logs never store accidental URL secrets.
fn sanitize_hostname(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at;
    }
    if let Some((host_port, _)) = s.split_once('/') {
        s = host_port;
    }
    if let Some((host_only, _)) = s.split_once('?') {
        s = host_only;
    }
    let clean = s.trim().trim_end_matches('.');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_YAML: &str = r#"
mode: rule
proxies:
  - name: "HK-VLESS"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
  - name: "US-HY2"
    type: hysteria2
    server: 5.6.7.8
    port: 443
    password: secret-not-logged
proxy-groups:
  - name: "SceneMain"
    type: select
    proxies: ["AutoHidden", "DIRECT"]
  - name: "AutoHidden"
    type: url-test
    hidden: true
    proxies: ["HK-VLESS", "US-HY2"]
rules:
  - DOMAIN-SUFFIX,openai.com,SceneMain
  - MATCH,DIRECT
"#;

    #[test]
    fn routing_graph_resolves_nested_chains_and_manual_select() {
        let cfg = CompiledConfig::from_yaml_str(SAMPLE_YAML).unwrap();
        let mut graph = RoutingGraph::from_config(&cfg);

        let ctx = MatchContext {
            domain: Some("api.openai.com"),
            dst_port: 443,
            network: "tcp",
            ..Default::default()
        };
        let resolved = graph.resolve_for_context(&cfg, &ctx).unwrap();
        assert_eq!(resolved.chain, vec!["SceneMain", "AutoHidden", "HK-VLESS"]);
        assert_eq!(resolved.terminal, "HK-VLESS");

        // Visibility filtering
        assert_eq!(graph.visible_groups(false, None).len(), 1);
        assert_eq!(graph.visible_groups(true, None).len(), 2);

        // Manual select override
        graph.select_proxy("SceneMain", "DIRECT").unwrap();
        let resolved_direct = graph.resolve_for_context(&cfg, &ctx).unwrap();
        assert_eq!(resolved_direct.chain, vec!["SceneMain", "DIRECT"]);
        assert!(resolved_direct.is_direct());

        // Reload preserves valid manual selection
        graph.reload_from_config(&cfg);
        assert_eq!(
            graph.resolve_target("SceneMain").unwrap().terminal,
            "DIRECT"
        );
    }

    #[test]
    fn routing_graph_detects_cycles() {
        let cyclic_yaml = r#"
mode: rule
proxy-groups:
  - name: "GroupA"
    type: select
    proxies: ["GroupB"]
  - name: "GroupB"
    type: select
    proxies: ["GroupA"]
rules:
  - MATCH,GroupA
"#;
        let cfg = CompiledConfig::from_yaml_str(cyclic_yaml).unwrap();
        let graph = RoutingGraph::from_config(&cfg);
        let err = graph.resolve_target("GroupA").unwrap_err();
        assert!(matches!(err, RouterError::CycleDetected { .. }));
    }

    #[test]
    fn connection_tracker_is_bounded_and_sanitizes_domains() {
        let mut tracker = ConnectionTracker::with_limits(4, 2);
        let id1 = tracker.open_connection(NewConnectionMeta {
            network: "TCP".into(),
            domain: Some("https://user:supersecret@api.openai.com/v1/chat?key=leak".into()),
            dst_addr: "198.18.0.2:443".into(),
            rule_target: "SceneMain".into(),
            proxy_chain: vec!["SceneMain".into(), "AutoHidden".into(), "HK-VLESS".into()],
            proxy: "HK-VLESS".into(),
            started_at_secs: 100,
        });
        tracker.add_traffic(id1, 1024, 512);
        let snap_active = tracker.snapshot(10);
        assert_eq!(snap_active.active_count, 1);
        assert_eq!(
            snap_active.active[0].domain.as_deref(),
            Some("api.openai.com")
        );
        let json = tracker.snapshot_json(10).unwrap();
        assert!(!json.contains("supersecret"));
        assert!(!json.contains("key=leak"));

        tracker.close_connection(id1, 105);
        for i in 0..4u64 {
            let id = tracker.open_connection(NewConnectionMeta {
                network: "udp".into(),
                domain: Some(format!("host{i}.example.com")),
                dst_addr: "1.1.1.1:443".into(),
                rule_target: "DIRECT".into(),
                proxy_chain: vec!["DIRECT".into()],
                proxy: "DIRECT".into(),
                started_at_secs: 110 + i,
            });
            tracker.close_connection(id, 111 + i);
        }
        // Ring buffer strictly bounded to max_recent = 2
        let snap = tracker.snapshot(10);
        assert_eq!(snap.active_count, 0);
        assert_eq!(snap.recent_count, 2);
        assert_eq!(snap.total_rx_bytes, 1024);
        assert_eq!(snap.total_tx_bytes, 512);
    }
}

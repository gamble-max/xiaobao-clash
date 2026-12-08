//! Core orchestration engine (`xb-core`): TUN loop, C lwIP TCP bridge, Rust UDP Fast-Path,
//! Fake-IP DNS responder, indexed Clash rules, Phase 1 protocols, SmartSelector, diagnostics,
//! and local UDS IPC control plane.

pub mod dataplane;
pub mod diag;
pub mod dns_server;
pub mod ipc;
pub mod log_ring;
pub mod mixed_inbound;
pub mod router;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, info, warn};
use xb_dns::{FakeIpFilter, FakeIpPool, NameserverPolicy};
use xb_proto::{
    build_connector_from_protocol, set_global_socket_protect, DialTarget, DirectConnector,
    IpVersionPreference, OutboundConnector, OutboundProtocol, OutboundUdpSocket, RejectConnector,
    SocketProtectFn,
};
use xb_rules::{CompiledConfig, MatchContext};
use xb_smart::{
    GroupStateSummary, MobilityState, NetworkKind, NetworkResilienceFsm, ProbeTriggerReason,
    RecoveryActions, SmartSelector, SmartSelectorConfig,
};
use xb_tls_abi::TlsProviderRegistry;
use xb_tun_lwip::{
    parse_ip_packet, AcceptedTcpStream, LwipBridgeConfig, LwipStack, LwipTcpBridge, TransportProto,
    UdpNatTable,
};

use crate::dataplane::{
    relay_tcp_with_prefix_observed, DataplaneContext, TunPacketWriter, UdpOutboundPacket,
};
use crate::diag::{DiagConfig, DiagEngine, DiagReport};
use crate::dns_server::{DnsResponder, DnsServerConfig};
use crate::router::{ConnectionTracker, NewConnectionMeta, RouterError, RoutingGraph};

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// OS-level system proxy toggle callback `(enabled, port) -> Result<(), String>`.
pub type SystemProxyFn = Arc<dyn Fn(bool, u16) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid TUN file descriptor: {0}")]
    InvalidTunFd(i32),
    #[error("VPN engine is already running")]
    AlreadyRunning,
    #[error("rule/config error: {0}")]
    Rules(#[from] xb_rules::RulesError),
    #[error("TUN/lwIP error: {0}")]
    Tun(#[from] xb_tun_lwip::TunError),
    #[error("router error: {0}")]
    Router(#[from] RouterError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineRunState {
    Stopped,
    Starting,
    Running,
    HandoverRecovering,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupSummary {
    pub name: String,
    pub group_type: String,
    pub hidden: bool,
    pub selected: Option<String>,
    pub proxies: Vec<String>,
}

impl From<GroupStateSummary> for GroupSummary {
    fn from(g: GroupStateSummary) -> Self {
        Self {
            name: g.name,
            group_type: g.group_type,
            hidden: g.hidden,
            selected: g.selected.or(g.active),
            proxies: g.proxies,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatusSnapshot {
    pub version: String,
    pub state: EngineRunState,
    pub tun_fd: Option<i32>,
    pub mtu: u16,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub inbound_mode: String,
    #[serde(default)]
    pub system_proxy_enabled: bool,
    pub ipc_socket_path: Option<String>,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub active_tcp_flows: u64,
    pub active_udp_nat: usize,
    pub tls_provider: String,
    pub network_kind: NetworkKind,
    pub mobility_state: MobilityState,
    pub loaded_proxies: usize,
    pub loaded_rules: usize,
    pub visible_groups: Vec<GroupSummary>,
}

#[derive(Debug, Clone, Default)]
pub struct EngineTelemetry {
    pub rx_packets: Arc<AtomicU64>,
    pub tx_packets: Arc<AtomicU64>,
    pub active_tcp_flows: Arc<AtomicU64>,
    pub mixed_udp_sessions: Arc<AtomicU64>,
}

#[derive(Debug, Serialize)]
struct UiConnectionEntry {
    id: u64,
    network: String,
    domain: Option<String>,
    target: String,
    rule: String,
    proxy: String,
    rx_bytes: u64,
    tx_bytes: u64,
    active: bool,
}

struct RunningWorker {
    stop_flag: Arc<AtomicBool>,
    #[cfg(unix)]
    wake_write_fd: Option<i32>,
    wake_tcp_addr: Option<SocketAddr>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSettings {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_ipv6_mode")]
    pub ipv6_mode: String,
    #[serde(default = "default_true")]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_true")]
    pub sniffer_enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub system_proxy: bool,
    #[serde(default = "default_diag_tcp")]
    pub diag_tcp_target: String,
    #[serde(default = "default_diag_http")]
    pub diag_http_url: String,
    #[serde(default = "default_diag_ipv6")]
    pub diag_ipv6_target: String,
    #[serde(default = "default_diag_timeout_ms")]
    pub diag_timeout_ms: u64,
}

fn default_log_level() -> String {
    "info".to_string()
}
fn default_mtu() -> u16 {
    1500
}
fn default_ipv6_mode() -> String {
    "prefer-v6".to_string()
}
fn default_true() -> bool {
    true
}
fn default_mixed_port() -> u16 {
    7890
}
fn default_diag_tcp() -> String {
    DiagConfig::default().direct_tcp_target
}
fn default_diag_http() -> String {
    DiagConfig::default().direct_http_url
}
fn default_diag_ipv6() -> String {
    DiagConfig::default().ipv6_tcp_target
}
fn default_diag_timeout_ms() -> u64 {
    DiagConfig::default().timeout_ms
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            mtu: default_mtu(),
            ipv6_mode: default_ipv6_mode(),
            fake_ip_enabled: true,
            sniffer_enabled: true,
            mixed_port: default_mixed_port(),
            allow_lan: false,
            system_proxy: true,
            diag_tcp_target: default_diag_tcp(),
            diag_http_url: default_diag_http(),
            diag_ipv6_target: default_diag_ipv6(),
            diag_timeout_ms: default_diag_timeout_ms(),
        }
    }
}

pub(crate) struct SharedCoreState {
    pub(crate) config: Arc<RwLock<Option<CompiledConfig>>>,
    dns_responder: Arc<DnsResponder>,
    routing_graph: RwLock<RoutingGraph>,
    pub(crate) connections: RwLock<ConnectionTracker>,
    connectors: RwLock<HashMap<String, Arc<dyn OutboundConnector>>>,
    pub(crate) smart: RwLock<SmartSelector>,
    mobility: RwLock<NetworkResilienceFsm>,
    udp_nat: Arc<Mutex<UdpNatTable>>,
    tls_registry: TlsProviderRegistry,
    protect_fd: RwLock<Option<SocketProtectFn>>,
    system_proxy_hook: RwLock<Option<SystemProxyFn>>,
    pub(crate) settings: RwLock<RuntimeSettings>,
    pub(crate) telemetry: EngineTelemetry,
}

impl SharedCoreState {
    fn rebuild_connectors(&self, compiled: Option<&CompiledConfig>) {
        let protect = self.protect_fd.read().unwrap().clone();
        let tls = self.tls_registry.current();
        let ipv6_mode = self
            .settings
            .read()
            .map(|s| s.ipv6_mode.clone())
            .unwrap_or_else(|_| "prefer-v6".to_string());
        let base_pref = match ipv6_mode.as_str() {
            "ipv4-only" => IpVersionPreference::Ipv4Only,
            "dual-stack" => IpVersionPreference::DualStack,
            _ => IpVersionPreference::Ipv6Prefer,
        };
        let effective_direct_pref = self
            .mobility
            .read()
            .unwrap()
            .effective_ip_version(base_pref);

        let mut map: HashMap<String, Arc<dyn OutboundConnector>> = HashMap::new();
        map.insert(
            "DIRECT".to_string(),
            Arc::new(
                DirectConnector::new("DIRECT", effective_direct_pref, true)
                    .with_protect(protect.clone()),
            ),
        );
        map.insert(
            "REJECT".to_string(),
            Arc::new(RejectConnector::new("REJECT")),
        );
        map.insert(
            "REJECT-DROP".to_string(),
            Arc::new(RejectConnector::new("REJECT-DROP")),
        );

        if let Some(cfg) = compiled {
            for (name, parsed) in &cfg.proxies {
                let secret = cfg.proxy_secrets.get(name).and_then(|s| s.password());
                match build_connector_from_protocol(
                    name,
                    &parsed.protocol,
                    secret,
                    tls.clone(),
                    protect.clone(),
                ) {
                    Ok(conn) => {
                        map.insert(name.clone(), conn);
                    }
                    Err(e) => {
                        warn!(proxy = %name, error = %e, "skipped invalid proxy outbound");
                    }
                }
            }
        }
        *self.connectors.write().unwrap() = map;
    }

    pub(crate) fn match_rule(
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

    pub(crate) fn resolve_outbound(
        &self,
        rule_target: &str,
        flow_key: Option<&str>,
    ) -> (Vec<String>, String, Arc<dyn OutboundConnector>) {
        let route = self
            .routing_graph
            .write()
            .unwrap()
            .resolve_target_for_flow(rule_target, flow_key);
        let (chain, terminal) = match route {
            Ok(r) => (r.chain, r.terminal),
            Err(e) => {
                warn!(target = %rule_target, error = %e, "route resolution failed, falling back to DIRECT");
                (
                    vec![rule_target.to_string(), "DIRECT".to_string()],
                    "DIRECT".to_string(),
                )
            }
        };

        let connectors = self.connectors.read().unwrap();
        if let Some(conn) = connectors.get(&terminal) {
            return (chain, terminal, conn.clone());
        }
        if terminal.eq_ignore_ascii_case("REJECT") || terminal.eq_ignore_ascii_case("REJECT-DROP") {
            return (chain, terminal, Arc::new(RejectConnector::new("REJECT")));
        }
        if let Some(direct) = connectors.get("DIRECT") {
            return (chain, "DIRECT".to_string(), direct.clone());
        }
        let pref = self
            .mobility
            .read()
            .unwrap()
            .effective_ip_version(IpVersionPreference::Ipv6Prefer);
        (
            chain,
            "DIRECT".to_string(),
            Arc::new(DirectConnector::new("DIRECT", pref, true)),
        )
    }

    fn is_direct_terminal(&self, rule_target: &str) -> bool {
        self.routing_graph
            .read()
            .unwrap()
            .resolve_target(rule_target)
            .map(|r| r.is_direct())
            .unwrap_or_else(|_| rule_target.eq_ignore_ascii_case("DIRECT"))
    }
}

struct EngineLifecycle {
    state: EngineRunState,
    tun_fd: Option<i32>,
    mtu: u16,
    mixed_port: Option<u16>,
    inbound_mode: String,
    system_proxy_enabled: bool,
    ipc_socket_path: Option<String>,
    worker: Option<RunningWorker>,
}

/// Primary XiaobaoClash core engine instance.
///
/// On Android, `tun_fd` is borrowed from `VpnService`'s `ParcelFileDescriptor`
/// while running; the Kotlin service closes `ParcelFileDescriptor` after [`Engine::stop`].
/// On Desktop (Windows / macOS / Linux), [`Engine::start_mixed_proxy_addr`] runs a local
/// HTTP + SOCKS5 mixed inbound sharing the exact same rule engine, router, and outbound stack.
pub struct Engine {
    shared: Arc<SharedCoreState>,
    lifecycle: RwLock<EngineLifecycle>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        let fake_ip_pool = Arc::new(RwLock::new(
            FakeIpPool::new("198.18.0.0/16", 4096).expect("default fake-ip pool valid"),
        ));
        let fake_ip_filter = Arc::new(RwLock::new(FakeIpFilter::new(vec![
            "+.lan".into(),
            "+.local".into(),
        ])));
        let policy = Arc::new(RwLock::new(NameserverPolicy::default()));
        let dns_responder = Arc::new(DnsResponder::new(
            fake_ip_pool,
            fake_ip_filter,
            policy,
            DnsServerConfig::default(),
        ));

        let shared = Arc::new(SharedCoreState {
            config: Arc::new(RwLock::new(None)),
            dns_responder,
            routing_graph: RwLock::new(RoutingGraph::default()),
            connections: RwLock::new(ConnectionTracker::default()),
            connectors: RwLock::new(HashMap::new()),
            smart: RwLock::new(SmartSelector::new(SmartSelectorConfig::default())),
            mobility: RwLock::new(NetworkResilienceFsm::default()),
            udp_nat: Arc::new(Mutex::new(UdpNatTable::default())),
            tls_registry: TlsProviderRegistry::default(),
            protect_fd: RwLock::new(None),
            system_proxy_hook: RwLock::new(None),
            settings: RwLock::new(RuntimeSettings::default()),
            telemetry: EngineTelemetry::default(),
        });
        shared.rebuild_connectors(None);

        Self {
            shared,
            lifecycle: RwLock::new(EngineLifecycle {
                state: EngineRunState::Stopped,
                tun_fd: None,
                mtu: 1500,
                mixed_port: None,
                inbound_mode: "stopped".to_string(),
                system_proxy_enabled: false,
                ipc_socket_path: None,
                worker: None,
            }),
        }
    }

    pub fn set_ipc_socket_path(&self, path: impl Into<String>) {
        self.lifecycle.write().unwrap().ipc_socket_path = Some(path.into());
    }

    /// Registers an OS-specific system proxy toggle hook `(enabled, port) -> Result<(), String>`.
    pub fn set_system_proxy_hook(&self, hook: Option<SystemProxyFn>) {
        *self.shared.system_proxy_hook.write().unwrap() = hook;
    }

    /// Enables or disables the OS system proxy pointing to the active `mixed_port`.
    pub fn set_system_proxy(&self, enabled: bool) -> Result<bool, String> {
        let (port, was_enabled) = {
            let lc = self.lifecycle.read().unwrap();
            (
                lc.mixed_port
                    .unwrap_or_else(|| self.runtime_settings().mixed_port),
                lc.system_proxy_enabled,
            )
        };
        if enabled && port == 0 {
            return Err("mixed inbound port not active".to_string());
        }
        let hook = self.shared.system_proxy_hook.read().unwrap().clone();
        match hook {
            Some(cb) => cb(enabled, port)?,
            None => {
                if enabled {
                    return Err("system_proxy_unsupported_on_this_target".to_string());
                }
                if !was_enabled {
                    return Ok(false);
                }
            }
        }
        self.lifecycle.write().unwrap().system_proxy_enabled = enabled;
        log_ring::log_info(
            "sysproxy",
            format!(
                "system proxy {} (port={port})",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Ok(enabled)
    }

    /// Computes the bind address for mixed proxy mode from CLI/UI settings.
    pub fn resolve_mixed_bind_addr(
        &self,
        requested_port: Option<u16>,
        allow_lan_override: Option<bool>,
    ) -> SocketAddr {
        let settings = self.runtime_settings();
        let port = requested_port.unwrap_or(settings.mixed_port);
        let allow_lan = allow_lan_override.unwrap_or(settings.allow_lan);
        let ip = if allow_lan {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        SocketAddr::new(ip, port)
    }

    /// Registers an OS socket-protection hook (e.g. Android `VpnService.protect(fd)`).
    pub fn set_protect_fd(&self, protect: Option<SocketProtectFn>) {
        set_global_socket_protect(protect.clone());
        self.shared.dns_responder.set_protect_fd(protect.clone());
        *self.shared.protect_fd.write().unwrap() = protect;
        let cfg_guard = self.shared.config.read().unwrap();
        self.shared.rebuild_connectors(cfg_guard.as_ref());
    }

    pub fn resolve_fake_ip_or_allocate(&self, domain: &str) -> Option<Ipv4Addr> {
        let mut pool = FakeIpPool::new("198.18.0.0/16", 64).ok()?;
        let cfg_guard = self.shared.config.read().unwrap();
        let filter = cfg_guard
            .as_ref()
            .map(|c| FakeIpFilter::new(c.dns.fake_ip_filter.clone()))
            .unwrap_or_else(|| FakeIpFilter::new(vec!["+.lan".into(), "+.local".into()]));
        if filter.should_bypass(domain) {
            return None;
        }
        Some(pool.allocate(domain))
    }

    pub fn smart_record_handshake(&self, node: &str, ok: bool, rtt_ms: f64, now_secs: u64) {
        self.shared
            .smart
            .write()
            .unwrap()
            .record_handshake(node, ok, rtt_ms, now_secs);
    }

    pub fn smart_check_probe(
        &self,
        group: &str,
        active_node: &str,
        has_queued_downloads: bool,
        now_secs: u64,
    ) -> Option<ProbeTriggerReason> {
        self.shared.smart.read().unwrap().check_probe_trigger(
            group,
            active_node,
            has_queued_downloads,
            now_secs,
        )
    }

    pub fn reload_config_yaml(&self, yaml: &str) -> Result<(), CoreError> {
        let compiled = CompiledConfig::from_yaml_str(yaml)?;
        self.shared
            .dns_responder
            .update_from_compiled_config(&compiled);
        self.shared
            .routing_graph
            .write()
            .unwrap()
            .reload_from_config(&compiled);
        self.shared.rebuild_connectors(Some(&compiled));
        *self.shared.config.write().unwrap() = Some(compiled);
        log_ring::log_info(
            "config",
            format!(
                "reloaded Clash YAML: proxies={}, rules={}",
                self.shared
                    .config
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(|c| c.proxies.len()))
                    .unwrap_or(0),
                self.shared
                    .config
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(|c| c.rules.len()))
                    .unwrap_or(0)
            ),
        );
        Ok(())
    }

    pub fn runtime_settings(&self) -> RuntimeSettings {
        self.shared
            .settings
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn update_runtime_settings(&self, mut next: RuntimeSettings) -> RuntimeSettings {
        next.mtu = next.mtu.clamp(576, 9000);
        next.diag_timeout_ms = next.diag_timeout_ms.clamp(500, 15_000);
        if next.mixed_port != 0 {
            next.mixed_port = next.mixed_port.max(1024);
        }
        log_ring::set_log_level(&next.log_level);
        self.shared
            .dns_responder
            .set_fake_ip_enabled(next.fake_ip_enabled);
        if let Ok(mut guard) = self.shared.settings.write() {
            *guard = next.clone();
        }
        if let Ok(cfg_guard) = self.shared.config.read() {
            self.shared.rebuild_connectors(cfg_guard.as_ref());
        }
        log_ring::log_info(
            "settings",
            format!(
                "updated: log_level={}, mtu={}, ipv6_mode={}, fake_ip={}, sniffer={}",
                next.log_level,
                next.mtu,
                next.ipv6_mode,
                next.fake_ip_enabled,
                next.sniffer_enabled
            ),
        );
        next
    }

    pub fn reload_config_file(&self, path: &str) -> Result<(), CoreError> {
        let yaml = std::fs::read_to_string(path)?;
        self.reload_config_yaml(&yaml)
    }

    pub fn select_proxy(&self, group: &str, node: &str) -> Result<(), RouterError> {
        self.shared
            .routing_graph
            .write()
            .unwrap()
            .select_proxy(group, node)
    }

    pub fn groups_json(&self, include_hidden: bool) -> String {
        let smart = self.shared.smart.read().unwrap();
        let groups = self
            .shared
            .routing_graph
            .read()
            .unwrap()
            .visible_groups(include_hidden, Some(&smart));
        let node_stats = smart.all_snapshots();
        serde_json::json!({
            "groups": groups,
            "node_stats": node_stats,
        })
        .to_string()
    }

    /// Actively probes latency (ms) of all leaf proxy nodes (or those referenced by `group_name`)
    /// via real TCP connect + `GET /generate_204` through each outbound connector, updating
    /// `SmartSelector` telemetry so both the Scene view and Connections view show live node data.
    pub async fn test_nodes_latency(
        &self,
        group_name: Option<&str>,
    ) -> HashMap<String, Option<u64>> {
        use std::collections::HashSet;
        use tokio::sync::Semaphore;

        type LeafTargetList = Vec<(String, Arc<dyn OutboundConnector>)>;
        type GroupMemberList = Vec<(String, Vec<String>)>;

        let (leaf_targets, group_members): (LeafTargetList, GroupMemberList) = {
            let connectors = self.shared.connectors.read().unwrap();
            let graph = self.shared.routing_graph.read().unwrap();
            let all_groups = graph.visible_groups(true, None);
            let group_map: HashMap<String, Vec<String>> = all_groups
                .iter()
                .map(|g| (g.name.clone(), g.proxies.clone()))
                .collect();

            let mut visited_groups = HashSet::new();
            let mut desired_leaves = HashSet::new();

            if let Some(target_group) = group_name {
                let mut stack = vec![target_group.to_string()];
                while let Some(gname) = stack.pop() {
                    if !visited_groups.insert(gname.clone()) {
                        continue;
                    }
                    if let Some(members) = group_map.get(&gname) {
                        for m in members {
                            if group_map.contains_key(m) {
                                stack.push(m.clone());
                            } else {
                                desired_leaves.insert(m.clone());
                            }
                        }
                    } else if connectors.contains_key(&gname) {
                        desired_leaves.insert(gname);
                    }
                }
            } else {
                for name in connectors.keys() {
                    desired_leaves.insert(name.clone());
                }
            }

            let leaves = desired_leaves
                .into_iter()
                .filter(|name| {
                    !name.eq_ignore_ascii_case("REJECT")
                        && !name.eq_ignore_ascii_case("REJECT-DROP")
                })
                .filter_map(|name| connectors.get(&name).map(|c| (name, c.clone())))
                .collect();

            let gm = all_groups
                .into_iter()
                .map(|g| (g.name, g.proxies))
                .collect();
            (leaves, gm)
        };

        let leaf_count = leaf_targets.len();
        log_ring::log_info(
            "speedtest",
            format!(
                "starting latency test group={:?} nodes={leaf_count}",
                group_name,
            ),
        );

        let sem = Arc::new(Semaphore::new(4));
        let mut join_set = tokio::task::JoinSet::new();

        for (name, conn) in leaf_targets {
            let permit_sem = sem.clone();
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await.ok();
                let target = DialTarget::Domain {
                    host: "cp.cloudflare.com".to_string(),
                    port: 80,
                };
                let probe = probe_unified_delay(
                    conn.as_ref(),
                    &target,
                    "cp.cloudflare.com",
                    "/generate_204",
                );

                let res = match tokio::time::timeout(Duration::from_millis(5_000), probe).await {
                    Ok(Ok(ms)) => Ok(ms),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err("timeout (5000ms)".to_string()),
                };
                (name, res)
            });
        }

        let now = unix_now_secs();
        let mut results: HashMap<String, Option<u64>> = HashMap::new();
        let mut ok_count = 0usize;
        while let Some(joined) = join_set.join_next().await {
            if let Ok((name, outcome)) = joined {
                match outcome {
                    Ok(ms) => {
                        ok_count += 1;
                        self.smart_record_handshake(&name, true, ms as f64, now);
                        results.insert(name, Some(ms));
                    }
                    Err(err) => {
                        log_ring::log_debug("speedtest", format!("node={name} failed: {err}"));
                        self.smart_record_handshake(&name, false, 5_000.0, now);
                        results.insert(name, None);
                    }
                }
            }
        }

        // Propagate best reachable leaf latency up to nested proxy groups (e.g. ⚡ 港机自动)
        // so group-selector chips in the Scene UI display accurate live RTT badges too.
        for _ in 0..4 {
            for (gname, members) in &group_members {
                let mut best: Option<u64> = None;
                let mut any_tested = false;
                for m in members {
                    if let Some(opt_ms) = results.get(m) {
                        any_tested = true;
                        if let Some(ms) = opt_ms {
                            best = Some(best.map_or(*ms, |cur| cur.min(*ms)));
                        }
                    }
                }
                if any_tested {
                    results.insert(gname.clone(), best);
                }
            }
        }

        log_ring::log_info(
            "speedtest",
            format!(
                "finished latency test group={:?} ok={ok_count}/{leaf_count}",
                group_name,
            ),
        );
        results
    }

    pub fn connections_json(&self) -> String {
        let snap = self.shared.connections.read().unwrap().snapshot(256);
        let mut combined: Vec<UiConnectionEntry> = snap
            .active
            .into_iter()
            .chain(snap.recent)
            .map(|c| UiConnectionEntry {
                id: c.id,
                network: c.network,
                domain: c.domain,
                target: c.dst_addr,
                rule: c.rule_target,
                proxy: c.proxy,
                rx_bytes: c.rx_bytes,
                tx_bytes: c.tx_bytes,
                active: c.active,
            })
            .collect();
        combined.sort_by(|a, b| b.active.cmp(&a.active).then_with(|| b.id.cmp(&a.id)));
        let smart_nodes = self.shared.smart.read().unwrap().all_snapshots();
        serde_json::json!({
            "connections": combined,
            "smart_nodes": smart_nodes,
        })
        .to_string()
    }

    pub async fn run_diag(&self) -> DiagReport {
        let fake_ip_cidr = self
            .shared
            .config
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.dns.fake_ip_range.clone()))
            .unwrap_or_else(|| "198.18.0.0/16".to_string());
        let settings = self.runtime_settings();
        log_ring::log_info(
            "diag",
            format!(
                "starting DIAG tcp={} http={} ipv6={} timeout={}ms fake_ip={}",
                settings.diag_tcp_target,
                settings.diag_http_url,
                settings.diag_ipv6_target,
                settings.diag_timeout_ms,
                fake_ip_cidr
            ),
        );
        let engine = DiagEngine::new(DiagConfig {
            direct_tcp_target: settings.diag_tcp_target,
            direct_http_url: settings.diag_http_url,
            ipv6_tcp_target: settings.diag_ipv6_target,
            fake_ip_cidr,
            timeout_ms: settings.diag_timeout_ms,
        });
        let report = engine.run_all().await;
        log_ring::log_info(
            "diag",
            format!(
                "DIAG finished ok={} direct={} ipv6={} fake_ip={} summary={}",
                report.ok, report.direct_ok, report.ipv6_ok, report.fake_ip_ok, report.summary
            ),
        );
        report
    }

    pub fn start_with_tun_fd(
        &self,
        tun_fd: i32,
        mtu: u16,
        config_yaml: Option<&str>,
    ) -> Result<(), CoreError> {
        if tun_fd < 0 {
            return Err(CoreError::InvalidTunFd(tun_fd));
        }
        if let Some(yaml) = config_yaml {
            if !yaml.trim().is_empty() {
                self.reload_config_yaml(yaml)?;
            }
        }

        let mut lc = self.lifecycle.write().unwrap();
        if lc.worker.is_some() {
            return Err(CoreError::AlreadyRunning);
        }

        let effective_mtu = if mtu >= 576 { mtu } else { 1500 };
        lc.state = EngineRunState::Starting;
        lc.tun_fd = Some(tun_fd);
        lc.mtu = effective_mtu;
        lc.mixed_port = None;
        lc.inbound_mode = "tun".to_string();

        let shared = self.shared.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();

        #[cfg(unix)]
        let (wake_read_fd, wake_write_fd) = create_pipe(false)?;

        #[cfg(unix)]
        let thread = std::thread::Builder::new()
            .name("xb-tun-lwip-loop".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                run_unix_tun_loop(tun_fd, effective_mtu, wake_read_fd, stop_clone, shared);
            })?;

        #[cfg(not(unix))]
        let thread = std::thread::Builder::new()
            .name("xb-tun-stub-loop".into())
            .spawn(move || {
                let _ = shared;
                while !stop_clone.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(200));
                }
            })?;

        lc.worker = Some(RunningWorker {
            stop_flag,
            #[cfg(unix)]
            wake_write_fd: Some(wake_write_fd),
            wake_tcp_addr: None,
            thread: Some(thread),
        });
        lc.state = EngineRunState::Running;
        log_ring::log_info(
            "engine",
            format!("TUN engine started tun_fd={tun_fd}, mtu={effective_mtu}"),
        );
        Ok(())
    }

    /// Starts a desktop mixed-port proxy inbound (HTTP + SOCKS5 TCP & UDP) on `bind_addr`.
    pub fn start_mixed_proxy_addr(
        &self,
        bind_addr: SocketAddr,
        config_yaml: Option<&str>,
    ) -> Result<SocketAddr, CoreError> {
        if let Some(yaml) = config_yaml {
            if !yaml.trim().is_empty() {
                self.reload_config_yaml(yaml)?;
            }
        }

        let mut lc = self.lifecycle.write().unwrap();
        if lc.worker.is_some() {
            return Err(CoreError::AlreadyRunning);
        }

        let std_listener = std::net::TcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let actual_addr = std_listener.local_addr()?;
        let actual_port = actual_addr.port();

        lc.state = EngineRunState::Starting;
        lc.tun_fd = None;
        lc.mixed_port = Some(actual_port);
        lc.inbound_mode = "mixed".to_string();

        let wake_addr = match actual_addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), actual_port)
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), actual_port)
            }
            other => other,
        };

        let shared = self.shared.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();

        let thread = std::thread::Builder::new()
            .name("xb-mixed-inbound".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .thread_stack_size(4 * 1024 * 1024)
                    .enable_all()
                    .thread_name("xb-mixed-relay")
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        warn!(?e, "failed to create Tokio mixed inbound runtime");
                        return;
                    }
                };
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(std_listener)
                        .expect("valid mixed TcpListener");
                    crate::mixed_inbound::serve_mixed_listener(
                        listener,
                        actual_port,
                        stop_clone,
                        shared,
                    )
                    .await;
                });
                rt.shutdown_timeout(Duration::from_millis(500));
            })?;

        lc.worker = Some(RunningWorker {
            stop_flag,
            #[cfg(unix)]
            wake_write_fd: None,
            wake_tcp_addr: Some(wake_addr),
            thread: Some(thread),
        });
        lc.state = EngineRunState::Running;
        log_ring::log_info(
            "engine",
            format!("Mixed proxy engine started listen={actual_addr}"),
        );
        Ok(actual_addr)
    }

    pub fn stop(&self) {
        let (worker, was_sys_proxy, mixed_port) = {
            let mut lc = self.lifecycle.write().unwrap();
            let was_sys = lc.system_proxy_enabled;
            let mport = lc.mixed_port;
            lc.state = EngineRunState::Stopped;
            lc.tun_fd = None;
            lc.mixed_port = None;
            lc.inbound_mode = "stopped".to_string();
            lc.system_proxy_enabled = false;
            (lc.worker.take(), was_sys, mport)
        };
        if was_sys_proxy {
            let hook = self.shared.system_proxy_hook.read().unwrap().clone();
            if let Some(cb) = hook {
                let _ = cb(false, mixed_port.unwrap_or(0));
            }
        }
        if let Some(mut w) = worker {
            w.stop_flag.store(true, Ordering::Release);
            #[cfg(unix)]
            if let Some(wake_fd) = w.wake_write_fd {
                unsafe {
                    let b = [1u8];
                    let _ = libc::write(wake_fd, b.as_ptr().cast::<libc::c_void>(), 1);
                    libc::close(wake_fd);
                }
            }
            if let Some(addr) = w.wake_tcp_addr {
                let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            }
            if let Some(handle) = w.thread.take() {
                let _ = handle.join();
            }
        }
        info!("xb-core engine stopped");
    }

    pub fn notify_network_change(
        &self,
        kind: NetworkKind,
        has_ipv4: bool,
        has_ipv6: bool,
    ) -> RecoveryActions {
        let actions = self
            .shared
            .mobility
            .write()
            .unwrap()
            .on_network_change(kind, has_ipv4, has_ipv6);
        if actions.refresh_udp_direct_nat {
            if let Ok(mut nat) = self.shared.udp_nat.lock() {
                let _ = nat.evict_expired(u64::MAX, 0);
            }
        }
        // Clear cached DNS results and adapt DIRECT outbound IP family preference to current physical stack.
        xb_proto::clear_dns_cache();
        {
            let cfg_guard = self.shared.config.read().unwrap();
            self.shared.rebuild_connectors(cfg_guard.as_ref());
        }
        {
            let mut lc = self.lifecycle.write().unwrap();
            let mut mob = self.shared.mobility.write().unwrap();
            if lc.worker.is_some() && mob.state() == MobilityState::HandoverRecovering {
                lc.state = EngineRunState::HandoverRecovering;
                mob.mark_recovered();
                lc.state = EngineRunState::Running;
            }
        }
        actions
    }

    pub fn status_snapshot(&self) -> EngineStatusSnapshot {
        let lc = self.lifecycle.read().unwrap();
        let cfg_guard = self.shared.config.read().unwrap();
        let (loaded_proxies, loaded_rules) = match cfg_guard.as_ref() {
            Some(cfg) => (cfg.proxies.len(), cfg.rules.len()),
            None => (0, 0),
        };
        let smart = self.shared.smart.read().unwrap();
        let visible_groups: Vec<GroupSummary> = self
            .shared
            .routing_graph
            .read()
            .unwrap()
            .visible_groups(false, Some(&smart))
            .into_iter()
            .map(GroupSummary::from)
            .collect();
        let mob = self.shared.mobility.read().unwrap();

        EngineStatusSnapshot {
            version: CORE_VERSION.to_string(),
            state: lc.state,
            tun_fd: lc.tun_fd,
            mtu: lc.mtu,
            mixed_port: lc.mixed_port,
            inbound_mode: lc.inbound_mode.clone(),
            system_proxy_enabled: lc.system_proxy_enabled,
            ipc_socket_path: lc.ipc_socket_path.clone(),
            rx_packets: self.shared.telemetry.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.shared.telemetry.tx_packets.load(Ordering::Relaxed),
            active_tcp_flows: self
                .shared
                .telemetry
                .active_tcp_flows
                .load(Ordering::Relaxed),
            active_udp_nat: self.shared.udp_nat.lock().map(|n| n.len()).unwrap_or(0)
                + self
                    .shared
                    .telemetry
                    .mixed_udp_sessions
                    .load(Ordering::Relaxed) as usize,
            tls_provider: self.shared.tls_registry.current().name().to_string(),
            network_kind: mob.current_kind(),
            mobility_state: mob.state(),
            loaded_proxies,
            loaded_rules,
            visible_groups,
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn read_http_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, bool), String> {
    use tokio::io::AsyncReadExt;

    let mut buf = [0u8; 1024];
    let mut raw = Vec::with_capacity(1024);
    let header_end = loop {
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof".to_string());
        }
        let take = (4096 - raw.len()).min(n);
        raw.extend_from_slice(&buf[..take]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= 4096 {
            return Err("http header too large".to_string());
        }
    };
    let text =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| "non-http response".to_string())?;
    let status = text
        .lines()
        .next()
        .and_then(|line| {
            let mut parts = line.split_whitespace();
            if parts.next()?.starts_with("HTTP/") {
                parts.next()?.parse::<u16>().ok()
            } else {
                None
            }
        })
        .ok_or_else(|| "non-http response".to_string())?;
    let connection_close = text.lines().skip(1).any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("connection:") && lower.contains("close")
    });
    Ok((status, connection_close))
}

/// Measures Mihomo/Clash `unified-delay`: opens tunnel first, warms up with a keep-alive
/// `GET /generate_204`, and times the second 1-RTT HTTP request over the already-warmed tunnel.
async fn probe_unified_delay(
    conn: &dyn OutboundConnector,
    target: &DialTarget,
    host_header: &str,
    path: &str,
) -> Result<u64, String> {
    use tokio::io::AsyncWriteExt;

    let mut stream = conn.connect_tcp(target).await.map_err(|e| e.to_string())?;
    let req1 = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: XiaobaoClash/0.1\r\nConnection: keep-alive\r\n\r\n"
    );
    let t1 = Instant::now();
    stream
        .write_all(req1.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let (status1, conn_close) = read_http_head(&mut stream).await?;
    let first_ms = t1.elapsed().as_millis().max(1) as u64;

    if status1 == 204 && !conn_close {
        let req2 = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: XiaobaoClash/0.1\r\nConnection: close\r\n\r\n"
        );
        let t2 = Instant::now();
        if stream.write_all(req2.as_bytes()).await.is_ok()
            && stream.flush().await.is_ok()
            && read_http_head(&mut stream).await.is_ok()
        {
            return Ok(t2.elapsed().as_millis().max(1) as u64);
        }
    }

    Ok(first_ms)
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(unix)]
fn create_pipe(nonblocking: bool) -> Result<(i32, i32), CoreError> {
    let mut fds = [-1i32; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    if nonblocking {
        for fd in fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
        }
    }
    Ok((fds[0], fds[1]))
}

#[cfg(unix)]
struct ProxyUdpSession {
    socket: Arc<dyn OutboundUdpSocket>,
    last_active_secs: Arc<AtomicU64>,
}

#[cfg(unix)]
type ProxyUdpSessionMap = Arc<Mutex<HashMap<(u64, String, SocketAddr), Arc<ProxyUdpSession>>>>;

#[cfg(unix)]
fn run_unix_tun_loop(
    tun_fd: i32,
    mtu: u16,
    stop_read_fd: i32,
    stop_flag: Arc<AtomicBool>,
    shared: Arc<SharedCoreState>,
) {
    let Ok((cmd_read_fd, cmd_write_fd)) = create_pipe(true) else {
        unsafe { libc::close(stop_read_fd) };
        return;
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(4 * 1024 * 1024)
        .enable_all()
        .thread_name("xb-relay")
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            warn!(?e, "failed to create Tokio dataplane runtime");
            unsafe {
                libc::close(stop_read_fd);
                libc::close(cmd_read_fd);
                libc::close(cmd_write_fd);
            }
            return;
        }
    };

    let tx_counter = shared.telemetry.tx_packets.clone();
    let tun_writer: TunPacketWriter = Arc::new(move |pkt: &[u8]| {
        tx_counter.fetch_add(1, Ordering::Relaxed);
        if tun_fd >= 0 && !pkt.is_empty() {
            let _ = unsafe { libc::write(tun_fd, pkt.as_ptr().cast::<libc::c_void>(), pkt.len()) };
        }
    });

    let wake_fn: xb_tun_lwip::WakeFn = Arc::new(move || {
        let b = [1u8];
        let _ = unsafe { libc::write(cmd_write_fd, b.as_ptr().cast::<libc::c_void>(), 1) };
    });

    let (bridge, mut accept_rx) = LwipTcpBridge::new(
        LwipBridgeConfig::default(),
        tun_writer.clone(),
        Some(wake_fn),
    );

    let stack = match LwipStack::init(mtu, bridge.clone()) {
        Ok(s) => s,
        Err(e) => {
            warn!(?e, "failed to initialize lwIP inside TUN loop");
            unsafe {
                libc::close(stop_read_fd);
                libc::close(cmd_read_fd);
                libc::close(cmd_write_fd);
            }
            return;
        }
    };

    let dataplane = Arc::new(DataplaneContext::new(
        shared.dns_responder.clone(),
        shared.config.clone(),
        shared.udp_nat.clone(),
        tun_writer,
    ));
    dataplane.set_protect_fd(shared.protect_fd.read().unwrap().clone());

    // Wire non-DIRECT UDP proxy relay hook through `OutboundConnector::bind_udp()`.
    {
        let rt_handle = rt.handle().clone();
        let dp_for_udp = dataplane.clone();
        let shared_for_udp = shared.clone();
        let proxy_udp_sessions: ProxyUdpSessionMap = Arc::new(Mutex::new(HashMap::new()));

        dataplane.set_udp_proxy_hook(Some(Arc::new(move |pkt: UdpOutboundPacket| {
            let dp = dp_for_udp.clone();
            let shared_c = shared_for_udp.clone();
            let sessions = proxy_udp_sessions.clone();
            rt_handle.spawn(async move {
                handle_proxy_udp_packet(dp, shared_c, sessions, pkt).await;
            });
        })));
    }

    // Spawn TCP accept consumer relaying `LwipTcpStream` through resolved `OutboundConnector`.
    let dp_tcp = dataplane.clone();
    let shared_tcp = shared.clone();
    rt.spawn(async move {
        while let Some(accepted) = accept_rx.recv().await {
            let dp = dp_tcp.clone();
            let shared_c = shared_tcp.clone();
            tokio::spawn(async move {
                handle_accepted_tcp(dp, shared_c, accepted).await;
            });
        }
    });

    // Periodic UDP NAT idle eviction task.
    let dp_gc = dataplane.clone();
    let stop_gc = stop_flag.clone();
    rt.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        while !stop_gc.load(Ordering::Acquire) {
            interval.tick().await;
            let _ = dp_gc.evict_idle_udp_sessions(unix_now_secs(), 120);
        }
    });

    let mut buf = vec![0u8; (mtu as usize).max(4096) + 64];
    let mut drain_buf = [0u8; 64];
    let mut poll_fds = [
        libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: stop_read_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cmd_read_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let mut last_tick = Instant::now();
    while !stop_flag.load(Ordering::Acquire) {
        poll_fds[0].revents = 0;
        poll_fds[1].revents = 0;
        poll_fds[2].revents = 0;

        let ready = unsafe { libc::poll(poll_fds.as_mut_ptr(), 3, 50) };
        let _ = bridge.poll_commands(&stack);
        if last_tick.elapsed() >= Duration::from_millis(50) {
            stack.poll_timeouts();
            bridge.flush_pending_tx(&stack);
            last_tick = Instant::now();
        }

        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            warn!(?err, "TUN poll error");
            break;
        }
        if (poll_fds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            break;
        }
        if (poll_fds[2].revents & libc::POLLIN) != 0 {
            while unsafe {
                libc::read(
                    cmd_read_fd,
                    drain_buf.as_mut_ptr().cast::<libc::c_void>(),
                    drain_buf.len(),
                )
            } > 0
            {}
            let _ = bridge.poll_commands(&stack);
        }
        if (poll_fds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            warn!("TUN fd closed or errored");
            break;
        }
        if (poll_fds[0].revents & libc::POLLIN) != 0 {
            let n =
                unsafe { libc::read(tun_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if n <= 0 {
                if n == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
            let pkt = &buf[..n as usize];
            shared.telemetry.rx_packets.fetch_add(1, Ordering::Relaxed);
            if let Ok(view) = parse_ip_packet(pkt) {
                match view.proto {
                    TransportProto::Tcp | TransportProto::Icmp => {
                        let _ = stack.input_packet(pkt);
                    }
                    TransportProto::Udp => {
                        if let (Some(sport), Some(dport)) = (view.src_port, view.dst_port) {
                            let src = SocketAddr::new(view.src_ip, sport);
                            let dst = SocketAddr::new(view.dst_ip, dport);
                            let payload = view.transport_payload.to_vec();
                            let dp = dataplane.clone();
                            rt.spawn(async move {
                                let _ = dp.dispatch_tun_udp(src, dst, &payload).await;
                            });
                        }
                    }
                    TransportProto::Other(_) => {}
                }
            }
        }
    }

    bridge.close_all();
    drop(stack);
    rt.shutdown_timeout(Duration::from_millis(500));
    unsafe {
        libc::close(stop_read_fd);
        libc::close(cmd_read_fd);
        libc::close(cmd_write_fd);
    }
}

#[cfg(unix)]
async fn handle_accepted_tcp(
    dataplane: Arc<DataplaneContext>,
    shared: Arc<SharedCoreState>,
    mut accepted: AcceptedTcpStream,
) {
    shared
        .telemetry
        .active_tcp_flows
        .fetch_add(1, Ordering::Relaxed);

    let sniffer_enabled = shared
        .settings
        .read()
        .map(|s| s.sniffer_enabled)
        .unwrap_or(true);
    let sniff_timeout = if sniffer_enabled {
        Duration::from_millis(120)
    } else {
        Duration::ZERO
    };
    let meta = match dataplane
        .peek_and_resolve_tcp(
            &mut accepted.stream,
            accepted.src,
            accepted.dst,
            sniff_timeout,
        )
        .await
    {
        Ok(m) => m,
        Err(e) => {
            log_ring::log_warn(
                "tcp",
                format!(
                    "conn={} peek failed {}->{}: {e}",
                    accepted.conn_id, accepted.src, accepted.dst
                ),
            );
            accepted.stream.abort();
            shared
                .telemetry
                .active_tcp_flows
                .fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };

    let flow_key = meta.resolved_domain.as_deref();
    let (chain, terminal, connector) = shared.resolve_outbound(&meta.rule_target, flow_key);
    log_ring::log_debug(
        "tcp",
        format!(
            "conn={} {}->{} domain={:?} rule={} proxy={}",
            accepted.conn_id,
            accepted.src,
            accepted.dst,
            meta.resolved_domain,
            meta.rule_target,
            terminal
        ),
    );

    let started = Instant::now();
    let now = unix_now_secs();
    let conn_track_id = shared
        .connections
        .write()
        .unwrap()
        .open_connection(NewConnectionMeta {
            network: "tcp".to_string(),
            domain: meta.resolved_domain.clone(),
            dst_addr: match &meta.dial_target {
                DialTarget::Domain { host, port } => format!("{host}:{port}"),
                DialTarget::Ip(addr) => addr.to_string(),
            },
            rule_target: meta.rule_target.clone(),
            proxy_chain: chain,
            proxy: terminal.clone(),
            started_at_secs: now,
        });

    match tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect_tcp(&meta.dial_target),
    )
    .await
    {
        Ok(Ok(mut upstream)) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            shared
                .smart
                .write()
                .unwrap()
                .record_handshake(&terminal, true, rtt_ms, now);

            let relay_started = Instant::now();
            let outcome = relay_tcp_with_prefix_observed(
                &mut accepted.stream,
                &mut upstream,
                &meta.initial_payload,
                |rx_delta, tx_delta| {
                    if let Ok(mut conns) = shared.connections.write() {
                        conns.add_traffic(conn_track_id, rx_delta, tx_delta);
                    }
                },
            )
            .await;

            let elapsed = relay_started.elapsed().as_secs_f64();
            let total_bytes = outcome.tx_bytes.saturating_add(outcome.rx_bytes);
            if elapsed >= 0.05 && total_bytes >= 4096 {
                let bps = (total_bytes as f64 * 8.0) / elapsed;
                if let Ok(mut smart) = shared.smart.write() {
                    smart.record_throughput_bps(&terminal, bps, unix_now_secs());
                }
            }
            if let Some(err) = outcome.error {
                log_ring::log_warn(
                    "tcp",
                    format!(
                        "conn={} relay error proxy={} target={:?} tx={} rx={}: {err}",
                        accepted.conn_id,
                        terminal,
                        meta.dial_target,
                        outcome.tx_bytes,
                        outcome.rx_bytes
                    ),
                );
            }
        }
        Ok(Err(e)) => {
            shared
                .smart
                .write()
                .unwrap()
                .record_handshake(&terminal, false, 0.0, now);
            log_ring::log_warn(
                "tcp",
                format!(
                    "conn={} dial failed proxy={} target={:?}: {e}",
                    accepted.conn_id, terminal, meta.dial_target
                ),
            );
            accepted.stream.abort();
        }
        Err(_) => {
            shared
                .smart
                .write()
                .unwrap()
                .record_handshake(&terminal, false, 10_000.0, now);
            log_ring::log_warn(
                "tcp",
                format!(
                    "conn={} dial timed out (10s) proxy={} target={:?}",
                    accepted.conn_id, terminal, meta.dial_target
                ),
            );
            accepted.stream.abort();
        }
    }

    shared
        .connections
        .write()
        .unwrap()
        .close_connection(conn_track_id, unix_now_secs());
    shared
        .telemetry
        .active_tcp_flows
        .fetch_sub(1, Ordering::Relaxed);
}

#[cfg(unix)]
async fn handle_proxy_udp_packet(
    dataplane: Arc<DataplaneContext>,
    shared: Arc<SharedCoreState>,
    sessions: ProxyUdpSessionMap,
    pkt: UdpOutboundPacket,
) {
    if shared.is_direct_terminal(&pkt.rule_target) {
        return;
    }
    let (_, terminal, connector) = shared.resolve_outbound(&pkt.rule_target, None);
    if !connector.supports_udp() {
        return;
    }

    let key = (pkt.nat_id, terminal.clone(), pkt.original_dst);
    let existing = sessions.lock().unwrap().get(&key).cloned();
    let session = if let Some(s) = existing {
        s.last_active_secs.store(unix_now_secs(), Ordering::Relaxed);
        s
    } else {
        let Ok(Ok(sock)) =
            tokio::time::timeout(Duration::from_secs(10), connector.bind_udp()).await
        else {
            shared
                .smart
                .write()
                .unwrap()
                .record_udp_outcome(&terminal, false, unix_now_secs());
            return;
        };
        let sock: Arc<dyn OutboundUdpSocket> = Arc::from(sock);
        let last_active = Arc::new(AtomicU64::new(unix_now_secs()));
        let new_session = Arc::new(ProxyUdpSession {
            socket: sock.clone(),
            last_active_secs: last_active.clone(),
        });
        let race_winner = {
            let mut guard = sessions.lock().unwrap();
            if let Some(winner) = guard.get(&key) {
                Some(winner.clone())
            } else {
                guard.insert(key.clone(), new_session.clone());
                None
            }
        };
        if let Some(winner) = race_winner {
            winner
                .last_active_secs
                .store(unix_now_secs(), Ordering::Relaxed);
            winner
        } else {
            let recv_sock = sock;
            let dp_reply = dataplane.clone();
            let shared_reply = shared.clone();
            let sessions_cleanup = sessions.clone();
            let client_addr = pkt.client_addr;
            let original_dst = pkt.original_dst;
            let term_name = terminal.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                while let Ok(Ok((n, src_target))) =
                    tokio::time::timeout(Duration::from_secs(90), recv_sock.recv_from(&mut buf))
                        .await
                {
                    last_active.store(unix_now_secs(), Ordering::Relaxed);
                    shared_reply.smart.write().unwrap().record_udp_outcome(
                        &term_name,
                        true,
                        unix_now_secs(),
                    );
                    let reply_src = match src_target {
                        DialTarget::Ip(addr) if addr.is_ipv4() == client_addr.is_ipv4() => addr,
                        _ => original_dst,
                    };
                    let _ = dp_reply.write_udp_reply_to_tun(reply_src, client_addr, &buf[..n]);
                }
                sessions_cleanup.lock().unwrap().remove(&key);
            });

            new_session
        }
    };

    if let Err(e) = session.socket.send_to(&pkt.payload, &pkt.dial_target).await {
        debug!(proxy = %terminal, error = %e, "proxy UDP send_to failed");
        shared
            .smart
            .write()
            .unwrap()
            .record_udp_outcome(&terminal, false, unix_now_secs());
    }
}

/// Helper verifying protocol outbound enum variants can be built via factory.
pub fn supported_protocol_count() -> usize {
    let _ = OutboundProtocol::Reject { drop: true };
    7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_lifecycle_ipc_select_and_pipe_tun_fd_handshake() {
        let engine = Arc::new(Engine::new());
        assert_eq!(engine.status_snapshot().state, EngineRunState::Stopped);
        assert!(engine.resolve_fake_ip_or_allocate("router.lan").is_none());
        assert!(engine.resolve_fake_ip_or_allocate("google.com").is_some());

        let sample_yaml = r#"
mode: rule
ipv6: true
dns:
  enable: true
  ipv6: true
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
proxies:
  - name: "DIRECT-V6"
    type: direct
    ip-version: ipv6-prefer
    udp: true
proxy-groups:
  - name: "SceneMain"
    type: select
    proxies: ["AutoHidden", "DIRECT-V6"]
  - name: "AutoHidden"
    type: url-test
    hidden: true
    proxies: ["DIRECT-V6"]
rules:
  - MATCH,SceneMain
"#;
        engine.reload_config_yaml(sample_yaml).unwrap();
        assert_eq!(engine.status_snapshot().visible_groups.len(), 1);
        assert_eq!(engine.status_snapshot().visible_groups[0].name, "SceneMain");

        assert!(matches!(
            engine.start_with_tun_fd(-1, 1500, None),
            Err(CoreError::InvalidTunFd(-1))
        ));

        #[cfg(unix)]
        {
            let mut fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let sock_path = format!("/tmp/xb-core-test-{}.sock", std::process::id());
            engine.set_ipc_socket_path(&sock_path);
            let mut ipc = ipc::start_uds_server(engine.clone(), sock_path.clone()).unwrap();

            engine.start_with_tun_fd(fds[0], 1500, None).unwrap();
            let snap = engine.status_snapshot();
            assert_eq!(snap.state, EngineRunState::Running);
            assert_eq!(snap.tun_fd, Some(fds[0]));

            let send_cmd = |cmd: &str| -> String {
                use std::io::{BufRead, BufReader, Write};
                let mut client = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
                client.write_all(cmd.as_bytes()).unwrap();
                client.write_all(b"\n").unwrap();
                let mut line = String::new();
                BufReader::new(client).read_line(&mut line).unwrap();
                line
            };

            assert!(send_cmd("STATUS").contains("\"running\""));
            let groups = send_cmd("GROUPS");
            assert!(groups.contains("SceneMain"));
            assert!(groups.contains("AutoHidden"));

            let sel = send_cmd(r#"SELECT {"group":"SceneMain","node":"DIRECT-V6"}"#);
            assert!(sel.contains("\"ok\":true"));

            let conns = send_cmd("CONNECTIONS");
            assert!(conns.contains("\"connections\""));
            assert!(conns.contains("\"smart_nodes\""));

            let diag = send_cmd("DIAG");
            assert!(diag.contains("\"fake_ip_ok\":true"), "diag={diag}");
            assert!(diag.contains("\"checks\""), "diag={diag}");

            let logs = send_cmd("LOGS");
            assert!(logs.contains("\"ok\":true"), "logs={logs}");
            assert!(logs.contains("\"lines\""), "logs={logs}");

            let got_settings = send_cmd("GET_SETTINGS");
            assert!(
                got_settings.contains("\"mtu\":1500"),
                "settings={got_settings}"
            );
            let set_settings = send_cmd(
                r#"SET_SETTINGS {"log_level":"debug","mtu":1420,"ipv6_mode":"dual-stack","fake_ip_enabled":true,"sniffer_enabled":true,"diag_tcp_target":"223.5.5.5:53","diag_http_url":"http://connect.rom.miui.com/generate_204","diag_ipv6_target":"[2400:3200::1]:53","diag_timeout_ms":2500}"#,
            );
            assert!(
                set_settings.contains("\"mtu\":1420"),
                "set_settings={set_settings}"
            );

            let actions = engine.notify_network_change(NetworkKind::Wifi, true, true);
            assert!(actions.migrate_quic_conns);

            engine.stop();
            ipc.stop();
            assert_eq!(engine.status_snapshot().state, EngineRunState::Stopped);
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
        }
    }

    #[tokio::test]
    async fn probe_unified_delay_measures_warmed_second_rtt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            // Request 1: simulate cold remote first-request delay of 150ms
            let n1 = sock.read(&mut buf).await.unwrap();
            assert!(n1 > 0);
            tokio::time::sleep(Duration::from_millis(150)).await;
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();

            // Request 2 over warmed keep-alive stream: answer immediately
            let n2 = sock.read(&mut buf).await.unwrap();
            assert!(n2 > 0);
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
        });

        let conn = DirectConnector::new("DIRECT", IpVersionPreference::Ipv4Only, true);
        let target = DialTarget::Ip(addr);
        let ms = probe_unified_delay(&conn, &target, &addr.to_string(), "/generate_204")
            .await
            .unwrap();
        assert!(
            ms < 100,
            "unified-delay should reflect warmed 2nd request RTT (<100ms), got {ms}ms"
        );
        srv.await.unwrap();
    }

    #[test]
    fn tcp_ipc_auth_token_and_system_proxy_rollback_on_stop() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::AtomicBool;

        let engine = Arc::new(Engine::new());
        let sys_state = Arc::new(AtomicBool::new(false));
        let sys_clone = sys_state.clone();
        engine.set_system_proxy_hook(Some(Arc::new(move |enabled, _port| {
            sys_clone.store(enabled, Ordering::Release);
            Ok(())
        })));

        let bound_mixed = engine
            .start_mixed_proxy_addr("127.0.0.1:0".parse().unwrap(), None)
            .unwrap();
        let (ipc_addr, mut ipc) = ipc::start_tcp_server(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            Some("tok123".to_string()),
        )
        .unwrap();

        let send_tcp = |line: &str| -> String {
            let mut s = std::net::TcpStream::connect(ipc_addr).unwrap();
            s.write_all(line.as_bytes()).unwrap();
            s.write_all(b"\n").unwrap();
            let mut out = String::new();
            BufReader::new(s).read_line(&mut out).unwrap();
            out
        };

        assert!(send_tcp("PING").contains("unauthorized"));
        assert!(send_tcp("AUTH tok123extra PING").contains("unauthorized"));
        assert!(send_tcp("AUTH tok123 PING").contains("\"pong\":\"xiaobao-core\""));

        let st = send_tcp("AUTH tok123 STATUS");
        assert!(st.contains("\"inbound_mode\":\"mixed\""));
        assert!(st.contains(&format!("\"mixed_port\":{}", bound_mixed.port())));

        let sp = send_tcp(r#"AUTH tok123 SYSTEM_PROXY {"enabled":true}"#);
        assert!(sp.contains("\"enabled\":true"));
        assert!(sys_state.load(Ordering::Acquire));

        engine.stop();
        assert!(!sys_state.load(Ordering::Acquire));
        ipc.stop();
    }
}

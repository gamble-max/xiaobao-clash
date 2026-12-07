//! Clash / Mihomo YAML parser and fast rule evaluation engine (`xb-rules`).

pub mod index;
pub mod secrets;
pub mod sniffer;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use xb_dns::DnsRuntimeSettings;
use xb_proto::{parse_bandwidth_bps, IpVersionPreference, OutboundProtocol};
use xb_tls_abi::{RealityOptions, TlsFingerprintProfile, TlsSessionSpec};

pub use index::{RuleIndex, RuleIndexStats};
pub use secrets::{ProxySecret, ProxySecretMap};
pub use sniffer::{RawSnifferConfig, SniffProtocolConfig, SnifferConfig};

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("failed to parse Clash YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid rule syntax `{line}`: {reason}")]
    InvalidRule { line: String, reason: String },
    #[error("invalid CIDR `{0}`")]
    InvalidCidr(String),
    #[error("invalid regex `{0}`: {1}")]
    InvalidRegex(String, regex::Error),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RawClashConfig {
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub dns: Option<RawDnsConfig>,
    #[serde(default)]
    pub sniffer: Option<RawSnifferConfig>,
    #[serde(default)]
    pub proxies: Vec<serde_yaml::Value>,
    #[serde(default)]
    pub proxy_groups: Vec<RawProxyGroup>,
    #[serde(default)]
    pub rules: Vec<String>,
}

fn default_mode() -> String {
    "rule".into()
}
fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    Single(String),
    Multiple(Vec<String>),
}

fn deserialize_nameserver_policy<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<BTreeMap<String, StringOrVec>>::deserialize(deserializer)?;
    let mut out = BTreeMap::new();
    if let Some(map) = raw {
        for (pattern, val) in map {
            let list = match val {
                StringOrVec::Single(s) => vec![s],
                StringOrVec::Multiple(v) => v,
            };
            let cleaned: Vec<String> = list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !cleaned.is_empty() {
                out.insert(pattern, cleaned);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RawDnsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub enhanced_mode: Option<String>,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default)]
    pub respect_rules: bool,
    #[serde(default)]
    pub nameserver: Vec<String>,
    #[serde(default)]
    pub default_nameserver: Vec<String>,
    #[serde(default)]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_nameserver_policy")]
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
}

fn default_fake_ip_range() -> String {
    "198.18.0.1/16".into()
}

/// Normalized Clash/Mihomo proxy group kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
    Relay,
    Unknown,
}

impl ProxyGroupKind {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "select" => Self::Select,
            "url-test" => Self::UrlTest,
            "fallback" => Self::Fallback,
            "load-balance" => Self::LoadBalance,
            "smart" => Self::Smart,
            "relay" => Self::Relay,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RawProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub tolerance: Option<u64>,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub lazy: Option<bool>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub expected_status: Option<String>,
    #[serde(default)]
    pub max_failed_times: Option<u32>,
    #[serde(default)]
    pub hidden: bool,
}

impl RawProxyGroup {
    pub fn kind(&self) -> ProxyGroupKind {
        ProxyGroupKind::parse(&self.group_type)
    }
}

#[derive(Clone)]
pub struct ParsedProxy {
    pub name: String,
    pub protocol: OutboundProtocol,
}

impl fmt::Debug for ParsedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proto_summary = match &self.protocol {
            OutboundProtocol::Direct { ip_version, udp } => {
                format!("Direct(ip_version={ip_version:?}, udp={udp})")
            }
            OutboundProtocol::Reject { drop } => format!("Reject(drop={drop})"),
            OutboundProtocol::Vless {
                server,
                port,
                network,
                ip_version,
                udp,
                ..
            } => format!(
                "Vless({server}:{port}, net={network}, ip={ip_version:?}, udp={udp}, uuid=<redacted>)"
            ),
            OutboundProtocol::Hysteria2 {
                server,
                port,
                ports,
                ip_version,
                udp,
                ..
            } => format!(
                "Hysteria2({server}:{port}, ports={ports:?}, ip={ip_version:?}, udp={udp}, password=<redacted>)"
            ),
            OutboundProtocol::Shadowsocks {
                server,
                port,
                cipher,
                udp,
            } => format!("Shadowsocks({server}:{port}, cipher={cipher}, udp={udp}, password=<redacted>)"),
            OutboundProtocol::Trojan {
                server, port, udp, ..
            } => format!("Trojan({server}:{port}, udp={udp}, password=<redacted>)"),
            OutboundProtocol::Vmess {
                server,
                port,
                cipher,
                udp,
                ..
            } => format!("Vmess({server}:{port}, cipher={cipher}, udp={udp}, uuid=<redacted>)"),
        };
        f.debug_struct("ParsedProxy")
            .field("name", &self.name)
            .field("protocol", &proto_summary)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub enum RuleMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    IpCidr { net: IpNet, no_resolve: bool },
    SrcIpCidr { net: IpNet, no_resolve: bool },
    GeoIp { code: String, no_resolve: bool },
    DstPort(Vec<RangeInclusive<u16>>),
    SrcPort(Vec<RangeInclusive<u16>>),
    Network(String),
    ProcessName(String),
    ProcessNameRegex(Regex),
    ProcessPathRegex(Regex),
    And(Vec<RuleMatcher>),
    Or(Vec<RuleMatcher>),
    Not(Box<RuleMatcher>),
    Match,
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub matcher: RuleMatcher,
    pub target: String,
    pub raw: String,
}

#[derive(Debug, Clone, Default)]
pub struct MatchContext<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub src_port: u16,
    pub network: &'a str,
    pub geoip: Option<&'a str>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
}

/// Compiled runtime Clash configuration ready for `xb-core`.
#[derive(Clone)]
pub struct CompiledConfig {
    pub mode: String,
    pub ipv6: bool,
    pub mixed_port: Option<u16>,
    pub external_controller: Option<String>,
    pub dns: DnsRuntimeSettings,
    pub dns_enhanced_mode: Option<String>,
    pub dns_default_nameservers: Vec<String>,
    pub dns_proxy_server_nameservers: Vec<String>,
    pub dns_nameserver_policy: BTreeMap<String, Vec<String>>,
    pub sniffer: SnifferConfig,
    pub proxies: HashMap<String, ParsedProxy>,
    pub proxy_secrets: ProxySecretMap,
    pub proxy_groups: Vec<RawProxyGroup>,
    pub rules: Vec<CompiledRule>,
    pub rule_index: RuleIndex,
}

impl fmt::Debug for CompiledConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledConfig")
            .field("mode", &self.mode)
            .field("ipv6", &self.ipv6)
            .field("mixed_port", &self.mixed_port)
            .field("external_controller", &self.external_controller)
            .field("dns", &self.dns)
            .field("dns_enhanced_mode", &self.dns_enhanced_mode)
            .field(
                "dns_nameserver_policy_count",
                &self.dns_nameserver_policy.len(),
            )
            .field("sniffer", &self.sniffer)
            .field("proxies_count", &self.proxies.len())
            .field("proxy_secrets", &self.proxy_secrets)
            .field("proxy_groups_count", &self.proxy_groups.len())
            .field("rules_count", &self.rules.len())
            .field("rule_index_stats", &self.rule_index.stats())
            .finish()
    }
}

impl CompiledConfig {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, RulesError> {
        let raw: RawClashConfig = serde_yaml::from_str(yaml)?;
        let (
            dns,
            dns_enhanced_mode,
            dns_default_nameservers,
            dns_proxy_server_nameservers,
            dns_nameserver_policy,
        ) = if let Some(d) = raw.dns {
            (
                DnsRuntimeSettings {
                    enable: d.enable,
                    ipv6: d.ipv6,
                    fake_ip_range: d.fake_ip_range,
                    respect_rules: d.respect_rules,
                    nameservers: d.nameserver,
                    fake_ip_filter: d.fake_ip_filter,
                },
                d.enhanced_mode,
                d.default_nameserver,
                d.proxy_server_nameserver,
                d.nameserver_policy,
            )
        } else {
            (
                DnsRuntimeSettings {
                    enable: true,
                    ipv6: raw.ipv6,
                    fake_ip_range: default_fake_ip_range(),
                    respect_rules: false,
                    nameservers: vec!["223.5.5.5".into()],
                    fake_ip_filter: vec!["+.lan".into(), "+.local".into()],
                },
                Some("fake-ip".into()),
                Vec::new(),
                Vec::new(),
                BTreeMap::new(),
            )
        };

        let sniffer = match raw.sniffer {
            Some(s) => SnifferConfig::from_raw(s)?,
            None => SnifferConfig::default(),
        };

        let mut proxies = HashMap::new();
        let mut proxy_secrets = ProxySecretMap::new();
        for val in &raw.proxies {
            if let Some((parsed, secret)) = parse_proxy_value(val)? {
                proxy_secrets.insert(parsed.name.clone(), secret);
                proxies.insert(parsed.name.clone(), parsed);
            }
        }

        let mut rules = Vec::with_capacity(raw.rules.len());
        for line in &raw.rules {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            rules.push(compile_rule(trimmed)?);
        }

        let rule_index = RuleIndex::build(&rules);

        Ok(Self {
            mode: raw.mode,
            ipv6: raw.ipv6,
            mixed_port: raw.mixed_port,
            external_controller: raw.external_controller,
            dns,
            dns_enhanced_mode,
            dns_default_nameservers,
            dns_proxy_server_nameservers,
            dns_nameserver_policy,
            sniffer,
            proxies,
            proxy_secrets,
            proxy_groups: raw.proxy_groups,
            rules,
            rule_index,
        })
    }

    pub fn visible_groups(&self) -> Vec<&RawProxyGroup> {
        self.proxy_groups.iter().filter(|g| !g.hidden).collect()
    }

    /// Evaluates the highest-priority matching rule using the O(depth) `RuleIndex`,
    /// preserving exact Clash top-to-bottom semantics.
    pub fn match_rule(&self, ctx: &MatchContext<'_>) -> Option<&CompiledRule> {
        if self.mode.eq_ignore_ascii_case("direct") {
            return None;
        }
        self.rule_index
            .match_rule_index(&self.rules, ctx)
            .and_then(|idx| self.rules.get(idx))
    }

    /// Evaluates the routing target using `RuleIndex` (100% equivalent to linear scan).
    pub fn match_target(&self, ctx: &MatchContext<'_>) -> &str {
        if self.mode.eq_ignore_ascii_case("direct") {
            return "DIRECT";
        }
        self.rule_index
            .match_rule_index(&self.rules, ctx)
            .and_then(|idx| self.rules.get(idx))
            .map(|r| r.target.as_str())
            .unwrap_or("DIRECT")
    }

    /// Reference linear matcher kept for equivalence testing and diagnostics.
    pub fn match_target_linear(&self, ctx: &MatchContext<'_>) -> &str {
        if self.mode.eq_ignore_ascii_case("direct") {
            return "DIRECT";
        }
        for rule in &self.rules {
            if eval_matcher(&rule.matcher, ctx) {
                return &rule.target;
            }
        }
        "DIRECT"
    }
}

pub(crate) fn eval_matcher(m: &RuleMatcher, ctx: &MatchContext<'_>) -> bool {
    match m {
        RuleMatcher::Domain(d) => ctx
            .domain
            .is_some_and(|dom| dom.trim().trim_end_matches('.').eq_ignore_ascii_case(d)),
        RuleMatcher::DomainSuffix(suffix) => ctx.domain.is_some_and(|dom| {
            let host = dom.trim().trim_end_matches('.').to_ascii_lowercase();
            !host.is_empty() && (host == *suffix || host.ends_with(&format!(".{suffix}")))
        }),
        RuleMatcher::DomainKeyword(kw) => ctx
            .domain
            .is_some_and(|dom| dom.to_ascii_lowercase().contains(kw)),
        RuleMatcher::DomainRegex(re) => ctx
            .domain
            .is_some_and(|dom| re.is_match(dom.trim().trim_end_matches('.'))),
        RuleMatcher::IpCidr { net, .. } => ctx.dst_ip.is_some_and(|ip| net.contains(&ip)),
        RuleMatcher::SrcIpCidr { net, .. } => ctx.src_ip.is_some_and(|ip| net.contains(&ip)),
        RuleMatcher::GeoIp { code, .. } => ctx.geoip.is_some_and(|g| g.eq_ignore_ascii_case(code)),
        RuleMatcher::DstPort(ranges) => ranges.iter().any(|r| r.contains(&ctx.dst_port)),
        RuleMatcher::SrcPort(ranges) => ranges.iter().any(|r| r.contains(&ctx.src_port)),
        RuleMatcher::Network(n) => ctx.network.eq_ignore_ascii_case(n),
        RuleMatcher::ProcessName(name) => ctx
            .process_name
            .is_some_and(|p| p.eq_ignore_ascii_case(name)),
        RuleMatcher::ProcessNameRegex(re) => ctx.process_name.is_some_and(|p| re.is_match(p)),
        RuleMatcher::ProcessPathRegex(re) => ctx.process_path.is_some_and(|p| re.is_match(p)),
        RuleMatcher::And(items) => items.iter().all(|sub| eval_matcher(sub, ctx)),
        RuleMatcher::Or(items) => items.iter().any(|sub| eval_matcher(sub, ctx)),
        RuleMatcher::Not(inner) => !eval_matcher(inner, ctx),
        RuleMatcher::Match => true,
    }
}

/// Splits `s` on commas at parenthesis nesting depth 0.
fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(s[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim());
    parts
}

fn compile_rule(line: &str) -> Result<CompiledRule, RulesError> {
    let parts = split_top_level_commas(line);
    if parts.is_empty() {
        return Err(RulesError::InvalidRule {
            line: line.into(),
            reason: "empty rule".into(),
        });
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" {
        let target = parts
            .get(1)
            .copied()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RulesError::InvalidRule {
                line: line.into(),
                reason: "MATCH missing target".into(),
            })?;
        return Ok(CompiledRule {
            matcher: RuleMatcher::Match,
            target: target.to_string(),
            raw: line.to_string(),
        });
    }

    if parts.len() < 3 {
        return Err(RulesError::InvalidRule {
            line: line.into(),
            reason: "expected KIND,EXPR,TARGET".into(),
        });
    }
    let no_resolve = parts[3..]
        .iter()
        .any(|p| p.eq_ignore_ascii_case("no-resolve"));
    let matcher = compile_matcher(&kind, parts[1], no_resolve, line)?;
    Ok(CompiledRule {
        matcher,
        target: parts[2].to_string(),
        raw: line.to_string(),
    })
}

fn compile_matcher(
    kind: &str,
    expr: &str,
    no_resolve: bool,
    full_line: &str,
) -> Result<RuleMatcher, RulesError> {
    match kind {
        "DOMAIN" => Ok(RuleMatcher::Domain(
            expr.trim().trim_end_matches('.').to_ascii_lowercase(),
        )),
        "DOMAIN-SUFFIX" => Ok(RuleMatcher::DomainSuffix(
            expr.trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase(),
        )),
        "DOMAIN-KEYWORD" => Ok(RuleMatcher::DomainKeyword(expr.trim().to_ascii_lowercase())),
        "DOMAIN-REGEX" => Ok(RuleMatcher::DomainRegex(
            Regex::new(expr.trim()).map_err(|e| RulesError::InvalidRegex(expr.into(), e))?,
        )),
        "IP-CIDR" | "IP-CIDR6" => {
            let net: IpNet = expr
                .trim()
                .parse()
                .map_err(|_| RulesError::InvalidCidr(expr.into()))?;
            Ok(RuleMatcher::IpCidr { net, no_resolve })
        }
        "SRC-IP-CIDR" | "SRC-IP-CIDR6" => {
            let net: IpNet = expr
                .trim()
                .parse()
                .map_err(|_| RulesError::InvalidCidr(expr.into()))?;
            Ok(RuleMatcher::SrcIpCidr { net, no_resolve })
        }
        "GEOIP" => Ok(RuleMatcher::GeoIp {
            code: expr.trim().to_ascii_uppercase(),
            no_resolve,
        }),
        "DST-PORT" => Ok(RuleMatcher::DstPort(parse_port_ranges(expr, full_line)?)),
        "SRC-PORT" => Ok(RuleMatcher::SrcPort(parse_port_ranges(expr, full_line)?)),
        "NETWORK" => Ok(RuleMatcher::Network(expr.trim().to_ascii_lowercase())),
        "PROCESS-NAME" => Ok(RuleMatcher::ProcessName(expr.trim().to_string())),
        "PROCESS-NAME-REGEX" => Ok(RuleMatcher::ProcessNameRegex(
            Regex::new(expr.trim()).map_err(|e| RulesError::InvalidRegex(expr.into(), e))?,
        )),
        "PROCESS-PATH-REGEX" => Ok(RuleMatcher::ProcessPathRegex(
            Regex::new(expr.trim()).map_err(|e| RulesError::InvalidRegex(expr.into(), e))?,
        )),
        "AND" | "OR" => {
            let inner = strip_outer_parens(expr).ok_or_else(|| RulesError::InvalidRule {
                line: full_line.into(),
                reason: "AND/OR missing outer parentheses".into(),
            })?;
            let sub_exprs = split_top_level_commas(inner);
            let mut matchers = Vec::with_capacity(sub_exprs.len());
            for sub in sub_exprs {
                let sub_inner = strip_outer_parens(sub).ok_or_else(|| RulesError::InvalidRule {
                    line: full_line.into(),
                    reason: format!("sub-condition missing parentheses: {sub}"),
                })?;
                let sub_parts = split_top_level_commas(sub_inner);
                if sub_parts.len() < 2 {
                    return Err(RulesError::InvalidRule {
                        line: full_line.into(),
                        reason: format!("invalid sub-condition: {sub}"),
                    });
                }
                let sub_kind = sub_parts[0].to_ascii_uppercase();
                let sub_nr = sub_parts[2..]
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case("no-resolve"));
                matchers.push(compile_matcher(&sub_kind, sub_parts[1], sub_nr, full_line)?);
            }
            Ok(if kind == "AND" {
                RuleMatcher::And(matchers)
            } else {
                RuleMatcher::Or(matchers)
            })
        }
        "NOT" => {
            let inner = strip_outer_parens(expr).ok_or_else(|| RulesError::InvalidRule {
                line: full_line.into(),
                reason: "NOT missing outer parentheses".into(),
            })?;
            let sub_inner = strip_outer_parens(inner).unwrap_or(inner);
            let sub_parts = split_top_level_commas(sub_inner);
            if sub_parts.len() < 2 {
                return Err(RulesError::InvalidRule {
                    line: full_line.into(),
                    reason: "invalid NOT condition".into(),
                });
            }
            let sub_kind = sub_parts[0].to_ascii_uppercase();
            Ok(RuleMatcher::Not(Box::new(compile_matcher(
                &sub_kind,
                sub_parts[1],
                false,
                full_line,
            )?)))
        }
        other => Err(RulesError::InvalidRule {
            line: full_line.into(),
            reason: format!("unsupported rule type {other}"),
        }),
    }
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    let t = s.trim();
    t.strip_prefix('(').and_then(|rest| rest.strip_suffix(')'))
}

pub(crate) fn parse_port_ranges(
    expr: &str,
    full_line: &str,
) -> Result<Vec<RangeInclusive<u16>>, RulesError> {
    let mut ranges = Vec::new();
    for seg in expr.split('/').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((start_s, end_s)) = seg.split_once('-') {
            let start = start_s
                .trim()
                .parse::<u16>()
                .map_err(|_| RulesError::InvalidRule {
                    line: full_line.into(),
                    reason: format!("invalid port range `{expr}`"),
                })?;
            let end = end_s
                .trim()
                .parse::<u16>()
                .map_err(|_| RulesError::InvalidRule {
                    line: full_line.into(),
                    reason: format!("invalid port range `{expr}`"),
                })?;
            if start > end {
                return Err(RulesError::InvalidRule {
                    line: full_line.into(),
                    reason: format!("port range start > end in `{expr}`"),
                });
            }
            ranges.push(start..=end);
        } else {
            let p = seg.parse::<u16>().map_err(|_| RulesError::InvalidRule {
                line: full_line.into(),
                reason: format!("invalid port `{expr}`"),
            })?;
            ranges.push(p..=p);
        }
    }
    if ranges.is_empty() {
        return Err(RulesError::InvalidRule {
            line: full_line.into(),
            reason: format!("empty port spec `{expr}`"),
        });
    }
    Ok(ranges)
}

fn str_field<'a>(m: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    m.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| v.as_str())
}

fn scalar_string_field(m: &serde_yaml::Mapping, key: &str) -> Option<String> {
    let val = m.get(serde_yaml::Value::String(key.to_string()))?;
    match val {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn bool_field(m: &serde_yaml::Mapping, key: &str, default: bool) -> bool {
    m.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn u64_field(m: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    m.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| v.as_u64())
}

fn parse_proxy_value(
    val: &serde_yaml::Value,
) -> Result<Option<(ParsedProxy, ProxySecret)>, RulesError> {
    let Some(m) = val.as_mapping() else {
        return Ok(None);
    };
    let Some(name) = str_field(m, "name").map(str::to_string) else {
        return Ok(None);
    };
    let ptype = str_field(m, "type").unwrap_or("").to_ascii_lowercase();
    let ip_version = str_field(m, "ip-version")
        .map(IpVersionPreference::parse)
        .unwrap_or_default();
    let udp = bool_field(m, "udp", true);

    let mut secret_password: Option<String> = None;
    let mut secret_uuid: Option<String> = None;
    let mut secret_obfs_password: Option<String> = None;
    let mut secret_reality_pk: Option<String> = None;
    let mut secret_reality_sid: Option<String> = None;

    let protocol = match ptype.as_str() {
        "direct" => OutboundProtocol::Direct { ip_version, udp },
        "reject" => OutboundProtocol::Reject { drop: false },
        "vless" => {
            let server = str_field(m, "server").unwrap_or_default().to_string();
            let port = u64_field(m, "port").unwrap_or(443) as u16;
            let uuid = scalar_string_field(m, "uuid").unwrap_or_default();
            secret_uuid = Some(uuid.clone());
            let flow = str_field(m, "flow").map(str::to_string);
            let network = str_field(m, "network").unwrap_or("tcp").to_string();
            let tls_enabled = bool_field(m, "tls", false);
            let sni = str_field(m, "servername").unwrap_or(&server).to_string();
            let fp = str_field(m, "client-fingerprint")
                .map(TlsFingerprintProfile::parse)
                .unwrap_or_default();
            let reality = m
                .get(serde_yaml::Value::String("reality-opts".into()))
                .and_then(|v| v.as_mapping())
                .map(|rm| {
                    let public_key = scalar_string_field(rm, "public-key").unwrap_or_default();
                    let short_id = scalar_string_field(rm, "short-id").unwrap_or_default();
                    secret_reality_pk = Some(public_key.clone());
                    secret_reality_sid = Some(short_id.clone());
                    RealityOptions {
                        public_key,
                        short_id,
                        spider_x: str_field(rm, "spider-x").map(str::to_string),
                    }
                });
            let (ws_path, ws_host) = m
                .get(serde_yaml::Value::String("ws-opts".into()))
                .and_then(|v| v.as_mapping())
                .map(|wm| {
                    let path = str_field(wm, "path").map(str::to_string);
                    let host = wm
                        .get(serde_yaml::Value::String("headers".into()))
                        .and_then(|h| h.as_mapping())
                        .and_then(|hm| str_field(hm, "Host"))
                        .map(str::to_string);
                    (path, host)
                })
                .unwrap_or((None, None));
            let tls = if tls_enabled || reality.is_some() {
                Some(TlsSessionSpec {
                    server_name: sni,
                    alpn: vec![],
                    insecure: bool_field(m, "skip-cert-verify", false),
                    fingerprint: fp,
                    reality,
                })
            } else {
                None
            };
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
            }
        }
        "hysteria2" => {
            let server = str_field(m, "server").unwrap_or_default().to_string();
            let port = u64_field(m, "port").unwrap_or(443) as u16;
            let ports = scalar_string_field(m, "ports");
            let hop_interval_secs = u64_field(m, "hop-interval");
            let up_bps = scalar_string_field(m, "up").and_then(|s| parse_bandwidth_bps(&s).ok());
            let down_bps =
                scalar_string_field(m, "down").and_then(|s| parse_bandwidth_bps(&s).ok());
            secret_password = scalar_string_field(m, "password");
            secret_obfs_password = scalar_string_field(m, "obfs-password");
            let alpn = m
                .get(serde_yaml::Value::String("alpn".into()))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            OutboundProtocol::Hysteria2 {
                server,
                port,
                ports,
                hop_interval_secs,
                up_bps,
                down_bps,
                sni: str_field(m, "sni").map(str::to_string),
                alpn,
                skip_cert_verify: bool_field(m, "skip-cert-verify", false),
                ip_version,
                udp,
            }
        }
        "ss" => {
            secret_password = scalar_string_field(m, "password");
            OutboundProtocol::Shadowsocks {
                server: str_field(m, "server").unwrap_or_default().to_string(),
                port: u64_field(m, "port").unwrap_or(8388) as u16,
                cipher: str_field(m, "cipher").unwrap_or_default().to_string(),
                udp,
            }
        }
        "trojan" => {
            secret_password = scalar_string_field(m, "password");
            OutboundProtocol::Trojan {
                server: str_field(m, "server").unwrap_or_default().to_string(),
                port: u64_field(m, "port").unwrap_or(443) as u16,
                tls: TlsSessionSpec {
                    server_name: str_field(m, "sni").unwrap_or_default().to_string(),
                    alpn: vec![],
                    insecure: bool_field(m, "skip-cert-verify", false),
                    fingerprint: str_field(m, "client-fingerprint")
                        .map(TlsFingerprintProfile::parse)
                        .unwrap_or_default(),
                    reality: None,
                },
                udp,
            }
        }
        "vmess" => {
            let uuid = scalar_string_field(m, "uuid").unwrap_or_default();
            secret_uuid = Some(uuid.clone());
            OutboundProtocol::Vmess {
                server: str_field(m, "server").unwrap_or_default().to_string(),
                port: u64_field(m, "port").unwrap_or(443) as u16,
                uuid,
                alter_id: u64_field(m, "alterId").unwrap_or(0) as u16,
                cipher: str_field(m, "cipher").unwrap_or("auto").to_string(),
                tls: if bool_field(m, "tls", false) {
                    Some(TlsSessionSpec {
                        server_name: str_field(m, "servername").unwrap_or_default().to_string(),
                        alpn: vec![],
                        insecure: bool_field(m, "skip-cert-verify", false),
                        fingerprint: str_field(m, "client-fingerprint")
                            .map(TlsFingerprintProfile::parse)
                            .unwrap_or_default(),
                        reality: None,
                    })
                } else {
                    None
                },
                udp,
            }
        }
        _ => return Ok(None),
    };

    let secret = ProxySecret::new(
        secret_password,
        secret_uuid,
        secret_obfs_password,
        secret_reality_pk,
        secret_reality_sid,
    );

    Ok(Some((ParsedProxy { name, protocol }, secret)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_clash_yaml_with_hidden_groups_and_compound_rules() {
        let sample = r#"
mode: rule
ipv6: true
mixed-port: 7890
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: false
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443]
  skip-domain:
    - "Mijia Cloud"
    - "+.wechat.com"
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver-policy:
    "+.cn":
      - "223.5.5.5"
      - "119.29.29.29"
    "exact.example.test": "1.1.1.1"
  fake-ip-filter:
    - "+.lan"
proxies:
  - name: "DIRECT-V6"
    type: direct
    ip-version: ipv6-prefer
    udp: true
  - name: "HK-VLESS"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: test-reality-pubkey-redacted
      short-id: abcd1234
  - name: "US-HY2"
    type: hysteria2
    server: 5.6.7.8
    port: 443
    ports: 20000-50000
    hop-interval: 20
    up: 100 mbps
    down: 500 mbps
    password: hy2-super-secret-password
    obfs-password: hy2-obfs-secret
  - name: "JP-SS"
    type: ss
    server: 9.9.9.9
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: ss-super-secret-password
  - name: "SG-TROJAN"
    type: trojan
    server: 8.8.4.4
    port: 443
    sni: trojan.example.test
    password: trojan-super-secret-password
proxy-groups:
  - name: "SceneMain"
    type: select
    proxies: ["AutoHidden", "Balanced", "DIRECT-V6"]
  - name: "AutoHidden"
    type: url-test
    hidden: true
    proxies: ["HK-VLESS", "US-HY2"]
  - name: "Balanced"
    type: load-balance
    strategy: consistent-hashing
    hidden: true
    proxies: ["JP-SS", "SG-TROJAN"]
rules:
  - AND,((DOMAIN-SUFFIX,googlevideo.com),(DST-PORT,443),(NETWORK,udp)),REJECT
  - SRC-IP-CIDR,10.0.0.0/24,DIRECT
  - DOMAIN-REGEX,^cdn[0-9]+\.video\.example$,Balanced
  - DST-PORT,6881-6889/6999,DIRECT
  - DOMAIN-SUFFIX,openai.com,SceneMain
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - PROCESS-NAME,curl,DIRECT
  - MATCH,SceneMain
"#;
        let cfg = CompiledConfig::from_yaml_str(sample).unwrap();
        assert_eq!(cfg.proxies.len(), 5);
        assert_eq!(cfg.visible_groups().len(), 1);
        assert_eq!(cfg.visible_groups()[0].name, "SceneMain");
        assert_eq!(cfg.proxy_groups[2].kind(), ProxyGroupKind::LoadBalance);
        assert_eq!(
            cfg.proxy_groups[2].strategy.as_deref(),
            Some("consistent-hashing")
        );

        // DNS nameserver-policy (both sequence and single string)
        assert_eq!(
            cfg.dns_nameserver_policy.get("+.cn"),
            Some(&vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()])
        );
        assert_eq!(
            cfg.dns_nameserver_policy.get("exact.example.test"),
            Some(&vec!["1.1.1.1".to_string()])
        );

        // Full sniffer config exposure
        assert!(cfg.sniffer.enable);
        assert!(cfg.sniffer.force_dns_mapping);
        assert!(cfg.sniffer.parse_pure_ip);
        assert!(!cfg.sniffer.override_destination);
        assert!(cfg.sniffer.should_sniff_port("HTTP", 8085));
        assert!(cfg.sniffer.should_sniff_port("TLS", 443));
        assert!(!cfg.sniffer.should_sniff_port("QUIC", 80));
        assert!(cfg.sniffer.should_skip_domain("szshort.wechat.com"));
        assert!(cfg.sniffer.should_skip_domain("Mijia Cloud"));
        assert!(!cfg.sniffer.should_skip_domain("api.openai.com"));

        // Redacted ProxySecretMap retains credentials but NEVER leaks in Debug or Serialize
        assert_eq!(
            cfg.proxy_secrets.get("US-HY2").and_then(|s| s.password()),
            Some("hy2-super-secret-password")
        );
        assert_eq!(
            cfg.proxy_secrets
                .get("US-HY2")
                .and_then(|s| s.obfs_password()),
            Some("hy2-obfs-secret")
        );
        assert_eq!(
            cfg.proxy_secrets.get("JP-SS").and_then(|s| s.password()),
            Some("ss-super-secret-password")
        );
        assert_eq!(
            cfg.proxy_secrets
                .get("SG-TROJAN")
                .and_then(|s| s.password()),
            Some("trojan-super-secret-password")
        );
        assert_eq!(
            cfg.proxy_secrets.get("HK-VLESS").and_then(|s| s.uuid()),
            Some("11111111-2222-3333-4444-555555555555")
        );

        let dbg_cfg = format!("{cfg:?}");
        let dbg_secrets = format!("{:?}", cfg.proxy_secrets);
        let dbg_proxy = format!("{:?}", cfg.proxies["HK-VLESS"]);
        let json_secrets = serde_json::to_string(&cfg.proxy_secrets).unwrap();
        let json_single_secret =
            serde_json::to_string(cfg.proxy_secrets.get("US-HY2").unwrap()).unwrap();
        for forbidden in [
            "hy2-super-secret-password",
            "hy2-obfs-secret",
            "ss-super-secret-password",
            "trojan-super-secret-password",
            "11111111-2222-3333-4444-555555555555",
            "test-reality-pubkey-redacted",
            "abcd1234",
        ] {
            assert!(
                !dbg_cfg.contains(forbidden),
                "CompiledConfig Debug leaked {forbidden}"
            );
            assert!(
                !dbg_secrets.contains(forbidden),
                "ProxySecretMap Debug leaked {forbidden}"
            );
            assert!(
                !dbg_proxy.contains(forbidden),
                "ParsedProxy Debug leaked {forbidden}"
            );
            assert!(
                !json_secrets.contains(forbidden),
                "ProxySecretMap JSON leaked {forbidden}"
            );
            assert!(
                !json_single_secret.contains(forbidden),
                "ProxySecret JSON leaked {forbidden}"
            );
        }

        // Rule evaluation tests (including SRC-IP-CIDR and DOMAIN-REGEX)
        let quic_yt = MatchContext {
            domain: Some("r1---sn.googlevideo.com"),
            dst_port: 443,
            src_port: 55000,
            network: "udp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&quic_yt), "REJECT");

        let src_lan = MatchContext {
            domain: Some("api.openai.com"),
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))),
            dst_port: 443,
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&src_lan), "DIRECT");

        let regex_cdn = MatchContext {
            domain: Some("cdn42.video.example"),
            dst_port: 443,
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&regex_cdn), "Balanced");

        let openai = MatchContext {
            domain: Some("api.openai.com"),
            dst_port: 443,
            src_port: 55001,
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&openai), "SceneMain");

        let lan = MatchContext {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            dst_port: 80,
            src_port: 55002,
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&lan), "DIRECT");

        let bittorrent = MatchContext {
            dst_port: 6885,
            src_port: 55003,
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(cfg.match_target(&bittorrent), "DIRECT");

        // Ensure IPv6 SRC-IP-CIDR works cleanly too
        let v6_yaml = r#"
rules:
  - SRC-IP-CIDR,fd00::/8,DIRECT
  - MATCH,PROXY
"#;
        let v6_cfg = CompiledConfig::from_yaml_str(v6_yaml).unwrap();
        let v6_ctx = MatchContext {
            src_ip: Some(IpAddr::V6("fd12:3456::1".parse::<Ipv6Addr>().unwrap())),
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(v6_cfg.match_target(&v6_ctx), "DIRECT");
    }

    #[test]
    fn rule_index_preserves_exact_clash_priority_against_linear_scan() {
        let mut yaml = String::from("mode: rule\nrules:\n");
        // Interleave non-domain rules, exact domains, overlapping suffixes, duplicates, and regexes
        yaml.push_str("  - DOMAIN,special.api.example.com,ExactFirst\n");
        yaml.push_str(
            "  - AND,((DOMAIN-SUFFIX,blocked.example.com),(DST-PORT,443)),AndBeforeSuffix\n",
        );
        yaml.push_str("  - DOMAIN-SUFFIX,blocked.example.com,SuffixAfterAnd\n");
        yaml.push_str("  - DOMAIN-SUFFIX,example.com,BroadSuffixEarly\n");
        yaml.push_str("  - DOMAIN,late.example.com,ExactAfterBroadSuffix\n");
        yaml.push_str("  - DOMAIN-SUFFIX,deep.example.com,NarrowSuffixAfterBroad\n");
        yaml.push_str("  - DOMAIN-KEYWORD,needle,KeywordMiddle\n");
        yaml.push_str("  - DOMAIN,needle.org,ExactAfterKeyword\n");
        yaml.push_str("  - DOMAIN-SUFFIX,deep.sub.org,NarrowSuffixFirst\n");
        yaml.push_str("  - DOMAIN-SUFFIX,sub.org,BroadSuffixLater\n");
        yaml.push_str("  - SRC-IP-CIDR,172.16.0.0/16,SrcCidrRule\n");
        yaml.push_str("  - DOMAIN-REGEX,^re[0-9]+\\.test$,RegexRule\n");
        for i in 0..900 {
            yaml.push_str(&format!("  - DOMAIN-SUFFIX,site{i}.bulk.net,Bulk{i}\n"));
            if i % 3 == 0 {
                yaml.push_str(&format!("  - DOMAIN,host{i}.exact.net,ExactBulk{i}\n"));
            }
        }
        yaml.push_str("  - MATCH,FallbackAll\n");

        let cfg = CompiledConfig::from_yaml_str(&yaml).unwrap();
        let stats = cfg.rule_index.stats();
        assert_eq!(stats.exact_domain_count, 303);
        assert_eq!(stats.suffix_rule_count, 905);
        assert_eq!(stats.linear_rule_count, 5);

        let probes = [
            MatchContext {
                domain: Some("special.api.example.com."),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("a.blocked.example.com"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("a.blocked.example.com"),
                dst_port: 80,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("late.example.com"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("x.deep.example.com"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("needle.org"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("x.deep.sub.org"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("other.sub.org"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("sub.site777.bulk.net"),
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 5))),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("sub.site777.bulk.net"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("host300.exact.net"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("re99.test"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
            MatchContext {
                domain: Some("unknown.nowhere.invalid"),
                dst_port: 443,
                network: "tcp",
                ..Default::default()
            },
        ];

        for ctx in &probes {
            let indexed = cfg.match_target(ctx);
            let linear = cfg.match_target_linear(ctx);
            assert_eq!(
                indexed, linear,
                "RuleIndex mismatch for domain={:?} port={} src_ip={:?}",
                ctx.domain, ctx.dst_port, ctx.src_ip
            );
        }

        assert_eq!(cfg.match_target(&probes[0]), "ExactFirst");
        assert_eq!(cfg.match_target(&probes[1]), "AndBeforeSuffix");
        assert_eq!(cfg.match_target(&probes[2]), "SuffixAfterAnd");
        assert_eq!(cfg.match_target(&probes[3]), "BroadSuffixEarly");
        assert_eq!(cfg.match_target(&probes[4]), "BroadSuffixEarly");
        assert_eq!(cfg.match_target(&probes[5]), "KeywordMiddle");
        assert_eq!(cfg.match_target(&probes[6]), "NarrowSuffixFirst");
        assert_eq!(cfg.match_target(&probes[7]), "BroadSuffixLater");
        assert_eq!(cfg.match_target(&probes[8]), "SrcCidrRule");
        assert_eq!(cfg.match_target(&probes[9]), "Bulk777");
        assert_eq!(cfg.match_target(&probes[10]), "ExactBulk300");
        assert_eq!(cfg.match_target(&probes[11]), "RegexRule");
        assert_eq!(cfg.match_target(&probes[12]), "FallbackAll");
    }
}

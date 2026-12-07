//! Clash/Mihomo `sniffer` configuration parsing and runtime matching helpers.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::{parse_port_ranges, RulesError};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawPortItem {
    Single(u16),
    Expr(String),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawSniffProtocolConfig {
    #[serde(default)]
    pub ports: Vec<RawPortItem>,
    #[serde(default)]
    pub override_destination: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RawSnifferConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub force_dns_mapping: bool,
    #[serde(default)]
    pub parse_pure_ip: bool,
    #[serde(default)]
    pub override_destination: bool,
    #[serde(default)]
    pub(crate) sniff: BTreeMap<String, RawSniffProtocolConfig>,
    #[serde(default)]
    pub skip_domain: Vec<String>,
}

/// Per-protocol sniff configuration (e.g. `HTTP`, `TLS`, `QUIC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SniffProtocolConfig {
    pub ports: Vec<RangeInclusive<u16>>,
    pub override_destination: Option<bool>,
}

impl SniffProtocolConfig {
    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.iter().any(|r| r.contains(&port))
    }
}

/// Compiled Clash/Mihomo sniffer settings exposed on `CompiledConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnifferConfig {
    pub enable: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    pub sniff: BTreeMap<String, SniffProtocolConfig>,
    pub skip_domain: Vec<String>,
}

impl SnifferConfig {
    pub(crate) fn from_raw(raw: RawSnifferConfig) -> Result<Self, RulesError> {
        let mut sniff = BTreeMap::new();
        for (proto, proto_cfg) in raw.sniff {
            let mut ranges = Vec::new();
            for item in proto_cfg.ports {
                match item {
                    RawPortItem::Single(p) => ranges.push(p..=p),
                    RawPortItem::Expr(expr) => {
                        let parsed = parse_port_ranges(&expr, &format!("sniffer.{proto}.ports"))?;
                        ranges.extend(parsed);
                    }
                }
            }
            sniff.insert(
                proto.trim().to_ascii_uppercase(),
                SniffProtocolConfig {
                    ports: ranges,
                    override_destination: proto_cfg.override_destination,
                },
            );
        }

        let skip_domain = raw
            .skip_domain
            .into_iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();

        Ok(Self {
            enable: raw.enable,
            force_dns_mapping: raw.force_dns_mapping,
            parse_pure_ip: raw.parse_pure_ip,
            override_destination: raw.override_destination,
            sniff,
            skip_domain,
        })
    }

    /// Returns `true` if `proto` (e.g. `"TLS"`, `"HTTP"`, `"QUIC"`) is configured to sniff `port`.
    pub fn should_sniff_port(&self, proto: &str, port: u16) -> bool {
        if !self.enable {
            return false;
        }
        self.sniff
            .get(&proto.trim().to_ascii_uppercase())
            .is_some_and(|cfg| cfg.matches_port(port))
    }

    /// Returns the effective `override_destination` decision for `proto`.
    pub fn effective_override_destination(&self, proto: &str) -> bool {
        self.sniff
            .get(&proto.trim().to_ascii_uppercase())
            .and_then(|cfg| cfg.override_destination)
            .unwrap_or(self.override_destination)
    }

    /// Returns `true` if `domain` matches any pattern in `sniffer.skip-domain`.
    pub fn should_skip_domain(&self, domain: &str) -> bool {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }
        self.skip_domain
            .iter()
            .any(|pat| match_skip_pattern(&pat.to_ascii_lowercase(), &host))
    }
}

fn match_skip_pattern(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("+.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(prefix_idx) = host.rfind(&format!(".{suffix}")) {
            !host[..prefix_idx].contains('.')
        } else {
            false
        }
    } else if pattern.starts_with('.') {
        host.ends_with(pattern)
    } else {
        host == pattern
    }
}

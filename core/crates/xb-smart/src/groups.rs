//! Proxy group routing state (`select`, `url-test`, `fallback`, `smart`, `load-balance`)
//! with `hidden` flag preservation and Flutter UI JSON summaries.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{SmartSelector, SwitchDecision};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SmartError {
    #[error("unknown proxy group `{0}`")]
    UnknownGroup(String),
    #[error("node `{member}` is not a member of group `{group}`")]
    UnknownMember { group: String, member: String },
    #[error("invalid probe URL `{0}`")]
    InvalidProbeUrl(String),
}

/// Supported Clash/Mihomo group routing modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupMode {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
    Relay,
    Unknown,
}

impl GroupMode {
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

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
            Self::Smart => "smart",
            Self::Relay => "relay",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_auto(&self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback | Self::Smart)
    }
}

/// Static configuration of a managed proxy group synced from `CompiledConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupConfigEntry {
    pub name: String,
    pub mode: GroupMode,
    pub hidden: bool,
    pub proxies: Vec<String>,
    pub url: Option<String>,
    pub interval_secs: Option<u64>,
    pub tolerance_ms: Option<u64>,
    pub strategy: Option<String>,
}

/// Exportable JSON summary of a proxy group for Flutter UI `GROUPS` / `STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStateSummary {
    pub name: String,
    pub group_type: String,
    pub hidden: bool,
    pub active: Option<String>,
    pub selected: Option<String>,
    pub manual_override: Option<String>,
    pub proxies: Vec<String>,
    pub last_probe_secs: Option<u64>,
}

#[derive(Debug, Clone)]
struct ManagedGroup {
    config: GroupConfigEntry,
    manual_override: Option<String>,
    auto_active: Option<String>,
    round_robin_cursor: usize,
}

impl ManagedGroup {
    fn active_member(&self) -> Option<&str> {
        if let Some(ref manual) = self.manual_override {
            if self.config.proxies.iter().any(|p| p == manual) {
                return Some(manual.as_str());
            }
        }
        if let Some(ref auto) = self.auto_active {
            if self.config.proxies.iter().any(|p| p == auto) {
                return Some(auto.as_str());
            }
        }
        self.config.proxies.first().map(String::as_str)
    }
}

/// Runtime state for all proxy groups: manual overrides, auto-selected nodes,
/// `hidden` flag preservation, and exportable JSON summaries.
#[derive(Debug, Clone, Default)]
pub struct GroupRoutingState {
    order: Vec<String>,
    groups: HashMap<String, ManagedGroup>,
}

impl GroupRoutingState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads or reloads proxy groups while preserving still-valid manual overrides
    /// and auto-selected active nodes across hot config reloads.
    pub fn sync_groups(&mut self, entries: Vec<GroupConfigEntry>) {
        let mut new_order = Vec::with_capacity(entries.len());
        let mut new_groups = HashMap::with_capacity(entries.len());

        for entry in entries {
            let name = entry.name.clone();
            let prev = self.groups.get(&name);
            let manual_override = prev
                .and_then(|g| g.manual_override.clone())
                .filter(|sel| entry.proxies.iter().any(|p| p == sel));
            let auto_active = prev
                .and_then(|g| g.auto_active.clone())
                .filter(|sel| entry.proxies.iter().any(|p| p == sel))
                .or_else(|| entry.proxies.first().cloned());
            let round_robin_cursor = prev.map(|g| g.round_robin_cursor).unwrap_or(0);

            new_order.push(name.clone());
            new_groups.insert(
                name,
                ManagedGroup {
                    config: entry,
                    manual_override,
                    auto_active,
                    round_robin_cursor,
                },
            );
        }

        self.order = new_order;
        self.groups = new_groups;
    }

    /// Manually selects `node` inside `group` (`SELECT <group> <node>`).
    pub fn select(&mut self, group: &str, node: &str) -> Result<(), SmartError> {
        let managed = self
            .groups
            .get_mut(group)
            .ok_or_else(|| SmartError::UnknownGroup(group.to_string()))?;
        if !managed.config.proxies.iter().any(|p| p == node) {
            return Err(SmartError::UnknownMember {
                group: group.to_string(),
                member: node.to_string(),
            });
        }
        managed.manual_override = Some(node.to_string());
        Ok(())
    }

    /// Clears a manual override on `group`, returning control to auto selection if applicable.
    pub fn clear_manual_override(&mut self, group: &str) -> bool {
        if let Some(managed) = self.groups.get_mut(group) {
            let had = managed.manual_override.is_some();
            managed.manual_override = None;
            had
        } else {
            false
        }
    }

    /// Updates the auto-selected active node for `url-test` / `fallback` / `smart` groups.
    pub fn set_auto_active(&mut self, group: &str, node: &str) -> Result<(), SmartError> {
        let managed = self
            .groups
            .get_mut(group)
            .ok_or_else(|| SmartError::UnknownGroup(group.to_string()))?;
        if !managed.config.proxies.iter().any(|p| p == node) {
            return Err(SmartError::UnknownMember {
                group: group.to_string(),
                member: node.to_string(),
            });
        }
        managed.auto_active = Some(node.to_string());
        Ok(())
    }

    /// Applies a `SwitchDecision` to an automatic group (ignored if manual override is pinned).
    pub fn apply_switch_decision(&mut self, group: &str, decision: &SwitchDecision) -> bool {
        let Some(managed) = self.groups.get_mut(group) else {
            return false;
        };
        if !managed.config.mode.is_auto() || managed.manual_override.is_some() {
            return false;
        }
        if !managed.config.proxies.iter().any(|p| p == &decision.to) {
            return false;
        }
        managed.auto_active = Some(decision.to.clone());
        true
    }

    /// Returns the currently active member name for `group`.
    pub fn active_member(&self, group: &str) -> Option<&str> {
        self.groups.get(group).and_then(ManagedGroup::active_member)
    }

    /// Picks the member for a flow; supports `load-balance` (`consistent-hashing` / `round-robin`).
    pub fn next_member_for_flow(&mut self, group: &str, flow_key: Option<&str>) -> Option<String> {
        let managed = self.groups.get_mut(group)?;
        if managed.config.mode == GroupMode::LoadBalance && managed.manual_override.is_none() {
            let len = managed.config.proxies.len();
            if len == 0 {
                return None;
            }
            let strategy = managed
                .config
                .strategy
                .as_deref()
                .unwrap_or("consistent-hashing");
            let idx = if strategy.eq_ignore_ascii_case("round-robin") || flow_key.is_none() {
                let i = managed.round_robin_cursor % len;
                managed.round_robin_cursor = managed.round_robin_cursor.wrapping_add(1);
                i
            } else {
                let hash = fnv1a_64(flow_key.unwrap_or_default().as_bytes());
                (hash as usize) % len
            };
            return managed.config.proxies.get(idx).cloned();
        }
        managed.active_member().map(str::to_string)
    }

    pub fn get_group(&self, name: &str) -> Option<&GroupConfigEntry> {
        self.groups.get(name).map(|g| &g.config)
    }

    pub fn contains_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub fn group_names(&self) -> &[String] {
        &self.order
    }

    /// Exports group summaries preserving YAML declaration order and `hidden` flags.
    pub fn summaries(
        &self,
        include_hidden: bool,
        selector: Option<&SmartSelector>,
    ) -> Vec<GroupStateSummary> {
        self.order
            .iter()
            .filter_map(|name| self.groups.get(name))
            .filter(|g| include_hidden || !g.config.hidden)
            .map(|g| {
                let active = g.active_member().map(str::to_string);
                GroupStateSummary {
                    name: g.config.name.clone(),
                    group_type: g.config.mode.as_str().to_string(),
                    hidden: g.config.hidden,
                    selected: active.clone(),
                    active,
                    manual_override: g.manual_override.clone(),
                    proxies: g.config.proxies.clone(),
                    last_probe_secs: selector.and_then(|s| s.last_probe_secs(&g.config.name)),
                }
            })
            .collect()
    }

    /// Exports group summaries directly as JSON ready for Flutter UI IPC responses.
    pub fn to_json(
        &self,
        include_hidden: bool,
        selector: Option<&SmartSelector>,
    ) -> Result<String, serde_json::Error> {
        serde_json::to_string(&self.summaries(include_hidden, selector))
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

//! Domain pattern matching and Clash-compatible `nameserver-policy` (`domain -> upstreams`).

use std::collections::HashMap;

/// Matches a Clash-style domain pattern (`+.suffix`, `*.host`, `.suffix`, or exact domain) against a
/// normalized lowercase host without trailing dot.
pub(crate) fn match_domain_pattern(pattern: &str, host: &str) -> bool {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyEntry {
    pattern: String,
    specificity: (u8, usize),
    upstreams: Vec<String>,
}

fn pattern_specificity(pattern: &str) -> (u8, usize) {
    if let Some(suffix) = pattern.strip_prefix("+.") {
        (1, suffix.len())
    } else if let Some(suffix) = pattern.strip_prefix("*.") {
        (2, suffix.len())
    } else if let Some(suffix) = pattern.strip_prefix('.') {
        (1, suffix.len())
    } else {
        (3, pattern.len())
    }
}

/// Clash/Mihomo-compatible `nameserver-policy` matcher mapping domain patterns to DNS upstreams.
///
/// More specific rules take precedence deterministically: exact domain > single-level wildcard `*.`
/// > longer suffix (`+.` / `.`).
#[derive(Debug, Clone, Default)]
pub struct NameserverPolicy {
    entries: Vec<PolicyEntry>,
}

impl NameserverPolicy {
    pub fn new(raw_entries: Vec<(String, Vec<String>)>) -> Self {
        let mut policy = Self::default();
        for (pattern, upstreams) in raw_entries {
            policy.add_rule(&pattern, upstreams);
        }
        policy
    }

    pub fn from_map(map: &HashMap<String, Vec<String>>) -> Self {
        let mut policy = Self::default();
        for (pattern, upstreams) in map {
            policy.add_rule(pattern, upstreams.clone());
        }
        policy
    }

    /// Builds a policy from any `(pattern, upstreams)` iterator (e.g. `BTreeMap`, `HashMap`, `Vec`).
    pub fn from_pairs<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, Vec<String>)>,
        K: AsRef<str>,
    {
        let mut policy = Self::default();
        for (pattern, upstreams) in entries {
            policy.add_rule(pattern.as_ref(), upstreams);
        }
        policy
    }

    /// Adds one policy entry (supports comma-separated domain keys like `"a.com,+.b.com"`).
    pub fn add_rule(&mut self, pattern_list: &str, upstreams: Vec<String>) {
        let cleaned_upstreams: Vec<String> = upstreams
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if cleaned_upstreams.is_empty() {
            return;
        }
        for raw_pat in pattern_list.split(',') {
            let pat = raw_pat.trim().trim_end_matches('.').to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            let specificity = pattern_specificity(&pat);
            self.entries.push(PolicyEntry {
                pattern: pat,
                specificity,
                upstreams: cleaned_upstreams.clone(),
            });
        }
        // Highest specificity first; tie-break lexicographically for determinism.
        self.entries.sort_by(|a, b| {
            b.specificity
                .cmp(&a.specificity)
                .then_with(|| a.pattern.cmp(&b.pattern))
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the configured DNS upstream list for `domain`, if any policy rule matches.
    pub fn match_domain(&self, domain: &str) -> Option<&[String]> {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        self.entries
            .iter()
            .find(|entry| match_domain_pattern(&entry.pattern, &host))
            .map(|entry| entry.upstreams.as_slice())
    }
}

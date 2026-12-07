//! Fast O(depth) rule index preserving exact Clash top-to-bottom priority semantics.
//!
//! `DOMAIN` rules are indexed in an exact `HashMap<String, usize>` storing the lowest
//! rule index. `DOMAIN-SUFFIX` rules are indexed in a label-reversed arena trie storing
//! the lowest rule index at each terminal suffix node. Non-domain rules are stored in
//! strictly ascending order of their original rule index.
//!
//! Evaluation finds the minimum matching domain rule index `domain_best` in O(depth),
//! then scans `linear_rules` only up to `idx < domain_best` (early exit!). This guarantees
//! 100% identical semantics to Clash linear order while skipping hundreds of domain rules.

use std::collections::HashMap;

use crate::{eval_matcher, CompiledRule, MatchContext, RuleMatcher};

#[derive(Debug, Clone, Default)]
struct SuffixTrieNode {
    children: HashMap<String, usize>,
    first_rule_idx: Option<usize>,
}

#[derive(Debug, Clone)]
struct SuffixTrie {
    nodes: Vec<SuffixTrieNode>,
}

impl Default for SuffixTrie {
    fn default() -> Self {
        Self {
            nodes: vec![SuffixTrieNode::default()],
        }
    }
}

impl SuffixTrie {
    fn insert(&mut self, suffix: &str, rule_idx: usize) {
        let normalized = suffix
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        let mut cursor = 0usize;
        for label in normalized.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if let Some(&next) = self.nodes[cursor].children.get(label) {
                cursor = next;
            } else {
                let next = self.nodes.len();
                self.nodes.push(SuffixTrieNode::default());
                self.nodes[cursor].children.insert(label.to_string(), next);
                cursor = next;
            }
        }
        let slot = &mut self.nodes[cursor].first_rule_idx;
        if slot.is_none_or(|existing| rule_idx < existing) {
            *slot = Some(rule_idx);
        }
    }

    fn lookup_min_rule(&self, normalized_domain: &str) -> Option<usize> {
        if normalized_domain.is_empty() {
            return None;
        }
        let mut cursor = 0usize;
        let mut best: Option<usize> = None;
        for label in normalized_domain.rsplit('.') {
            if label.is_empty() {
                return best;
            }
            let Some(&next) = self.nodes[cursor].children.get(label) else {
                break;
            };
            cursor = next;
            if let Some(idx) = self.nodes[cursor].first_rule_idx {
                best = Some(best.map_or(idx, |prev| prev.min(idx)));
            }
        }
        best
    }

    fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

/// Summary statistics for `RuleIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleIndexStats {
    pub exact_domain_count: usize,
    pub suffix_rule_count: usize,
    pub linear_rule_count: usize,
    pub trie_node_count: usize,
}

/// Fast index over compiled Clash rules preserving exact top-to-bottom priority.
#[derive(Debug, Clone, Default)]
pub struct RuleIndex {
    exact_domains: HashMap<String, usize>,
    suffix_trie: SuffixTrie,
    suffix_rule_count: usize,
    linear_rules: Vec<usize>,
}

impl RuleIndex {
    pub fn build(rules: &[CompiledRule]) -> Self {
        let mut exact_domains = HashMap::new();
        let mut suffix_trie = SuffixTrie::default();
        let mut suffix_rule_count = 0usize;
        let mut linear_rules = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            match &rule.matcher {
                RuleMatcher::Domain(domain) => {
                    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() {
                        exact_domains.entry(norm).or_insert(idx);
                    }
                }
                RuleMatcher::DomainSuffix(suffix) => {
                    suffix_trie.insert(suffix, idx);
                    suffix_rule_count += 1;
                }
                _ => {
                    linear_rules.push(idx);
                }
            }
        }

        Self {
            exact_domains,
            suffix_trie,
            suffix_rule_count,
            linear_rules,
        }
    }

    pub fn stats(&self) -> RuleIndexStats {
        RuleIndexStats {
            exact_domain_count: self.exact_domains.len(),
            suffix_rule_count: self.suffix_rule_count,
            linear_rule_count: self.linear_rules.len(),
            trie_node_count: self.suffix_trie.node_count(),
        }
    }

    /// Returns the index of the highest-priority matching rule in `rules`,
    /// guaranteed to match top-to-bottom Clash evaluation order.
    pub fn match_rule_index(
        &self,
        rules: &[CompiledRule],
        ctx: &MatchContext<'_>,
    ) -> Option<usize> {
        let domain_best = ctx.domain.and_then(|raw| {
            let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                return None;
            }
            let exact = self.exact_domains.get(&norm).copied();
            let suffix = self.suffix_trie.lookup_min_rule(&norm);
            match (exact, suffix) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        });

        for &idx in &self.linear_rules {
            if let Some(best) = domain_best {
                if idx >= best {
                    // Since `linear_rules` is strictly sorted ascending, no later
                    // non-domain rule can have higher priority than `domain_best`.
                    break;
                }
            }
            if let Some(rule) = rules.get(idx) {
                if eval_matcher(&rule.matcher, ctx) {
                    return Some(idx);
                }
            }
        }

        domain_best
    }
}

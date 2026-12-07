use std::env;
use std::fs;
use std::process;

use xb_rules::{CompiledConfig, MatchContext};

fn main() {
    let Some(path) = env::args().nth(1) else {
        eprintln!("Usage: check_yaml <path-to-clash.yaml>");
        process::exit(2);
    };
    let yaml = fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("Failed to read {path}: {e}");
        process::exit(1);
    });
    let cfg = CompiledConfig::from_yaml_str(&yaml).unwrap_or_else(|e| {
        eprintln!("Failed to parse {path}: {e}");
        process::exit(1);
    });
    let visible = cfg.visible_groups().len();
    let hidden = cfg.proxy_groups.len().saturating_sub(visible);
    let idx_stats = cfg.rule_index.stats();

    // Verify RuleIndex equivalence against linear scan on synthetic probe domains
    let sample_probes = [
        ("api.openai.com", 443, "tcp"),
        ("r1---sn.googlevideo.com", 443, "udp"),
        ("www.baidu.com", 443, "tcp"),
        ("github.com", 443, "tcp"),
        ("unknown.example.invalid", 80, "tcp"),
    ];
    for (dom, port, net) in sample_probes {
        let ctx = MatchContext {
            domain: Some(dom),
            dst_port: port,
            network: net,
            ..Default::default()
        };
        let fast = cfg.match_target(&ctx);
        let linear = cfg.match_target_linear(&ctx);
        if fast != linear {
            eprintln!("RuleIndex parity mismatch for {dom}: fast={fast} != linear={linear}");
            process::exit(1);
        }
    }

    println!(
        "OK: mode={}, ipv6={}, proxies={}, redacted_secrets={}, groups={} (visible={}, hidden={}), rules={} (exact={}, suffix={}, linear={}), fake_ip_filter={}, nameserver_policy={}, sniffer_enable={} (protocols={}, skip_domain={})",
        cfg.mode,
        cfg.ipv6,
        cfg.proxies.len(),
        cfg.proxy_secrets.len(),
        cfg.proxy_groups.len(),
        visible,
        hidden,
        cfg.rules.len(),
        idx_stats.exact_domain_count,
        idx_stats.suffix_rule_count,
        idx_stats.linear_rule_count,
        cfg.dns.fake_ip_filter.len(),
        cfg.dns_nameserver_policy.len(),
        cfg.sniffer.enable,
        cfg.sniffer.sniff.len(),
        cfg.sniffer.skip_domain.len(),
    );
}

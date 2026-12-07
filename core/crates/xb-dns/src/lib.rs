//! Fake-IP pool, `fake-ip-filter`, `nameserver-policy`, RFC 1035 DNS wire codec, and TLS/HTTP/QUIC sniffers.

pub mod policy;
pub mod sniff;
pub mod wire;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use policy::NameserverPolicy;
pub use sniff::{
    inspect_quic_long_header, sniff_domain, sniff_http_host, sniff_quic_initial_sni,
    sniff_tls_client_hello_sni, sniff_tls_handshake_client_hello_sni, QuicHeaderInfo,
    QUIC_VERSION_1, QUIC_VERSION_2,
};
pub use wire::{
    build_a_response, build_aaaa_response, build_dns_query, build_error_response,
    build_nodata_response, encode_dns_name, parse_dns_answer_ips, parse_dns_header, parse_dns_name,
    parse_dns_query, DnsHeader, DnsQuery, DnsQuestion, DnsRcode, DnsRecordType,
};

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("invalid fake-ip CIDR range: {0}")]
    InvalidRange(String),
    #[error("fake-ip pool has no assignable host addresses")]
    PoolExhausted,
    #[error("malformed DNS packet: {0}")]
    MalformedPacket(&'static str),
}

/// Wildcard matcher compatible with Clash `fake-ip-filter` (`+.lan`, `*.local`, exact domain).
#[derive(Debug, Clone, Default)]
pub struct FakeIpFilter {
    patterns: Vec<String>,
}

impl FakeIpFilter {
    pub fn new(patterns: Vec<String>) -> Self {
        Self {
            patterns: patterns
                .into_iter()
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect(),
        }
    }

    pub fn should_bypass(&self, domain: &str) -> bool {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return true;
        }
        self.patterns
            .iter()
            .any(|pat| policy::match_domain_pattern(pat, &host))
    }
}

/// Bidirectional Fake-IP allocator with bounded FIFO/LRU-style eviction.
pub struct FakeIpPool {
    network: Ipv4Net,
    start_ip: u32,
    end_ip: u32,
    next_cursor: u32,
    capacity: usize,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    order: VecDeque<(String, Ipv4Addr)>,
}

impl FakeIpPool {
    pub fn new(cidr: &str, max_entries: usize) -> Result<Self, DnsError> {
        let network: Ipv4Net = cidr
            .parse()
            .map_err(|_| DnsError::InvalidRange(cidr.to_string()))?;
        let net_u32 = u32::from(network.network());
        let bcast_u32 = u32::from(network.broadcast());
        if bcast_u32 <= net_u32 + 2 {
            return Err(DnsError::PoolExhausted);
        }
        // Skip .0 network, .1 gateway, and broadcast address.
        let start_ip = net_u32 + 2;
        let end_ip = bcast_u32 - 1;
        let usable = (end_ip - start_ip + 1) as usize;
        Ok(Self {
            network,
            start_ip,
            end_ip,
            next_cursor: start_ip,
            capacity: max_entries.min(usable).max(1),
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            order: VecDeque::new(),
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.network.contains(&ip)
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<&str> {
        self.ip_to_domain.get(&ip).map(String::as_str)
    }

    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.get(&key) {
            return existing;
        }

        if self.order.len() >= self.capacity {
            if let Some((old_dom, old_ip)) = self.order.pop_front() {
                self.domain_to_ip.remove(&old_dom);
                self.ip_to_domain.remove(&old_ip);
                // Reuse the evicted IP immediately to guarantee bounded allocation.
                self.domain_to_ip.insert(key.clone(), old_ip);
                self.ip_to_domain.insert(old_ip, key.clone());
                self.order.push_back((key, old_ip));
                return old_ip;
            }
        }

        let total = self.end_ip - self.start_ip + 1;
        let mut candidate = self.next_cursor;
        for _ in 0..total {
            let ip = Ipv4Addr::from(candidate);
            candidate = if candidate >= self.end_ip {
                self.start_ip
            } else {
                candidate + 1
            };
            if !self.ip_to_domain.contains_key(&ip) {
                self.next_cursor = candidate;
                self.domain_to_ip.insert(key.clone(), ip);
                self.ip_to_domain.insert(ip, key.clone());
                self.order.push_back((key, ip));
                return ip;
            }
        }

        // Unreachable while capacity <= usable, fallback safely by evicting oldest.
        let (old_dom, old_ip) = self.order.pop_front().expect("non-empty pool");
        self.domain_to_ip.remove(&old_dom);
        self.ip_to_domain.remove(&old_ip);
        self.domain_to_ip.insert(key.clone(), old_ip);
        self.ip_to_domain.insert(old_ip, key.clone());
        self.order.push_back((key, old_ip));
        old_ip
    }
}

/// DNS upstream transport representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsUpstreamKind {
    Udp,
    Tcp,
    DoT,
    DoH,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuntimeSettings {
    pub enable: bool,
    pub ipv6: bool,
    pub fake_ip_range: String,
    pub respect_rules: bool,
    pub nameservers: Vec<String>,
    pub fake_ip_filter: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes128;
    use aes_gcm::aead::AeadInPlace;
    use aes_gcm::{Aes128Gcm, Nonce};

    fn build_tls_client_hello_handshake(host: &[u8]) -> Vec<u8> {
        let sni_ext_len = 5 + host.len();
        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // ClientHello header
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        hs.extend_from_slice(&[0xAA; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite
        hs.extend_from_slice(&[0x01, 0x00]); // compression
        let ext_block_len = 4 + sni_ext_len;
        hs.extend_from_slice(&(ext_block_len as u16).to_be_bytes());
        hs.extend_from_slice(&0u16.to_be_bytes()); // SNI ext type
        hs.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        hs.extend_from_slice(&((sni_ext_len - 2) as u16).to_be_bytes());
        hs.push(0x00); // host_name
        hs.extend_from_slice(&(host.len() as u16).to_be_bytes());
        hs.extend_from_slice(host);

        let hs_len = (hs.len() - 4) as u32;
        hs[1] = ((hs_len >> 16) & 0xff) as u8;
        hs[2] = ((hs_len >> 8) & 0xff) as u8;
        hs[3] = (hs_len & 0xff) as u8;
        hs
    }

    fn build_encrypted_quic_initial(version: u32, dcid: &[u8], sni: &str) -> Vec<u8> {
        let ch = build_tls_client_hello_handshake(sni.as_bytes());
        // Build CRYPTO frame: type=0x06, offset=0, len (2-byte varint), ch bytes + padding
        let mut plaintext = Vec::new();
        plaintext.push(0x06);
        plaintext.push(0x00); // offset = 0
        let ch_len = ch.len() as u16;
        plaintext.extend_from_slice(&(0x4000u16 | ch_len).to_be_bytes());
        plaintext.extend_from_slice(&ch);
        // Ensure payload + tag >= 20 bytes for header protection sample
        while plaintext.len() < 32 {
            plaintext.push(0x00);
        }

        let (key, iv, hp_key) = sniff::derive_quic_client_initial_keys(version, dcid).unwrap();
        let pkt_type = if version == QUIC_VERSION_2 {
            0x01
        } else {
            0x00
        };
        let pn: u16 = 1;
        let pn_bytes = pn.to_be_bytes(); // 2-byte PN -> low 2 bits = 0x01
        let first_byte = 0xc0 | (pkt_type << 4) | 0x01;

        let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u16;
        let mut header = Vec::new();
        header.push(first_byte);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        header.push(0); // token len = 0
        header.extend_from_slice(&(0x4000u16 | payload_len).to_be_bytes());
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = iv;
        let pn_be = (pn as u64).to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }
        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let mut ciphertext = plaintext;
        aead.encrypt_in_place(Nonce::from_slice(&nonce_bytes), &header, &mut ciphertext)
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        // Apply RFC 9001 header protection
        let mut mask = aes::Block::from_slice(&packet[pn_offset + 4..pn_offset + 20]).to_owned();
        let hp_cipher = Aes128::new_from_slice(&hp_key).unwrap();
        hp_cipher.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..pn_bytes.len() {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn fake_ip_alloc_lookup_and_eviction() {
        let mut pool = FakeIpPool::new("198.18.0.0/16", 16).unwrap();
        let a = pool.allocate("api.openai.com.");
        let b = pool.allocate("www.google.com");
        assert_ne!(a, b);
        assert!(pool.contains(a));
        assert_eq!(pool.allocate("api.openai.com"), a);
        assert_eq!(pool.lookup_domain(a), Some("api.openai.com"));

        for idx in 0..20 {
            pool.allocate(&format!("host{idx}.example.com"));
        }
        assert_ne!(pool.lookup_domain(a), Some("api.openai.com"));
        assert_ne!(pool.allocate("api.openai.com"), a);
    }

    #[test]
    fn fake_ip_filter_matches_clash_globs() {
        let filter = FakeIpFilter::new(vec![
            "+.lan".into(),
            "*.local".into(),
            "localhost.ptlogin2.qq.com".into(),
        ]);
        assert!(filter.should_bypass("router.lan"));
        assert!(filter.should_bypass("lan"));
        assert!(filter.should_bypass("printer.local"));
        assert!(!filter.should_bypass("a.b.local"));
        assert!(filter.should_bypass("localhost.ptlogin2.qq.com"));
        assert!(!filter.should_bypass("youtube.com"));
    }

    #[test]
    fn dns_wire_a_aaaa_nodata_and_error_roundtrip() {
        let mut pool = FakeIpPool::new("198.18.0.0/16", 64).unwrap();
        let q_a_raw = build_dns_query(0x1234, "API.OpenAI.COM", DnsRecordType::A).unwrap();
        let q_a = parse_dns_query(&q_a_raw).unwrap();
        assert_eq!(q_a.header.id, 0x1234);
        assert_eq!(q_a.question.name, "api.openai.com");
        assert_eq!(q_a.question.qtype, DnsRecordType::A);
        assert_eq!(q_a.question.qclass, 1);

        let fake_ip = pool.allocate(&q_a.question.name);
        let resp_a = build_a_response(&q_a, fake_ip, 5);
        let hdr_a = parse_dns_header(&resp_a).unwrap();
        assert_eq!(hdr_a.id, 0x1234);
        assert!(hdr_a.is_response());
        assert!(hdr_a.rd());
        assert!(hdr_a.ra());
        assert_eq!(hdr_a.ancount, 1);
        assert_eq!(hdr_a.rcode(), 0);
        assert_eq!(
            parse_dns_answer_ips(&resp_a).unwrap(),
            vec![IpAddr::V4(fake_ip)]
        );

        // AAAA NODATA response for Fake-IP mode
        let q_aaaa_raw = build_dns_query(0x5678, "api.openai.com", DnsRecordType::Aaaa).unwrap();
        let q_aaaa = parse_dns_query(&q_aaaa_raw).unwrap();
        assert_eq!(q_aaaa.question.qtype, DnsRecordType::Aaaa);
        let nodata = build_nodata_response(&q_aaaa);
        let hdr_nd = parse_dns_header(&nodata).unwrap();
        assert!(hdr_nd.is_response());
        assert_eq!(hdr_nd.ancount, 0);
        assert_eq!(hdr_nd.rcode(), 0);
        assert!(parse_dns_answer_ips(&nodata).unwrap().is_empty());

        // Real AAAA response roundtrip
        let v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let resp_aaaa = build_aaaa_response(&q_aaaa, v6, 60);
        assert_eq!(
            parse_dns_answer_ips(&resp_aaaa).unwrap(),
            vec![IpAddr::V6(v6)]
        );

        // HTTPS / SVCB + ServFail
        let q_https_raw = build_dns_query(0x9abc, "example.com", DnsRecordType::Https).unwrap();
        let q_https = parse_dns_query(&q_https_raw).unwrap();
        assert_eq!(q_https.question.qtype, DnsRecordType::Https);
        let err_resp = build_error_response(&q_https, DnsRcode::ServFail);
        assert_eq!(
            parse_dns_header(&err_resp).unwrap().rcode(),
            DnsRcode::ServFail as u8
        );
    }

    #[test]
    fn dns_wire_malformed_packet_fuzz_safety() {
        // Empty & short buffers
        assert!(parse_dns_query(&[]).is_err());
        assert!(parse_dns_query(&[0u8; 11]).is_err());

        // Zero questions
        let zero_q = [0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dns_query(&zero_q).is_err());

        // QR=1 response passed as query
        let is_resp = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query(&is_resp).is_err());

        // Self-referencing compression pointer loop at offset 12 -> 0xC00C
        let ptr_loop = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query(&ptr_loop).is_err());

        // Two-node mutual pointer cycle: offset 12 -> 14, offset 14 -> 12
        let mutual_loop = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0e, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query(&mutual_loop).is_err());

        // Out-of-bounds pointer target
        let oob_ptr = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query(&oob_ptr).is_err());

        // Reserved label prefix 0x40 / 0x80
        let reserved_label = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x41, b'a', 0, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query(&reserved_label).is_err());

        // Truncated label length exceeding packet
        let trunc_label = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 20, b'a', b'b',
        ];
        assert!(parse_dns_query(&trunc_label).is_err());

        // Truncated answer rdata
        let mut trunc_ans = build_dns_query(1, "a.com", DnsRecordType::A).unwrap();
        trunc_ans[2] = 0x81;
        trunc_ans[7] = 1; // ancount=1
        trunc_ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2]); // only 2 of 4 bytes
        assert!(parse_dns_answer_ips(&trunc_ans).is_err());
    }

    #[test]
    fn nameserver_policy_matching_and_precedence() {
        let mut policy = NameserverPolicy::default();
        policy.add_rule("+.cn", vec!["223.5.5.5:53".into()]);
        policy.add_rule("+.corp.cn", vec!["10.0.0.53:53".into()]);
        policy.add_rule("*.corp.cn", vec!["10.0.0.54:53".into()]);
        policy.add_rule("vip.corp.cn,exact.test", vec!["10.0.0.55:53".into()]);

        assert_eq!(
            policy.match_domain("baidu.cn"),
            Some(&["223.5.5.5:53".into()][..])
        );
        assert_eq!(
            policy.match_domain("a.b.corp.cn"),
            Some(&["10.0.0.53:53".into()][..])
        );
        assert_eq!(
            policy.match_domain("mail.corp.cn"),
            Some(&["10.0.0.54:53".into()][..])
        );
        assert_eq!(
            policy.match_domain("VIP.CORP.CN."),
            Some(&["10.0.0.55:53".into()][..])
        );
        assert_eq!(
            policy.match_domain("exact.test"),
            Some(&["10.0.0.55:53".into()][..])
        );
        assert_eq!(policy.match_domain("openai.com"), None);
    }

    #[test]
    fn tls_http_and_quic_v1_v2_initial_sniffers() {
        // TLS ClientHello SNI
        let hs = build_tls_client_hello_handshake(b"claude.ai");
        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);
        assert_eq!(
            sniff_tls_client_hello_sni(&tls_rec).as_deref(),
            Some("claude.ai")
        );
        assert_eq!(sniff_domain(&tls_rec).as_deref(), Some("claude.ai"));

        // HTTP Host
        let http = b"GET / HTTP/1.1\r\nHost: ipv6.google.com:80\r\n\r\n";
        assert_eq!(sniff_http_host(http).as_deref(), Some("ipv6.google.com"));
        assert_eq!(sniff_domain(http).as_deref(), Some("ipv6.google.com"));

        // QUIC v1 Initial encrypted SNI
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let quic_v1 = build_encrypted_quic_initial(QUIC_VERSION_1, &dcid, "www.youtube.com");
        let info_v1 = inspect_quic_long_header(&quic_v1).unwrap();
        assert_eq!(info_v1.version, QUIC_VERSION_1);
        assert!(info_v1.is_initial);
        assert_eq!(info_v1.dcid, dcid);
        assert_eq!(
            sniff_quic_initial_sni(&quic_v1).as_deref(),
            Some("www.youtube.com")
        );
        assert_eq!(sniff_domain(&quic_v1).as_deref(), Some("www.youtube.com"));

        // QUIC v2 Initial encrypted SNI
        let quic_v2 = build_encrypted_quic_initial(QUIC_VERSION_2, &dcid, "quic2.cloudflare.com");
        let info_v2 = inspect_quic_long_header(&quic_v2).unwrap();
        assert_eq!(info_v2.version, QUIC_VERSION_2);
        assert!(info_v2.is_initial);
        assert_eq!(
            sniff_quic_initial_sni(&quic_v2).as_deref(),
            Some("quic2.cloudflare.com")
        );

        // Corrupted / truncated QUIC packets must never panic
        assert!(sniff_quic_initial_sni(&[]).is_none());
        assert!(sniff_quic_initial_sni(&quic_v1[..10]).is_none());
        let mut tampered = quic_v1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(sniff_quic_initial_sni(&tampered).is_none());
    }
}

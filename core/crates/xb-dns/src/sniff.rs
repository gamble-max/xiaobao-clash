//! Pure-Rust TLS ClientHello SNI, HTTP Host, and QUIC v1/v2 Initial packet SNI sniffers.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

/// QUIC v1 (RFC 9000 / RFC 9001) version number.
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// QUIC v2 (RFC 9369) version number.
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Lightweight metadata extracted from an unencrypted QUIC Long Header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicHeaderInfo {
    pub version: u32,
    pub is_initial: bool,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
}

/// Extracts SNI `server_name` from a raw TLS Handshake ClientHello message (without 5-byte record header).
pub fn sniff_tls_handshake_client_hello_sni(payload: &[u8]) -> Option<String> {
    // Handshake header: msg_type(1)=0x01 ClientHello, length(3)
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let mut pos = 4usize;
    // client_version(2) + random(32)
    pos += 2 + 32;
    if pos >= payload.len() {
        return None;
    }
    // session_id
    let sid_len = *payload.get(pos)? as usize;
    pos += 1 + sid_len;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    // compression_methods
    let cm_len = *payload.get(pos)? as usize;
    pos += 1 + cm_len;
    // extensions_len
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension: list_len(2), name_type(1)=0, name_len(2), name
            let ext = &payload[pos..pos + ext_len];
            if ext.len() >= 5 && ext[2] == 0x00 {
                let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
                let name_bytes = ext.get(5..5 + name_len)?;
                let name = std::str::from_utf8(name_bytes).ok()?;
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts SNI `server_name` from a raw TLS ClientHello record (TLS 1.0–1.3).
pub fn sniff_tls_client_hello_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1)=0x16 Handshake, version(2), length(2)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload = data.get(5..5 + rec_len.min(data.len() - 5))?;
    sniff_tls_handshake_client_hello_sni(payload)
}

/// Extracts `Host` header from plain HTTP/1.x request payloads.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data.get(..data.len().min(2048))?).ok()?;
    let first_line = text.lines().next()?;
    if !(first_line.starts_with("GET ")
        || first_line.starts_with("POST ")
        || first_line.starts_with("HEAD ")
        || first_line.starts_with("PUT ")
        || first_line.starts_with("DELETE ")
        || first_line.starts_with("PATCH ")
        || first_line.starts_with("OPTIONS ")
        || first_line.starts_with("CONNECT "))
    {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                let bare = if let Some(rest) = host.strip_prefix('[') {
                    rest.split(']').next().unwrap_or(host).trim()
                } else {
                    host.split(':').next().unwrap_or(host).trim()
                };
                if !bare.is_empty() {
                    return Some(bare.to_string());
                }
            }
        }
    }
    None
}

fn read_quic_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *data.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = data.get(*pos..*pos + len)?;
    let mut val = (first & 0x3f) as u64;
    for &b in &slice[1..] {
        val = (val << 8) | (b as u64);
    }
    *pos += len;
    Some(val)
}

/// Inspects a QUIC Long Header (version, Initial flag, DCID/SCID) without decrypting the payload.
pub fn inspect_quic_long_header(data: &[u8]) -> Option<QuicHeaderInfo> {
    if data.len() < 7 {
        return None;
    }
    let first = data[0];
    // Long header form bit (0x80) and fixed bit (0x40) must be set.
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    if version == 0 {
        return None;
    }
    let pkt_type = (first & 0x30) >> 4;
    let is_initial = match version {
        QUIC_VERSION_1 => pkt_type == 0x00,
        QUIC_VERSION_2 => pkt_type == 0x01,
        _ => pkt_type == 0x00,
    };

    let mut pos = 5usize;
    let dcid_len = *data.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 {
        return None;
    }
    let dcid = data.get(pos..pos + dcid_len)?.to_vec();
    pos += dcid_len;

    let scid_len = *data.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 {
        return None;
    }
    let scid = data.get(pos..pos + scid_len)?.to_vec();

    Some(QuicHeaderInfo {
        version,
        is_initial,
        dcid,
        scid,
    })
}

fn hkdf_expand_label(hk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    // TLS 1.3 HkdfLabel: u16 length + u8(6 + label.len) + "tls13 " + label + u8(0)
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || out.len() > u16::MAX as usize {
        return None;
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    hk.expand(&info, out).ok()
}

pub(crate) fn derive_quic_client_initial_keys(
    version: u32,
    dcid: &[u8],
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        QUIC_VERSION_1 => (&QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_VERSION_2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key",
            b"quicv2 iv",
            b"quicv2 hp",
        ),
        _ => return None,
    };

    let initial_hk = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_hk, b"client in", &mut client_secret)?;

    let client_hk = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_hk, key_label, &mut key)?;
    hkdf_expand_label(&client_hk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hk, hp_label, &mut hp)?;
    Some((key, iv, hp))
}

/// Decrypts a QUIC v1 (RFC 9001) or QUIC v2 (RFC 9369) Initial UDP datagram in pure Rust and
/// extracts the TLS 1.3 ClientHello SNI from its `CRYPTO` frame(s).
pub fn sniff_quic_initial_sni(data: &[u8]) -> Option<String> {
    let info = inspect_quic_long_header(data)?;
    if !info.is_initial || (info.version != QUIC_VERSION_1 && info.version != QUIC_VERSION_2) {
        return None;
    }

    // Advance past fixed header + DCID + SCID
    let mut pos = 5 + 1 + info.dcid.len() + 1 + info.scid.len();
    let token_len = read_quic_varint(data, &mut pos)? as usize;
    pos = pos.checked_add(token_len)?;
    let payload_len = read_quic_varint(data, &mut pos)? as usize;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > data.len() || payload_len < 20 {
        return None;
    }

    let (key, iv, hp_key) = derive_quic_client_initial_keys(info.version, &info.dcid)?;

    // Header protection sample starts at pn_offset + 4 (16 bytes).
    let sample_slice = data.get(pn_offset + 4..pn_offset + 20)?;
    let mut mask = aes::Block::from_slice(sample_slice).to_owned();
    let hp_cipher = Aes128::new_from_slice(&hp_key).ok()?;
    hp_cipher.encrypt_block(&mut mask);

    let first_unmasked = data[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_unmasked & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet_end {
        return None;
    }

    let mut header = data[..pn_offset + pn_len].to_vec();
    header[0] = first_unmasked;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = header[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | (b as u64);
    }

    let mut nonce_bytes = iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let mut plaintext = data[pn_offset + pn_len..packet_end].to_vec();
    let aead = Aes128Gcm::new_from_slice(&key).ok()?;
    aead.decrypt_in_place(Nonce::from_slice(&nonce_bytes), &header, &mut plaintext)
        .ok()?;

    // Reassemble CRYPTO (0x06) frames into a bounded buffer (first 4096 bytes suffice for ClientHello).
    let mut crypto_buf = Vec::new();
    let mut fpos = 0usize;
    while fpos < plaintext.len() {
        let frame_type = plaintext[fpos];
        fpos += 1;
        match frame_type {
            0x00 | 0x01 => continue, // PADDING / PING
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let offset = read_quic_varint(&plaintext, &mut fpos)? as usize;
                let len = read_quic_varint(&plaintext, &mut fpos)? as usize;
                let frag = plaintext.get(fpos..fpos + len)?;
                fpos += len;
                let end = offset.checked_add(len)?;
                if end <= 8192 {
                    if crypto_buf.len() < end {
                        crypto_buf.resize(end, 0);
                    }
                    crypto_buf[offset..end].copy_from_slice(frag);
                }
            }
            _ => break,
        }
    }

    if crypto_buf.is_empty() {
        return None;
    }
    sniff_tls_handshake_client_hello_sni(&crypto_buf)
}

/// Attempts TLS ClientHello SNI, HTTP/1.x Host, and QUIC v1/v2 Initial SNI sniffing in sequence.
pub fn sniff_domain(data: &[u8]) -> Option<String> {
    sniff_tls_client_hello_sni(data)
        .or_else(|| sniff_http_host(data))
        .or_else(|| sniff_quic_initial_sni(data))
}

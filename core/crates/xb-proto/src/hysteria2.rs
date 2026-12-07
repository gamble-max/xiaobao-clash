//! Hysteria2 QUIC client over `quinn` with HTTP/3 `POST /auth`, Brutal bandwidth hints,
//! `0x401` TCP stream framing, QUIC UDP datagram framing, and `PortHoppingSpec` rotation.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig,
};
use rand::{Rng, RngCore};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use xb_tls_abi::{RustlsTlsProvider, TlsFingerprintProfile, TlsSessionSpec};

use crate::addr::{format_host_port, parse_host_port};
use crate::{
    bind_std_udp_protected, resolve_target_addrs, BoxedStream, DialTarget, IpVersionPreference,
    OutboundConnector, OutboundPlan, OutboundUdpSocket, PortHoppingSpec, ProtoError, SecretString,
    SocketProtectFn,
};

/// Hysteria2 TCP stream request varint frame type (`0x401`).
pub const HY2_TCP_REQUEST_ID: u64 = 0x401;
/// Hysteria2 HTTP/3 authentication success status code.
pub const HY2_AUTH_STATUS_OK: u16 = 233;
/// HTTP/3 frame types (RFC 9114).
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
/// HTTP/3 unidirectional control stream type.
pub const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
/// HTTP/3 SETTINGS_H3_DATAGRAM (RFC 9297).
const H3_SETTINGS_DATAGRAM: u64 = 0x33;

/// Encodes a QUIC variable-length integer (RFC 9000 section 16).
pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(ProtoError::Protocol("QUIC varint exceeds 2^62 - 1".into()));
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), ProtoError> {
    if buf.is_empty() {
        return Err(ProtoError::Protocol("truncated QUIC varint".into()));
    }
    let first = buf[0];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(ProtoError::Protocol("truncated QUIC varint bytes".into()));
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

/// Reads a QUIC varint asynchronously from any `AsyncRead`.
pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<u64, ProtoError> {
    let first = reader.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut val = (first & 0x3f) as u64;
    for _ in 1..len {
        let b = reader.read_u8().await?;
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn encode_qpack_int(val: usize, prefix_bits: u8, first_byte_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        let mut rem = val - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn decode_qpack_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), ProtoError> {
    if buf.is_empty() {
        return Err(ProtoError::Protocol("truncated QPACK integer".into()));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (buf[0] as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        if idx >= buf.len() || shift >= 28 {
            return Err(ProtoError::Protocol(
                "invalid QPACK integer continuation".into(),
            ));
        }
        let b = buf[idx];
        idx += 1;
        val = val
            .checked_add(((b & 0x7f) as usize) << shift)
            .ok_or_else(|| ProtoError::Protocol("QPACK integer overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok((val, idx));
        }
        shift += 7;
    }
}

fn encode_qpack_literal_field(name: &str, value: &str, out: &mut Vec<u8>) {
    // Literal Field Line With Literal Name: pattern 001N Hxxx (N=0, H=0 -> 0x20, 3-bit name len)
    let nb = name.as_bytes();
    encode_qpack_int(nb.len(), 3, 0x20, out);
    out.extend_from_slice(nb);
    let vb = value.as_bytes();
    // Value string: H=0 -> 0x00, 7-bit len
    encode_qpack_int(vb.len(), 7, 0x00, out);
    out.extend_from_slice(vb);
}

/// Builds an HTTP/3 `HEADERS` frame carrying the Hysteria2 `POST /auth` request.
pub fn encode_hy2_auth_headers_frame(
    password: &str,
    cc_rx_bytes_per_sec: u64,
    padding: &str,
) -> Result<Vec<u8>, ProtoError> {
    let mut qpack = Vec::with_capacity(128);
    // QPACK Encoded Field Section Prefix: Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);
    encode_qpack_literal_field(":method", "POST", &mut qpack);
    encode_qpack_literal_field(":scheme", "https", &mut qpack);
    encode_qpack_literal_field(":authority", "hysteria", &mut qpack);
    encode_qpack_literal_field(":path", "/auth", &mut qpack);
    encode_qpack_literal_field("hysteria-auth", password, &mut qpack);
    encode_qpack_literal_field(
        "hysteria-cc-rx",
        &cc_rx_bytes_per_sec.to_string(),
        &mut qpack,
    );
    if !padding.is_empty() {
        encode_qpack_literal_field("hysteria-padding", padding, &mut qpack);
    }

    let mut frame = Vec::with_capacity(16 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

/// Builds an HTTP/3 `HEADERS` frame for a server response (used by tests & verification).
pub fn encode_hy2_response_headers_frame(
    status: u16,
    udp_enabled: bool,
    cc_rx: u64,
) -> Result<Vec<u8>, ProtoError> {
    let mut qpack = Vec::with_capacity(96);
    qpack.push(0x00);
    qpack.push(0x00);
    encode_qpack_literal_field(":status", &status.to_string(), &mut qpack);
    encode_qpack_literal_field(
        "hysteria-udp",
        if udp_enabled { "true" } else { "false" },
        &mut qpack,
    );
    encode_qpack_literal_field("hysteria-cc-rx", &cc_rx.to_string(), &mut qpack);

    let mut frame = Vec::with_capacity(16 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

/// Decodes a QPACK static-or-literal header block into `(name, value)` pairs.
pub fn decode_qpack_headers(block: &[u8]) -> Result<Vec<(String, String)>, ProtoError> {
    if block.len() < 2 {
        return Err(ProtoError::Protocol(
            "truncated QPACK field section prefix".into(),
        ));
    }
    let (_ric, c1) = decode_qpack_int(block, 8)?;
    let (_db, c2) = decode_qpack_int(&block[c1..], 7)?;
    let mut pos = c1 + c2;
    let mut headers = Vec::new();

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line (static table if T=1 i.e. 0x40)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = decode_qpack_int(&block[pos..], 6)?;
            pos += used;
            if is_static {
                if let Some((n, v)) = qpack_static_entry(idx) {
                    headers.push((n.to_string(), v.to_string()));
                }
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference (01NT xxxx)
            let is_static = (b & 0x10) != 0;
            let (idx, used) = decode_qpack_int(&block[pos..], 4)?;
            pos += used;
            let (val, v_used) = decode_qpack_string(&block[pos..], 7)?;
            pos += v_used;
            let name = if is_static {
                qpack_static_entry(idx)
                    .map(|(n, _)| n.to_string())
                    .unwrap_or_else(|| format!("static-{idx}"))
            } else {
                format!("dynamic-{idx}")
            };
            headers.push((name, val));
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name (001N Hxxx)
            let (name, n_used) = decode_qpack_string(&block[pos..], 3)?;
            pos += n_used;
            let (val, v_used) = decode_qpack_string(&block[pos..], 7)?;
            pos += v_used;
            headers.push((name.to_ascii_lowercase(), val));
        } else {
            return Err(ProtoError::Protocol(format!(
                "unsupported QPACK field line prefix 0x{b:02x}"
            )));
        }
    }

    Ok(headers)
}

fn decode_qpack_string(buf: &[u8], len_prefix_bits: u8) -> Result<(String, usize), ProtoError> {
    if buf.is_empty() {
        return Err(ProtoError::Protocol("truncated QPACK string".into()));
    }
    let huffman_mask = 1u8 << len_prefix_bits;
    let is_huffman = (buf[0] & huffman_mask) != 0;
    let (len, used) = decode_qpack_int(buf, len_prefix_bits)?;
    if buf.len() < used + len {
        return Err(ProtoError::Protocol("truncated QPACK string bytes".into()));
    }
    let raw = &buf[used..used + len];
    let text = if is_huffman {
        let decoded = decode_qpack_huffman(raw)?;
        String::from_utf8(decoded)
            .map_err(|_| ProtoError::Protocol("non-UTF8 QPACK Huffman string".into()))?
    } else {
        std::str::from_utf8(raw)
            .map_err(|_| ProtoError::Protocol("non-UTF8 QPACK literal string".into()))?
            .to_string()
    };
    Ok((text, used + len))
}

/// Official RFC 7541 Appendix B / RFC 9204 QPACK Huffman code table `(code, bit_len)` for bytes `0..=255`.
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

struct HuffmanNode {
    left: i16,
    right: i16,
    symbol: i16,
}

fn huffman_trie() -> &'static [HuffmanNode] {
    static TRIE: std::sync::OnceLock<Vec<HuffmanNode>> = std::sync::OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffmanNode {
            left: -1,
            right: -1,
            symbol: -1,
        }];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for bit_idx in (0..len).rev() {
                let bit = (code >> bit_idx) & 1;
                let next = if bit == 0 {
                    nodes[cur].left
                } else {
                    nodes[cur].right
                };
                if next == -1 {
                    let new_idx = nodes.len() as i16;
                    nodes.push(HuffmanNode {
                        left: -1,
                        right: -1,
                        symbol: -1,
                    });
                    if bit == 0 {
                        nodes[cur].left = new_idx;
                    } else {
                        nodes[cur].right = new_idx;
                    }
                    cur = new_idx as usize;
                } else {
                    cur = next as usize;
                }
            }
            nodes[cur].symbol = sym as i16;
        }
        nodes
    })
}

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte slice.
pub fn decode_qpack_huffman(data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut cur = 0usize;
    let mut trailing_bits = 0u8;
    let mut all_ones = true;

    for &byte in data {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            let next = if bit == 0 {
                trie[cur].left
            } else {
                trie[cur].right
            };
            if next == -1 {
                return Err(ProtoError::Protocol("invalid QPACK Huffman code".into()));
            }
            cur = next as usize;
            trailing_bits = trailing_bits.saturating_add(1);
            if bit == 0 {
                all_ones = false;
            }
            if trie[cur].symbol >= 0 {
                out.push(trie[cur].symbol as u8);
                cur = 0;
                trailing_bits = 0;
                all_ones = true;
            }
        }
    }

    if trailing_bits > 7 || !all_ones {
        return Err(ProtoError::Protocol("invalid QPACK Huffman padding".into()));
    }
    Ok(out)
}

fn qpack_static_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        0 => Some((":authority", "")),
        1 => Some((":path", "/")),
        17 => Some((":method", "GET")),
        20 => Some((":method", "POST")),
        22 => Some((":scheme", "http")),
        23 => Some((":scheme", "https")),
        24 => Some((":status", "103")),
        25 => Some((":status", "200")),
        26 => Some((":status", "304")),
        27 => Some((":status", "404")),
        28 => Some((":status", "503")),
        _ => None,
    }
}

/// Encodes a Hysteria2 TCP stream request (`varint(0x401) || varint(addr_len) || addr || varint(pad_len) || pad`).
pub fn encode_hy2_tcp_request(target: &DialTarget, pad_len: usize) -> Result<Vec<u8>, ProtoError> {
    let addr = format_host_port(target);
    let mut out = Vec::with_capacity(16 + addr.len() + pad_len);
    encode_quic_varint(HY2_TCP_REQUEST_ID, &mut out)?;
    encode_quic_varint(addr.len() as u64, &mut out)?;
    out.extend_from_slice(addr.as_bytes());
    encode_quic_varint(pad_len as u64, &mut out)?;
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        rand::rngs::OsRng.fill_bytes(&mut out[start..]);
    }
    Ok(out)
}

/// Encodes a Hysteria2 UDP datagram message.
pub fn encode_hy2_udp_datagram(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    target: &DialTarget,
    payload: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let addr = format_host_port(target);
    let mut out = Vec::with_capacity(12 + addr.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_quic_varint(addr.len() as u64, &mut out)?;
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decoded Hysteria2 UDP datagram fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpDatagram {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub target: DialTarget,
    pub payload: Vec<u8>,
}

/// Decodes a Hysteria2 UDP datagram message with strict bounds checks.
pub fn decode_hy2_udp_datagram(buf: &[u8]) -> Result<Hy2UdpDatagram, ProtoError> {
    if buf.len() < 9 {
        return Err(ProtoError::Protocol(
            "truncated Hysteria2 UDP datagram".into(),
        ));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || frag_id >= frag_count {
        return Err(ProtoError::Protocol(
            "invalid Hysteria2 UDP fragment indices".into(),
        ));
    }
    let (addr_len_u64, used) = decode_quic_varint(&buf[8..])?;
    let addr_len = addr_len_u64 as usize;
    let addr_start = 8 + used;
    let addr_end = addr_start
        .checked_add(addr_len)
        .ok_or_else(|| ProtoError::Protocol("Hysteria2 UDP addr length overflow".into()))?;
    if buf.len() < addr_end {
        return Err(ProtoError::Protocol(
            "truncated Hysteria2 UDP address bytes".into(),
        ));
    }
    let addr_str = std::str::from_utf8(&buf[addr_start..addr_end])
        .map_err(|_| ProtoError::Protocol("non-UTF8 Hysteria2 UDP address".into()))?;
    let target = parse_host_port(addr_str)?;
    Ok(Hy2UdpDatagram {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        target,
        payload: buf[addr_end..].to_vec(),
    })
}

/// Bidirectional stream wrapping a QUIC `(RecvStream, SendStream)` pair.
pub struct Hy2TcpStream {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

/// Hysteria2 outbound configuration.
#[derive(Clone)]
pub struct Hysteria2Config {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub ports: Option<String>,
    pub hop_interval_secs: Option<u64>,
    pub password: SecretString,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub ip_version: IpVersionPreference,
    pub udp: bool,
}

impl fmt::Debug for Hysteria2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2Config")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("ports", &self.ports)
            .field("password", &"[REDACTED]")
            .field("up_bps", &self.up_bps)
            .field("down_bps", &self.down_bps)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("udp", &self.udp)
            .finish()
    }
}

struct AuthenticatedHy2Conn {
    _endpoint: Endpoint,
    connection: Connection,
    udp_supported: bool,
    connected_at: Instant,
    active_port: u16,
}

/// Hysteria2 QUIC outbound connector with connection multiplexing and port-hopping rotation.
pub struct Hysteria2Connector {
    config: Hysteria2Config,
    port_hopping: Option<PortHoppingSpec>,
    protect: Option<SocketProtectFn>,
    session_counter: AtomicU32,
    conn_pool: Mutex<Option<AuthenticatedHy2Conn>>,
}

impl Hysteria2Connector {
    pub fn new(
        config: Hysteria2Config,
        protect: Option<SocketProtectFn>,
    ) -> Result<Self, ProtoError> {
        if config.server.trim().is_empty() || config.port == 0 {
            return Err(ProtoError::InvalidConfig(
                "Hysteria2 server and port must be set".into(),
            ));
        }
        if config.password.is_empty() {
            return Err(ProtoError::InvalidConfig(
                "Hysteria2 password cannot be empty".into(),
            ));
        }
        let port_hopping = match &config.ports {
            Some(expr) if !expr.trim().is_empty() => Some(PortHoppingSpec::parse(
                expr,
                config.hop_interval_secs.unwrap_or(30),
            )?),
            _ => None,
        };
        Ok(Self {
            config,
            port_hopping,
            protect,
            session_counter: AtomicU32::new(1),
            conn_pool: Mutex::new(None),
        })
    }

    /// Picks the target server port honoring [`PortHoppingSpec`] time-window rotation.
    pub fn select_server_port(&self, now_secs: u64) -> u16 {
        if let Some(ref hopping) = self.port_hopping {
            let slot = (now_secs / hopping.hop_interval_secs.max(5)) as usize;
            hopping.pick_port(slot)
        } else {
            self.config.port
        }
    }

    async fn establish_authenticated_conn(&self) -> Result<AuthenticatedHy2Conn, ProtoError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let active_port = self.select_server_port(now_secs);

        let server_target = DialTarget::Domain {
            host: self.config.server.clone(),
            port: active_port,
        };
        let addrs = resolve_target_addrs(&server_target, self.config.ip_version).await?;
        let remote_addr: SocketAddr = addrs[0];

        let sni = self
            .config
            .sni
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.config.server.clone());
        let alpn = if self.config.alpn.is_empty() {
            vec!["h3".to_string()]
        } else {
            self.config.alpn.clone()
        };

        let tls_spec = TlsSessionSpec {
            server_name: sni.clone(),
            alpn,
            insecure: self.config.skip_cert_verify,
            fingerprint: TlsFingerprintProfile::ChromeAuto,
            reality: None,
        };
        let tls_provider = if self.config.extra_roots.is_empty() {
            RustlsTlsProvider::new()
        } else {
            RustlsTlsProvider::with_extra_roots(self.config.extra_roots.clone())
        };
        let rustls_cfg = tls_provider.build_client_config(&tls_spec)?;
        let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| ProtoError::Protocol(format!("QUIC TLS config error: {e}")))?;

        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.max_idle_timeout(Some(
            Duration::from_secs(60)
                .try_into()
                .expect("valid idle timeout"),
        ));
        transport.datagram_receive_buffer_size(Some(65536));
        transport.datagram_send_buffer_size(65536);

        let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport));

        let std_udp = bind_std_udp_protected(remote_addr.is_ipv6(), self.protect.as_ref())?;
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(ProtoError::Io)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(remote_addr, &sni)
            .map_err(|e| ProtoError::Protocol(format!("Hysteria2 QUIC connect error: {e}")))?;
        let connection = connecting
            .await
            .map_err(|e| ProtoError::Protocol(format!("Hysteria2 QUIC handshake failed: {e}")))?;

        // Open HTTP/3 control stream and send SETTINGS with H3_DATAGRAM enabled.
        let mut ctrl = connection
            .open_uni()
            .await
            .map_err(|e| ProtoError::Protocol(format!("H3 control stream failed: {e}")))?;
        let mut settings_payload = Vec::new();
        encode_quic_varint(H3_SETTINGS_DATAGRAM, &mut settings_payload)?;
        encode_quic_varint(1, &mut settings_payload)?;
        let mut ctrl_bytes = Vec::new();
        encode_quic_varint(H3_STREAM_TYPE_CONTROL, &mut ctrl_bytes)?;
        encode_quic_varint(H3_FRAME_SETTINGS, &mut ctrl_bytes)?;
        encode_quic_varint(settings_payload.len() as u64, &mut ctrl_bytes)?;
        ctrl_bytes.extend_from_slice(&settings_payload);
        ctrl.write_all(&ctrl_bytes)
            .await
            .map_err(|e| ProtoError::Protocol(format!("H3 control write failed: {e}")))?;

        // Send HTTP/3 `POST /auth` request over a bidirectional stream.
        let (mut auth_send, mut auth_recv) = connection
            .open_bi()
            .await
            .map_err(|e| ProtoError::Protocol(format!("H3 auth stream failed: {e}")))?;
        let cc_rx = self.config.down_bps.unwrap_or(0) / 8;
        let pad_len = rand::thread_rng().gen_range(16..=64);
        let padding: String = (0..pad_len).map(|_| 'a').collect();
        let req_frame =
            encode_hy2_auth_headers_frame(self.config.password.expose(), cc_rx, &padding)?;
        auth_send
            .write_all(&req_frame)
            .await
            .map_err(|e| ProtoError::Protocol(format!("H3 auth write failed: {e}")))?;
        auth_send
            .finish()
            .map_err(|e| ProtoError::Protocol(format!("H3 auth finish failed: {e}")))?;

        // Read HTTP/3 response HEADERS frame and verify `:status: 233`.
        let frame_type = read_quic_varint_async(&mut auth_recv).await?;
        if frame_type != H3_FRAME_HEADERS {
            return Err(ProtoError::Protocol(format!(
                "expected H3 HEADERS frame on auth response, got 0x{frame_type:x}"
            )));
        }
        let frame_len = read_quic_varint_async(&mut auth_recv).await? as usize;
        if frame_len > 64 * 1024 {
            return Err(ProtoError::Protocol("H3 auth response too large".into()));
        }
        let mut header_block = vec![0u8; frame_len];
        auth_recv
            .read_exact(&mut header_block)
            .await
            .map_err(|e| ProtoError::Protocol(format!("H3 auth response read failed: {e}")))?;

        let headers = decode_qpack_headers(&header_block)?;
        let status = headers
            .iter()
            .find(|(k, _)| k == ":status")
            .and_then(|(_, v)| v.parse::<u16>().ok())
            .unwrap_or(0);
        if status != HY2_AUTH_STATUS_OK {
            return Err(ProtoError::Protocol(format!(
                "Hysteria2 authentication rejected (status {status})"
            )));
        }
        let udp_supported = headers
            .iter()
            .find(|(k, _)| k == "hysteria-udp")
            .map(|(_, v)| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        Ok(AuthenticatedHy2Conn {
            _endpoint: endpoint,
            connection,
            udp_supported,
            connected_at: Instant::now(),
            active_port,
        })
    }

    async fn get_connection(&self) -> Result<(Connection, bool), ProtoError> {
        let mut pool = self.conn_pool.lock().await;
        if let Some(ref existing) = *pool {
            let expired = self.port_hopping.as_ref().is_some_and(|h| {
                existing.connected_at.elapsed() >= Duration::from_secs(h.hop_interval_secs)
            });
            if !expired && existing.connection.close_reason().is_none() {
                return Ok((existing.connection.clone(), existing.udp_supported));
            }
        }
        let fresh = self.establish_authenticated_conn().await?;
        let conn = fresh.connection.clone();
        let udp_ok = fresh.udp_supported;
        let _port = fresh.active_port;
        *pool = Some(fresh);
        Ok((conn, udp_ok))
    }
}

struct UdpFragmentBucket {
    target: DialTarget,
    frag_count: u8,
    parts: HashMap<u8, Vec<u8>>,
}

/// Hysteria2 QUIC datagram UDP socket with automatic fragmentation & reassembly.
pub struct Hysteria2UdpSocket {
    connection: Connection,
    session_id: u32,
    packet_counter: AtomicU16,
    reassembly: Mutex<HashMap<u16, UdpFragmentBucket>>,
}

#[async_trait]
impl OutboundUdpSocket for Hysteria2UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        let packet_id = self.packet_counter.fetch_add(1, Ordering::Relaxed);
        let max_dgram = self.connection.max_datagram_size().unwrap_or(1200);
        let addr_overhead = 8 + 4 + format_host_port(target).len();
        let max_frag_payload = max_dgram.saturating_sub(addr_overhead).max(256);

        if payload.len() <= max_frag_payload {
            let wire = encode_hy2_udp_datagram(self.session_id, packet_id, 0, 1, target, payload)?;
            self.connection
                .send_datagram(Bytes::from(wire))
                .map_err(|e| ProtoError::Protocol(format!("Hy2 UDP datagram send failed: {e}")))?;
            return Ok(payload.len());
        }

        let chunks: Vec<&[u8]> = payload.chunks(max_frag_payload).collect();
        if chunks.len() > u8::MAX as usize {
            return Err(ProtoError::Protocol(
                "Hysteria2 UDP payload requires too many fragments".into(),
            ));
        }
        let frag_count = chunks.len() as u8;
        for (idx, chunk) in chunks.iter().enumerate() {
            let wire = encode_hy2_udp_datagram(
                self.session_id,
                packet_id,
                idx as u8,
                frag_count,
                target,
                chunk,
            )?;
            self.connection
                .send_datagram(Bytes::from(wire))
                .map_err(|e| ProtoError::Protocol(format!("Hy2 UDP fragment send failed: {e}")))?;
        }
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        loop {
            let raw =
                self.connection.read_datagram().await.map_err(|e| {
                    ProtoError::Protocol(format!("Hy2 UDP datagram recv failed: {e}"))
                })?;
            let msg = decode_hy2_udp_datagram(&raw)?;
            if msg.session_id != self.session_id {
                continue;
            }
            if msg.frag_count == 1 {
                let n = msg.payload.len().min(buf.len());
                buf[..n].copy_from_slice(&msg.payload[..n]);
                return Ok((n, msg.target));
            }
            let mut map = self.reassembly.lock().await;
            if map.len() > 256 {
                map.clear();
            }
            let entry = map
                .entry(msg.packet_id)
                .or_insert_with(|| UdpFragmentBucket {
                    target: msg.target.clone(),
                    frag_count: msg.frag_count,
                    parts: HashMap::new(),
                });
            entry.parts.insert(msg.frag_id, msg.payload);
            if entry.parts.len() == entry.frag_count as usize {
                let mut bucket = map.remove(&msg.packet_id).unwrap();
                let mut combined = BytesMut::new();
                for i in 0..bucket.frag_count {
                    if let Some(part) = bucket.parts.remove(&i) {
                        combined.put_slice(&part);
                    }
                }
                let n = combined.len().min(buf.len());
                buf[..n].copy_from_slice(&combined[..n]);
                return Ok((n, bucket.target));
            }
        }
    }
}

#[async_trait]
impl OutboundConnector for Hysteria2Connector {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn protocol_name(&self) -> &'static str {
        "hysteria2"
    }

    fn supports_udp(&self) -> bool {
        self.config.udp
    }

    async fn plan_connect(&self, target: &DialTarget) -> Result<OutboundPlan, ProtoError> {
        Ok(OutboundPlan {
            protocol_name: self.protocol_name(),
            target: target.clone(),
            ip_version: self.config.ip_version,
        })
    }

    async fn connect_tcp(&self, target: &DialTarget) -> Result<BoxedStream, ProtoError> {
        let (conn, _) = self.get_connection().await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ProtoError::Protocol(format!("Hy2 open TCP stream failed: {e}")))?;

        let pad_len = rand::thread_rng().gen_range(8..=32);
        let req = encode_hy2_tcp_request(target, pad_len)?;
        send.write_all(&req)
            .await
            .map_err(|e| ProtoError::Protocol(format!("Hy2 TCP request write failed: {e}")))?;

        // Read Hysteria2 TCP response: [status: u8 || varint(msg_len) || msg || varint(pad_len) || pad]
        let status = recv.read_u8().await?;
        let msg_len = read_quic_varint_async(&mut recv).await? as usize;
        if msg_len > 4096 {
            return Err(ProtoError::Protocol(
                "Hy2 TCP response message too long".into(),
            ));
        }
        let mut msg_bytes = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg_bytes)
                .await
                .map_err(|e| ProtoError::Protocol(format!("Hy2 TCP msg read failed: {e}")))?;
        }
        let resp_pad_len = read_quic_varint_async(&mut recv).await? as usize;
        if resp_pad_len > 4096 {
            return Err(ProtoError::Protocol(
                "Hy2 TCP response padding too long".into(),
            ));
        }
        if resp_pad_len > 0 {
            let mut discard = vec![0u8; resp_pad_len];
            recv.read_exact(&mut discard)
                .await
                .map_err(|e| ProtoError::Protocol(format!("Hy2 TCP pad read failed: {e}")))?;
        }
        if status != 0x00 {
            let msg = String::from_utf8_lossy(&msg_bytes);
            return Err(ProtoError::Protocol(format!(
                "Hysteria2 TCP connect rejected (status {status}): {msg}"
            )));
        }

        Ok(Box::new(Hy2TcpStream { recv, send }))
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.config.udp {
            return Err(ProtoError::Unsupported(
                "UDP disabled on Hysteria2 outbound",
            ));
        }
        let (conn, udp_supported) = self.get_connection().await?;
        if !udp_supported {
            return Err(ProtoError::Unsupported(
                "Hysteria2 server does not support UDP relay",
            ));
        }
        let session_id = self.session_counter.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hysteria2UdpSocket {
            connection: conn,
            session_id,
            packet_counter: AtomicU16::new(0),
            reassembly: Mutex::new(HashMap::new()),
        }))
    }
}

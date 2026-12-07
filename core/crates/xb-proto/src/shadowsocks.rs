//! Shadowsocks AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`)
//! and Shadowsocks-2022 (`2022-blake3-*`) TCP & UDP outbound connector.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::{Rng, RngCore};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;

use crate::addr::{decode_socks5_addr, encode_socks5_addr};
use crate::{
    bind_tokio_udp_protected, dial_tcp_protected, resolve_target_addrs, BoxedStream, DialTarget,
    IpVersionPreference, OutboundConnector, OutboundPlan, OutboundUdpSocket, ProtoError,
    SecretString, SocketProtectFn,
};

pub const SS_AEAD_TAG_LEN: usize = 16;
pub const SS_MAX_CHUNK_LEN: usize = 0x3FFF;
pub const SS2022_TYPE_CLIENT: u8 = 0x00;
pub const SS2022_TYPE_SERVER: u8 = 0x01;
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SS2022_MAX_TIMESTAMP_DIFF_SECS: u64 = 60;

/// Supported Shadowsocks AEAD and SS-2022 cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl SsCipherKind {
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => Err(ProtoError::InvalidConfig(format!(
                "unsupported Shadowsocks cipher: {other}"
            ))),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }
}

/// Legacy OpenSSL `EVP_BytesToKey` (MD5 iterative) key derivation.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

/// Derives a legacy AEAD session subkey using HKDF-SHA1 (`info = "ss-subkey"`).
pub fn derive_legacy_subkey(
    master_key: &[u8],
    salt: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, ProtoError> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = vec![0u8; out_len];
    hk.expand(b"ss-subkey", &mut subkey)
        .map_err(|_| ProtoError::Crypto("Shadowsocks HKDF-SHA1 expansion failed"))?;
    Ok(subkey)
}

/// Derives a Shadowsocks-2022 session subkey using BLAKE3 derive_key mode.
pub fn derive_ss2022_subkey(psk: &[u8], salt_or_session: &[u8], out_len: usize) -> Vec<u8> {
    let mut input = Vec::with_capacity(psk.len() + salt_or_session.len());
    input.extend_from_slice(psk);
    input.extend_from_slice(salt_or_session);
    let derived = blake3::derive_key(SS2022_SUBKEY_CONTEXT, &input);
    derived[..out_len].to_vec()
}

/// Parses a Shadowsocks-2022 base64 PSK (or `:`-separated multi-user PSK chain).
/// Returns `(identity_psks, session_psk)`.
pub fn parse_ss2022_psks(
    raw: &str,
    expected_key_len: usize,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), ProtoError> {
    let parts: Vec<&str> = raw
        .trim()
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(ProtoError::InvalidConfig(
            "SS-2022 PSK cannot be empty".into(),
        ));
    }
    let mut decoded = Vec::with_capacity(parts.len());
    for part in parts {
        let bytes = STANDARD
            .decode(part)
            .map_err(|_| ProtoError::InvalidConfig("SS-2022 PSK must be valid base64".into()))?;
        if bytes.len() != expected_key_len {
            return Err(ProtoError::InvalidConfig(format!(
                "SS-2022 PSK decoded length {} does not match cipher key length {expected_key_len}",
                bytes.len()
            )));
        }
        decoded.push(bytes);
    }
    let session_psk = decoded.pop().expect("non-empty PSK list");
    Ok((decoded, session_psk))
}

fn encrypt_aes_ecb_16(key: &[u8], block: &mut [u8; 16]) -> Result<(), ProtoError> {
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|_| ProtoError::Crypto("invalid AES-128 key"))?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|_| ProtoError::Crypto("invalid AES-256 key"))?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        _ => Err(ProtoError::Crypto("invalid AES-ECB key length")),
    }
}

fn decrypt_aes_ecb_16(key: &[u8], block: &mut [u8; 16]) -> Result<(), ProtoError> {
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|_| ProtoError::Crypto("invalid AES-128 key"))?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|_| ProtoError::Crypto("invalid AES-256 key"))?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        _ => Err(ProtoError::Crypto("invalid AES-ECB key length")),
    }
}

/// Computes SS-2022 Extensible Identity Headers (EIH) for multi-user PSK chains.
fn build_ss2022_eih(
    identity_psks: &[Vec<u8>],
    session_psk: &[u8],
    salt: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if identity_psks.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(identity_psks.len() * 16);
    for (idx, ipsk) in identity_psks.iter().enumerate() {
        let next_key = if idx + 1 < identity_psks.len() {
            &identity_psks[idx + 1]
        } else {
            session_psk
        };
        let next_hash = blake3::hash(next_key);
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = next_hash.as_bytes()[i] ^ salt[i];
        }
        encrypt_aes_ecb_16(ipsk, &mut block)?;
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// Stateful AEAD cipher with auto-incrementing 96-bit little-endian nonce.
pub struct SsAeadCipher {
    inner: AeadImpl,
    nonce: [u8; 12],
}

enum AeadImpl {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl SsAeadCipher {
    pub fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self, ProtoError> {
        let inner = match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Ss2022Aes128Gcm => AeadImpl::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|_| ProtoError::Crypto("invalid AES-128-GCM key"))?,
            )),
            SsCipherKind::Aes256Gcm | SsCipherKind::Ss2022Aes256Gcm => AeadImpl::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| ProtoError::Crypto("invalid AES-256-GCM key"))?,
            )),
            SsCipherKind::ChaCha20IetfPoly1305 | SsCipherKind::Ss2022ChaCha20Poly1305 => {
                AeadImpl::ChaCha20(Box::new(
                    ChaCha20Poly1305::new_from_slice(key)
                        .map_err(|_| ProtoError::Crypto("invalid ChaCha20-Poly1305 key"))?,
                ))
            }
        };
        Ok(Self {
            inner,
            nonce: [0u8; 12],
        })
    }

    fn increment_nonce(&mut self) {
        for b in &mut self.nonce {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
    }

    pub fn seal_with_nonce(
        &self,
        nonce_bytes: &[u8; 12],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let nonce = Nonce::from_slice(nonce_bytes);
        match &self.inner {
            AeadImpl::Aes128(c) => c.encrypt(nonce, plaintext),
            AeadImpl::Aes256(c) => c.encrypt(nonce, plaintext),
            AeadImpl::ChaCha20(c) => c.encrypt(nonce, plaintext),
        }
        .map_err(|_| ProtoError::Crypto("Shadowsocks AEAD encryption failed"))
    }

    pub fn open_with_nonce(
        &self,
        nonce_bytes: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let nonce = Nonce::from_slice(nonce_bytes);
        match &self.inner {
            AeadImpl::Aes128(c) => c.decrypt(nonce, ciphertext),
            AeadImpl::Aes256(c) => c.decrypt(nonce, ciphertext),
            AeadImpl::ChaCha20(c) => c.decrypt(nonce, ciphertext),
        }
        .map_err(|_| ProtoError::Crypto("Shadowsocks AEAD decryption failed"))
    }

    pub fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let res = self.seal_with_nonce(&self.nonce, plaintext)?;
        self.increment_nonce();
        Ok(res)
    }

    pub fn open_next(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let res = self.open_with_nonce(&self.nonce, ciphertext)?;
        self.increment_nonce();
        Ok(res)
    }

    pub fn seal_chunk(&mut self, payload: &[u8], out: &mut BytesMut) -> Result<(), ProtoError> {
        if payload.len() > SS_MAX_CHUNK_LEN {
            return Err(ProtoError::Protocol("SS AEAD chunk exceeds 0x3FFF".into()));
        }
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let enc_len = self.seal_next(&len_bytes)?;
        let enc_payload = self.seal_next(payload)?;
        out.extend_from_slice(&enc_len);
        out.extend_from_slice(&enc_payload);
        Ok(())
    }
}

/// Encodes a single Shadowsocks UDP datagram (supports both legacy AEAD and SS-2022).
pub fn encode_ss_udp_packet(
    kind: SsCipherKind,
    master_key: &[u8],
    session_id: u64,
    packet_id: u64,
    target: &DialTarget,
    payload: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !kind.is_2022() {
        let mut salt = vec![0u8; kind.salt_len()];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let subkey = derive_legacy_subkey(master_key, &salt, kind.key_len())?;
        let cipher = SsAeadCipher::new(kind, &subkey)?;
        let mut plain = Vec::with_capacity(32 + payload.len());
        encode_socks5_addr(target, &mut plain)?;
        plain.extend_from_slice(payload);
        let ct = cipher.seal_with_nonce(&[0u8; 12], &plain)?;
        let mut out = Vec::with_capacity(salt.len() + ct.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    match kind {
        SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            let mut sep_hdr = [0u8; 16];
            sep_hdr[..8].copy_from_slice(&session_id.to_be_bytes());
            sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);

            let mut enc_hdr = sep_hdr;
            encrypt_aes_ecb_16(master_key, &mut enc_hdr)?;

            let subkey = derive_ss2022_subkey(master_key, &sep_hdr[..8], kind.key_len());
            let cipher = SsAeadCipher::new(kind, &subkey)?;

            let mut body = Vec::with_capacity(32 + payload.len());
            body.push(SS2022_TYPE_CLIENT);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding len = 0
            encode_socks5_addr(target, &mut body)?;
            body.extend_from_slice(payload);

            let ct = cipher.seal_with_nonce(&nonce, &body)?;
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&enc_hdr);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        SsCipherKind::Ss2022ChaCha20Poly1305 => {
            let mut xnonce_bytes = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut xnonce_bytes);
            let cipher = XChaCha20Poly1305::new_from_slice(master_key)
                .map_err(|_| ProtoError::Crypto("invalid SS-2022 XChaCha20 key"))?;
            let mut body = Vec::with_capacity(48 + payload.len());
            body.extend_from_slice(&session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            body.push(SS2022_TYPE_CLIENT);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            encode_socks5_addr(target, &mut body)?;
            body.extend_from_slice(payload);
            let ct = cipher
                .encrypt(XNonce::from_slice(&xnonce_bytes), body.as_ref())
                .map_err(|_| ProtoError::Crypto("SS-2022 XChaCha20 UDP encryption failed"))?;
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&xnonce_bytes);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        _ => unreachable!(),
    }
}

/// Decodes a single Shadowsocks UDP datagram (supports both legacy AEAD and SS-2022).
/// `expect_type` is `Some(SS2022_TYPE_SERVER)` for client-side receive or `Some(SS2022_TYPE_CLIENT)` for tests.
pub fn decode_ss_udp_packet(
    kind: SsCipherKind,
    master_key: &[u8],
    pkt: &[u8],
    expect_type: Option<u8>,
) -> Result<(DialTarget, Vec<u8>), ProtoError> {
    if !kind.is_2022() {
        let salt_len = kind.salt_len();
        if pkt.len() < salt_len + SS_AEAD_TAG_LEN + 7 {
            return Err(ProtoError::Protocol(
                "truncated Shadowsocks UDP packet".into(),
            ));
        }
        let salt = &pkt[..salt_len];
        let subkey = derive_legacy_subkey(master_key, salt, kind.key_len())?;
        let cipher = SsAeadCipher::new(kind, &subkey)?;
        let plain = cipher.open_with_nonce(&[0u8; 12], &pkt[salt_len..])?;
        let (target, consumed) = decode_socks5_addr(&plain)?;
        return Ok((target, plain[consumed..].to_vec()));
    }

    match kind {
        SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            if pkt.len() < 16 + SS_AEAD_TAG_LEN + 11 {
                return Err(ProtoError::Protocol(
                    "truncated SS-2022 AES UDP packet".into(),
                ));
            }
            let mut sep_hdr = [0u8; 16];
            sep_hdr.copy_from_slice(&pkt[..16]);
            decrypt_aes_ecb_16(master_key, &mut sep_hdr)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);

            let subkey = derive_ss2022_subkey(master_key, &sep_hdr[..8], kind.key_len());
            let cipher = SsAeadCipher::new(kind, &subkey)?;
            let body = cipher.open_with_nonce(&nonce, &pkt[16..])?;
            decode_ss2022_udp_body(&body, expect_type)
        }
        SsCipherKind::Ss2022ChaCha20Poly1305 => {
            if pkt.len() < 24 + SS_AEAD_TAG_LEN + 27 {
                return Err(ProtoError::Protocol(
                    "truncated SS-2022 ChaCha20 UDP packet".into(),
                ));
            }
            let cipher = XChaCha20Poly1305::new_from_slice(master_key)
                .map_err(|_| ProtoError::Crypto("invalid SS-2022 XChaCha20 key"))?;
            let plain = cipher
                .decrypt(XNonce::from_slice(&pkt[..24]), &pkt[24..])
                .map_err(|_| ProtoError::Crypto("SS-2022 XChaCha20 UDP decryption failed"))?;
            if plain.len() < 16 {
                return Err(ProtoError::Protocol(
                    "truncated SS-2022 ChaCha20 UDP header".into(),
                ));
            }
            decode_ss2022_udp_body(&plain[16..], expect_type)
        }
        _ => unreachable!(),
    }
}

fn decode_ss2022_udp_body(
    body: &[u8],
    expect_type: Option<u8>,
) -> Result<(DialTarget, Vec<u8>), ProtoError> {
    // Client packet: [type(1) || ts(8) || pad_len(2) || pad || addr || payload]
    // Server packet: [type(1) || ts(8) || client_session_id(8) || pad_len(2) || pad || addr || payload]
    if body.len() < 11 {
        return Err(ProtoError::Protocol("truncated SS-2022 UDP body".into()));
    }
    let pkt_type = body[0];
    if let Some(expected) = expect_type {
        if pkt_type != expected {
            return Err(ProtoError::Protocol(format!(
                "unexpected SS-2022 UDP packet type: {pkt_type}"
            )));
        }
    }
    let pad_len_offset = if pkt_type == SS2022_TYPE_SERVER {
        17 // 1 + 8 + 8 (client_session_id)
    } else {
        9 // 1 + 8
    };
    if body.len() < pad_len_offset + 2 {
        return Err(ProtoError::Protocol(
            "truncated SS-2022 UDP padding length".into(),
        ));
    }
    let pad_len = u16::from_be_bytes([body[pad_len_offset], body[pad_len_offset + 1]]) as usize;
    let addr_start = pad_len_offset + 2 + pad_len;
    if body.len() < addr_start {
        return Err(ProtoError::Protocol("truncated SS-2022 UDP padding".into()));
    }
    let (target, consumed) = decode_socks5_addr(&body[addr_start..])?;
    Ok((target, body[addr_start + consumed..].to_vec()))
}

enum ReadPhase {
    NeedSalt,
    NeedSs2022RespFixedHeader,
    NeedSs2022RespInitialPayload(usize),
    NeedChunkLen,
    NeedChunkPayload(usize),
}

/// Bidirectional Shadowsocks AEAD / SS-2022 TCP stream.
pub struct SsAeadStream {
    inner: BoxedStream,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    request_salt: Vec<u8>,
    write_cipher: SsAeadCipher,
    write_buf: BytesMut,
    read_cipher: Option<SsAeadCipher>,
    read_phase: ReadPhase,
    read_raw_buf: BytesMut,
    read_plain_buf: BytesMut,
}

impl Drop for SsAeadStream {
    fn drop(&mut self) {
        for b in &mut self.master_key {
            // SAFETY: volatile write clears secret key bytes on drop.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl SsAeadStream {
    /// Initializes the Shadowsocks TCP tunnel by transmitting the salt and encrypted request header.
    pub async fn connect(
        mut inner: BoxedStream,
        kind: SsCipherKind,
        identity_psks: &[Vec<u8>],
        master_key: Vec<u8>,
        target: &DialTarget,
    ) -> Result<Self, ProtoError> {
        let mut request_salt = vec![0u8; kind.salt_len()];
        rand::rngs::OsRng.fill_bytes(&mut request_salt);

        let subkey = if kind.is_2022() {
            derive_ss2022_subkey(&master_key, &request_salt, kind.key_len())
        } else {
            derive_legacy_subkey(&master_key, &request_salt, kind.key_len())?
        };
        let mut write_cipher = SsAeadCipher::new(kind, &subkey)?;

        let mut init_wire = BytesMut::with_capacity(256);
        init_wire.extend_from_slice(&request_salt);

        if kind.is_2022() {
            let eih = build_ss2022_eih(identity_psks, &master_key, &request_salt)?;
            init_wire.extend_from_slice(&eih);

            // Variable header: [SOCKS5_addr || pad_len_be_u16 || random_pad]
            let pad_len: usize = rand::thread_rng().gen_range(1..=64);
            let mut var_hdr = Vec::with_capacity(32 + pad_len);
            encode_socks5_addr(target, &mut var_hdr)?;
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let pad_start = var_hdr.len();
            var_hdr.resize(pad_start + pad_len, 0);
            rand::rngs::OsRng.fill_bytes(&mut var_hdr[pad_start..]);

            // Fixed request header: [0x00 || unix_ts_be_u64 || var_hdr_len_be_u16]
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut fixed = [0u8; 11];
            fixed[0] = SS2022_TYPE_CLIENT;
            fixed[1..9].copy_from_slice(&ts.to_be_bytes());
            fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let enc_fixed = write_cipher.seal_next(&fixed)?;
            let enc_var = write_cipher.seal_next(&var_hdr)?;
            init_wire.extend_from_slice(&enc_fixed);
            init_wire.extend_from_slice(&enc_var);
        } else {
            let mut addr_buf = Vec::with_capacity(32);
            encode_socks5_addr(target, &mut addr_buf)?;
            write_cipher.seal_chunk(&addr_buf, &mut init_wire)?;
        }

        inner.write_all(&init_wire).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            kind,
            master_key,
            request_salt,
            write_cipher,
            write_buf: BytesMut::with_capacity(4096),
            read_cipher: None,
            read_phase: ReadPhase::NeedSalt,
            read_raw_buf: BytesMut::with_capacity(4096),
            read_plain_buf: BytesMut::with_capacity(4096),
        })
    }

    fn try_advance_read(&mut self) -> io::Result<bool> {
        match self.read_phase {
            ReadPhase::NeedSalt => {
                let salt_len = self.kind.salt_len();
                if self.read_raw_buf.len() < salt_len {
                    return Ok(false);
                }
                let server_salt = self.read_raw_buf.split_to(salt_len);
                let subkey = if self.kind.is_2022() {
                    derive_ss2022_subkey(&self.master_key, &server_salt, self.kind.key_len())
                } else {
                    derive_legacy_subkey(&self.master_key, &server_salt, self.kind.key_len())
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
                };
                let cipher = SsAeadCipher::new(self.kind, &subkey)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.read_cipher = Some(cipher);
                self.read_phase = if self.kind.is_2022() {
                    ReadPhase::NeedSs2022RespFixedHeader
                } else {
                    ReadPhase::NeedChunkLen
                };
                Ok(true)
            }
            ReadPhase::NeedSs2022RespFixedHeader => {
                let fixed_plain_len = 1 + 8 + self.kind.salt_len() + 2;
                let need = fixed_plain_len + SS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let plain = self
                    .read_cipher
                    .as_mut()
                    .expect("read cipher initialized")
                    .open_next(&ct)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if plain[0] != SS2022_TYPE_SERVER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid SS-2022 server response type",
                    ));
                }
                let server_ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                let now_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now_ts.abs_diff(server_ts) > SS2022_MAX_TIMESTAMP_DIFF_SECS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SS-2022 server timestamp out of acceptable window",
                    ));
                }
                let salt_end = 9 + self.kind.salt_len();
                if &plain[9..salt_end] != self.request_salt.as_slice() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SS-2022 server echoed mismatched request salt",
                    ));
                }
                let initial_len =
                    u16::from_be_bytes([plain[salt_end], plain[salt_end + 1]]) as usize;
                self.read_phase = if initial_len > 0 {
                    ReadPhase::NeedSs2022RespInitialPayload(initial_len)
                } else {
                    ReadPhase::NeedChunkLen
                };
                Ok(true)
            }
            ReadPhase::NeedSs2022RespInitialPayload(len) => {
                let need = len + SS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let plain = self
                    .read_cipher
                    .as_mut()
                    .expect("read cipher initialized")
                    .open_next(&ct)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.read_plain_buf.extend_from_slice(&plain);
                self.read_phase = ReadPhase::NeedChunkLen;
                Ok(true)
            }
            ReadPhase::NeedChunkLen => {
                let need = 2 + SS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let plain = self
                    .read_cipher
                    .as_mut()
                    .expect("read cipher initialized")
                    .open_next(&ct)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let chunk_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                if chunk_len == 0 || chunk_len > SS_MAX_CHUNK_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Shadowsocks AEAD chunk length: {chunk_len}"),
                    ));
                }
                self.read_phase = ReadPhase::NeedChunkPayload(chunk_len);
                Ok(true)
            }
            ReadPhase::NeedChunkPayload(len) => {
                let need = len + SS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let plain = self
                    .read_cipher
                    .as_mut()
                    .expect("read cipher initialized")
                    .open_next(&ct)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.read_plain_buf.extend_from_slice(&plain);
                self.read_phase = ReadPhase::NeedChunkLen;
                Ok(true)
            }
        }
    }

    fn poll_flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain_buf.is_empty() {
                let n = this.read_plain_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_plain_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match this.try_advance_read() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            let mut tmp = [0u8; 4096];
            let mut tmp_rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_rb) {
                Poll::Ready(Ok(())) => {
                    let filled = tmp_rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match this.poll_flush_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(SS_MAX_CHUNK_LEN);
        if let Err(e) = this.write_cipher.seal_chunk(&buf[..n], &mut this.write_buf) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                e.to_string(),
            )));
        }
        let _ = this.poll_flush_write(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Shadowsocks configuration.
#[derive(Clone)]
pub struct ShadowsocksConfig {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: SecretString,
    pub ip_version: IpVersionPreference,
    pub udp: bool,
}

impl fmt::Debug for ShadowsocksConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksConfig")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .field("udp", &self.udp)
            .finish()
    }
}

/// Shadowsocks AEAD & SS-2022 outbound connector.
pub struct ShadowsocksConnector {
    config: ShadowsocksConfig,
    kind: SsCipherKind,
    identity_psks: Vec<Vec<u8>>,
    master_key: Vec<u8>,
    protect: Option<SocketProtectFn>,
}

impl Drop for ShadowsocksConnector {
    fn drop(&mut self) {
        for b in &mut self.master_key {
            // SAFETY: volatile write clears secret key bytes on drop.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for key in &mut self.identity_psks {
            for b in key {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

impl ShadowsocksConnector {
    pub fn new(
        config: ShadowsocksConfig,
        protect: Option<SocketProtectFn>,
    ) -> Result<Self, ProtoError> {
        if config.server.trim().is_empty() || config.port == 0 {
            return Err(ProtoError::InvalidConfig(
                "Shadowsocks server and port must be set".into(),
            ));
        }
        let kind = SsCipherKind::parse(&config.cipher)?;
        let (identity_psks, master_key) = if kind.is_2022() {
            parse_ss2022_psks(config.password.expose(), kind.key_len())?
        } else {
            if config.password.is_empty() {
                return Err(ProtoError::InvalidConfig(
                    "Shadowsocks password cannot be empty".into(),
                ));
            }
            (
                Vec::new(),
                evp_bytes_to_key(config.password.expose().as_bytes(), kind.key_len()),
            )
        };
        Ok(Self {
            config,
            kind,
            identity_psks,
            master_key,
            protect,
        })
    }
}

/// Shadowsocks AEAD / SS-2022 UDP relay socket.
pub struct ShadowsocksUdpSocket {
    socket: UdpSocket,
    server_addr: SocketAddr,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    session_id: u64,
    packet_counter: AtomicU64,
}

impl Drop for ShadowsocksUdpSocket {
    fn drop(&mut self) {
        for b in &mut self.master_key {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

#[async_trait]
impl OutboundUdpSocket for ShadowsocksUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        let pkt_id = self.packet_counter.fetch_add(1, Ordering::Relaxed);
        let wire = encode_ss_udp_packet(
            self.kind,
            &self.master_key,
            self.session_id,
            pkt_id,
            target,
            payload,
        )?;
        self.socket.send_to(&wire, self.server_addr).await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        let mut raw = vec![0u8; buf.len().saturating_add(512).max(4096)];
        let (n, _) = self.socket.recv_from(&mut raw).await?;
        let expect_type = if self.kind.is_2022() {
            Some(SS2022_TYPE_SERVER)
        } else {
            None
        };
        let (target, payload) =
            decode_ss_udp_packet(self.kind, &self.master_key, &raw[..n], expect_type)?;
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, target))
    }
}

#[async_trait]
impl OutboundConnector for ShadowsocksConnector {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn protocol_name(&self) -> &'static str {
        if self.kind.is_2022() {
            "shadowsocks-2022"
        } else {
            "shadowsocks"
        }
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
        let server_target = DialTarget::Domain {
            host: self.config.server.clone(),
            port: self.config.port,
        };
        let tcp = dial_tcp_protected(
            &server_target,
            self.config.ip_version,
            self.protect.as_ref(),
        )
        .await?;
        let stream = SsAeadStream::connect(
            Box::new(tcp),
            self.kind,
            &self.identity_psks,
            self.master_key.clone(),
            target,
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.config.udp {
            return Err(ProtoError::Unsupported(
                "UDP disabled on Shadowsocks outbound",
            ));
        }
        let server_target = DialTarget::Domain {
            host: self.config.server.clone(),
            port: self.config.port,
        };
        let addrs = resolve_target_addrs(&server_target, self.config.ip_version).await?;
        let server_addr = addrs[0];
        let socket = bind_tokio_udp_protected(server_addr.is_ipv6(), self.protect.as_ref())?;
        Ok(Box::new(ShadowsocksUdpSocket {
            socket,
            server_addr,
            kind: self.kind,
            master_key: self.master_key.clone(),
            session_id: rand::rngs::OsRng.next_u64(),
            packet_counter: AtomicU64::new(0),
        }))
    }
}

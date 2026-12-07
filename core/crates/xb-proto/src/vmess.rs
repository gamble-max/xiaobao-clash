//! VMess AEAD outbound connector (AuthID + nested KDF + AES-128-GCM header + AEAD chunked stream)
//! supporting TCP, TLS, and WebSocket transports.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest, Md5};
use rand::{Rng, RngCore};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;
use xb_tls_abi::{TlsProvider, TlsSessionSpec};

use crate::addr::{decode_v2ray_port_addr, encode_v2ray_port_addr};
use crate::ws::{WsConfig, WsStream};
use crate::{
    dial_tcp_protected, BoxedStream, DialTarget, IpVersionPreference, OutboundConnector,
    OutboundPlan, OutboundUdpSocket, ProtoError, SecretString, SocketProtectFn,
};

const VMESS_CMD_KEY_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const VMESS_KDF_SALT_CONST: &[u8] = b"VMess AEAD KDF";
pub const VMESS_KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
pub const VMESS_KDF_SALT_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const VMESS_KDF_SALT_HDR_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
pub const VMESS_KDF_SALT_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
pub const VMESS_KDF_SALT_HDR_NONCE: &[u8] = b"VMess Header AEAD Nonce";
pub const VMESS_KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const VMESS_KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const VMESS_KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub const VMESS_KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

pub const VMESS_CMD_TCP: u8 = 0x01;
pub const VMESS_CMD_UDP: u8 = 0x02;
const VMESS_OPT_CHUNK_STREAM: u8 = 0x01;
const VMESS_MAX_CHUNK_PLAIN: usize = 16 * 1024;
const VMESS_AEAD_TAG_LEN: usize = 16;

/// Supported VMess AEAD body security ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm = 0x03,
    ChaCha20Poly1305 = 0x04,
    None = 0x05,
}

impl VmessSecurity {
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" | "zero" => Ok(Self::None),
            other => Err(ProtoError::InvalidConfig(format!(
                "unsupported VMess cipher: {other}"
            ))),
        }
    }
}

/// Computes the 16-byte VMess command key `MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub fn vmess_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid_bytes);
    h.update(VMESS_CMD_KEY_MAGIC);
    h.finalize().into()
}

/// Computes 32-bit FNV-1a checksum used in VMess request headers.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Recursive HMAC-SHA256 matching v2fly `vmess/aead/kdf.go` (`KDF(key, path...)`).
///
/// Base hash `H_0(m) = HMAC-SHA256(key = "VMess AEAD KDF", msg = m)`.
/// Each path element wraps the previous hash as an outer HMAC with 64-byte block size.
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_level(depth: usize, path: &[&[u8]], msg: &[u8]) -> [u8; 32] {
        if depth == 0 {
            return hmac_with_fn(VMESS_KDF_SALT_CONST, msg, |m| Sha256::digest(m).into());
        }
        let hmac_key = path[depth - 1];
        hmac_with_fn(hmac_key, msg, |m| eval_level(depth - 1, path, m))
    }

    eval_level(path.len(), path, key)
}

fn hmac_with_fn<F: Fn(&[u8]) -> [u8; 32]>(key: &[u8], msg: &[u8], hash_fn: F) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = hash_fn(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(BLOCK_SIZE + msg.len());
    let mut opad = Vec::with_capacity(BLOCK_SIZE + 32);
    for b in key_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = hash_fn(&ipad);
    opad.extend_from_slice(&inner);
    hash_fn(&opad)
}

/// Seals a 16-byte VMess AEAD AuthID (`AES-128-ECB(timestamp_be || rand4 || crc32_be)`).
pub fn vmess_seal_auth_id(cmd_key: &[u8; 16], timestamp: u64, rand4: [u8; 4]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(&rand4);
    let crc = crc32fast::hash(&block[..12]);
    block[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_id_key = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_AUTH_ID]);
    let aes = Aes128::new_from_slice(&auth_id_key[..16]).expect("16-byte AES-128 key");
    aes.encrypt_block((&mut block).into());
    block
}

/// Opens and verifies a 16-byte VMess AEAD AuthID (for server-side verification / tests).
pub fn vmess_open_auth_id(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
) -> Result<(u64, [u8; 4]), ProtoError> {
    let mut block = *auth_id;
    let auth_id_key = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_AUTH_ID]);
    let aes = Aes128::new_from_slice(&auth_id_key[..16]).expect("16-byte AES-128 key");
    aes.decrypt_block((&mut block).into());
    let expected_crc = crc32fast::hash(&block[..12]);
    let actual_crc = u32::from_be_bytes(block[12..16].try_into().unwrap());
    if expected_crc != actual_crc {
        return Err(ProtoError::Crypto("VMess AuthID CRC32 mismatch"));
    }
    let ts = u64::from_be_bytes(block[..8].try_into().unwrap());
    let mut rand4 = [0u8; 4];
    rand4.copy_from_slice(&block[8..12]);
    Ok((ts, rand4))
}

/// Decoded VMess AEAD request header fields (used by tests & server-side verification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessRequestHeader {
    pub body_iv: [u8; 16],
    pub body_key: [u8; 16],
    pub resp_v: u8,
    pub security: VmessSecurity,
    pub command: u8,
    pub target: DialTarget,
}

/// Seals a complete VMess AEAD wire request header (`AuthID || EncLen || ConnNonce || EncHeader`).
pub fn seal_vmess_aead_request(
    cmd_key: &[u8; 16],
    req: &VmessRequestHeader,
    timestamp: u64,
) -> Result<Vec<u8>, ProtoError> {
    let mut rand4 = [0u8; 4];
    let mut conn_nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand4);
    rand::rngs::OsRng.fill_bytes(&mut conn_nonce);
    let auth_id = vmess_seal_auth_id(cmd_key, timestamp, rand4);

    let pad_len: u8 = rand::thread_rng().gen_range(0..=15);
    let mut plain = Vec::with_capacity(80);
    plain.push(0x01); // version
    plain.extend_from_slice(&req.body_iv);
    plain.extend_from_slice(&req.body_key);
    plain.push(req.resp_v);
    plain.push(VMESS_OPT_CHUNK_STREAM);
    plain.push((pad_len << 4) | (req.security as u8 & 0x0f));
    plain.push(0x00); // reserved
    plain.push(req.command);
    encode_v2ray_port_addr(&req.target, &mut plain)?;
    if pad_len > 0 {
        let start = plain.len();
        plain.resize(start + pad_len as usize, 0);
        rand::rngs::OsRng.fill_bytes(&mut plain[start..]);
    }
    let checksum = fnv1a_32(&plain);
    plain.extend_from_slice(&checksum.to_be_bytes());

    let len_key = vmess_kdf(
        cmd_key,
        &[VMESS_KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce],
    );
    let len_nonce = vmess_kdf(
        cmd_key,
        &[VMESS_KDF_SALT_HDR_LEN_NONCE, &auth_id, &conn_nonce],
    );
    let len_cipher = Aes128Gcm::new_from_slice(&len_key[..16]).expect("16B key");
    let enc_len = len_cipher
        .encrypt(
            Nonce::from_slice(&len_nonce[..12]),
            Payload {
                msg: &(plain.len() as u16).to_be_bytes(),
                aad: &auth_id,
            },
        )
        .map_err(|_| ProtoError::Crypto("VMess header length encryption failed"))?;

    let hdr_key = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_nonce = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_HDR_NONCE, &auth_id, &conn_nonce]);
    let hdr_cipher = Aes128Gcm::new_from_slice(&hdr_key[..16]).expect("16B key");
    let enc_hdr = hdr_cipher
        .encrypt(
            Nonce::from_slice(&hdr_nonce[..12]),
            Payload {
                msg: &plain,
                aad: &auth_id,
            },
        )
        .map_err(|_| ProtoError::Crypto("VMess header encryption failed"))?;

    let mut wire = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&enc_hdr);
    Ok(wire)
}

/// Opens a sealed VMess AEAD request header (used by tests & server-side verification).
pub fn open_vmess_aead_request(
    cmd_key: &[u8; 16],
    wire: &[u8],
) -> Result<(VmessRequestHeader, usize), ProtoError> {
    if wire.len() < 16 + 18 + 8 + 16 {
        return Err(ProtoError::Protocol("truncated VMess AEAD header".into()));
    }
    let auth_id: [u8; 16] = wire[..16].try_into().unwrap();
    let _ = vmess_open_auth_id(cmd_key, &auth_id)?;
    let enc_len = &wire[16..34];
    let conn_nonce: [u8; 8] = wire[34..42].try_into().unwrap();

    let len_key = vmess_kdf(
        cmd_key,
        &[VMESS_KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce],
    );
    let len_nonce = vmess_kdf(
        cmd_key,
        &[VMESS_KDF_SALT_HDR_LEN_NONCE, &auth_id, &conn_nonce],
    );
    let len_cipher = Aes128Gcm::new_from_slice(&len_key[..16]).expect("16B key");
    let len_plain = len_cipher
        .decrypt(
            Nonce::from_slice(&len_nonce[..12]),
            Payload {
                msg: enc_len,
                aad: &auth_id,
            },
        )
        .map_err(|_| ProtoError::Crypto("VMess header length decryption failed"))?;
    let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let total = 42 + hdr_len + VMESS_AEAD_TAG_LEN;
    if wire.len() < total {
        return Err(ProtoError::Protocol(
            "truncated VMess encrypted header".into(),
        ));
    }

    let hdr_key = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_nonce = vmess_kdf(cmd_key, &[VMESS_KDF_SALT_HDR_NONCE, &auth_id, &conn_nonce]);
    let hdr_cipher = Aes128Gcm::new_from_slice(&hdr_key[..16]).expect("16B key");
    let plain = hdr_cipher
        .decrypt(
            Nonce::from_slice(&hdr_nonce[..12]),
            Payload {
                msg: &wire[42..total],
                aad: &auth_id,
            },
        )
        .map_err(|_| ProtoError::Crypto("VMess header decryption failed"))?;

    if plain.len() < 42 {
        return Err(ProtoError::Protocol(
            "VMess header plaintext too short".into(),
        ));
    }
    let body_len = plain.len() - 4;
    let expected_fnv = fnv1a_32(&plain[..body_len]);
    let actual_fnv = u32::from_be_bytes(plain[body_len..].try_into().unwrap());
    if expected_fnv != actual_fnv {
        return Err(ProtoError::Crypto("VMess header FNV1a checksum mismatch"));
    }

    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    body_iv.copy_from_slice(&plain[1..17]);
    body_key.copy_from_slice(&plain[17..33]);
    let resp_v = plain[33];
    let sec_nibble = plain[35] & 0x0f;
    let security = match sec_nibble {
        0x03 => VmessSecurity::Aes128Gcm,
        0x04 => VmessSecurity::ChaCha20Poly1305,
        0x05 => VmessSecurity::None,
        other => {
            return Err(ProtoError::Protocol(format!(
                "unsupported VMess security nibble: 0x{other:x}"
            )));
        }
    };
    let command = plain[37];
    let (target, _) = decode_v2ray_port_addr(&plain[38..body_len])?;

    Ok((
        VmessRequestHeader {
            body_iv,
            body_key,
            resp_v,
            security,
            command,
            target,
        },
        total,
    ))
}

/// Seals a 4-byte VMess AEAD response header (used by loopback test server).
pub fn seal_vmess_aead_response(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    resp_v: u8,
) -> Result<Vec<u8>, ProtoError> {
    let resp_key_hash = Sha256::digest(body_key);
    let resp_iv_hash = Sha256::digest(body_iv);
    let resp_key = &resp_key_hash[..16];
    let resp_iv = &resp_iv_hash[..16];

    let len_key = vmess_kdf(resp_key, &[VMESS_KDF_SALT_RESP_LEN_KEY]);
    let len_iv = vmess_kdf(resp_iv, &[VMESS_KDF_SALT_RESP_LEN_IV]);
    let hdr_key = vmess_kdf(resp_key, &[VMESS_KDF_SALT_RESP_KEY]);
    let hdr_iv = vmess_kdf(resp_iv, &[VMESS_KDF_SALT_RESP_IV]);

    let resp_plain = [resp_v, 0x00, 0x00, 0x00];
    let enc_len = Aes128Gcm::new_from_slice(&len_key[..16])
        .expect("16B key")
        .encrypt(
            Nonce::from_slice(&len_iv[..12]),
            (resp_plain.len() as u16).to_be_bytes().as_ref(),
        )
        .map_err(|_| ProtoError::Crypto("VMess resp len seal failed"))?;
    let enc_hdr = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .expect("16B key")
        .encrypt(Nonce::from_slice(&hdr_iv[..12]), resp_plain.as_ref())
        .map_err(|_| ProtoError::Crypto("VMess resp hdr seal failed"))?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

enum VmessBodyCipher {
    Aes128(Box<Aes128Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
    None,
}

impl VmessBodyCipher {
    fn new(sec: VmessSecurity, key16: &[u8; 16]) -> Self {
        match sec {
            VmessSecurity::Aes128Gcm => {
                Self::Aes128(Box::new(Aes128Gcm::new_from_slice(key16).expect("16B key")))
            }
            VmessSecurity::ChaCha20Poly1305 => {
                let first: [u8; 16] = Md5::digest(key16).into();
                let second: [u8; 16] = Md5::digest(first).into();
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&first);
                key32[16..32].copy_from_slice(&second);
                Self::ChaCha20(Box::new(
                    ChaCha20Poly1305::new_from_slice(&key32).expect("32B key"),
                ))
            }
            VmessSecurity::None => Self::None,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            _ => VMESS_AEAD_TAG_LEN,
        }
    }

    fn seal(&self, count: u16, iv16: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv16[2..12]);
        match self {
            Self::Aes128(c) => c
                .encrypt(Nonce::from_slice(&nonce), plain)
                .map_err(|_| ProtoError::Crypto("VMess body AES-GCM seal failed")),
            Self::ChaCha20(c) => c
                .encrypt(Nonce::from_slice(&nonce), plain)
                .map_err(|_| ProtoError::Crypto("VMess body ChaCha20 seal failed")),
            Self::None => Ok(plain.to_vec()),
        }
    }

    fn open(&self, count: u16, iv16: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv16[2..12]);
        match self {
            Self::Aes128(c) => c
                .decrypt(Nonce::from_slice(&nonce), ct)
                .map_err(|_| ProtoError::Crypto("VMess body AES-GCM open failed")),
            Self::ChaCha20(c) => c
                .decrypt(Nonce::from_slice(&nonce), ct)
                .map_err(|_| ProtoError::Crypto("VMess body ChaCha20 open failed")),
            Self::None => Ok(ct.to_vec()),
        }
    }
}

enum VmessReadPhase {
    NeedRespLen,
    NeedRespHeader(usize),
    NeedChunkLen,
    NeedChunkBody(usize),
    Eof,
}

/// Bidirectional VMess AEAD chunked stream.
pub struct VmessStream {
    inner: BoxedStream,
    write_cipher: VmessBodyCipher,
    write_iv: [u8; 16],
    write_count: u16,
    write_buf: BytesMut,
    eof_sent: bool,

    resp_v: u8,
    read_resp_key: [u8; 16],
    read_resp_iv: [u8; 16],
    read_cipher: VmessBodyCipher,
    read_count: u16,
    read_phase: VmessReadPhase,
    read_raw_buf: BytesMut,
    read_plain_buf: BytesMut,
}

impl VmessStream {
    pub async fn connect(
        mut inner: BoxedStream,
        cmd_key: &[u8; 16],
        security: VmessSecurity,
        command: u8,
        target: &DialTarget,
    ) -> Result<Self, ProtoError> {
        let mut body_iv = [0u8; 16];
        let mut body_key = [0u8; 16];
        let mut resp_v_arr = [0u8; 1];
        rand::rngs::OsRng.fill_bytes(&mut body_iv);
        rand::rngs::OsRng.fill_bytes(&mut body_key);
        rand::rngs::OsRng.fill_bytes(&mut resp_v_arr);
        let resp_v = resp_v_arr[0];

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let req = VmessRequestHeader {
            body_iv,
            body_key,
            resp_v,
            security,
            command,
            target: target.clone(),
        };
        let wire_hdr = seal_vmess_aead_request(cmd_key, &req, ts)?;
        inner.write_all(&wire_hdr).await?;
        inner.flush().await?;

        let rk_hash = Sha256::digest(body_key);
        let ri_hash = Sha256::digest(body_iv);
        let mut read_resp_key = [0u8; 16];
        let mut read_resp_iv = [0u8; 16];
        read_resp_key.copy_from_slice(&rk_hash[..16]);
        read_resp_iv.copy_from_slice(&ri_hash[..16]);

        let write_cipher = VmessBodyCipher::new(security, &body_key);
        let read_cipher = VmessBodyCipher::new(security, &read_resp_key);

        Ok(Self {
            inner,
            write_cipher,
            write_iv: body_iv,
            write_count: 0,
            write_buf: BytesMut::with_capacity(4096),
            eof_sent: false,
            resp_v,
            read_resp_key,
            read_resp_iv,
            read_cipher,
            read_count: 0,
            read_phase: VmessReadPhase::NeedRespLen,
            read_raw_buf: BytesMut::with_capacity(4096),
            read_plain_buf: BytesMut::with_capacity(4096),
        })
    }

    fn try_advance_read(&mut self) -> io::Result<bool> {
        match self.read_phase {
            VmessReadPhase::Eof => Ok(false),
            VmessReadPhase::NeedRespLen => {
                let need = 2 + VMESS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let len_key = vmess_kdf(&self.read_resp_key, &[VMESS_KDF_SALT_RESP_LEN_KEY]);
                let len_iv = vmess_kdf(&self.read_resp_iv, &[VMESS_KDF_SALT_RESP_LEN_IV]);
                let plain = Aes128Gcm::new_from_slice(&len_key[..16])
                    .expect("16B key")
                    .decrypt(Nonce::from_slice(&len_iv[..12]), ct.as_ref())
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response length decryption failed",
                        )
                    })?;
                let hdr_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                if hdr_len < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess response header too short",
                    ));
                }
                self.read_phase = VmessReadPhase::NeedRespHeader(hdr_len);
                Ok(true)
            }
            VmessReadPhase::NeedRespHeader(hdr_len) => {
                let need = hdr_len + VMESS_AEAD_TAG_LEN;
                if self.read_raw_buf.len() < need {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(need);
                let hdr_key = vmess_kdf(&self.read_resp_key, &[VMESS_KDF_SALT_RESP_KEY]);
                let hdr_iv = vmess_kdf(&self.read_resp_iv, &[VMESS_KDF_SALT_RESP_IV]);
                let plain = Aes128Gcm::new_from_slice(&hdr_key[..16])
                    .expect("16B key")
                    .decrypt(Nonce::from_slice(&hdr_iv[..12]), ct.as_ref())
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response header decryption failed",
                        )
                    })?;
                if plain[0] != self.resp_v {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess response auth byte mismatch",
                    ));
                }
                self.read_phase = VmessReadPhase::NeedChunkLen;
                Ok(true)
            }
            VmessReadPhase::NeedChunkLen => {
                if self.read_raw_buf.len() < 2 {
                    return Ok(false);
                }
                let len = u16::from_be_bytes([self.read_raw_buf[0], self.read_raw_buf[1]]) as usize;
                self.read_raw_buf.advance(2);
                let overhead = self.read_cipher.overhead();
                if len < overhead {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess AEAD chunk length smaller than tag overhead",
                    ));
                }
                if len == overhead {
                    // EOF sentinel chunk (empty payload + tag).
                    if overhead == 0 {
                        self.read_phase = VmessReadPhase::Eof;
                        return Ok(true);
                    }
                    self.read_phase = VmessReadPhase::NeedChunkBody(len);
                    return Ok(true);
                }
                self.read_phase = VmessReadPhase::NeedChunkBody(len);
                Ok(true)
            }
            VmessReadPhase::NeedChunkBody(len) => {
                if self.read_raw_buf.len() < len {
                    return Ok(false);
                }
                let ct = self.read_raw_buf.split_to(len);
                let plain = self
                    .read_cipher
                    .open(self.read_count, &self.read_resp_iv, &ct)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.read_count = self.read_count.wrapping_add(1);
                if plain.is_empty() {
                    self.read_phase = VmessReadPhase::Eof;
                } else {
                    self.read_plain_buf.extend_from_slice(&plain);
                    self.read_phase = VmessReadPhase::NeedChunkLen;
                }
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
                        "VMess stream closed during write",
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

impl AsyncRead for VmessStream {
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
            if matches!(this.read_phase, VmessReadPhase::Eof) {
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
                        this.read_phase = VmessReadPhase::Eof;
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

impl AsyncWrite for VmessStream {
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
        let n = buf.len().min(VMESS_MAX_CHUNK_PLAIN);
        let ct = this
            .write_cipher
            .seal(this.write_count, &this.write_iv, &buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        this.write_count = this.write_count.wrapping_add(1);
        this.write_buf.put_u16(ct.len() as u16);
        this.write_buf.extend_from_slice(&ct);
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
        if !this.eof_sent {
            this.eof_sent = true;
            if let Ok(eof_ct) = this
                .write_cipher
                .seal(this.write_count, &this.write_iv, &[])
            {
                this.write_count = this.write_count.wrapping_add(1);
                this.write_buf.put_u16(eof_ct.len() as u16);
                this.write_buf.extend_from_slice(&eof_ct);
            }
        }
        match this.poll_flush_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// VMess AEAD outbound configuration.
#[derive(Clone)]
pub struct VmessConfig {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub uuid: SecretString,
    pub alter_id: u16,
    pub cipher: String,
    pub network: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub tls: Option<TlsSessionSpec>,
    pub ip_version: IpVersionPreference,
    pub udp: bool,
}

impl fmt::Debug for VmessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessConfig")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("alter_id", &self.alter_id)
            .field("cipher", &self.cipher)
            .field("network", &self.network)
            .field("udp", &self.udp)
            .finish()
    }
}

/// VMess AEAD outbound connector.
pub struct VmessConnector {
    config: VmessConfig,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    tls_provider: Arc<dyn TlsProvider>,
    protect: Option<SocketProtectFn>,
}

impl Drop for VmessConnector {
    fn drop(&mut self) {
        for b in &mut self.cmd_key {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl VmessConnector {
    pub fn new(
        config: VmessConfig,
        tls_provider: Arc<dyn TlsProvider>,
        protect: Option<SocketProtectFn>,
    ) -> Result<Self, ProtoError> {
        if config.server.trim().is_empty() || config.port == 0 {
            return Err(ProtoError::InvalidConfig(
                "VMess server and port must be set".into(),
            ));
        }
        let parsed_uuid = Uuid::parse_str(config.uuid.expose().trim())
            .map_err(|_| ProtoError::InvalidConfig("invalid VMess UUID".into()))?;
        let security = VmessSecurity::parse(&config.cipher)?;
        let cmd_key = vmess_cmd_key(parsed_uuid.as_bytes());
        Ok(Self {
            config,
            cmd_key,
            security,
            tls_provider,
            protect,
        })
    }

    async fn dial_transport(&self) -> Result<BoxedStream, ProtoError> {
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
        let mut stream: BoxedStream = Box::new(tcp);

        if let Some(tls_spec) = &self.config.tls {
            let mut spec = tls_spec.clone();
            if spec.server_name.trim().is_empty() {
                spec.server_name = self.config.server.clone();
            }
            let (tls_stream, _) = self.tls_provider.connect_tls(stream, &spec).await?;
            stream = tls_stream;
        }

        if self.config.network.eq_ignore_ascii_case("ws") {
            let host = self
                .config
                .ws_host
                .clone()
                .or_else(|| self.config.tls.as_ref().map(|t| t.server_name.clone()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.config.server.clone());
            let path = self
                .config
                .ws_path
                .clone()
                .unwrap_or_else(|| "/".to_string());
            let ws = WsStream::connect(stream, &WsConfig::new(path, host)).await?;
            stream = Box::new(ws);
        }

        Ok(stream)
    }
}

/// VMess UDP tunnel over AEAD chunked stream (`cmd = 0x02`).
pub struct VmessUdpSocket {
    connector: Arc<VmessConnector>,
    writer: Mutex<Option<(DialTarget, WriteHalf<VmessStream>)>>,
    reader: Mutex<Option<(DialTarget, ReadHalf<VmessStream>)>>,
    ready: Notify,
}

#[async_trait]
impl OutboundUdpSocket for VmessUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        let mut w_guard = self.writer.lock().await;
        let need_open = match w_guard.as_ref() {
            Some((bound, _)) => bound != target,
            None => true,
        };
        if need_open {
            let transport = self.connector.dial_transport().await?;
            let stream = VmessStream::connect(
                transport,
                &self.connector.cmd_key,
                self.connector.security,
                VMESS_CMD_UDP,
                target,
            )
            .await?;
            let (read_half, write_half) = tokio::io::split(stream);
            *self.reader.lock().await = Some((target.clone(), read_half));
            *w_guard = Some((target.clone(), write_half));
            self.ready.notify_one();
        }
        let (_, write_half) = w_guard.as_mut().expect("VMess UDP writer initialized");
        write_half.write_all(payload).await?;
        write_half.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        loop {
            {
                let mut r_guard = self.reader.lock().await;
                if let Some((target, read_half)) = r_guard.as_mut() {
                    let n = read_half.read(buf).await?;
                    return Ok((n, target.clone()));
                }
            }
            self.ready.notified().await;
        }
    }
}

#[async_trait]
impl OutboundConnector for VmessConnector {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn protocol_name(&self) -> &'static str {
        "vmess"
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
        let transport = self.dial_transport().await?;
        let stream = VmessStream::connect(
            transport,
            &self.cmd_key,
            self.security,
            VMESS_CMD_TCP,
            target,
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.config.udp {
            return Err(ProtoError::Unsupported("UDP disabled on VMess outbound"));
        }
        let cloned = Arc::new(Self {
            config: self.config.clone(),
            cmd_key: self.cmd_key,
            security: self.security,
            tls_provider: Arc::clone(&self.tls_provider),
            protect: self.protect.clone(),
        });
        Ok(Box::new(VmessUdpSocket {
            connector: cloned,
            writer: Mutex::new(None),
            reader: Mutex::new(None),
            ready: Notify::new(),
        }))
    }
}

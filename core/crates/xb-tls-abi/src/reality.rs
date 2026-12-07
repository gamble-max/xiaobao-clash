//! Native REALITY cryptographic authentication engine (`RealityClientHandshake`).
//!
//! Performs ephemeral X25519 key agreement with the REALITY server's base64url
//! public key, derives session auth keys via HKDF-SHA256, and seals/opens the
//! 32-byte TLS 1.3 ClientHello `legacy_session_id` (16-byte auth payload +
//! 16-byte AES-256-GCM tag) carrying protocol version, timestamp, and short ID.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{RealityOptions, TlsAbiError};

/// Default REALITY client protocol version embedded in the encrypted SessionID.
pub const REALITY_PROTOCOL_VERSION: [u8; 3] = [1, 8, 24];

/// Maximum REALITY `short_id` byte length (8 bytes = 16 hex chars).
pub const REALITY_MAX_SHORT_ID_LEN: usize = 8;

/// Decrypted 16-byte REALITY authentication payload carried inside the 32-byte SessionID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityAuthPayload {
    pub version: [u8; 3],
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

/// Self-contained REALITY client handshake context.
///
/// Secret key material is deliberately omitted from [`fmt::Debug`] and errors.
pub struct RealityClientHandshake {
    ephemeral_public: [u8; 32],
    shared_secret: [u8; 32],
    short_id: [u8; 8],
    short_id_len: usize,
}

impl fmt::Debug for RealityClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientHandshake")
            .field("ephemeral_public", &"[REDACTED]")
            .field("shared_secret", &"[REDACTED]")
            .field("short_id_len", &self.short_id_len)
            .finish()
    }
}

impl Drop for RealityClientHandshake {
    fn drop(&mut self) {
        // Best-effort zeroize of secret material on drop.
        for b in &mut self.shared_secret {
            // SAFETY: volatile write to owned stack/heap byte prevents dead-store elimination.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// Decodes a 32-byte X25519 public key from base64url (or standard base64, padded or unpadded).
pub fn decode_reality_public_key(raw: &str) -> Result<[u8; 32], TlsAbiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TlsAbiError::InvalidConfig(
            "reality public_key cannot be empty".into(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| {
            TlsAbiError::InvalidConfig("reality public_key is not valid base64url".into())
        })?;
    if bytes.len() != 32 {
        return Err(TlsAbiError::InvalidConfig(format!(
            "reality public_key must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Parses an optional hex-encoded REALITY `short_id` (0..=16 hex chars) into an 8-byte buffer.
pub fn parse_reality_short_id(raw: &str) -> Result<([u8; 8], usize), TlsAbiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(([0u8; 8], 0));
    }
    if trimmed.len() > REALITY_MAX_SHORT_ID_LEN * 2 || !trimmed.len().is_multiple_of(2) {
        return Err(TlsAbiError::InvalidConfig(
            "reality short_id must be an even-length hex string up to 16 chars".into(),
        ));
    }
    let mut out = [0u8; 8];
    let byte_len = trimmed.len() / 2;
    for i in 0..byte_len {
        let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
            TlsAbiError::InvalidConfig("reality short_id contains non-hex characters".into())
        })?;
        out[i] = byte;
    }
    Ok((out, byte_len))
}

/// Verifies a REALITY temporary certificate signature using an already-derived 32-byte `auth_key`.
pub fn verify_reality_cert_hmac_with_key(
    auth_key: &[u8; 32],
    cert_public_key: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(mut mac) = <Hmac<Sha512> as Mac>::new_from_slice(auth_key) else {
        return false;
    };
    mac.update(cert_public_key);
    mac.verify_slice(signature).is_ok()
}

/// Derives the 32-byte REALITY AES-256-GCM auth key via HKDF-SHA256.
fn derive_reality_auth_key(shared_secret: &[u8; 32], salt: &[u8]) -> Result<[u8; 32], TlsAbiError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = [0u8; 32];
    hk.expand(b"REALITY", &mut okm)
        .map_err(|_| TlsAbiError::HandshakeFailed("REALITY HKDF expansion failed".into()))?;
    Ok(okm)
}

impl RealityClientHandshake {
    /// Generates an ephemeral X25519 keypair and computes the ECDH shared secret
    /// against the configured REALITY server public key.
    pub fn new(opts: &RealityOptions) -> Result<Self, TlsAbiError> {
        let (_, hs) = Self::new_with_secret(opts)?;
        Ok(hs)
    }

    /// Generates an ephemeral X25519 keypair, returning both the secret key (for TLS 1.3
    /// `key_share` ECDHE) and the initialized REALITY handshake context.
    pub fn new_with_secret(opts: &RealityOptions) -> Result<(StaticSecret, Self), TlsAbiError> {
        let server_pk_bytes = decode_reality_public_key(&opts.public_key)?;
        let (short_id, short_id_len) = parse_reality_short_id(&opts.short_id)?;
        let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
        let secret_copy = StaticSecret::from(ephemeral_secret.to_bytes());
        let hs =
            Self::from_ephemeral_secret(ephemeral_secret, server_pk_bytes, short_id, short_id_len)?;
        Ok((secret_copy, hs))
    }

    /// Deterministic constructor (primarily for testing and reproducible key derivation).
    pub fn from_ephemeral_secret(
        ephemeral_secret: StaticSecret,
        server_public_key: [u8; 32],
        short_id: [u8; 8],
        short_id_len: usize,
    ) -> Result<Self, TlsAbiError> {
        if short_id_len > REALITY_MAX_SHORT_ID_LEN {
            return Err(TlsAbiError::InvalidConfig(
                "reality short_id length exceeds 8 bytes".into(),
            ));
        }
        let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();
        let server_pk = PublicKey::from(server_public_key);
        let shared = ephemeral_secret.diffie_hellman(&server_pk);
        if shared.as_bytes().iter().all(|&b| b == 0) {
            return Err(TlsAbiError::InvalidConfig(
                "reality ECDH produced an all-zero shared secret".into(),
            ));
        }
        Ok(Self {
            ephemeral_public,
            shared_secret: *shared.as_bytes(),
            short_id,
            short_id_len,
        })
    }

    /// Returns the client's 32-byte ephemeral X25519 public key (to place in TLS `key_share`).
    pub fn ephemeral_public_key(&self) -> &[u8; 32] {
        &self.ephemeral_public
    }

    /// Derives the 32-byte REALITY auth key using `client_random[0..20]` as HKDF-SHA256 salt.
    pub fn derive_auth_key(&self, client_random: &[u8; 32]) -> Result<[u8; 32], TlsAbiError> {
        derive_reality_auth_key(&self.shared_secret, &client_random[..20])
    }

    /// Seals the 16-byte REALITY auth payload `(version, timestamp, short_id)` with
    /// AES-256-GCM into a 32-byte TLS 1.3 ClientHello `legacy_session_id`.
    ///
    /// - Key: `HKDF-SHA256(ikm=shared_secret, salt=client_random[0..20], info="REALITY")` (32B)
    /// - Nonce: `client_random[20..32]` (12B)
    /// - AAD: ClientHello bytes with `legacy_session_id` zeroed
    pub fn seal_session_id(
        &self,
        client_random: &[u8; 32],
        aad: &[u8],
        version: [u8; 3],
        timestamp: u32,
    ) -> Result<[u8; 32], TlsAbiError> {
        let auth_key = self.derive_auth_key(client_random)?;
        let cipher = Aes256Gcm::new_from_slice(&auth_key)
            .map_err(|_| TlsAbiError::HandshakeFailed("invalid REALITY AEAD key".into()))?;
        let nonce = Nonce::from_slice(&client_random[20..32]);

        let mut plaintext = [0u8; 16];
        plaintext[0..3].copy_from_slice(&version);
        plaintext[3] = 0;
        plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
        plaintext[8..16].copy_from_slice(&self.short_id);

        let sealed = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad,
                },
            )
            .map_err(|_| TlsAbiError::HandshakeFailed("REALITY SessionID sealing failed".into()))?;

        if sealed.len() != 32 {
            return Err(TlsAbiError::HandshakeFailed(
                "unexpected REALITY SessionID length".into(),
            ));
        }
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&sealed);
        Ok(session_id)
    }

    /// Convenience wrapper using current Unix timestamp and [`REALITY_PROTOCOL_VERSION`].
    pub fn seal_session_id_now(
        &self,
        client_random: &[u8; 32],
        aad: &[u8],
    ) -> Result<[u8; 32], TlsAbiError> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        self.seal_session_id(client_random, aad, REALITY_PROTOCOL_VERSION, ts)
    }

    /// Computes the expected HMAC-SHA512 server certificate authentication signature
    /// (`HMAC-SHA512(auth_key, server_cert_pubkey)`), used to authenticate temporary REALITY certs.
    pub fn compute_cert_hmac(
        &self,
        client_random: &[u8; 32],
        cert_public_key: &[u8],
    ) -> Result<[u8; 64], TlsAbiError> {
        let auth_key = self.derive_auth_key(client_random)?;
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key)
            .map_err(|_| TlsAbiError::HandshakeFailed("REALITY HMAC init failed".into()))?;
        mac.update(cert_public_key);
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 64];
        out.copy_from_slice(&tag);
        Ok(out)
    }

    /// Verifies a REALITY temporary certificate signature against `HMAC-SHA512(auth_key, cert_pk)`.
    pub fn verify_cert_hmac(
        &self,
        client_random: &[u8; 32],
        cert_public_key: &[u8],
        signature: &[u8],
    ) -> Result<bool, TlsAbiError> {
        let auth_key = self.derive_auth_key(client_random)?;
        Ok(verify_reality_cert_hmac_with_key(
            &auth_key,
            cert_public_key,
            signature,
        ))
    }

    /// Patches the 32-byte `legacy_session_id` inside a serialized TLS Handshake ClientHello
    /// record (`0x16 0x03 ..`) in-place using the ClientHello body (with zeroed SessionID) as AAD.
    ///
    /// Returns the sealed 32-byte SessionID.
    pub fn patch_client_hello_record(
        &self,
        record: &mut [u8],
        version: [u8; 3],
        timestamp: u32,
    ) -> Result<[u8; 32], TlsAbiError> {
        // TLS record header (5B) + Handshake header (4B) + legacy_version (2B)
        // + client_random (32B) + session_id_len (1B) + session_id (32B) = 76 bytes minimum.
        if record.len() < 76 || record[0] != 0x16 || record[5] != 0x01 {
            return Err(TlsAbiError::HandshakeFailed(
                "not a valid TLS ClientHello record".into(),
            ));
        }
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if 5 + rec_len > record.len() {
            return Err(TlsAbiError::HandshakeFailed(
                "truncated TLS ClientHello record".into(),
            ));
        }
        let sid_len = record[43] as usize;
        if sid_len != 32 {
            return Err(TlsAbiError::HandshakeFailed(format!(
                "REALITY requires 32-byte ClientHello session_id, got {sid_len}"
            )));
        }
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&record[11..43]);

        // Zero session_id while computing AAD over handshake payload.
        let hs_end = 5 + rec_len;
        let mut aad_buf = record[5..hs_end].to_vec();
        aad_buf[39..71].fill(0);

        let sealed = self.seal_session_id(&client_random, &aad_buf, version, timestamp)?;
        record[44..76].copy_from_slice(&sealed);
        Ok(sealed)
    }

    /// Server-side decryption & verification of a 32-byte REALITY SessionID.
    pub fn open_session_id(
        server_secret: &StaticSecret,
        client_ephemeral_public: &[u8; 32],
        client_random: &[u8; 32],
        aad: &[u8],
        session_id: &[u8; 32],
    ) -> Result<RealityAuthPayload, TlsAbiError> {
        let client_pk = PublicKey::from(*client_ephemeral_public);
        let shared = server_secret.diffie_hellman(&client_pk);
        let auth_key = derive_reality_auth_key(shared.as_bytes(), &client_random[..20])?;
        let cipher = Aes256Gcm::new_from_slice(&auth_key)
            .map_err(|_| TlsAbiError::HandshakeFailed("invalid REALITY AEAD key".into()))?;
        let nonce = Nonce::from_slice(&client_random[20..32]);

        let plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: session_id,
                    aad,
                },
            )
            .map_err(|_| TlsAbiError::HandshakeFailed("REALITY SessionID auth failed".into()))?;

        if plain.len() != 16 {
            return Err(TlsAbiError::HandshakeFailed(
                "unexpected REALITY plaintext length".into(),
            ));
        }
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&plain[8..16]);
        Ok(RealityAuthPayload {
            version: [plain[0], plain[1], plain[2]],
            timestamp: u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]),
            short_id,
        })
    }
}

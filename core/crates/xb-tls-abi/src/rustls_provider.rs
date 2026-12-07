//! Native Rustls TLS 1.3 / TLS 1.2 provider implementing [`TlsProvider`],
//! including genuine pure-Rust XTLS REALITY handshake authentication.

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use async_trait::async_trait;
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::hash::{
    Context as HashContext, Hash as RustlsHash, HashAlgorithm, Output as HashOutput,
};
use rustls::crypto::ring::default_provider as ring_crypto_provider;
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, ActiveKeyExchange, CipherSuiteCommon,
    CryptoProvider, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, NamedGroup,
    PeerIncompatible, PeerMisbehaved, RootCertStore, SignatureScheme, SupportedCipherSuite,
    Tls13CipherSuite,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::reality::{verify_reality_cert_hmac_with_key, RealityClientHandshake};
use crate::{
    RealityOptions, TlsAbiError, TlsNegotiatedInfo, TlsProvider, TlsSessionSpec, TlsStream,
};

// ============================================================================
// Standard / Skip-Verify Certificate Verifier
// ============================================================================

/// Dangerous verifier used ONLY when the user explicitly sets `skip-cert-verify: true`
/// (`spec.insecure == true`).
#[derive(Debug)]
struct SkipServerVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl SkipServerVerification {
    fn new() -> Self {
        Self {
            supported: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

// ============================================================================
// Pure-Rust XTLS REALITY Integration for rustls 0.23
// ============================================================================

struct RealityConnState {
    ephemeral_secret: Option<StaticSecret>,
    handshake: RealityClientHandshake,
    client_random: Option<[u8; 32]>,
    sealed_session_id: Option<[u8; 32]>,
    auth_key: Option<[u8; 32]>,
}

impl fmt::Debug for RealityConnState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConnState")
            .field("has_secret", &self.ephemeral_secret.is_some())
            .field("has_sealed_sid", &self.sealed_session_id.is_some())
            .field("has_auth_key", &self.auth_key.is_some())
            .finish()
    }
}

thread_local! {
    static REALITY_ACTIVE_STATE: RefCell<Option<Arc<Mutex<RealityConnState>>>> =
        const { RefCell::new(None) };
}

struct RealityThreadGuard {
    prev: Option<Arc<Mutex<RealityConnState>>>,
}

impl RealityThreadGuard {
    fn enter(state: Arc<Mutex<RealityConnState>>) -> Self {
        let prev = REALITY_ACTIVE_STATE.with(|slot| slot.borrow_mut().replace(state));
        Self { prev }
    }
}

impl Drop for RealityThreadGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        REALITY_ACTIVE_STATE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Hybrid post-quantum `X25519MLKEM768` (`0x11ec`) `SupportedKxGroup` required by
/// modern 2026 XTLS REALITY servers (`sing-box 1.14+` / `Xray-core 25+`), sharing the
/// exact REALITY ephemeral X25519 keypair in both the hybrid entry and its classical
/// `X25519` fallback via [`ActiveKeyExchange::hybrid_component`].
#[derive(Debug)]
struct RealityX25519MlKem768KxGroup;

static REALITY_X25519_MLKEM768_KX_GROUP: RealityX25519MlKem768KxGroup =
    RealityX25519MlKem768KxGroup;

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

struct RealityActiveHybridKx {
    mlkem_dk: <MlKem768 as KemCore>::DecapsulationKey,
    x25519_priv: StaticSecret,
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for RealityX25519MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let x25519_priv = REALITY_ACTIVE_STATE
            .with(|slot| {
                slot.borrow()
                    .as_ref()
                    .and_then(|st| st.lock().ok().and_then(|mut g| g.ephemeral_secret.take()))
            })
            .unwrap_or_else(|| StaticSecret::random_from_rng(OsRng));
        let x25519_pub = PublicKey::from(&x25519_priv).to_bytes();

        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
        let ek_bytes = mlkem_ek.as_bytes();
        let mut combined_pub_key = Vec::with_capacity(MLKEM768_EK_LEN + 32);
        combined_pub_key.extend_from_slice(ek_bytes.as_slice());
        combined_pub_key.extend_from_slice(&x25519_pub);

        Ok(Box::new(RealityActiveHybridKx {
            mlkem_dk,
            x25519_priv,
            combined_pub_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for RealityActiveHybridKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != MLKEM768_CT_LEN + 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ct = Ciphertext::<MlKem768>::try_from(&peer_pub_key[..MLKEM768_CT_LEN])
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let mlkem_ss = self
            .mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;

        let mut peer_x25519 = [0u8; 32];
        peer_x25519.copy_from_slice(&peer_pub_key[MLKEM768_CT_LEN..]);
        let x25519_ss = self
            .x25519_priv
            .diffie_hellman(&PublicKey::from(peer_x25519));
        if x25519_ss.as_bytes().iter().all(|&b| b == 0) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }

        let mut combined_ss = [0u8; 64];
        combined_ss[..32].copy_from_slice(mlkem_ss.as_slice());
        combined_ss[32..].copy_from_slice(x25519_ss.as_bytes());
        Ok(SharedSecret::from(&combined_ss[..]))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((
            NamedGroup::X25519,
            &self.combined_pub_key[MLKEM768_EK_LEN..],
        ))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(peer_pub_key);
        let shared = self.x25519_priv.diffie_hellman(&PublicKey::from(peer));
        if shared.as_bytes().iter().all(|&b| b == 0) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(SharedSecret::from(&shared.as_bytes()[..]))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }
}

/// Custom X25519 `SupportedKxGroup` that injects the REALITY ephemeral X25519 keypair
/// into TLS 1.3 `ClientHello.key_share` while still completing standard TLS 1.3 ECDHE
/// with the server's ephemeral public key.
#[derive(Debug)]
struct RealityX25519KxGroup;

static REALITY_X25519_KX_GROUP: RealityX25519KxGroup = RealityX25519KxGroup;

struct RealityActiveKx {
    priv_key: StaticSecret,
    pub_key: [u8; 32],
}

impl SupportedKxGroup for RealityX25519KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let secret = REALITY_ACTIVE_STATE
            .with(|slot| {
                slot.borrow()
                    .as_ref()
                    .and_then(|st| st.lock().ok().and_then(|mut g| g.ephemeral_secret.take()))
            })
            .unwrap_or_else(|| StaticSecret::random_from_rng(OsRng));
        let pub_key = PublicKey::from(&secret).to_bytes();
        Ok(Box::new(RealityActiveKx {
            priv_key: secret,
            pub_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for RealityActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(peer_pub_key);
        let shared = self.priv_key.diffie_hellman(&PublicKey::from(peer));
        if shared.as_bytes().iter().all(|&b| b == 0) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(SharedSecret::from(&shared.as_bytes()[..]))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
}

/// Transcript-consistent hash wrapper for REALITY TLS 1.3 handshakes.
///
/// When `rustls` initializes the TLS 1.3 handshake transcript hash from its buffered
/// `ClientHello` bytes, this wrapper substitutes the REALITY-sealed `legacy_session_id`
/// at offset `[39..71]` (matching `client_random` at `[6..38]`) so the client's
/// transcript hash matches the exact bytes sent over the wire.
struct RealityHashProvider {
    inner: &'static dyn RustlsHash,
}

struct RealityHashContext {
    inner: Box<dyn HashContext>,
    patched_client_hello: bool,
}

impl RustlsHash for RealityHashProvider {
    fn start(&self) -> Box<dyn HashContext> {
        Box::new(RealityHashContext {
            inner: self.inner.start(),
            patched_client_hello: false,
        })
    }

    fn hash(&self, data: &[u8]) -> HashOutput {
        self.inner.hash(data)
    }

    fn output_len(&self) -> usize {
        self.inner.output_len()
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.inner.algorithm()
    }

    fn fips(&self) -> bool {
        false
    }
}

impl HashContext for RealityHashContext {
    fn fork_finish(&self) -> HashOutput {
        self.inner.fork_finish()
    }

    fn fork(&self) -> Box<dyn HashContext> {
        Box::new(RealityHashContext {
            inner: self.inner.fork(),
            patched_client_hello: self.patched_client_hello,
        })
    }

    fn finish(self: Box<Self>) -> HashOutput {
        self.inner.finish()
    }

    fn update(&mut self, data: &[u8]) {
        if !self.patched_client_hello && data.len() >= 71 && data[0] == 0x01 && data[38] == 32 {
            let maybe_sealed = REALITY_ACTIVE_STATE.with(|slot| {
                slot.borrow().as_ref().and_then(|st| {
                    let g = st.lock().ok()?;
                    let cr = g.client_random?;
                    let sid = g.sealed_session_id?;
                    if data[6..38] == cr {
                        Some(sid)
                    } else {
                        None
                    }
                })
            });
            if let Some(sealed_sid) = maybe_sealed {
                let mut patched = data.to_vec();
                patched[39..71].copy_from_slice(&sealed_sid);
                self.patched_client_hello = true;
                self.inner.update(&patched);
                return;
            }
        }
        self.inner.update(data);
    }
}

fn reality_tls13_suites() -> &'static [SupportedCipherSuite] {
    static SUITES: OnceLock<&'static [SupportedCipherSuite]> = OnceLock::new();
    SUITES.get_or_init(|| {
        let base = ring_crypto_provider();
        let mut out = Vec::new();
        for suite in base.cipher_suites {
            if let SupportedCipherSuite::Tls13(s) = suite {
                let wrapped_hash: &'static dyn RustlsHash =
                    Box::leak(Box::new(RealityHashProvider {
                        inner: s.common.hash_provider,
                    }));
                let wrapped_suite: &'static Tls13CipherSuite =
                    Box::leak(Box::new(Tls13CipherSuite {
                        common: CipherSuiteCommon {
                            suite: s.common.suite,
                            hash_provider: wrapped_hash,
                            confidentiality_limit: s.common.confidentiality_limit,
                        },
                        hkdf_provider: s.hkdf_provider,
                        aead_alg: s.aead_alg,
                        quic: s.quic,
                    }));
                out.push(SupportedCipherSuite::Tls13(wrapped_suite));
            }
        }
        Box::leak(out.into_boxed_slice())
    })
}

fn reality_crypto_provider() -> CryptoProvider {
    let mut base = ring_crypto_provider();
    base.cipher_suites = reality_tls13_suites().to_vec();
    base.kx_groups = vec![&REALITY_X25519_MLKEM768_KX_GROUP, &REALITY_X25519_KX_GROUP];
    base
}

/// Stream wrapper that intercepts the first outgoing TLS 1.3 `ClientHello` record,
/// seals the 32-byte REALITY auth token into `legacy_session_id` (`[44..76]`),
/// records `(client_random, sealed_session_id, auth_key)` for transcript hashing
/// and server certificate HMAC verification, then becomes a zero-copy pass-through.
struct RealityPatchStream {
    inner: TlsStream,
    state: Arc<Mutex<RealityConnState>>,
    patched: bool,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl RealityPatchStream {
    fn new(inner: TlsStream, state: Arc<Mutex<RealityConnState>>) -> Self {
        Self {
            inner,
            state,
            patched: false,
            pending: Vec::with_capacity(512),
            pending_pos: 0,
        }
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY transport closed while writing ClientHello",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn try_seal_buffered_client_hello(&mut self) -> io::Result<bool> {
        if self.pending.len() < 5 {
            return Ok(false);
        }
        if self.pending[0] != 0x16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY expected TLS handshake record (0x16) for ClientHello",
            ));
        }
        let rec_len = u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
        let total_rec = 5 + rec_len;
        if self.pending.len() < total_rec {
            return Ok(false);
        }
        if total_rec < 76 || self.pending[5] != 0x01 || self.pending[43] != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY requires TLS 1.3 ClientHello with 32-byte legacy_session_id",
            ));
        }

        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&self.pending[11..43]);

        // AAD is the ClientHello handshake payload with legacy_session_id zeroed.
        let mut aad_buf = self.pending[5..total_rec].to_vec();
        aad_buf[39..71].fill(0);

        let (sealed_sid, auth_key) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| io::Error::other("REALITY state mutex poisoned"))?;
            let sid = guard
                .handshake
                .seal_session_id_now(&client_random, &aad_buf)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let key = guard
                .handshake
                .derive_auth_key(&client_random)
                .map_err(|e| io::Error::other(e.to_string()))?;
            (sid, key)
        };

        self.pending[44..76].copy_from_slice(&sealed_sid);
        if let Ok(mut guard) = self.state.lock() {
            guard.client_random = Some(client_random);
            guard.sealed_session_id = Some(sealed_sid);
            guard.auth_key = Some(auth_key);
        }
        self.patched = true;
        Ok(true)
    }
}

impl AsyncRead for RealityPatchStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RealityPatchStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.patched {
            if !this.pending.is_empty() {
                match this.drain_pending(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        this.pending.extend_from_slice(buf);
        match this.try_seal_buffered_client_hello() {
            Ok(true) => {
                // Best-effort flush immediately; remaining bytes are drained on poll_flush/poll_write.
                if let Poll::Ready(Err(e)) = this.drain_pending(cx) {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(buf.len()))
            }
            Ok(false) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.patched && !this.pending.is_empty() {
            match this.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.patched && !this.pending.is_empty() {
            match this.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Future adapter that activates the per-connection `REALITY_ACTIVE_STATE` thread-local
/// during every `poll()` of `tokio_rustls::Connect`, ensuring async work-stealing safety.
struct RealityConnectFuture {
    inner: tokio_rustls::Connect<RealityPatchStream>,
    state: Arc<Mutex<RealityConnState>>,
}

impl Future for RealityConnectFuture {
    type Output = io::Result<tokio_rustls::client::TlsStream<RealityPatchStream>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _guard = RealityThreadGuard::enter(this.state.clone());
        Pin::new(&mut this.inner).poll(cx)
    }
}

/// REALITY server certificate verifier: authenticates the server's ephemeral Ed25519
/// certificate by checking `HMAC-SHA512(auth_key, ed25519_pubkey) == cert.signatureValue`.
#[derive(Debug)]
struct RealityCertVerifier {
    state: Arc<Mutex<RealityConnState>>,
    supported: WebPkiSupportedAlgorithms,
}

impl RealityCertVerifier {
    fn new(state: Arc<Mutex<RealityConnState>>) -> Self {
        Self {
            state,
            supported: ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for RealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let auth_key = self.state.lock().ok().and_then(|g| g.auth_key).ok_or(
            RustlsError::InvalidCertificate(CertificateError::BadSignature),
        )?;

        let (pubkey, signature) = extract_ed25519_pubkey_and_signature(end_entity.as_ref()).ok_or(
            RustlsError::InvalidCertificate(CertificateError::BadEncoding),
        )?;

        if verify_reality_cert_hmac_with_key(&auth_key, &pubkey, &signature) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::BadSignature,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Minimal strict ASN.1 DER TLV reader returning `(tag, content_slice, remaining_slice)`.
fn der_read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

/// Extracts `(32-byte Ed25519 SubjectPublicKey, 64-byte Certificate signatureValue)`
/// from a DER-encoded X.509 certificate generated by a REALITY server.
pub(crate) fn extract_ed25519_pubkey_and_signature(
    cert_der: &[u8],
) -> Option<([u8; 32], [u8; 64])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_body, _) = der_read_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, rest) = der_read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let (sig_alg_tag, _sig_alg, rest) = der_read_tlv(rest)?;
    if sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, sig_val, _) = der_read_tlv(rest)?;
    // BIT STRING with 0 unused bits + 64-byte HMAC-SHA512 signature
    if sig_val_tag != 0x03 || sig_val.len() != 65 || sig_val[0] != 0x00 {
        return None;
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&sig_val[1..65]);

    // Walk TBSCertificate fields:
    // optional [0] version (0xA0), serialNumber, signature, issuer, validity, subject, spki
    let (first_tag, _, after_first) = der_read_tlv(tbs)?;
    if first_tag == 0xA0 {
        tbs = after_first;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 elements)
    for _ in 0..5 {
        let (_, _, next) = der_read_tlv(tbs)?;
        tbs = next;
    }
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm SEQUENCE { OID }, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, _) = der_read_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let (alg_tag, alg_body, spki_rest) = der_read_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return None;
    }
    // OID 1.3.101.112 (id-Ed25519) = 06 03 2b 65 70
    let (oid_tag, oid_bytes, _) = der_read_tlv(alg_body)?;
    if oid_tag != 0x06 || oid_bytes != [0x2b, 0x65, 0x70] {
        return None;
    }
    let (pk_tag, pk_bits, _) = der_read_tlv(spki_rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        return None;
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pk_bits[1..33]);

    Some((pubkey, signature))
}

// ============================================================================
// RustlsTlsProvider Public API
// ============================================================================

/// Native async TLS provider powered by `rustls` + `tokio-rustls` + `ring` + `webpki-roots`,
/// with full pure-Rust XTLS REALITY handshake support.
#[derive(Clone, Default)]
pub struct RustlsTlsProvider {
    extra_roots: Vec<CertificateDer<'static>>,
}

impl fmt::Debug for RustlsTlsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustlsTlsProvider")
            .field("extra_roots_count", &self.extra_roots.len())
            .finish()
    }
}

impl RustlsTlsProvider {
    /// Creates a provider trusting Mozilla WebPKI root certificates (`webpki-roots`).
    pub fn new() -> Self {
        Self {
            extra_roots: Vec::new(),
        }
    }

    /// Creates a provider trusting WebPKI roots plus additional DER certificates
    /// (useful for enterprise CAs or localhost integration testing).
    pub fn with_extra_roots(extra_roots: Vec<CertificateDer<'static>>) -> Self {
        Self { extra_roots }
    }

    /// Builds a standard `rustls::ClientConfig` from a [`TlsSessionSpec`] honoring SNI, ALPN,
    /// `insecure` (`skip-cert-verify`), and TLS 1.3 enforcement for REALITY sessions.
    pub fn build_client_config(
        &self,
        spec: &TlsSessionSpec,
    ) -> Result<Arc<ClientConfig>, TlsAbiError> {
        self.validate_spec(spec)?;

        let provider = Arc::new(ring_crypto_provider());
        let builder = if spec.reality.is_some() {
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| TlsAbiError::InvalidConfig(format!("TLS 1.3 setup failed: {e}")))?
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| TlsAbiError::InvalidConfig(format!("TLS setup failed: {e}")))?
        };

        let mut config = if spec.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification::new()))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            for cert in &self.extra_roots {
                roots.add(cert.clone()).map_err(|e| {
                    TlsAbiError::InvalidConfig(format!("invalid extra root cert: {e}"))
                })?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        if !spec.alpn.is_empty() {
            config.alpn_protocols = spec.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        }

        Ok(Arc::new(config))
    }

    /// Builds a per-connection `rustls::ClientConfig` wired to our REALITY X25519 key-share,
    /// transcript-consistent ClientHello hash wrapper, and HMAC-SHA512 server cert verifier.
    fn build_reality_client_config(
        &self,
        spec: &TlsSessionSpec,
        state: Arc<Mutex<RealityConnState>>,
    ) -> Result<Arc<ClientConfig>, TlsAbiError> {
        self.validate_spec(spec)?;
        let provider = Arc::new(reality_crypto_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsAbiError::InvalidConfig(format!("REALITY TLS 1.3 setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RealityCertVerifier::new(state)))
            .with_no_client_auth();

        config.resumption = rustls::client::Resumption::disabled();
        if !spec.alpn.is_empty() {
            config.alpn_protocols = spec.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        } else {
            // Match Chrome/uTLS REALITY ClientHello ALPN so camouflage servers negotiate
            // `h2` (ensuring Server EncryptedExtensions length >= REALITY's response).
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }

        Ok(Arc::new(config))
    }

    async fn connect_reality_tls(
        &self,
        stream: TlsStream,
        spec: &TlsSessionSpec,
        reality_opts: &RealityOptions,
    ) -> Result<(TlsStream, TlsNegotiatedInfo), TlsAbiError> {
        let (ephemeral_secret, handshake) = RealityClientHandshake::new_with_secret(reality_opts)?;
        let state = Arc::new(Mutex::new(RealityConnState {
            ephemeral_secret: Some(ephemeral_secret),
            handshake,
            client_random: None,
            sealed_session_id: None,
            auth_key: None,
        }));

        let client_config = self.build_reality_client_config(spec, state.clone())?;
        let server_name = Self::parse_server_name(spec)?;
        let connector = TlsConnector::from(client_config);
        let patch_stream = RealityPatchStream::new(stream, state.clone());

        // `connector.connect()` synchronously constructs `ClientConnection`, which calls
        // `REALITY_X25519_KX_GROUP::start()`, so enter the thread-local guard here too.
        let connect_fut = {
            let _guard = RealityThreadGuard::enter(state.clone());
            connector.connect(server_name, patch_stream)
        };

        let tls_stream = RealityConnectFuture {
            inner: connect_fut,
            state,
        }
        .await
        .map_err(|e| TlsAbiError::HandshakeFailed(format!("REALITY TLS handshake failed: {e}")))?;

        let negotiated_alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string);

        let info = TlsNegotiatedInfo {
            alpn: negotiated_alpn,
            provider_name: self.name().to_string(),
            fingerprint_used: format!("{:?}", spec.fingerprint),
            used_ech: false,
        };

        Ok((Box::new(tls_stream), info))
    }

    /// Parses a [`ServerName`] from a [`TlsSessionSpec`].
    pub fn parse_server_name(spec: &TlsSessionSpec) -> Result<ServerName<'static>, TlsAbiError> {
        let sni = spec.server_name.trim();
        let candidate = if sni.is_empty() && spec.insecure {
            "localhost"
        } else {
            sni
        };
        ServerName::try_from(candidate.to_string()).map_err(|_| {
            TlsAbiError::InvalidConfig(format!("invalid TLS server_name (SNI): {candidate}"))
        })
    }
}

#[async_trait]
impl TlsProvider for RustlsTlsProvider {
    fn name(&self) -> &str {
        "xiaobao-rustls-ring-v1"
    }

    fn supports_reality(&self) -> bool {
        true
    }

    fn supports_ech(&self) -> bool {
        false
    }

    fn validate_spec(&self, spec: &TlsSessionSpec) -> Result<(), TlsAbiError> {
        if spec.server_name.trim().is_empty() && !spec.insecure {
            return Err(TlsAbiError::InvalidConfig(
                "server_name must be provided unless insecure=true".into(),
            ));
        }
        if let Some(reality) = &spec.reality {
            let _ = RealityClientHandshake::new(reality)?;
        }
        Ok(())
    }

    async fn describe_handshake(
        &self,
        spec: &TlsSessionSpec,
    ) -> Result<TlsNegotiatedInfo, TlsAbiError> {
        self.validate_spec(spec)?;
        Ok(TlsNegotiatedInfo {
            alpn: spec.alpn.first().cloned(),
            provider_name: self.name().to_string(),
            fingerprint_used: format!("{:?}", spec.fingerprint),
            used_ech: false,
        })
    }

    async fn connect_tls(
        &self,
        stream: TlsStream,
        spec: &TlsSessionSpec,
    ) -> Result<(TlsStream, TlsNegotiatedInfo), TlsAbiError> {
        if let Some(reality_opts) = &spec.reality {
            return self.connect_reality_tls(stream, spec, reality_opts).await;
        }

        let client_config = self.build_client_config(spec)?;
        let server_name = Self::parse_server_name(spec)?;
        let connector = TlsConnector::from(client_config);

        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| TlsAbiError::HandshakeFailed(format!("rustls handshake failed: {e}")))?;

        let negotiated_alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string);

        let info = TlsNegotiatedInfo {
            alpn: negotiated_alpn,
            provider_name: self.name().to_string(),
            fingerprint_used: format!("{:?}", spec.fingerprint),
            used_ech: false,
        };

        Ok((Box::new(tls_stream), info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_extractor_parses_synthetic_reality_ed25519_cert() {
        let pubkey = [0x42u8; 32];
        let sig = [0xABu8; 64];

        // Build minimal valid DER Certificate matching RFC 5280 Ed25519 SPKI + 64B signatureValue
        let mut spki_body = Vec::new();
        // algorithm SEQUENCE { OID 1.3.101.112 }
        spki_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        // subjectPublicKey BIT STRING (0x00 || 32B)
        spki_body.extend_from_slice(&[0x03, 0x21, 0x00]);
        spki_body.extend_from_slice(&pubkey);

        let mut spki = vec![0x30, spki_body.len() as u8];
        spki.extend_from_slice(&spki_body);

        let mut tbs_body = Vec::new();
        // [0] EXPLICIT version v3
        tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
        // serialNumber INTEGER 1
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        // signature AlgorithmIdentifier SEQUENCE {}
        tbs_body.extend_from_slice(&[0x30, 0x00]);
        // issuer SEQUENCE {}
        tbs_body.extend_from_slice(&[0x30, 0x00]);
        // validity SEQUENCE {}
        tbs_body.extend_from_slice(&[0x30, 0x00]);
        // subject SEQUENCE {}
        tbs_body.extend_from_slice(&[0x30, 0x00]);
        // subjectPublicKeyInfo
        tbs_body.extend_from_slice(&spki);

        let mut tbs = vec![0x30, tbs_body.len() as u8];
        tbs.extend_from_slice(&tbs_body);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        // signatureAlgorithm SEQUENCE {}
        cert_body.extend_from_slice(&[0x30, 0x00]);
        // signatureValue BIT STRING (0x00 || 64B)
        cert_body.extend_from_slice(&[0x03, 0x41, 0x00]);
        cert_body.extend_from_slice(&sig);

        let mut cert = vec![0x30, 0x81, cert_body.len() as u8];
        cert.extend_from_slice(&cert_body);

        let (parsed_pk, parsed_sig) =
            extract_ed25519_pubkey_and_signature(&cert).expect("parse synthetic REALITY cert");
        assert_eq!(parsed_pk, pubkey);
        assert_eq!(parsed_sig, sig);
    }

    #[tokio::test]
    async fn reality_client_hello_seals_and_opens_with_server_secret() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use tokio::io::AsyncReadExt;

        let server_secret = StaticSecret::from([0x33u8; 32]);
        let server_pub = PublicKey::from(&server_secret).to_bytes();
        let server_pub_b64 = URL_SAFE_NO_PAD.encode(server_pub);

        let (client_io, mut server_io) = tokio::io::duplex(16384);
        let provider = RustlsTlsProvider::new();
        let spec = TlsSessionSpec {
            server_name: "www.samsung.com".into(),
            alpn: vec![],
            insecure: false,
            fingerprint: crate::TlsFingerprintProfile::ChromeAuto,
            reality: Some(RealityOptions {
                public_key: server_pub_b64,
                short_id: "a1b2c3d4".into(),
                spider_x: None,
            }),
        };

        let client_task = tokio::spawn(async move {
            let _ = provider.connect_tls(Box::new(client_io), &spec).await;
        });

        let mut raw = vec![0u8; 4096];
        let n = server_io.read(&mut raw).await.unwrap();
        raw.truncate(n);
        drop(server_io);
        let _ = client_task.await;

        assert!(raw.len() > 80, "ClientHello too short: {}", raw.len());
        assert_eq!(raw[0], 0x16);
        let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
        assert_eq!(raw.len(), 5 + rec_len, "unexpected trailing bytes");

        let ch = &raw[5..5 + rec_len];
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&ch[6..38]);
        assert_eq!(ch[38], 32);
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&ch[39..71]);

        // Locate X25519 key_share (group 0x001d, len 0x0020) inside extensions
        let mut x25519_pub = None;
        for w in ch.windows(36) {
            if w[0] == 0x00 && w[1] == 0x1d && w[2] == 0x00 && w[3] == 0x20 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&w[4..36]);
                x25519_pub = Some(k);
                break;
            }
        }
        let client_ephemeral_pub = x25519_pub.expect("X25519 key_share present in ClientHello");

        let mut aad = ch.to_vec();
        aad[39..71].fill(0);

        let opened = RealityClientHandshake::open_session_id(
            &server_secret,
            &client_ephemeral_pub,
            &client_random,
            &aad,
            &sid,
        )
        .expect("server must decrypt REALITY SessionID");
        assert_eq!(&opened.short_id[..4], &[0xa1, 0xb2, 0xc3, 0xd4]);
    }
}

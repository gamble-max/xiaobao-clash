//! Community-upgradeable TLS / uTLS / REALITY C-ABI boundary (`xb-tls-abi`).
//!
//! Upper protocol layers (`xb-proto`) interact exclusively with [`TlsProvider`]
//! and [`TlsSessionSpec`], never hardcoding browser JA3/JA4 fingerprints or
//! BoringSSL/uTLS internals. Updating Chrome/Safari TLS fingerprints only
//! requires upgrading or swapping the ABI provider module.

pub mod reality;
pub mod rustls_provider;

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

pub use reality::{
    decode_reality_public_key, parse_reality_short_id, RealityAuthPayload, RealityClientHandshake,
    REALITY_MAX_SHORT_ID_LEN, REALITY_PROTOCOL_VERSION,
};
pub use rustls_provider::RustlsTlsProvider;

/// Current C-ABI contract version between `xiaobao-core` and external TLS modules.
pub const XB_TLS_ABI_VERSION: u32 = 1;

/// Object-safe async bidirectional stream trait used across TLS boundaries.
pub trait AsyncTlsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncTlsStream for T {}

/// Boxed async bidirectional stream accepted and returned by [`TlsProvider::connect_tls`].
pub type TlsStream = Box<dyn AsyncTlsStream>;

/// Supported browser/client fingerprint profiles tracked via upstream providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TlsFingerprintProfile {
    #[default]
    ChromeAuto,
    Chrome131,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Random,
    Custom(String),
}

impl TlsFingerprintProfile {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "chrome" | "chrome_auto" | "chrome-auto" => Self::ChromeAuto,
            "chrome131" | "chrome_131" | "chrome-131" => Self::Chrome131,
            "firefox" => Self::Firefox,
            "safari" => Self::Safari,
            "ios" => Self::Ios,
            "android" => Self::Android,
            "edge" => Self::Edge,
            "random" | "randomized" => Self::Random,
            other => Self::Custom(other.to_string()),
        }
    }

    pub fn as_abi_id(&self) -> u32 {
        match self {
            Self::ChromeAuto => 1,
            Self::Chrome131 => 2,
            Self::Firefox => 3,
            Self::Safari => 4,
            Self::Ios => 5,
            Self::Android => 6,
            Self::Edge => 7,
            Self::Random => 8,
            Self::Custom(_) => 99,
        }
    }
}

/// REALITY extension parameters passed to compatible TLS providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityOptions {
    pub public_key: String,
    pub short_id: String,
    pub spider_x: Option<String>,
}

/// Parameters required to establish a TLS or REALITY session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSessionSpec {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub fingerprint: TlsFingerprintProfile,
    pub reality: Option<RealityOptions>,
}

/// Negotiated metadata reported after handshake completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsNegotiatedInfo {
    pub alpn: Option<String>,
    pub provider_name: String,
    pub fingerprint_used: String,
    pub used_ech: bool,
}

#[derive(Debug, Error)]
pub enum TlsAbiError {
    #[error("TLS ABI version mismatch: expected {expected}, got {actual}")]
    AbiVersionMismatch { expected: u32, actual: u32 },
    #[error("invalid TLS configuration: {0}")]
    InvalidConfig(String),
    #[error("TLS handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("TLS provider operation failed (code {code}): {message}")]
    ProviderFailure { code: i32, message: String },
    #[error("provider does not support feature: {0}")]
    Unsupported(&'static str),
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// C-ABI status codes returned across the `xb-tls-abi` boundary.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XbTlsStatus {
    Ok = 0,
    InvalidArg = -1,
    Unsupported = -2,
    HandshakeFailed = -3,
    InternalError = -4,
}

/// C-ABI configuration descriptor passed into external TLS/uTLS/REALITY modules.
#[repr(C)]
pub struct XbTlsConfigC {
    pub abi_version: u32,
    pub fingerprint_id: u32,
    pub insecure: u8,
    pub server_name: *const c_char,
    pub alpn_csv: *const c_char,
    pub reality_public_key: *const c_char,
    pub reality_short_id: *const c_char,
}

/// C-ABI opaque provider vtable allowing drop-in BoringSSL / uTLS shared libraries.
#[repr(C)]
pub struct XbTlsProviderVTable {
    pub abi_version: u32,
    pub user_data: *mut c_void,
    pub provider_name: extern "C" fn(user_data: *mut c_void) -> *const c_char,
    pub supports_reality: extern "C" fn(user_data: *mut c_void) -> u8,
    pub supports_ech: extern "C" fn(user_data: *mut c_void) -> u8,
    pub validate_config: extern "C" fn(user_data: *mut c_void, cfg: *const XbTlsConfigC) -> c_int,
    pub destroy: Option<extern "C" fn(user_data: *mut c_void)>,
}

// Safety: C vtables wrapped in `CAbiTlsProvider` are documented as thread-safe entrypoints.
unsafe impl Send for XbTlsProviderVTable {}
unsafe impl Sync for XbTlsProviderVTable {}

/// Rust-side provider abstraction implemented by builtin or dynamically loaded providers.
#[async_trait]
pub trait TlsProvider: Send + Sync {
    fn name(&self) -> &str;
    fn abi_version(&self) -> u32 {
        XB_TLS_ABI_VERSION
    }
    fn supports_reality(&self) -> bool;
    fn supports_ech(&self) -> bool;
    fn validate_spec(&self, spec: &TlsSessionSpec) -> Result<(), TlsAbiError>;
    async fn describe_handshake(
        &self,
        spec: &TlsSessionSpec,
    ) -> Result<TlsNegotiatedInfo, TlsAbiError>;

    /// Wraps an underlying bidirectional stream in a TLS (or REALITY) client session.
    async fn connect_tls(
        &self,
        stream: TlsStream,
        spec: &TlsSessionSpec,
    ) -> Result<(TlsStream, TlsNegotiatedInfo), TlsAbiError> {
        let _ = (stream, spec);
        Err(TlsAbiError::Unsupported("async TLS stream wrapping"))
    }
}

/// Adapter wrapping an external `XbTlsProviderVTable` into the Rust [`TlsProvider`] trait.
pub struct CAbiTlsProvider {
    vtable: XbTlsProviderVTable,
}

impl CAbiTlsProvider {
    /// Wraps a C-ABI vtable after validating its ABI version and required function pointers.
    ///
    /// # Safety
    /// Caller guarantees function pointers inside `vtable` remain valid until `destroy` runs.
    pub unsafe fn from_vtable(vtable: XbTlsProviderVTable) -> Result<Self, TlsAbiError> {
        if vtable.abi_version != XB_TLS_ABI_VERSION {
            return Err(TlsAbiError::AbiVersionMismatch {
                expected: XB_TLS_ABI_VERSION,
                actual: vtable.abi_version,
            });
        }
        Ok(Self { vtable })
    }
}

impl Drop for CAbiTlsProvider {
    fn drop(&mut self) {
        if let Some(destroy_fn) = self.vtable.destroy {
            destroy_fn(self.vtable.user_data);
        }
    }
}

#[async_trait]
impl TlsProvider for CAbiTlsProvider {
    fn name(&self) -> &str {
        let ptr = (self.vtable.provider_name)(self.vtable.user_data);
        if ptr.is_null() {
            return "unknown-c-abi-provider";
        }
        // Safety: C provider guarantees static or instance-lifetime NUL-terminated UTF-8 string.
        unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .unwrap_or("invalid-utf8-provider")
    }

    fn supports_reality(&self) -> bool {
        (self.vtable.supports_reality)(self.vtable.user_data) != 0
    }

    fn supports_ech(&self) -> bool {
        (self.vtable.supports_ech)(self.vtable.user_data) != 0
    }

    fn validate_spec(&self, spec: &TlsSessionSpec) -> Result<(), TlsAbiError> {
        if spec.server_name.trim().is_empty() && !spec.insecure {
            return Err(TlsAbiError::InvalidConfig(
                "server_name cannot be empty when insecure=false".into(),
            ));
        }
        let sni = CString::new(spec.server_name.as_str())
            .map_err(|_| TlsAbiError::InvalidConfig("NUL byte in server_name".into()))?;
        let alpn_joined = spec.alpn.join(",");
        let alpn_csv = CString::new(alpn_joined.as_str())
            .map_err(|_| TlsAbiError::InvalidConfig("NUL byte in ALPN".into()))?;
        let reality_pk = spec
            .reality
            .as_ref()
            .map(|r| CString::new(r.public_key.as_str()))
            .transpose()
            .map_err(|_| TlsAbiError::InvalidConfig("NUL byte in reality public_key".into()))?;
        let reality_sid = spec
            .reality
            .as_ref()
            .map(|r| CString::new(r.short_id.as_str()))
            .transpose()
            .map_err(|_| TlsAbiError::InvalidConfig("NUL byte in reality short_id".into()))?;

        let cfg = XbTlsConfigC {
            abi_version: XB_TLS_ABI_VERSION,
            fingerprint_id: spec.fingerprint.as_abi_id(),
            insecure: u8::from(spec.insecure),
            server_name: sni.as_ptr(),
            alpn_csv: alpn_csv.as_ptr(),
            reality_public_key: reality_pk.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            reality_short_id: reality_sid
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr()),
        };

        let rc = (self.vtable.validate_config)(self.vtable.user_data, &cfg);
        if rc == XbTlsStatus::Ok as i32 {
            Ok(())
        } else if rc == XbTlsStatus::Unsupported as i32 {
            Err(TlsAbiError::Unsupported("requested TLS/REALITY feature"))
        } else {
            Err(TlsAbiError::ProviderFailure {
                code: rc,
                message: "C-ABI provider rejected TLS configuration".into(),
            })
        }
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
            used_ech: self.supports_ech(),
        })
    }
}

/// Built-in reference provider retained for config-only dry-runs and ABI tests.
#[derive(Debug, Default)]
pub struct ReferenceTlsProvider;

#[async_trait]
impl TlsProvider for ReferenceTlsProvider {
    fn name(&self) -> &str {
        "xiaobao-reference-tls-abi-v1"
    }

    fn supports_reality(&self) -> bool {
        true
    }

    fn supports_ech(&self) -> bool {
        true
    }

    fn validate_spec(&self, spec: &TlsSessionSpec) -> Result<(), TlsAbiError> {
        if spec.server_name.trim().is_empty() && !spec.insecure {
            return Err(TlsAbiError::InvalidConfig(
                "server_name must be provided unless insecure=true".into(),
            ));
        }
        if let Some(reality) = &spec.reality {
            if reality.public_key.trim().is_empty() {
                return Err(TlsAbiError::InvalidConfig(
                    "reality public_key cannot be empty".into(),
                ));
            }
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
}

/// Thread-safe runtime registry allowing hot-swapping the active `TlsProvider`.
#[derive(Clone)]
pub struct TlsProviderRegistry {
    active: Arc<RwLock<Arc<dyn TlsProvider>>>,
}

impl Default for TlsProviderRegistry {
    fn default() -> Self {
        Self::new(Arc::new(RustlsTlsProvider::new()))
    }
}

impl TlsProviderRegistry {
    pub fn new(provider: Arc<dyn TlsProvider>) -> Self {
        Self {
            active: Arc::new(RwLock::new(provider)),
        }
    }

    pub fn current(&self) -> Arc<dyn TlsProvider> {
        self.active
            .read()
            .expect("TlsProviderRegistry lock poisoned")
            .clone()
    }

    pub fn swap(&self, provider: Arc<dyn TlsProvider>) {
        let mut guard = self
            .active
            .write()
            .expect("TlsProviderRegistry lock poisoned");
        *guard = provider;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rustls::crypto::ring::default_provider as ring_provider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use x25519_dalek::{PublicKey, StaticSecret};

    // TEST-ONLY CA + leaf ECDSA P-256 fixture for CN=localhost (valid 2020-2099).
    const LOCALHOST_TEST_CA_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x6a, 0x30, 0x82, 0x01, 0x11, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
        0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1c,
        0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11, 0x58, 0x69, 0x61, 0x6f,
        0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74, 0x43, 0x41, 0x30, 0x20,
        0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x5a, 0x30, 0x1c, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11,
        0x58, 0x69, 0x61, 0x6f, 0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74,
        0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x55,
        0x86, 0xd3, 0xe0, 0x94, 0x7a, 0x6c, 0x07, 0x9a, 0xbb, 0x4e, 0xf5, 0x0f, 0xbf, 0xed, 0x53,
        0x90, 0x90, 0x89, 0x33, 0xc3, 0x7d, 0x27, 0xc7, 0xd1, 0x7c, 0x27, 0x51, 0xa5, 0x43, 0x0e,
        0x99, 0x09, 0x61, 0xe3, 0x24, 0xac, 0x64, 0x68, 0x2f, 0x2c, 0x94, 0x60, 0x70, 0xf4, 0x08,
        0xfb, 0x40, 0x21, 0x37, 0x16, 0xa4, 0x16, 0x16, 0x24, 0xf8, 0x11, 0x1b, 0xdb, 0xa8, 0x07,
        0xd6, 0xd0, 0x5b, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
        0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55,
        0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x6f, 0x19, 0xe1, 0x91, 0x99, 0x93, 0x05, 0x5f, 0x33,
        0x9c, 0x16, 0xb2, 0x59, 0x1b, 0x3c, 0x0a, 0x83, 0x53, 0x03, 0x44, 0x30, 0x0a, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20,
        0x3a, 0x9d, 0xcc, 0x29, 0x1e, 0xfb, 0xa5, 0x33, 0x85, 0x87, 0x91, 0xcf, 0x3a, 0xa9, 0x15,
        0xd9, 0x41, 0x37, 0xeb, 0x9e, 0x9f, 0x9a, 0x6d, 0xe6, 0xf2, 0x15, 0x55, 0x0c, 0xb5, 0x67,
        0x57, 0x68, 0x02, 0x20, 0x46, 0x50, 0x81, 0xa4, 0x56, 0x1b, 0x78, 0x70, 0x00, 0x3b, 0x5a,
        0x62, 0x97, 0x4a, 0x78, 0xdf, 0xc7, 0x13, 0xd3, 0x8a, 0xe2, 0x46, 0xe7, 0xb6, 0x4b, 0x87,
        0xd0, 0x31, 0xe8, 0xa3, 0x68, 0xe1,
    ];

    const LOCALHOST_TEST_LEAF_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0xb4, 0x30, 0x82, 0x01, 0x5a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
        0x02, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1c,
        0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x11, 0x58, 0x69, 0x61, 0x6f,
        0x62, 0x61, 0x6f, 0x54, 0x65, 0x73, 0x74, 0x52, 0x6f, 0x6f, 0x74, 0x43, 0x41, 0x30, 0x20,
        0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
        0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09,
        0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
        0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x43, 0x7f, 0x14, 0x6a, 0x06, 0x76, 0x14, 0x3a, 0xa5,
        0x9e, 0x48, 0x27, 0xb8, 0x3e, 0x05, 0x6d, 0xa7, 0x0c, 0x96, 0x1a, 0xf0, 0x39, 0x6f, 0x9e,
        0x42, 0x65, 0x5c, 0x3b, 0xe4, 0xb6, 0xc6, 0xcd, 0xe5, 0xdc, 0x68, 0x91, 0x24, 0x73, 0x8e,
        0xdc, 0xee, 0x40, 0xbc, 0xb9, 0x7f, 0xc0, 0x77, 0x40, 0x36, 0xbc, 0x08, 0x53, 0x0f, 0xc9,
        0x36, 0x0a, 0x0e, 0xb7, 0xce, 0x1c, 0xa7, 0x50, 0x48, 0xcb, 0xa3, 0x81, 0x92, 0x30, 0x81,
        0x8f, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07,
        0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b,
        0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04,
        0x13, 0x30, 0x11, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87,
        0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
        0x14, 0x7a, 0x6d, 0xeb, 0xfd, 0x18, 0x8a, 0x9d, 0x63, 0xc9, 0x71, 0x02, 0x9c, 0x6f, 0x66,
        0xd7, 0x47, 0xce, 0xbf, 0x7e, 0x31, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
        0x30, 0x16, 0x80, 0x14, 0x6f, 0x19, 0xe1, 0x91, 0x99, 0x93, 0x05, 0x5f, 0x33, 0x9c, 0x16,
        0xb2, 0x59, 0x1b, 0x3c, 0x0a, 0x83, 0x53, 0x03, 0x44, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xca,
        0x36, 0x47, 0x40, 0x2b, 0x12, 0xcc, 0x1d, 0x79, 0x74, 0x18, 0xa3, 0x2a, 0xe1, 0x36, 0xa9,
        0xd7, 0xe4, 0x13, 0xdf, 0xac, 0x6c, 0x09, 0xc2, 0x91, 0x19, 0x1f, 0x02, 0x91, 0x36, 0xb1,
        0xef, 0x02, 0x20, 0x54, 0x6f, 0x30, 0x7c, 0x25, 0x3b, 0xae, 0x8c, 0xa6, 0x01, 0x12, 0x98,
        0x69, 0x00, 0xfa, 0x28, 0x5c, 0x6a, 0x72, 0x7f, 0x7e, 0xed, 0x30, 0xe1, 0x89, 0xd1, 0x22,
        0x34, 0x13, 0xdf, 0xc1, 0xd5,
    ];

    const LOCALHOST_TEST_PKCS8_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xa6, 0x14, 0x61, 0x66, 0x96, 0x12, 0x15, 0x1b, 0xac,
        0x3d, 0xf8, 0xfb, 0x0f, 0xcd, 0x63, 0xae, 0xc2, 0x2d, 0x8f, 0x5d, 0xc7, 0x14, 0xf2, 0x5f,
        0x29, 0x1f, 0xc6, 0xdb, 0x06, 0x8b, 0x54, 0x00, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x43,
        0x7f, 0x14, 0x6a, 0x06, 0x76, 0x14, 0x3a, 0xa5, 0x9e, 0x48, 0x27, 0xb8, 0x3e, 0x05, 0x6d,
        0xa7, 0x0c, 0x96, 0x1a, 0xf0, 0x39, 0x6f, 0x9e, 0x42, 0x65, 0x5c, 0x3b, 0xe4, 0xb6, 0xc6,
        0xcd, 0xe5, 0xdc, 0x68, 0x91, 0x24, 0x73, 0x8e, 0xdc, 0xee, 0x40, 0xbc, 0xb9, 0x7f, 0xc0,
        0x77, 0x40, 0x36, 0xbc, 0x08, 0x53, 0x0f, 0xc9, 0x36, 0x0a, 0x0e, 0xb7, 0xce, 0x1c, 0xa7,
        0x50, 0x48, 0xcb,
    ];

    extern "C" fn mock_name(_: *mut c_void) -> *const c_char {
        c"mock-utls-boringssl".as_ptr()
    }
    extern "C" fn mock_yes(_: *mut c_void) -> u8 {
        1
    }
    extern "C" fn mock_validate(_: *mut c_void, cfg: *const XbTlsConfigC) -> c_int {
        if cfg.is_null() {
            return XbTlsStatus::InvalidArg as i32;
        }
        let cfg = unsafe { &*cfg };
        if cfg.abi_version != XB_TLS_ABI_VERSION || cfg.server_name.is_null() {
            return XbTlsStatus::InvalidArg as i32;
        }
        XbTlsStatus::Ok as i32
    }

    #[test]
    fn c_abi_vtable_roundtrip_and_registry_swap() {
        let vtable = XbTlsProviderVTable {
            abi_version: XB_TLS_ABI_VERSION,
            user_data: std::ptr::null_mut(),
            provider_name: mock_name,
            supports_reality: mock_yes,
            supports_ech: mock_yes,
            validate_config: mock_validate,
            destroy: None,
        };
        let c_provider = unsafe { CAbiTlsProvider::from_vtable(vtable) }.unwrap();
        assert_eq!(c_provider.name(), "mock-utls-boringssl");
        assert!(c_provider.supports_reality());
        assert!(c_provider.supports_ech());

        let spec = TlsSessionSpec {
            server_name: "www.microsoft.com".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            insecure: false,
            fingerprint: TlsFingerprintProfile::parse("chrome"),
            reality: Some(RealityOptions {
                public_key: "abc123pubkey".into(),
                short_id: "01ab".into(),
                spider_x: None,
            }),
        };
        c_provider.validate_spec(&spec).unwrap();

        let reg = TlsProviderRegistry::default();
        assert_eq!(reg.current().name(), "xiaobao-rustls-ring-v1");
        reg.swap(Arc::new(ReferenceTlsProvider));
        assert_eq!(reg.current().name(), "xiaobao-reference-tls-abi-v1");
        reg.swap(Arc::new(c_provider));
        assert_eq!(reg.current().name(), "mock-utls-boringssl");
    }

    #[test]
    fn rejects_mismatched_abi_version() {
        let vtable = XbTlsProviderVTable {
            abi_version: 999,
            user_data: std::ptr::null_mut(),
            provider_name: mock_name,
            supports_reality: mock_yes,
            supports_ech: mock_yes,
            validate_config: mock_validate,
            destroy: None,
        };
        let err = unsafe { CAbiTlsProvider::from_vtable(vtable) }
            .err()
            .expect("mismatched ABI version must fail");
        assert!(matches!(
            err,
            TlsAbiError::AbiVersionMismatch {
                expected: 1,
                actual: 999
            }
        ));
    }

    #[test]
    fn reality_handshake_seal_open_patch_and_debug_redaction() {
        let server_secret = StaticSecret::from([0x42u8; 32]);
        let server_public = PublicKey::from(&server_secret);
        let pub_b64 = URL_SAFE_NO_PAD.encode(server_public.as_bytes());

        let opts = RealityOptions {
            public_key: pub_b64,
            short_id: "01ab23cd".into(),
            spider_x: Some("/".into()),
        };

        let hs = RealityClientHandshake::new(&opts).unwrap();
        let dbg_str = format!("{hs:?}");
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains("42"));

        let client_random = [0x11u8; 32];
        let aad = b"mock-client-hello-body-with-zeroed-session-id";
        let ts = 1_730_000_123u32;
        let sealed = hs
            .seal_session_id(&client_random, aad, REALITY_PROTOCOL_VERSION, ts)
            .unwrap();

        let opened = RealityClientHandshake::open_session_id(
            &server_secret,
            hs.ephemeral_public_key(),
            &client_random,
            aad,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened.version, REALITY_PROTOCOL_VERSION);
        assert_eq!(opened.timestamp, ts);
        assert_eq!(opened.short_id, [0x01, 0xab, 0x23, 0xcd, 0, 0, 0, 0]);

        // Tampered AAD must fail decryption.
        assert!(RealityClientHandshake::open_session_id(
            &server_secret,
            hs.ephemeral_public_key(),
            &client_random,
            b"tampered-aad",
            &sealed,
        )
        .is_err());

        // Cert HMAC roundtrip.
        let sig = hs
            .compute_cert_hmac(&client_random, b"ed25519-cert-pk")
            .unwrap();
        assert!(hs
            .verify_cert_hmac(&client_random, b"ed25519-cert-pk", &sig)
            .unwrap());
        assert!(!hs
            .verify_cert_hmac(&client_random, b"wrong-cert-pk", &sig)
            .unwrap());

        // ClientHello record patching roundtrip.
        let mut record = vec![0u8; 90];
        record[0] = 0x16;
        record[1] = 0x03;
        record[2] = 0x01;
        let rec_len = (record.len() - 5) as u16;
        record[3..5].copy_from_slice(&rec_len.to_be_bytes());
        record[5] = 0x01; // ClientHello
        record[11..43].copy_from_slice(&client_random);
        record[43] = 32; // legacy_session_id len
        record[76..90].copy_from_slice(&[0xaa; 14]);
        let patched_sid = hs
            .patch_client_hello_record(&mut record, [1, 8, 24], ts)
            .unwrap();
        assert_eq!(&record[44..76], &patched_sid);

        let mut verify_aad = record[5..].to_vec();
        verify_aad[39..71].fill(0);
        let opened2 = RealityClientHandshake::open_session_id(
            &server_secret,
            hs.ephemeral_public_key(),
            &client_random,
            &verify_aad,
            &patched_sid,
        )
        .unwrap();
        assert_eq!(opened2.timestamp, ts);
    }

    #[tokio::test]
    async fn rustls_provider_tls13_verified_and_insecure_roundtrip() {
        let ca_cert = CertificateDer::from(LOCALHOST_TEST_CA_DER.to_vec());
        let leaf_cert = CertificateDer::from(LOCALHOST_TEST_LEAF_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LOCALHOST_TEST_PKCS8_DER.to_vec()));

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert, ca_cert.clone()], key)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        // 1. Verified handshake using extra root CA
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor_clone = acceptor.clone();
        let srv = tokio::spawn(async move {
            let mut s = acceptor_clone.accept(server_io).await.unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let provider = RustlsTlsProvider::with_extra_roots(vec![ca_cert]);
        let spec = TlsSessionSpec {
            server_name: "localhost".into(),
            alpn: vec!["h2".into()],
            insecure: false,
            fingerprint: TlsFingerprintProfile::Chrome131,
            reality: None,
        };
        let (mut tls_stream, info) = provider
            .connect_tls(Box::new(client_io), &spec)
            .await
            .unwrap();
        assert_eq!(info.alpn.as_deref(), Some("h2"));
        assert_eq!(info.provider_name, "xiaobao-rustls-ring-v1");

        tls_stream.write_all(b"ping-tls13").await.unwrap();
        tls_stream.flush().await.unwrap();
        let mut resp = [0u8; 10];
        tls_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-tls13");
        srv.await.unwrap();

        // 2. Skip-cert-verify handshake with default webpki provider
        let (client_io2, server_io2) = tokio::io::duplex(16 * 1024);
        let srv2 = tokio::spawn(async move {
            let mut s = acceptor.accept(server_io2).await.unwrap();
            let mut buf = [0u8; 8];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let insecure_provider = RustlsTlsProvider::new();
        let insecure_spec = TlsSessionSpec {
            server_name: "localhost".into(),
            alpn: vec!["http/1.1".into()],
            insecure: true,
            fingerprint: TlsFingerprintProfile::ChromeAuto,
            reality: None,
        };
        let (mut tls2, info2) = insecure_provider
            .connect_tls(Box::new(client_io2), &insecure_spec)
            .await
            .unwrap();
        assert_eq!(info2.alpn.as_deref(), Some("http/1.1"));
        tls2.write_all(b"skip-ok!").await.unwrap();
        tls2.flush().await.unwrap();
        let mut r2 = [0u8; 8];
        tls2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"skip-ok!");
        srv2.await.unwrap();
    }
}

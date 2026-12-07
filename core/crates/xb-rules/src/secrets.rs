//! Redacted credential storage for parsed proxies (`ProxySecretMap`).
//!
//! Guarantees that `Debug` and `Serialize` implementations NEVER expose raw
//! passwords, UUIDs, obfs keys, or REALITY credentials into logs, JSON snapshots,
//! or telemetry streams.

use std::collections::HashMap;
use std::fmt;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

/// Raw credential bundle for a single outbound proxy node.
///
/// Access secrets only through explicit getter methods in authorized protocol dialers.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxySecret {
    password: Option<String>,
    uuid: Option<String>,
    obfs_password: Option<String>,
    reality_public_key: Option<String>,
    reality_short_id: Option<String>,
}

impl ProxySecret {
    pub fn new(
        password: Option<String>,
        uuid: Option<String>,
        obfs_password: Option<String>,
        reality_public_key: Option<String>,
        reality_short_id: Option<String>,
    ) -> Self {
        Self {
            password: password.filter(|s| !s.is_empty()),
            uuid: uuid.filter(|s| !s.is_empty()),
            obfs_password: obfs_password.filter(|s| !s.is_empty()),
            reality_public_key: reality_public_key.filter(|s| !s.is_empty()),
            reality_short_id: reality_short_id.filter(|s| !s.is_empty()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.password.is_none()
            && self.uuid.is_none()
            && self.obfs_password.is_none()
            && self.reality_public_key.is_none()
            && self.reality_short_id.is_none()
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub fn uuid(&self) -> Option<&str> {
        self.uuid.as_deref()
    }

    pub fn obfs_password(&self) -> Option<&str> {
        self.obfs_password.as_deref()
    }

    pub fn reality_public_key(&self) -> Option<&str> {
        self.reality_public_key.as_deref()
    }

    pub fn reality_short_id(&self) -> Option<&str> {
        self.reality_short_id.as_deref()
    }
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySecret")
            .field("has_password", &self.password.is_some())
            .field("has_uuid", &self.uuid.is_some())
            .field("has_obfs_password", &self.obfs_password.is_some())
            .field("has_reality_key", &self.reality_public_key.is_some())
            .field("redacted", &true)
            .finish()
    }
}

impl Serialize for ProxySecret {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut st = serializer.serialize_struct("ProxySecret", 5)?;
        st.serialize_field("redacted", &true)?;
        st.serialize_field("has_password", &self.password.is_some())?;
        st.serialize_field("has_uuid", &self.uuid.is_some())?;
        st.serialize_field("has_obfs_password", &self.obfs_password.is_some())?;
        st.serialize_field("has_reality_key", &self.reality_public_key.is_some())?;
        st.end()
    }
}

/// Redacted map of `proxy_name -> ProxySecret`.
///
/// Safe to hold inside `CompiledConfig`: `Debug` and `Serialize` only emit
/// entry count and a redaction marker.
#[derive(Clone, Default)]
pub struct ProxySecretMap {
    entries: HashMap<String, ProxySecret>,
}

impl ProxySecretMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, proxy_name: String, secret: ProxySecret) {
        if !secret.is_empty() {
            self.entries.insert(proxy_name, secret);
        }
    }

    pub fn get(&self, proxy_name: &str) -> Option<&ProxySecret> {
        self.entries.get(proxy_name)
    }

    pub fn contains_key(&self, proxy_name: &str) -> bool {
        self.entries.contains_key(proxy_name)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl fmt::Debug for ProxySecretMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySecretMap")
            .field("count", &self.entries.len())
            .field("redacted", &true)
            .finish()
    }
}

impl Serialize for ProxySecretMap {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut st = serializer.serialize_struct("ProxySecretMap", 2)?;
        st.serialize_field("redacted", &true)?;
        st.serialize_field("count", &self.entries.len())?;
        st.end()
    }
}

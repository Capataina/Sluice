use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;

use crate::config::TlsProfile;

/// Immutable identity bound to one logical Crawlee session for its entire lifetime.
/// `generation` increments monotonically on every new binding so queued requests
/// from a retired session generation can never resurrect an evicted shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBinding {
    pub session_id: String,
    pub generation: u64,
    pub proxy_url: Option<String>,
    pub tls_profile: TlsProfile,
    pub created_at: Instant,
}

/// Deterministic 1:1 registry mapping `session_id -> (generation, proxy_url, tls_profile)`.
///
/// Law #1 (Zero identity drift): once a session is bound, subsequent requests for
/// the same `session_id` reuse its exact `(proxy_url, tls_profile)` until retired.
#[derive(Debug, Default)]
pub struct SessionRegistry {
    bindings: DashMap<String, SessionBinding>,
    next_generation: AtomicU64,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self {
            bindings: DashMap::new(),
            next_generation: AtomicU64::new(1),
        }
    }

    pub fn resolve_or_bind(
        &self,
        session_id: &str,
        proxy_url: Option<&str>,
        profile_hint: Option<&str>,
        default_profile: TlsProfile,
    ) -> SessionBinding {
        if let Some(existing) = self.bindings.get(session_id) {
            return existing.value().clone();
        }

        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let binding = SessionBinding {
            session_id: session_id.to_string(),
            generation,
            proxy_url: proxy_url.filter(|s| !s.is_empty()).map(str::to_string),
            tls_profile: TlsProfile::resolve_deterministic(
                profile_hint,
                session_id,
                default_profile,
            ),
            created_at: Instant::now(),
        };

        self.bindings
            .entry(session_id.to_string())
            .or_insert(binding)
            .value()
            .clone()
    }

    /// Returns true if `session_id` is still actively bound at `generation`.
    pub fn is_generation_active(&self, session_id: &str, generation: u64) -> bool {
        self.bindings
            .get(session_id)
            .map(|b| b.generation == generation)
            .unwrap_or(false)
    }

    pub fn get(&self, session_id: &str) -> Option<SessionBinding> {
        self.bindings.get(session_id).map(|v| v.value().clone())
    }

    pub fn retire(&self, session_id: &str) -> Option<SessionBinding> {
        self.bindings.remove(session_id).map(|(_, b)| b)
    }

    /// Atomically retires `session_id` ONLY if its current generation equals `expected_generation`,
    /// preventing a late response from generation 1 from accidentally retiring a fresh generation 2.
    pub fn retire_if_generation(
        &self,
        session_id: &str,
        expected_generation: u64,
    ) -> Option<SessionBinding> {
        self.bindings
            .remove_if(session_id, |_, b| b.generation == expected_generation)
            .map(|(_, b)| b)
    }

    pub fn active_count(&self) -> usize {
        self.bindings.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_binding_is_immutable_and_increments_generation_on_rebind() {
        let reg = SessionRegistry::new();
        let b1 = reg.resolve_or_bind(
            "s-42",
            Some("http://127.0.0.1:9001"),
            Some("chrome"),
            TlsProfile::Chrome136,
        );
        let b2 = reg.resolve_or_bind(
            "s-42",
            Some("http://127.0.0.1:9999"),
            Some("firefox"),
            TlsProfile::Firefox136,
        );
        assert_eq!(b1.proxy_url, b2.proxy_url);
        assert_eq!(b1.tls_profile, b2.tls_profile);
        assert_eq!(b1.generation, b2.generation);
        assert!(reg.is_generation_active("s-42", b1.generation));

        let b_other = reg.resolve_or_bind(
            "s-43",
            Some("http://127.0.0.1:9001"),
            Some("firefox"),
            TlsProfile::Firefox136,
        );
        assert!(reg.retire("s-42").is_some());
        assert!(!reg.is_generation_active("s-42", b1.generation));
        assert_eq!(reg.get("s-43").unwrap().tls_profile, b_other.tls_profile);

        // Re-binding the same id after retirement gets a strictly newer generation.
        let b3 = reg.resolve_or_bind(
            "s-42",
            Some("http://127.0.0.1:9001"),
            Some("chrome"),
            TlsProfile::Chrome136,
        );
        assert!(b3.generation > b1.generation);
        assert!(!reg.is_generation_active("s-42", b1.generation));
        assert!(reg.is_generation_active("s-42", b3.generation));
    }
}

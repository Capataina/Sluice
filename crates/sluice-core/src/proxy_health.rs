use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;

use crate::aimd::redact_proxy_url;

const BASE_PROXY_BACKOFF_MS: u64 = 250;
const MAX_PROXY_BACKOFF_MS: u64 = 4_000;
const CIRCUIT_OPEN_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyHealthState {
    Healthy,
    Degraded,
    OpenCircuit,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyHealthSnapshot {
    pub proxy: String,
    pub state: ProxyHealthState,
    pub consecutive_failures: u32,
    pub total_failures: u64,
    pub cooldown_remaining_ms: u64,
}

struct ProxyEntry {
    consecutive_failures: u32,
    total_failures: u64,
    cooldown_until: Option<Instant>,
}

/// Independent proxy-endpoint circuit-breaker registry.
///
/// Law #3 (Surgical fault isolation): proxy-layer faults (`407`, `502` on CONNECT,
/// pre-TLS TCP resets, SOCKS5 handshake errors) penalise ONLY `proxy_endpoint`,
/// never shrinking `(origin, sibling_proxy)` AIMD congestion windows.
#[derive(Default)]
pub struct ProxyHealthRegistry {
    proxies: DashMap<String, Mutex<ProxyEntry>>,
}

impl ProxyHealthRegistry {
    pub fn new() -> Self {
        Self {
            proxies: DashMap::new(),
        }
    }

    /// Returns any remaining circuit-breaker cooldown for `proxy_url`.
    pub fn cooldown_remaining(&self, proxy_url: &str, now: Instant) -> Duration {
        let key = redact_proxy_url(proxy_url);
        let Some(entry) = self.proxies.get(&key) else {
            return Duration::ZERO;
        };
        let guard = entry.value().lock();
        guard
            .cooldown_until
            .and_then(|u| u.checked_duration_since(now))
            .unwrap_or(Duration::ZERO)
    }

    /// Records a proxy-layer failure and computes exponential cooldown backoff.
    pub fn record_fault(&self, proxy_url: &str, now: Instant) -> (ProxyHealthState, Duration) {
        let key = redact_proxy_url(proxy_url);
        let entry = self.proxies.entry(key).or_insert_with(|| {
            Mutex::new(ProxyEntry {
                consecutive_failures: 0,
                total_failures: 0,
                cooldown_until: None,
            })
        });
        let mut guard = entry.value().lock();
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        guard.total_failures = guard.total_failures.saturating_add(1);

        let shift = guard.consecutive_failures.saturating_sub(1).min(4);
        let backoff_ms = BASE_PROXY_BACKOFF_MS
            .saturating_mul(1u64 << shift)
            .min(MAX_PROXY_BACKOFF_MS);
        let cd = Duration::from_millis(backoff_ms);
        guard.cooldown_until = Some(now + cd);

        let state = if guard.consecutive_failures >= CIRCUIT_OPEN_THRESHOLD {
            ProxyHealthState::OpenCircuit
        } else {
            ProxyHealthState::Degraded
        };
        (state, cd)
    }

    /// Marks `proxy_url` healthy again after a clean proxy-tunneled response.
    pub fn record_success(&self, proxy_url: &str) {
        let key = redact_proxy_url(proxy_url);
        if let Some(entry) = self.proxies.get(&key) {
            let mut guard = entry.value().lock();
            guard.consecutive_failures = 0;
            guard.cooldown_until = None;
        }
    }

    pub fn snapshots(&self) -> Vec<ProxyHealthSnapshot> {
        let now = Instant::now();
        let mut out: Vec<ProxyHealthSnapshot> = self
            .proxies
            .iter()
            .map(|entry| {
                let guard = entry.value().lock();
                let remaining = guard
                    .cooldown_until
                    .and_then(|u| u.checked_duration_since(now))
                    .unwrap_or(Duration::ZERO);
                let state = if guard.consecutive_failures == 0 {
                    ProxyHealthState::Healthy
                } else if guard.consecutive_failures >= CIRCUIT_OPEN_THRESHOLD
                    && !remaining.is_zero()
                {
                    ProxyHealthState::OpenCircuit
                } else {
                    ProxyHealthState::Degraded
                };
                ProxyHealthSnapshot {
                    proxy: entry.key().clone(),
                    state,
                    consecutive_failures: guard.consecutive_failures,
                    total_failures: guard.total_failures,
                    cooldown_remaining_ms: remaining.as_millis() as u64,
                }
            })
            .collect();
        out.sort_by(|a, b| a.proxy.cmp(&b.proxy));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_fault_opens_circuit_exponentially_and_isolates_siblings() {
        let reg = ProxyHealthRegistry::new();
        let now = Instant::now();
        let (u, p) = ("demo_user", "demo_token");
        let auth_proxy = format!("http://{u}:{p}@127.0.0.1:9001");

        let (s1, cd1) = reg.record_fault(&auth_proxy, now);
        assert_eq!(s1, ProxyHealthState::Degraded);
        assert_eq!(cd1, Duration::from_millis(250));

        let (s2, cd2) = reg.record_fault(&auth_proxy, now);
        assert_eq!(s2, ProxyHealthState::OpenCircuit);
        assert_eq!(cd2, Duration::from_millis(500));

        // Sibling proxy remains completely unaffected.
        assert_eq!(
            reg.cooldown_remaining("http://127.0.0.1:9002", now),
            Duration::ZERO
        );

        // Snapshot redacts credentials.
        let snaps = reg.snapshots();
        assert_eq!(snaps.len(), 1);
        assert!(!snaps[0].proxy.contains(p));

        // Clean response resets proxy back to Healthy.
        reg.record_success(&auth_proxy);
        assert_eq!(reg.cooldown_remaining(&auth_proxy, now), Duration::ZERO);
        assert_eq!(reg.snapshots()[0].state, ProxyHealthState::Healthy);
    }
}

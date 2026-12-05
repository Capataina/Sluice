use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;

use crate::aimd::redact_proxy_url;

const BASE_PROXY_BACKOFF_MS: u64 = 250;
const MAX_PROXY_BACKOFF_MS: u64 = 4_000;
const CIRCUIT_OPEN_THRESHOLD: u32 = 2;
const CONNECT_EWMA_ALPHA: f64 = 0.25;
const UNMEASURED_PROXY_PRIOR_MS: f64 = 25.0;
const MAX_TRACKED_PROXIES: usize = 2048;
const IDLE_PROXY_EXPIRY: Duration = Duration::from_secs(300);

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
    pub ewma_connect_ms: f64,
}

struct ProxyEntry {
    display_proxy: String,
    consecutive_failures: u32,
    total_failures: u64,
    cooldown_until: Option<Instant>,
    ewma_connect_ms: Option<f64>,
    last_touched: Instant,
}

fn proxy_internal_key(raw: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in raw.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Independent proxy-endpoint circuit-breaker & connect-RTT registry.
///
/// Keyed internally by full raw proxy URL hash so credential-distinguished gateway
/// endpoints (`user-s1@gate` vs `user-s2@gate`) stay isolated while snapshots/errors
/// emit strictly credential-redacted display strings.
#[derive(Default)]
pub struct ProxyHealthRegistry {
    proxies: DashMap<u64, Mutex<ProxyEntry>>,
}

impl ProxyHealthRegistry {
    pub fn new() -> Self {
        Self {
            proxies: DashMap::new(),
        }
    }

    /// Returns any remaining circuit-breaker cooldown for `proxy_url`.
    pub fn cooldown_remaining(&self, proxy_url: &str, now: Instant) -> Duration {
        let key = proxy_internal_key(proxy_url);
        let Some(entry) = self.proxies.get(&key) else {
            return Duration::ZERO;
        };
        let guard = entry.value().lock();
        guard
            .cooldown_until
            .and_then(|u| u.checked_duration_since(now))
            .unwrap_or(Duration::ZERO)
    }

    fn prune_idle_entries_if_needed(&self, now: Instant) {
        if self.proxies.len() < MAX_TRACKED_PROXIES {
            return;
        }
        let mut stale_keys: Vec<u64> = Vec::new();
        for entry in self.proxies.iter() {
            let guard = entry.value().lock();
            let active_cd = guard
                .cooldown_until
                .and_then(|u| u.checked_duration_since(now))
                .is_some();
            if !active_cd && now.duration_since(guard.last_touched) >= IDLE_PROXY_EXPIRY {
                stale_keys.push(*entry.key());
            }
        }
        for k in stale_keys {
            self.proxies.remove(&k);
        }
    }

    /// Records a proxy-layer failure and computes exponential cooldown backoff.
    pub fn record_fault(&self, proxy_url: &str, now: Instant) -> (ProxyHealthState, Duration) {
        self.prune_idle_entries_if_needed(now);
        let key = proxy_internal_key(proxy_url);
        let display = redact_proxy_url(proxy_url);
        let entry = self.proxies.entry(key).or_insert_with(|| {
            Mutex::new(ProxyEntry {
                display_proxy: display,
                consecutive_failures: 0,
                total_failures: 0,
                cooldown_until: None,
                ewma_connect_ms: None,
                last_touched: now,
            })
        });
        let mut guard = entry.value().lock();
        guard.last_touched = now;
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

    /// Marks `proxy_url` healthy again after a clean proxy-tunneled response and
    /// optionally updates its cold-connect RTT EWMA (`Stopwatch A+B`).
    pub fn record_success(&self, proxy_url: &str, cold_setup_ms: Option<f64>) {
        let now = Instant::now();
        let key = proxy_internal_key(proxy_url);
        if let Some(ms) = cold_setup_ms {
            self.prune_idle_entries_if_needed(now);
            let display = redact_proxy_url(proxy_url);
            let clamped = ms.max(0.1);
            let entry = self.proxies.entry(key).or_insert_with(|| {
                Mutex::new(ProxyEntry {
                    display_proxy: display,
                    consecutive_failures: 0,
                    total_failures: 0,
                    cooldown_until: None,
                    ewma_connect_ms: None,
                    last_touched: now,
                })
            });
            let mut guard = entry.value().lock();
            guard.last_touched = now;
            guard.consecutive_failures = 0;
            guard.cooldown_until = None;
            guard.ewma_connect_ms = Some(match guard.ewma_connect_ms {
                Some(prev) => prev + (clamped - prev) * CONNECT_EWMA_ALPHA,
                None => clamped,
            });
        } else if let Some(entry) = self.proxies.get(&key) {
            let mut guard = entry.value().lock();
            guard.last_touched = now;
            guard.consecutive_failures = 0;
            guard.cooldown_until = None;
        }
    }

    fn candidate_score(&self, proxy_url: &str, now: Instant) -> (bool, f64) {
        let key = proxy_internal_key(proxy_url);
        let Some(entry) = self.proxies.get(&key) else {
            return (true, UNMEASURED_PROXY_PRIOR_MS);
        };
        let guard = entry.value().lock();
        let remaining = guard
            .cooldown_until
            .and_then(|u| u.checked_duration_since(now))
            .unwrap_or(Duration::ZERO);
        let base_rtt = guard.ewma_connect_ms.unwrap_or(UNMEASURED_PROXY_PRIOR_MS);

        if guard.consecutive_failures >= CIRCUIT_OPEN_THRESHOLD && !remaining.is_zero() {
            return (false, 1_000_000.0 + remaining.as_millis() as f64);
        }
        if guard.consecutive_failures > 0 {
            let penalty = (base_rtt + 250.0) * (1.0 + guard.consecutive_failures as f64);
            return (true, penalty);
        }
        (true, base_rtt)
    }

    /// Health-weighted Power-of-Two-Choices (P2C) proxy selector (global proxy health only).
    pub fn select_proxy_p2c(&self, pool: &[String], seed: u64, now: Instant) -> Option<String> {
        self.select_proxy_p2c_with_lane(pool, seed, now, |_| (true, 0.0))
    }

    /// Origin-Aware health-weighted Power-of-Two-Choices (P2C) proxy selector.
    ///
    /// Tier 1 prefers candidates that are BOTH globally healthy (not open-circuit) AND
    /// ready on the target origin (`lane_scorer(proxy).0 == true`). Tier 2 falls back to
    /// globally-ready proxies; Tier 3 falls back to all configured proxies. Within the
    /// highest non-empty tier, compares two deterministic probes and picks the lower score.
    pub fn select_proxy_p2c_with_lane<F>(
        &self,
        pool: &[String],
        seed: u64,
        now: Instant,
        lane_scorer: F,
    ) -> Option<String>
    where
        F: Fn(&str) -> (bool, f64),
    {
        let non_empty: Vec<&String> = pool.iter().filter(|p| !p.trim().is_empty()).collect();
        if non_empty.is_empty() {
            return None;
        }
        if non_empty.len() == 1 {
            return Some(non_empty[0].clone());
        }

        let scored: Vec<(&String, bool, bool, f64)> = non_empty
            .into_iter()
            .map(|p| {
                let (global_ready, global_score) = self.candidate_score(p, now);
                let (origin_ready, origin_penalty) = lane_scorer(p);
                (p, global_ready, origin_ready, global_score + origin_penalty)
            })
            .collect();

        let tier1: Vec<(&String, f64)> = scored
            .iter()
            .filter(|(_, g_ok, o_ok, _)| *g_ok && *o_ok)
            .map(|(p, _, _, s)| (*p, *s))
            .collect();

        let active: Vec<(&String, f64)> = if !tier1.is_empty() {
            tier1
        } else {
            let tier2: Vec<(&String, f64)> = scored
                .iter()
                .filter(|(_, g_ok, _, _)| *g_ok)
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            if !tier2.is_empty() {
                tier2
            } else {
                scored.into_iter().map(|(p, _, _, s)| (p, s)).collect()
            }
        };

        if active.len() == 1 {
            return Some(active[0].0.clone());
        }

        let h1 = splitmix64(seed);
        let h2 = splitmix64(h1);
        let n = active.len();
        let idx_a = (h1 as usize) % n;
        let idx_b = (idx_a + 1 + ((h2 as usize) % (n - 1))) % n;

        let (proxy_a, score_a) = active[idx_a];
        let (proxy_b, score_b) = active[idx_b];
        if score_b < score_a {
            Some(proxy_b.clone())
        } else {
            Some(proxy_a.clone())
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
                    proxy: guard.display_proxy.clone(),
                    state,
                    consecutive_failures: guard.consecutive_failures,
                    total_failures: guard.total_failures,
                    cooldown_remaining_ms: remaining.as_millis() as u64,
                    ewma_connect_ms: guard.ewma_connect_ms.unwrap_or(0.0),
                }
            })
            .collect();
        out.sort_by(|a, b| a.proxy.cmp(&b.proxy));
        out
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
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

        // Clean response resets proxy back to Healthy and records connect EWMA.
        reg.record_success(&auth_proxy, Some(18.5));
        assert_eq!(reg.cooldown_remaining(&auth_proxy, now), Duration::ZERO);
        let snap = &reg.snapshots()[0];
        assert_eq!(snap.state, ProxyHealthState::Healthy);
        assert!((snap.ewma_connect_ms - 18.5).abs() < 1e-6);
    }

    #[test]
    fn p2c_avoids_open_circuit_and_prefers_faster_healthy_proxy() {
        let reg = ProxyHealthRegistry::new();
        let now = Instant::now();
        let p_fast = "http://127.0.0.1:9101".to_string();
        let p_slow = "http://127.0.0.1:9102".to_string();
        let p_dead = "http://127.0.0.1:9103".to_string();
        let pool = vec![p_fast.clone(), p_slow.clone(), p_dead.clone()];

        reg.record_success(&p_fast, Some(12.0));
        reg.record_success(&p_slow, Some(180.0));
        reg.record_fault(&p_dead, now);
        reg.record_fault(&p_dead, now); // OpenCircuit

        // Across 100 seeds, dead open-circuit proxy is NEVER selected, and p_fast beats p_slow.
        let mut fast_picks = 0;
        for seed in 0..100u64 {
            let chosen = reg.select_proxy_p2c(&pool, seed, now).unwrap();
            assert_ne!(chosen, p_dead, "open-circuit proxy must be excluded by P2C");
            if chosen == p_fast {
                fast_picks += 1;
            }
        }
        assert_eq!(
            fast_picks, 100,
            "with 2 healthy proxies left, P2C always compares both and picks the faster one"
        );
    }
}

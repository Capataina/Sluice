use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use parking_lot::Mutex;

use crate::config::TlsProfile;

/// Canonical shard key ensuring isolated TLS session-ticket & connection pools per
/// `(proxy_endpoint, tls_profile, session_scope)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShardKey {
    pub proxy_url: Option<String>,
    pub tls_profile: TlsProfile,
    pub session_scope: String,
    pub session_generation: u64,
    pub ignore_tls_errors: bool,
    pub use_http2: bool,
    /// When true (`ProxyMode::Rotating` on sessionless traffic), disables cross-request idle
    /// connection reuse so rotating residential proxy gateways issue a fresh exit IP per request.
    pub rotating_ephemeral: bool,
}

#[derive(Debug, Clone)]
pub struct PoolStatsSnapshot {
    pub active_shards: usize,
    pub pinned_shards: usize,
    pub evicted_shards: u64,
    pub retired_shards: u64,
    pub est_pool_memory_bytes: usize,
}

struct ShardEntry<T> {
    handle: T,
    inflight: Arc<AtomicUsize>,
    last_used_seq: u64,
    estimated_bytes: usize,
}

struct PoolInner<T> {
    entries: HashMap<ShardKey, ShardEntry<T>>,
    total_estimated_bytes: usize,
    seq: u64,
}

struct PoolShared<T> {
    max_memory_bytes: usize,
    estimated_shard_bytes: usize,
    inner: Mutex<PoolInner<T>>,
    evicted_shards: AtomicU64,
    retired_shards: AtomicU64,
}

impl<T> PoolShared<T> {
    fn evict_idle_until_within_budget(&self, inner: &mut PoolInner<T>, reserve_bytes: usize) {
        while inner.total_estimated_bytes + reserve_bytes > self.max_memory_bytes {
            let victim = inner
                .entries
                .iter()
                .filter(|(_, e)| e.inflight.load(Ordering::Acquire) == 0)
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone());

            let Some(victim_key) = victim else {
                break;
            };
            if let Some(removed) = inner.entries.remove(&victim_key) {
                inner.total_estimated_bytes = inner
                    .total_estimated_bytes
                    .saturating_sub(removed.estimated_bytes);
                self.evicted_shards.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// RAII borrow handle that pins an active shard against memory-budget LRU eviction
/// until the in-flight request completes, and reclaims temporary overshoot on drop.
pub struct ShardLease<T> {
    pub handle: T,
    inflight: Arc<AtomicUsize>,
    pool: Arc<PoolShared<T>>,
}

impl<T> Drop for ShardLease<T> {
    fn drop(&mut self) {
        let prev = self.inflight.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            // Reclaim any temporary burst overshoot as soon as a shard transitions to idle.
            let mut inner = self.pool.inner.lock();
            if inner.total_estimated_bytes > self.pool.max_memory_bytes {
                self.pool.evict_idle_until_within_budget(&mut inner, 0);
            }
        }
    }
}

/// Memory-bounded sharded pool with active-lane pinning:
/// idle shards are evicted LRU when `max_memory_bytes` is exceeded, while shards
/// with `inflight > 0` are pinned so cooling-down domains never evict busy lanes.
pub struct ShardedTlsPool<T: Clone> {
    shared: Arc<PoolShared<T>>,
}

impl<T: Clone> ShardedTlsPool<T> {
    pub fn new(max_memory_bytes: usize, estimated_shard_bytes: usize) -> Self {
        Self {
            shared: Arc::new(PoolShared {
                max_memory_bytes,
                estimated_shard_bytes,
                inner: Mutex::new(PoolInner {
                    entries: HashMap::new(),
                    total_estimated_bytes: 0,
                    seq: 0,
                }),
                evicted_shards: AtomicU64::new(0),
                retired_shards: AtomicU64::new(0),
            }),
        }
    }

    pub fn get_or_insert_with<E, F>(&self, key: ShardKey, create: F) -> Result<ShardLease<T>, E>
    where
        F: FnOnce(&ShardKey) -> Result<T, E>,
    {
        // Fast path: shard already warm in pool.
        {
            let mut inner = self.shared.inner.lock();
            inner.seq += 1;
            let seq = inner.seq;
            if let Some(entry) = inner.entries.get_mut(&key) {
                entry.last_used_seq = seq;
                entry.inflight.fetch_add(1, Ordering::AcqRel);
                return Ok(ShardLease {
                    handle: entry.handle.clone(),
                    inflight: Arc::clone(&entry.inflight),
                    pool: Arc::clone(&self.shared),
                });
            }
        }

        // Build outside the pool lock so BoringSSL / connector initialisation never blocks peers.
        let created = create(&key)?;

        let mut inner = self.shared.inner.lock();
        inner.seq += 1;
        let seq = inner.seq;

        if let Some(entry) = inner.entries.get_mut(&key) {
            entry.last_used_seq = seq;
            entry.inflight.fetch_add(1, Ordering::AcqRel);
            return Ok(ShardLease {
                handle: entry.handle.clone(),
                inflight: Arc::clone(&entry.inflight),
                pool: Arc::clone(&self.shared),
            });
        }

        self.shared
            .evict_idle_until_within_budget(&mut inner, self.shared.estimated_shard_bytes);

        let inflight = Arc::new(AtomicUsize::new(1));
        inner.total_estimated_bytes += self.shared.estimated_shard_bytes;
        inner.entries.insert(
            key,
            ShardEntry {
                handle: created.clone(),
                inflight: Arc::clone(&inflight),
                last_used_seq: seq,
                estimated_bytes: self.shared.estimated_shard_bytes,
            },
        );

        Ok(ShardLease {
            handle: created,
            inflight,
            pool: Arc::clone(&self.shared),
        })
    }

    /// Surgically drains all shards belonging to a retired `session_scope` without
    /// disturbing sibling sessions. Returns the number of removed shards.
    pub fn evict_session(&self, session_scope: &str) -> usize {
        self.evict_matching(|k| k.session_scope == session_scope)
    }

    /// Surgically drains only shards matching `(session_scope, session_generation)`.
    pub fn evict_session_generation(&self, session_scope: &str, generation: u64) -> usize {
        self.evict_matching(|k| {
            k.session_scope == session_scope && k.session_generation == generation
        })
    }

    fn evict_matching(&self, predicate: impl Fn(&ShardKey) -> bool) -> usize {
        let mut inner = self.shared.inner.lock();
        let keys: Vec<ShardKey> = inner
            .entries
            .keys()
            .filter(|k| predicate(k))
            .cloned()
            .collect();
        let mut removed_count = 0;
        for key in keys {
            if let Some(removed) = inner.entries.remove(&key) {
                inner.total_estimated_bytes = inner
                    .total_estimated_bytes
                    .saturating_sub(removed.estimated_bytes);
                removed_count += 1;
            }
        }
        if removed_count > 0 {
            self.shared
                .retired_shards
                .fetch_add(removed_count as u64, Ordering::Relaxed);
        }
        removed_count
    }

    pub fn stats(&self) -> PoolStatsSnapshot {
        let inner = self.shared.inner.lock();
        let pinned = inner
            .entries
            .values()
            .filter(|e| e.inflight.load(Ordering::Acquire) > 0)
            .count();
        PoolStatsSnapshot {
            active_shards: inner.entries.len(),
            pinned_shards: pinned,
            evicted_shards: self.shared.evicted_shards.load(Ordering::Relaxed),
            retired_shards: self.shared.retired_shards.load(Ordering::Relaxed),
            est_pool_memory_bytes: inner.total_estimated_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(session: &str) -> ShardKey {
        ShardKey {
            proxy_url: Some("http://127.0.0.1:9001".into()),
            tls_profile: TlsProfile::Chrome136,
            session_scope: session.into(),
            session_generation: 1,
            ignore_tls_errors: false,
            use_http2: true,
            rotating_ephemeral: false,
        }
    }

    #[test]
    fn active_shards_are_pinned_against_lru_eviction() {
        let pool: ShardedTlsPool<usize> = ShardedTlsPool::new(200, 100);

        let _pinned_s1 = pool
            .get_or_insert_with(key("s1"), |_| Ok::<_, ()>(1))
            .unwrap();
        {
            let _idle_s2 = pool
                .get_or_insert_with(key("s2"), |_| Ok::<_, ()>(2))
                .unwrap();
        }

        let _s3 = pool
            .get_or_insert_with(key("s3"), |_| Ok::<_, ()>(3))
            .unwrap();
        let stats = pool.stats();
        assert_eq!(stats.active_shards, 2);
        assert_eq!(stats.evicted_shards, 1);

        let mut called = false;
        let lease = pool
            .get_or_insert_with(key("s1"), |_| {
                called = true;
                Ok::<_, ()>(99)
            })
            .unwrap();
        assert!(!called);
        assert_eq!(lease.handle, 1);
    }

    #[test]
    fn temporary_overshoot_is_reclaimed_when_leases_drop() {
        let pool: ShardedTlsPool<usize> = ShardedTlsPool::new(200, 100);
        // All 3 shards are active simultaneously -> temporary burst to 300 bytes.
        let l1 = pool
            .get_or_insert_with(key("s1"), |_| Ok::<_, ()>(1))
            .unwrap();
        let l2 = pool
            .get_or_insert_with(key("s2"), |_| Ok::<_, ()>(2))
            .unwrap();
        let l3 = pool
            .get_or_insert_with(key("s3"), |_| Ok::<_, ()>(3))
            .unwrap();
        assert_eq!(pool.stats().est_pool_memory_bytes, 300);

        // Dropping l1 brings an idle shard into reclaimable state -> immediately returns <= 200.
        drop(l1);
        assert_eq!(pool.stats().est_pool_memory_bytes, 200);
        assert_eq!(pool.stats().active_shards, 2);
        assert_eq!(pool.stats().evicted_shards, 1);
        drop(l2);
        drop(l3);
    }

    #[test]
    fn evict_session_removes_only_target_session() {
        let pool: ShardedTlsPool<usize> = ShardedTlsPool::new(1000, 100);
        pool.get_or_insert_with(key("s-42"), |_| Ok::<_, ()>(42))
            .unwrap();
        pool.get_or_insert_with(key("s-43"), |_| Ok::<_, ()>(43))
            .unwrap();

        assert_eq!(pool.evict_session("s-42"), 1);
        assert_eq!(pool.stats().active_shards, 1);
        assert_eq!(pool.stats().retired_shards, 1);
    }
}

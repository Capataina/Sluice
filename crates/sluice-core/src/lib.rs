pub mod aimd;
pub mod coherence;
pub mod config;
pub mod error;
pub mod pool;
pub mod proxy_health;
pub mod session;
pub mod soft_block;
pub mod stopwatch;
pub mod substrate;
pub mod telemetry;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::aimd::{AimdController, LaneKey, redact_proxy_url};
use crate::coherence::apply_header_coherence;
use crate::config::{EngineConfig, ProxyMode, TlsProfile};
use crate::error::SluiceError;
use crate::pool::{ShardKey, ShardedTlsPool};
use crate::proxy_health::ProxyHealthRegistry;
use crate::session::SessionRegistry;
use crate::soft_block::classify_soft_block;
use crate::substrate::{
    StreamingTransportResponse, TransportRequest, TransportResponse, WreqShardHandle,
};
use crate::telemetry::{MetricsSnapshot, TelemetryHub};

/// Main Sluice Data-Plane + Control-Plane transport engine.
///
/// Combines deterministic `Session -> (Proxy, JA4)` affinity, per-`(origin, proxy)`
/// AIMD congestion control, a RAM-bounded active-pinned BoringSSL/H2 shard pool,
/// and 3-Stopwatch telemetry behind a single async `send()` call.
pub struct SluiceEngine {
    config: EngineConfig,
    sessions: Arc<SessionRegistry>,
    aimd: Arc<AimdController>,
    proxy_health: Arc<ProxyHealthRegistry>,
    pool: Arc<ShardedTlsPool<WreqShardHandle>>,
    telemetry: Arc<TelemetryHub>,
    p2c_seq: AtomicU64,
    ticker_task: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

struct ResolvedIdentity {
    session_scope: String,
    session_generation: u64,
    explicit_session: bool,
    effective_proxy: Option<String>,
    tls_profile: TlsProfile,
}

impl SluiceEngine {
    pub fn new(config: EngineConfig) -> Result<Arc<Self>, SluiceError> {
        config.validate()?;

        let sessions = Arc::new(SessionRegistry::new());
        let aimd = Arc::new(AimdController::new(config.aimd.clone()));
        let proxy_health = Arc::new(ProxyHealthRegistry::new());
        let pool = Arc::new(ShardedTlsPool::new(
            config.max_pool_memory_bytes(),
            config.estimated_shard_memory_bytes(),
        ));
        let telemetry = Arc::new(TelemetryHub::new(config.trace_file.clone())?);

        let engine = Arc::new(Self {
            config,
            sessions,
            aimd,
            proxy_health,
            pool,
            telemetry,
            p2c_seq: AtomicU64::new(1),
            ticker_task: parking_lot::Mutex::new(None),
        });

        // Start periodic JSONL trace ticker immediately if a Tokio runtime is active;
        // otherwise it starts lazily on the first async `send()` call.
        if engine.telemetry.has_trace_writer() && tokio::runtime::Handle::try_current().is_ok() {
            engine.start_ticker_if_needed();
        }

        Ok(engine)
    }

    fn start_ticker_if_needed(self: &Arc<Self>) {
        if !self.telemetry.has_trace_writer() {
            return;
        }
        let mut guard = self.ticker_task.lock();
        if guard.is_some() {
            return;
        }
        let weak = Arc::downgrade(self);
        let shutdown = self.telemetry.shutdown_token();
        let interval_ms = self.config.trace_interval_ms;
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        if let Some(eng) = weak.upgrade() {
                            let snap = eng.metrics_snapshot();
                            eng.telemetry.emit_tick(&snap);
                        }
                        break;
                    }
                    _ = interval.tick() => {
                        let Some(eng) = weak.upgrade() else {
                            break;
                        };
                        let snap = eng.metrics_snapshot();
                        eng.telemetry.emit_tick(&snap);
                    }
                }
            }
        });
        *guard = Some(handle);
    }

    pub async fn send(
        self: &Arc<Self>,
        req: TransportRequest,
        cancel: CancellationToken,
    ) -> Result<TransportResponse, SluiceError> {
        self.start_ticker_if_needed();
        if let Some(timeout_ms) = req.timeout_ms {
            let deadline = Duration::from_millis(timeout_ms);
            match tokio::time::timeout(deadline, self.send_inner(req, cancel.clone())).await {
                Ok(res) => res,
                Err(_) => {
                    cancel.cancel();
                    Err(SluiceError::Timeout(timeout_ms))
                }
            }
        } else {
            self.send_inner(req, cancel).await
        }
    }

    async fn wait_proxy_circuit(
        &self,
        proxy_url: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<(), SluiceError> {
        let Some(proxy) = proxy_url else {
            return Ok(());
        };
        let cd = self.proxy_health.cooldown_remaining(proxy, Instant::now());
        if cd.is_zero() {
            return Ok(());
        }
        if let Some(cap_ms) = self.config.aimd.max_queue_wait_ms
            && cd > Duration::from_millis(cap_ms)
        {
            return Err(SluiceError::ProxyCircuitOpen {
                proxy: redact_proxy_url(proxy),
                retry_after_ms: cd.as_millis() as u64,
            });
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                self.telemetry.record_aborted();
                Err(SluiceError::Aborted)
            }
            _ = tokio::time::sleep(cd) => Ok(()),
        }
    }

    fn resolve_session_identity(&self, origin: &str, req: &TransportRequest) -> ResolvedIdentity {
        let now = Instant::now();
        if let Some(explicit_sid) = req.session_id.as_deref().filter(|s| !s.is_empty()) {
            // Fast path: already-bound session keeps its immutable (proxy, profile, gen) forever.
            if let Some(existing) = self.sessions.get(explicit_sid) {
                return ResolvedIdentity {
                    session_scope: explicit_sid.to_string(),
                    session_generation: existing.generation,
                    explicit_session: true,
                    effective_proxy: existing.proxy_url,
                    tls_profile: existing.tls_profile,
                };
            }
            // On session birth: explicit per-request proxy wins; otherwise Origin-Aware P2C.
            let chosen_proxy = req
                .proxy_url
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    let candidates =
                        filter_excluded_proxies(&self.config.proxy_pool, &req.exclude_proxies);
                    if candidates.is_empty() {
                        None
                    } else {
                        let seed = fnv1a_64(explicit_sid.as_bytes())
                            ^ self.p2c_seq.fetch_add(1, Ordering::Relaxed);
                        self.proxy_health
                            .select_proxy_p2c_with_lane(&candidates, seed, now, |p| {
                                self.aimd.lane_routing_penalty(origin, p, now)
                            })
                    }
                });
            let default_profile = self.config.resolve_default_profile(explicit_sid);
            let binding = self.sessions.resolve_or_bind(
                explicit_sid,
                chosen_proxy.as_deref(),
                req.tls_profile_hint.as_deref(),
                default_profile,
            );
            ResolvedIdentity {
                session_scope: explicit_sid.to_string(),
                session_generation: binding.generation,
                explicit_session: true,
                effective_proxy: binding.proxy_url,
                tls_profile: binding.tls_profile,
            }
        } else {
            let seq = self.p2c_seq.fetch_add(1, Ordering::Relaxed);
            let proxy = req
                .proxy_url
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    let candidates =
                        filter_excluded_proxies(&self.config.proxy_pool, &req.exclude_proxies);
                    if candidates.is_empty() {
                        None
                    } else {
                        self.proxy_health
                            .select_proxy_p2c_with_lane(&candidates, seq, now, |p| {
                                self.aimd.lane_routing_penalty(origin, p, now)
                            })
                    }
                });
            let seed_key = format!("__sessionless__:{seq}");
            let default_profile = self.config.resolve_default_profile(&seed_key);
            let profile = TlsProfile::resolve_deterministic(
                req.tls_profile_hint.as_deref(),
                &seed_key,
                default_profile,
            );
            ResolvedIdentity {
                session_scope: "__sessionless__".to_string(),
                session_generation: 0,
                explicit_session: false,
                effective_proxy: proxy,
                tls_profile: profile,
            }
        }
    }

    fn enforce_header_coherence(
        &self,
        origin: &str,
        lane_key: &LaneKey,
        tls_profile: TlsProfile,
        req: &mut TransportRequest,
    ) {
        let (report, rewritten) =
            apply_header_coherence(tls_profile, &req.headers, self.config.header_coherence);
        if !report.is_clean() {
            self.telemetry.record_coherence_warning();
            self.telemetry.emit_event(
                "coherence_mismatch",
                origin,
                lane_key.proxy.as_str(),
                format!(
                    "profile={} mode={:?} violations={}",
                    tls_profile.as_str(),
                    self.config.header_coherence,
                    report.violations.join("; ")
                ),
            );
        }
        if let Some(clean_headers) = rewritten {
            req.headers = clean_headers;
        }
    }

    fn record_response_feedback(
        &self,
        origin: &str,
        lane_key: &LaneKey,
        identity: &ResolvedIdentity,
        status: u16,
        resp_headers: &[(String, String)],
        timings: &crate::stopwatch::RequestTimings,
    ) -> (Option<String>, bool) {
        if let Some(raw_proxy) = identity.effective_proxy.as_deref() {
            if status == 407 {
                self.proxy_health.record_fault(raw_proxy, Instant::now());
                self.telemetry.record_proxy_error();
            } else {
                let cold_setup_ms = if !timings.reused {
                    Some(timings.connect_ms + timings.tls_ms)
                } else {
                    None
                };
                self.proxy_health.record_success(raw_proxy, cold_setup_ms);
            }
        }

        let soft_block_rule = classify_soft_block(status, resp_headers, &self.config.soft_block);

        let mut tripped_tarpit = false;
        if status == 429 || status == 503 {
            let retry_after_val = resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                .map(|(_, v)| v.as_str());
            let (cd, new_cwnd) = self.aimd.record_rate_limit(
                lane_key,
                status,
                retry_after_val,
                soft_block_rule.is_some(),
            );
            if soft_block_rule.is_some() {
                self.telemetry.record_soft_block();
            }
            self.telemetry.emit_event(
                "rate_limit_backoff",
                origin,
                lane_key.proxy.as_str(),
                format!(
                    "status={status} cooldown_ms={} new_cwnd={new_cwnd}",
                    cd.as_millis()
                ),
            );
        } else if let Some(rule_name) = &soft_block_rule {
            let cd_override = self
                .config
                .soft_block
                .cooldown_ms
                .map(Duration::from_millis);
            let (cd, new_cwnd) = self.aimd.record_soft_block(lane_key, status, cd_override);
            self.telemetry.record_soft_block();
            self.telemetry.emit_event(
                "soft_block_backoff",
                origin,
                lane_key.proxy.as_str(),
                format!(
                    "rule={rule_name} status={status} cooldown_ms={} new_cwnd={new_cwnd}",
                    cd.as_millis()
                ),
            );
        } else if (200..400).contains(&status) {
            let (tripped, new_cwnd) =
                self.aimd
                    .record_success(lane_key, status, timings.origin_ttfb_ms);
            tripped_tarpit = tripped;
            if tripped {
                self.telemetry.emit_event(
                    "tarpit_backoff",
                    origin,
                    lane_key.proxy.as_str(),
                    format!(
                        "origin_ttfb_ms={:.1} new_cwnd={new_cwnd}",
                        timings.origin_ttfb_ms
                    ),
                );
            }
        }

        self.telemetry
            .record_request(status, timings, tripped_tarpit);

        let session_retired = if soft_block_rule.is_some()
            && self.config.soft_block.retire_session_on_match
            && identity.explicit_session
        {
            self.retire_session_generation(&identity.session_scope, identity.session_generation)
        } else {
            false
        };

        (soft_block_rule, session_retired)
    }

    async fn send_inner(
        self: &Arc<Self>,
        mut req: TransportRequest,
        cancel: CancellationToken,
    ) -> Result<TransportResponse, SluiceError> {
        let origin = extract_origin(&req.url)?;

        // 1. Identity Stamp (Law #1): bind explicit sessions immutably (with Origin-Aware P2C).
        let identity = self.resolve_session_identity(&origin, &req);

        let lane_key = LaneKey::new(origin.clone(), identity.effective_proxy.as_deref());
        self.enforce_header_coherence(&origin, &lane_key, identity.tls_profile, &mut req);

        // Enforce proxy-layer circuit-breaker cooldown BEFORE acquiring lane/dialing.
        self.wait_proxy_circuit(identity.effective_proxy.as_deref(), &cancel)
            .await?;

        // 2. Lane Traffic Light: acquire per-(origin, proxy) AIMD permit respecting Retry-After.
        let _permit = match self.aimd.acquire(lane_key.clone(), &cancel).await {
            Ok(p) => p,
            Err(SluiceError::Aborted) => {
                self.telemetry.record_aborted();
                return Err(SluiceError::Aborted);
            }
            Err(e) => return Err(e),
        };

        if identity.explicit_session
            && !self
                .sessions
                .is_generation_active(&identity.session_scope, identity.session_generation)
        {
            return Err(SluiceError::Aborted);
        }

        // 3. Warm Pipe Locker: borrow or build isolated (proxy, tls_profile, session, gen) shard.
        let ignore_tls = req
            .ignore_tls_errors
            .unwrap_or(self.config.ignore_tls_errors);
        let shard_key = ShardKey {
            proxy_url: identity.effective_proxy.clone(),
            tls_profile: identity.tls_profile,
            session_scope: identity.session_scope.clone(),
            session_generation: identity.session_generation,
            ignore_tls_errors: ignore_tls,
            use_http2: self.config.use_http2,
            rotating_ephemeral: !identity.explicit_session
                && self.config.proxy_mode == ProxyMode::Rotating,
        };
        let lease = self
            .pool
            .get_or_insert_with(shard_key, |k| WreqShardHandle::build(k, &self.config))?;

        // 4. Execute over BoringSSL/H2, applying header-based AIMD/soft-block feedback as soon
        //    as response headers arrive so body stalls/resets never drop challenge signals.
        let exec_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                self.telemetry.record_aborted();
                return Err(SluiceError::Aborted);
            }
            res = lease.handle.execute_with_head_hook(&req, |status, resp_headers, head_timings| {
                self.record_response_feedback(
                    &origin,
                    &lane_key,
                    &identity,
                    status,
                    resp_headers,
                    head_timings,
                )
            }) => res,
        };

        let (status, resp_headers, body, final_url, timings, (soft_block_rule, session_retired)) =
            match exec_res {
                Ok(ok) => ok,
                Err(SluiceError::ProxyAuthFailed { proxy }) => {
                    if let Some(raw_proxy) = identity.effective_proxy.as_deref() {
                        self.proxy_health.record_fault(raw_proxy, Instant::now());
                    }
                    self.telemetry.record_proxy_error();
                    self.telemetry.emit_event(
                        "proxy_auth_failed",
                        &origin,
                        &proxy,
                        "proxy authentication failed".to_string(),
                    );
                    return Err(SluiceError::ProxyAuthFailed { proxy });
                }
                Err(SluiceError::ProxyError { proxy, message }) => {
                    if let Some(raw_proxy) = identity.effective_proxy.as_deref() {
                        self.proxy_health.record_fault(raw_proxy, Instant::now());
                    }
                    self.telemetry.record_proxy_error();
                    self.telemetry
                        .emit_event("proxy_error", &origin, &proxy, message.clone());
                    return Err(SluiceError::ProxyError { proxy, message });
                }
                Err(e) => return Err(e),
            };

        Ok(TransportResponse {
            status,
            headers: resp_headers,
            body,
            final_url,
            session_id: identity.session_scope,
            tls_profile: identity.tls_profile.as_str().to_string(),
            proxy_url: identity.effective_proxy.as_deref().map(redact_proxy_url),
            timings,
            soft_block_rule,
            session_retired,
        })
    }

    /// Surgically retires a single session, dropping its identity binding and draining
    /// only its TLS shards/tickets without disturbing sibling sessions.
    pub fn retire_session(&self, session_id: &str) -> bool {
        let removed_binding = self.sessions.retire(session_id);
        let removed_shards = self.pool.evict_session(session_id);
        let did_retire = removed_binding.is_some() || removed_shards > 0;
        if did_retire {
            let redacted_proxy = removed_binding
                .as_ref()
                .and_then(|b| b.proxy_url.as_deref())
                .map(redact_proxy_url)
                .unwrap_or_else(|| "direct".to_string());
            self.telemetry.emit_event(
                "session_retired",
                "*",
                &redacted_proxy,
                format!("session_id={session_id} shards_evicted={removed_shards}"),
            );
        }
        did_retire
    }

    /// Generation-guarded session retirement used by automatic soft-block retirement so a late
    /// response from generation `N` can never retire a freshly rebound generation `N+1`.
    fn retire_session_generation(&self, session_id: &str, expected_generation: u64) -> bool {
        let removed_binding = self
            .sessions
            .retire_if_generation(session_id, expected_generation);
        let removed_shards = self
            .pool
            .evict_session_generation(session_id, expected_generation);
        let did_retire = removed_binding.is_some() || removed_shards > 0;
        if did_retire {
            let redacted_proxy = removed_binding
                .as_ref()
                .and_then(|b| b.proxy_url.as_deref())
                .map(redact_proxy_url)
                .unwrap_or_else(|| "direct".to_string());
            self.telemetry.emit_event(
                "session_retired",
                "*",
                &redacted_proxy,
                format!(
                    "session_id={session_id} generation={expected_generation} shards_evicted={removed_shards}"
                ),
            );
        }
        did_retire
    }

    /// Executes a request with a bounded backpressured response stream (`<=8` chunks buffered),
    /// enforcing end-to-end deadline on admission + response headers and sharing unified
    /// proxy-circuit + AIMD + JSONL event feedback.
    pub async fn send_stream(
        self: &Arc<Self>,
        req: TransportRequest,
        cancel: CancellationToken,
    ) -> Result<StreamingTransportResponse, SluiceError> {
        self.start_ticker_if_needed();
        if let Some(timeout_ms) = req.timeout_ms {
            let deadline = Duration::from_millis(timeout_ms);
            match tokio::time::timeout(deadline, self.send_stream_inner(req, cancel.clone())).await
            {
                Ok(res) => res,
                Err(_) => {
                    cancel.cancel();
                    Err(SluiceError::Timeout(timeout_ms))
                }
            }
        } else {
            self.send_stream_inner(req, cancel).await
        }
    }

    async fn send_stream_inner(
        self: &Arc<Self>,
        mut req: TransportRequest,
        cancel: CancellationToken,
    ) -> Result<StreamingTransportResponse, SluiceError> {
        let origin = extract_origin(&req.url)?;

        let identity = self.resolve_session_identity(&origin, &req);

        let lane_key = LaneKey::new(origin.clone(), identity.effective_proxy.as_deref());
        self.enforce_header_coherence(&origin, &lane_key, identity.tls_profile, &mut req);

        self.wait_proxy_circuit(identity.effective_proxy.as_deref(), &cancel)
            .await?;

        let permit = match self.aimd.acquire(lane_key.clone(), &cancel).await {
            Ok(p) => p,
            Err(SluiceError::Aborted) => {
                self.telemetry.record_aborted();
                return Err(SluiceError::Aborted);
            }
            Err(e) => return Err(e),
        };

        if identity.explicit_session
            && !self
                .sessions
                .is_generation_active(&identity.session_scope, identity.session_generation)
        {
            return Err(SluiceError::Aborted);
        }

        let ignore_tls = req
            .ignore_tls_errors
            .unwrap_or(self.config.ignore_tls_errors);
        let shard_key = ShardKey {
            proxy_url: identity.effective_proxy.clone(),
            tls_profile: identity.tls_profile,
            session_scope: identity.session_scope.clone(),
            session_generation: identity.session_generation,
            ignore_tls_errors: ignore_tls,
            use_http2: self.config.use_http2,
            rotating_ephemeral: !identity.explicit_session
                && self.config.proxy_mode == ProxyMode::Rotating,
        };
        let lease = self
            .pool
            .get_or_insert_with(shard_key, |k| WreqShardHandle::build(k, &self.config))?;
        let handle = lease.handle.clone();

        let exec_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                self.telemetry.record_aborted();
                return Err(SluiceError::Aborted);
            }
            res = handle.execute_stream(&req, permit, lease, cancel.clone()) => res,
        };

        let (status, resp_headers, final_url, timings, chunks) = match exec_res {
            Ok(ok) => ok,
            Err(SluiceError::ProxyAuthFailed { proxy }) => {
                if let Some(raw_proxy) = identity.effective_proxy.as_deref() {
                    self.proxy_health.record_fault(raw_proxy, Instant::now());
                }
                self.telemetry.record_proxy_error();
                self.telemetry.emit_event(
                    "proxy_auth_failed",
                    &origin,
                    &proxy,
                    "proxy authentication failed".to_string(),
                );
                return Err(SluiceError::ProxyAuthFailed { proxy });
            }
            Err(SluiceError::ProxyError { proxy, message }) => {
                if let Some(raw_proxy) = identity.effective_proxy.as_deref() {
                    self.proxy_health.record_fault(raw_proxy, Instant::now());
                }
                self.telemetry.record_proxy_error();
                self.telemetry
                    .emit_event("proxy_error", &origin, &proxy, message.clone());
                return Err(SluiceError::ProxyError { proxy, message });
            }
            Err(e) => return Err(e),
        };

        let (soft_block_rule, session_retired) = self.record_response_feedback(
            &origin,
            &lane_key,
            &identity,
            status,
            &resp_headers,
            &timings,
        );

        Ok(StreamingTransportResponse {
            status,
            headers: resp_headers,
            final_url,
            session_id: identity.session_scope,
            tls_profile: identity.tls_profile.as_str().to_string(),
            proxy_url: identity.effective_proxy.as_deref().map(redact_proxy_url),
            timings,
            soft_block_rule,
            session_retired,
            chunks,
            cancel,
        })
    }

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.telemetry.snapshot(
            self.sessions.active_count(),
            self.pool.stats(),
            self.aimd.snapshots(),
            self.proxy_health.snapshots(),
        )
    }

    pub async fn close(&self) {
        self.telemetry.emit_tick(&self.metrics_snapshot());
        self.telemetry.stop_ticker();
        let ticker = self.ticker_task.lock().take();
        if let Some(t) = ticker {
            let _ = tokio::time::timeout(Duration::from_millis(250), t).await;
        }
        self.telemetry.flush_and_close().await;
    }
}

fn filter_excluded_proxies(pool: &[String], excluded: &[String]) -> Vec<String> {
    if pool.is_empty() {
        return Vec::new();
    }
    if excluded.is_empty() {
        return pool.to_vec();
    }
    let filtered: Vec<String> = pool
        .iter()
        .filter(|p| {
            let redacted = redact_proxy_url(p);
            !excluded.iter().any(|ex| ex == *p || ex == &redacted)
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        pool.to_vec()
    } else {
        filtered
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn extract_origin(raw_url: &str) -> Result<String, SluiceError> {
    let parsed = Url::parse(raw_url).map_err(|e| SluiceError::InvalidUrl {
        url: raw_url.to_string(),
        reason: e.to_string(),
    })?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(SluiceError::InvalidUrl {
            url: raw_url.to_string(),
            reason: format!("unsupported scheme '{scheme}'"),
        });
    }
    let host = parsed.host_str().ok_or_else(|| SluiceError::InvalidUrl {
        url: raw_url.to_string(),
        reason: "missing host".to_string(),
    })?;
    match parsed.port() {
        Some(p) => Ok(format!("{scheme}://{host}:{p}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

#[cfg(test)]
mod integration_tests;

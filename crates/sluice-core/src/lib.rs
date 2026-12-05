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
mod integration_tests {
    use super::*;
    use crate::config::{AimdConfig, TlsProfile};
    use sluice_sim::{FaultScenario, OriginScenarioConfig, SimConfig, Simulator};

    fn test_req(
        url: String,
        proxy: String,
        session: &str,
        profile: Option<&str>,
    ) -> TransportRequest {
        TransportRequest {
            url,
            method: "GET".into(),
            headers: vec![("x-sluice-session-id".into(), session.into())],
            body: None,
            session_id: Some(session.into()),
            proxy_url: Some(proxy),
            exclude_proxies: Vec::new(),
            tls_profile_hint: profile.map(str::to_string),
            ignore_tls_errors: None,
            timeout_ms: Some(10_000),
        }
    }

    #[tokio::test]
    async fn b1_b2_b3_b4_warm_reuse_sibling_isolation_ja4_coherence_and_retire() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 2,
            origin_count: 2,
            hot_origin_count: 0,
            min_connect_ms: 15,
            max_connect_ms: 15,
            seed: 7,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 5,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            ..EngineConfig::default()
        })
        .expect("engine init");

        let proxy = manifest.proxies[0].url.clone();
        let origin_url = format!("{}/echo", manifest.origins[0].base_url);
        let cancel = CancellationToken::new();

        // B1 + B2: Two sibling sessions share the EXACT same proxy + Chrome136 profile.
        // Both must stay warm simultaneously without evicting each other.
        let mut s1_first_hs = String::new();
        let mut s2_first_hs = String::new();
        for i in 0..8 {
            let r1 = engine
                .send(
                    test_req(origin_url.clone(), proxy.clone(), "s-1", Some("chrome_136")),
                    cancel.clone(),
                )
                .await
                .expect("s-1 req");
            let r2 = engine
                .send(
                    test_req(origin_url.clone(), proxy.clone(), "s-2", Some("chrome_136")),
                    cancel.clone(),
                )
                .await
                .expect("s-2 req");
            assert_eq!(r1.status, 200);
            assert_eq!(r2.status, 200);
            let h1 = r1
                .headers
                .iter()
                .find(|(k, _)| k == "x-sim-handshake-id")
                .unwrap()
                .1
                .clone();
            let h2 = r2
                .headers
                .iter()
                .find(|(k, _)| k == "x-sim-handshake-id")
                .unwrap()
                .1
                .clone();
            if i == 0 {
                s1_first_hs = h1;
                s2_first_hs = h2;
                assert_ne!(
                    s1_first_hs, s2_first_hs,
                    "sessions must have isolated TLS connections"
                );
                assert!(!r1.timings.reused);
                assert!(!r2.timings.reused);
            } else {
                assert_eq!(h1, s1_first_hs, "s-1 must reuse warm H2 socket");
                assert_eq!(h2, s2_first_hs, "s-2 must reuse warm H2 socket");
                assert!(r1.timings.reused);
                assert!(r2.timings.reused);
                assert_eq!(r1.timings.connect_ms, 0.0);
                assert_eq!(r1.timings.tls_ms, 0.0);
            }
        }

        // Verify distinct BoringSSL browser JA4 fingerprints between Chrome136 and Firefox136.
        let r_ff = engine
            .send(
                test_req(
                    origin_url.clone(),
                    proxy.clone(),
                    "s-ff",
                    Some("firefox_136"),
                ),
                cancel.clone(),
            )
            .await
            .expect("firefox req");
        let ja4_ff = r_ff
            .headers
            .iter()
            .find(|(k, _)| k == "x-sim-ja4")
            .unwrap()
            .1
            .clone();
        let stats_before = sim.stats();
        assert_eq!(stats_before.ja4_drift_violations, 0, "B3: zero JA4 drift");
        assert!(
            stats_before.distinct_ja4_hashes.len() >= 2,
            "Chrome and Firefox must emit distinct real JA4 hashes, got {:?}",
            stats_before.distinct_ja4_hashes
        );
        assert!(stats_before.distinct_ja4_hashes.contains(&ja4_ff));

        // B4: Retiring s-1 evicts ONLY s-1; s-2 keeps its warm handshake ID!
        assert!(engine.retire_session("s-1"));
        let r2_after = engine
            .send(
                test_req(origin_url.clone(), proxy.clone(), "s-2", Some("chrome_136")),
                cancel.clone(),
            )
            .await
            .expect("s-2 still warm");
        let h2_after = r2_after
            .headers
            .iter()
            .find(|(k, _)| k == "x-sim-handshake-id")
            .unwrap()
            .1
            .clone();
        assert_eq!(
            h2_after, s2_first_hs,
            "s-2 must stay warm after s-1 retirement"
        );
        assert!(r2_after.timings.reused);

        // Re-using session id "s-1" after retirement opens a brand new TLS handshake.
        let r1_new = engine
            .send(
                test_req(origin_url, proxy, "s-1", Some("chrome_136")),
                cancel,
            )
            .await
            .expect("s-1 re-created");
        let h1_new = r1_new
            .headers
            .iter()
            .find(|(k, _)| k == "x-sim-handshake-id")
            .unwrap()
            .1
            .clone();
        assert_ne!(
            h1_new, s1_first_hs,
            "retired s-1 must establish fresh TLS socket"
        );

        // Algebraic parity check on telemetry snapshot.
        let snap = engine.metrics_snapshot();
        assert_eq!(snap.warm_hits + snap.cold_handshakes, snap.requests_total);
        assert_eq!(snap.requests_total, 19);
        assert_eq!(sim.stats().ja4_drift_violations, 0);
    }

    #[tokio::test]
    async fn b5_b6_cold_handshake_immunity_and_429_sibling_isolation() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 2,
            hot_origin_count: 1,
            min_connect_ms: 120,
            max_connect_ms: 120,
            seed: 99,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Storm429,
                base_ttfb_ms: 10,
                tarpit_ttfb_ms: 600,
                hot_rate_limit_rps: 1.0,
                hot_burst: 1.0,
                retry_after_secs: 1,
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            default_tls_profile: TlsProfile::Chrome136,
            aimd: AimdConfig {
                initial_concurrency_per_lane: 4,
                min_spike_floor_ms: 80.0,
                ..AimdConfig::default()
            },
            ..EngineConfig::default()
        })
        .expect("engine init");

        let proxy = manifest.proxies[0].url.clone();
        let hot_url = format!("{}/page", manifest.origins[0].base_url);
        let healthy_url = format!("{}/page", manifest.origins[1].base_url);
        let cancel = CancellationToken::new();

        // Warm up healthy lane (first request pays 120ms cold proxy setup, > 80ms spike floor!).
        // Law #2: cold setup MUST NOT trip tarpit backoff on origin_ttfb_ms.
        for _ in 0..4 {
            let r = engine
                .send(
                    test_req(healthy_url.clone(), proxy.clone(), "s-ok", None),
                    cancel.clone(),
                )
                .await
                .expect("healthy req");
            assert_eq!(r.status, 200);
        }
        let snap1 = engine.metrics_snapshot();
        assert_eq!(
            snap1.tarpit_backoffs, 0,
            "cold 120ms connect must never trip tarpit"
        );
        let healthy_lane = snap1
            .lanes
            .iter()
            .find(|l| l.origin == manifest.origins[1].base_url)
            .expect("healthy lane");
        assert!(healthy_lane.cwnd >= 5, "healthy lane ramped cleanly past 4");

        // Trigger 429 on hot origin (burst=1, so 2nd rapid request gets 429 Retry-After: 1).
        let _ = engine
            .send(
                test_req(hot_url.clone(), proxy.clone(), "s-hot", None),
                cancel.clone(),
            )
            .await
            .unwrap();
        let r_429 = engine
            .send(
                test_req(hot_url, proxy.clone(), "s-hot", None),
                cancel.clone(),
            )
            .await
            .unwrap();
        assert_eq!(r_429.status, 429);

        // Immediately verify healthy sibling origin over the SAME proxy executes fast (<80ms).
        let t0 = std::time::Instant::now();
        let r_sib = engine
            .send(test_req(healthy_url, proxy, "s-ok", None), cancel)
            .await
            .expect("sibling unaffected");
        assert_eq!(r_sib.status, 200);
        assert!(t0.elapsed() < Duration::from_millis(120));

        let snap2 = engine.metrics_snapshot();
        let hot_lane = snap2
            .lanes
            .iter()
            .find(|l| l.origin == manifest.origins[0].base_url)
            .unwrap();
        let healthy_lane2 = snap2
            .lanes
            .iter()
            .find(|l| l.origin == manifest.origins[1].base_url)
            .unwrap();
        assert_eq!(hot_lane.cwnd, 2, "hot lane halved from 4 -> 2 on 429");
        assert!(hot_lane.cooldown_remaining_ms > 0);
        assert!(healthy_lane2.cwnd >= 5, "healthy sibling cwnd untouched");
        assert_eq!(healthy_lane2.cooldown_remaining_ms, 0);
    }

    #[test]
    fn rejects_invalid_config_fast() {
        let bad = EngineConfig {
            max_pool_memory_mb: 0,
            ..EngineConfig::default()
        };
        assert!(SluiceEngine::new(bad).is_err());

        let bad_aimd = EngineConfig {
            aimd: AimdConfig {
                initial_concurrency_per_lane: 64,
                max_concurrency_per_lane: 32,
                ..AimdConfig::default()
            },
            ..EngineConfig::default()
        };
        assert!(SluiceEngine::new(bad_aimd).is_err());

        // Unwritable trace file fails fast at construction instead of silently discarding.
        let bad_trace = EngineConfig {
            trace_file: Some(std::path::PathBuf::from("/dev/null/cannot-open.jsonl")),
            ..EngineConfig::default()
        };
        assert!(SluiceEngine::new(bad_trace).is_err());
    }

    #[tokio::test]
    async fn sessionless_requests_honour_distinct_proxies_and_end_to_end_timeout() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 2,
            origin_count: 1,
            hot_origin_count: 1,
            min_connect_ms: 5,
            max_connect_ms: 5,
            seed: 11,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Storm429,
                base_ttfb_ms: 2,
                hot_rate_limit_rps: 0.1,
                hot_burst: 1.0,
                retry_after_secs: 10,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            ..EngineConfig::default()
        })
        .expect("engine init");

        let url = format!("{}/page", manifest.origins[0].base_url);
        let p0 = manifest.proxies[0].url.clone();
        let p1 = manifest.proxies[1].url.clone();

        // Sessionless request 1 -> proxy 0, sessionless request 2 -> proxy 1.
        let r0 = engine
            .send(
                TransportRequest {
                    url: url.clone(),
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: None,
                    proxy_url: Some(p0.clone()),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: None,
                    ignore_tls_errors: None,
                    timeout_ms: Some(5_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("req 0");
        assert_eq!(r0.proxy_url.as_deref(), Some(p0.as_str()));

        let r1 = engine
            .send(
                TransportRequest {
                    url: url.clone(),
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: None,
                    proxy_url: Some(p1.clone()),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: None,
                    ignore_tls_errors: None,
                    timeout_ms: Some(5_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("req 1");
        assert_eq!(r1.proxy_url.as_deref(), Some(p1.as_str()));
        // Both proxies were actually hit on the simulator (second request did not inherit p0).
        let stats = sim.stats();
        assert!(stats.per_proxy[0].connect_tunnels_total >= 1);
        assert!(stats.per_proxy[1].connect_tunnels_total >= 1);

        // Next request on p1 hits 10s Retry-After cooldown; end-to-end timeout_ms=50 must fire!
        let t0 = std::time::Instant::now();
        let timed = engine
            .send(
                TransportRequest {
                    url,
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: None,
                    proxy_url: Some(p1),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: None,
                    ignore_tls_errors: None,
                    timeout_ms: Some(50),
                },
                CancellationToken::new(),
            )
            .await;
        assert!(matches!(timed, Err(SluiceError::Timeout(50))));
        assert!(t0.elapsed() < Duration::from_millis(300));
    }

    #[tokio::test]
    async fn b9_b10_b11_streaming_abort_socks5_auth_and_proxy_fault_isolation() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 2,
            origin_count: 2,
            hot_origin_count: 0,
            min_connect_ms: 5,
            max_connect_ms: 5,
            seed: 55,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 2,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            ..EngineConfig::default()
        })
        .expect("engine init");

        // B11: SOCKS5 + RFC 1929 username/password auth round-trip with session coherence.
        let s5_url = manifest.socks5_proxy.auth_url.clone();
        let echo_url = format!("{}/echo", manifest.origins[0].base_url);
        let r_s5 = engine
            .send(
                test_req(
                    echo_url.clone(),
                    s5_url.clone(),
                    "s-socks",
                    Some("chrome_136"),
                ),
                CancellationToken::new(),
            )
            .await
            .expect("socks5 auth request must succeed");
        assert_eq!(r_s5.status, 200);
        assert!(
            sim.socks5_proxy
                .tunnels_total
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
        assert!(
            !r_s5.proxy_url.as_deref().unwrap_or("").contains("secret"),
            "SOCKS5 password must be redacted in response telemetry"
        );

        // Gzip decompression parity check.
        let gz_url = format!("{}/compressed/gzip", manifest.origins[0].base_url);
        let r_gz = engine
            .send(
                test_req(gz_url, manifest.proxies[0].url.clone(), "s-gz", None),
                CancellationToken::new(),
            )
            .await
            .expect("gzip request");
        assert_eq!(std::str::from_utf8(&r_gz.body).unwrap(), "sluice-gzip-ok");

        // B10: Proxy 0 starts returning 502 on CONNECT -> penalises proxy 0 health ONLY,
        // leaving origin cwnd on sibling proxy 1 completely untouched.
        sim.proxy_farm.set_inject_502(0, true);
        let err = engine
            .send(
                test_req(
                    echo_url.clone(),
                    manifest.proxies[0].url.clone(),
                    "s-p0",
                    None,
                ),
                CancellationToken::new(),
            )
            .await;
        assert!(matches!(err, Err(SluiceError::ProxyError { .. })));

        // Healthy request on sibling proxy 1 succeeds at full initial cwnd (>=4).
        let ok_p1 = engine
            .send(
                test_req(echo_url, manifest.proxies[1].url.clone(), "s-p1", None),
                CancellationToken::new(),
            )
            .await
            .expect("sibling proxy unaffected");
        assert_eq!(ok_p1.status, 200);
        let snap = engine.metrics_snapshot();
        assert!(snap.proxy_errors >= 1);
        assert!(snap.proxies.iter().any(|p| p.total_failures >= 1));
        let p1_lane = snap
            .lanes
            .iter()
            .find(|l| l.proxy == manifest.proxies[1].url)
            .expect("sibling lane");
        assert!(p1_lane.cwnd >= 4, "origin cwnd on sibling proxy untouched");

        // B9: 16 MiB streaming download aborted cleanly at ~2 MiB with zero hang.
        let stream_url = format!("{}/stream-mb/16", manifest.origins[1].base_url);
        let cancel = CancellationToken::new();
        let mut s_resp = engine
            .send_stream(
                test_req(
                    stream_url,
                    manifest.proxies[1].url.clone(),
                    "s-stream",
                    None,
                ),
                cancel.clone(),
            )
            .await
            .expect("stream start");
        assert_eq!(s_resp.status, 200);

        let mut received = 0usize;
        while let Some(chunk) = s_resp.chunks.recv().await {
            let bytes = chunk.expect("chunk ok");
            received += bytes.len();
            if received >= 2 * 1024 * 1024 {
                cancel.cancel();
                break;
            }
        }
        assert!(received >= 2 * 1024 * 1024);
        assert!(
            received < 6 * 1024 * 1024,
            "backpressured stream stopped promptly on cancel"
        );
    }

    #[tokio::test]
    async fn paused_backpressured_stream_cancel_releases_single_slot_lane_immediately() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 77,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            aimd: AimdConfig {
                initial_concurrency_per_lane: 1,
                max_concurrency_per_lane: 1,
                ..AimdConfig::default()
            },
            ..EngineConfig::default()
        })
        .expect("engine init");

        let proxy = manifest.proxies[0].url.clone();
        let stream_url = format!("{}/stream-mb/16", manifest.origins[0].base_url);
        let cancel1 = CancellationToken::new();

        // Start 16 MiB stream and pause consumer so the 8-chunk channel fills completely.
        let _retained_resp = engine
            .send_stream(
                test_req(stream_url, proxy.clone(), "s-pause", None),
                cancel1.clone(),
            )
            .await
            .expect("stream started");
        tokio::time::sleep(Duration::from_millis(40)).await;

        cancel1.cancel();

        let echo_url = format!("{}/echo", manifest.origins[0].base_url);
        let r2 = tokio::time::timeout(
            Duration::from_secs(2),
            engine.send(
                test_req(echo_url, proxy, "s-pause", None),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("2nd request on 1-slot lane must not stall")
        .expect("2nd request ok");
        assert_eq!(r2.status, 200);
        drop(_retained_resp);
    }

    #[tokio::test]
    async fn socks5_rejects_wrong_credentials_and_proxy_circuit_enforces_cooldown() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 88,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            ..EngineConfig::default()
        })
        .expect("engine init");

        let url = format!("{}/echo", manifest.origins[0].base_url);

        // Wrong SOCKS5 password MUST be rejected by RFC 1929 auth check.
        let bad_socks = manifest
            .socks5_proxy
            .auth_url
            .replace("secret", "wrongpass");
        let res = engine
            .send(
                test_req(url.clone(), bad_socks, "s-bad-s5", None),
                CancellationToken::new(),
            )
            .await;
        assert!(res.is_err(), "wrong SOCKS5 credentials must fail");
        assert!(
            sim.socks5_proxy
                .auth_failures
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );

        // Open proxy 0 circuit via 502 injection; verify next request waits during cooldown
        // without hitting the simulator while the circuit is open.
        sim.proxy_farm.set_inject_502(0, true);
        let p0 = manifest.proxies[0].url.clone();
        let _ = engine
            .send(
                test_req(url.clone(), p0.clone(), "s-cb", None),
                CancellationToken::new(),
            )
            .await;
        let errs_before = sim.stats().per_proxy[0].connect_errors;

        let timed = engine
            .send(
                TransportRequest {
                    url,
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: Some("s-cb".into()),
                    proxy_url: Some(p0),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: None,
                    ignore_tls_errors: None,
                    timeout_ms: Some(40),
                },
                CancellationToken::new(),
            )
            .await;
        assert!(matches!(timed, Err(SluiceError::Timeout(40))));
        assert_eq!(
            sim.stats().per_proxy[0].connect_errors,
            errs_before,
            "simulator must receive zero new connection attempts during open proxy circuit"
        );
    }

    #[tokio::test]
    async fn v11_header_coherence_guard_and_wire_h2_akamai_fingerprint_audit() {
        use crate::coherence::CoherenceMode;

        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 91,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();
        let url = format!("{}/echo", manifest.origins[0].base_url);
        let proxy = manifest.proxies[0].url.clone();

        // Warn mode: flags mismatch in telemetry without mutating caller headers.
        let warn_engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            header_coherence: CoherenceMode::Warn,
            ..EngineConfig::default()
        })
        .expect("warn engine");

        let resp_warn = warn_engine
            .send(
                TransportRequest {
                    url: url.clone(),
                    method: "GET".into(),
                    headers: vec![
                        ("x-sluice-session-id".into(), "s-warn".into()),
                        ("user-agent".into(), "curl/8.7.1".into()),
                    ],
                    body: None,
                    session_id: Some("s-warn".into()),
                    proxy_url: Some(proxy.clone()),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("chrome_136".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("warn send");
        assert_eq!(resp_warn.status, 200);
        let warn_json: serde_json::Value = serde_json::from_slice(&resp_warn.body).unwrap();
        assert_eq!(warn_json["user_agent"].as_str().unwrap(), "curl/8.7.1");
        assert_eq!(warn_engine.metrics_snapshot().coherence_warnings, 1);
        assert!(
            warn_json["h2_fingerprint"].as_str().is_some(),
            "simulator must parse wire H2 Akamai SETTINGS|WINDOW_UPDATE fingerprint"
        );

        // Enforce mode: strips mismatched Firefox UA & stale Sec-CH-UA on Chrome136,
        // and strips leaked Sec-CH-UA on Firefox136 so wreq-util emits profile-exact defaults.
        let enforce_engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            header_coherence: CoherenceMode::Enforce,
            ..EngineConfig::default()
        })
        .expect("enforce engine");

        let resp_chrome = enforce_engine
            .send(
                TransportRequest {
                    url: url.clone(),
                    method: "GET".into(),
                    headers: vec![
                        ("x-sluice-session-id".into(), "s-chrome-heal".into()),
                        (
                            "user-agent".into(),
                            "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0"
                                .into(),
                        ),
                        ("sec-ch-ua".into(), r#""Chromium";v="120""#.into()),
                    ],
                    body: None,
                    session_id: Some("s-chrome-heal".into()),
                    proxy_url: Some(proxy.clone()),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("chrome_136".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("chrome enforce send");
        let chrome_json: serde_json::Value = serde_json::from_slice(&resp_chrome.body).unwrap();
        assert!(
            chrome_json["user_agent"]
                .as_str()
                .unwrap()
                .contains("Chrome/136"),
            "healed Chrome136 request must carry Chrome/136 UA, got: {}",
            chrome_json["user_agent"]
        );
        assert!(
            chrome_json["sec_ch_ua"].as_str().unwrap().contains("136"),
            "healed Chrome136 request must carry v=136 Sec-CH-UA, got: {}",
            chrome_json["sec_ch_ua"]
        );

        let resp_ff = enforce_engine
            .send(
                TransportRequest {
                    url,
                    method: "GET".into(),
                    headers: vec![
                        ("x-sluice-session-id".into(), "s-ff-heal".into()),
                        ("sec-ch-ua".into(), r#""Chromium";v="136""#.into()),
                        ("sec-ch-ua-platform".into(), r#""macOS""#.into()),
                    ],
                    body: None,
                    session_id: Some("s-ff-heal".into()),
                    proxy_url: Some(proxy),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("firefox_136".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("firefox enforce send");
        let ff_json: serde_json::Value = serde_json::from_slice(&resp_ff.body).unwrap();
        assert_eq!(
            ff_json["sec_ch_ua"].as_str().unwrap(),
            "",
            "Firefox136 must not leak Sec-CH-UA client hints on the wire"
        );
        assert_eq!(ff_json["sec_ch_ua_platform"].as_str().unwrap(), "");
        assert_eq!(enforce_engine.metrics_snapshot().coherence_warnings, 2);

        let sim_stats = sim.stats();
        assert_eq!(sim_stats.ja4_drift_violations, 0);
        assert_eq!(sim_stats.h2_drift_violations, 0);
        assert!(
            sim_stats.distinct_h2_fingerprints.len() >= 2,
            "Chrome136 and Firefox136 must produce distinct wire H2 Akamai fingerprints: {:?}",
            sim_stats.distinct_h2_fingerprints
        );
    }

    #[tokio::test]
    async fn v11_soft_block_feeds_isolated_aimd_and_optional_session_retirement() {
        use crate::soft_block::{SoftBlockConfig, SoftBlockRule};

        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 2,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 92,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();
        let proxy = manifest.proxies[0].url.clone();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            soft_block: SoftBlockConfig {
                enabled: true,
                use_default_rules: true,
                custom_rules: vec![SoftBlockRule {
                    name: "custom_waf_header".into(),
                    status: Some(403),
                    header_name: "x-custom-waf".into(),
                    header_value_contains: Some("blocked".into()),
                }],
                retire_session_on_match: true,
                cooldown_ms: Some(300),
            },
            ..EngineConfig::default()
        })
        .expect("engine init");

        // Warm sibling origin 1 on the same proxy first.
        let ok_o1 = engine
            .send(
                test_req(
                    format!("{}/echo", manifest.origins[1].base_url),
                    proxy.clone(),
                    "s-keep",
                    None,
                ),
                CancellationToken::new(),
            )
            .await
            .expect("origin 1 ok");
        assert_eq!(ok_o1.status, 200);
        assert!(ok_o1.soft_block_rule.is_none());

        // Hit origin 0 with a stealth 200 OK Cloudflare challenge on session `s-burn`.
        let sb_resp = engine
            .send(
                test_req(
                    format!(
                        "{}/soft-block?provider=cloudflare&status=200",
                        manifest.origins[0].base_url
                    ),
                    proxy.clone(),
                    "s-burn",
                    None,
                ),
                CancellationToken::new(),
            )
            .await
            .expect("soft-block response");
        assert_eq!(sb_resp.status, 200);
        assert_eq!(
            sb_resp.soft_block_rule.as_deref(),
            Some("cloudflare_challenge")
        );

        let snap = engine.metrics_snapshot();
        assert_eq!(snap.soft_blocks, 1);
        // Only `s-burn` was retired; `s-keep` stays active!
        assert_eq!(snap.active_sessions, 1);

        let lane0 = snap
            .lanes
            .iter()
            .find(|l| l.origin == manifest.origins[0].base_url)
            .expect("lane0");
        let lane1 = snap
            .lanes
            .iter()
            .find(|l| l.origin == manifest.origins[1].base_url)
            .expect("lane1");
        assert_eq!(
            lane0.cwnd, 2,
            "soft-block must halve cwnd (4 -> 2) on origin 0"
        );
        assert_eq!(lane0.soft_blocks, 1);
        assert_eq!(
            lane0.count_2xx, 1,
            "observed HTTP 200 status counter stays in algebraic parity with global status_2xx"
        );
        assert_eq!(snap.status_2xx, lane0.count_2xx + lane1.count_2xx);
        assert!(sb_resp.session_retired);
        assert!(lane0.cooldown_remaining_ms > 0);
        assert!(
            lane1.cwnd >= 4,
            "sibling origin on same proxy must remain untouched"
        );
        assert_eq!(lane1.cooldown_remaining_ms, 0);

        // Also prove custom soft-block rule matches on origin 1.
        let custom_resp = engine
            .send(
                test_req(
                    format!(
                        "{}/soft-block?provider=custom&status=403",
                        manifest.origins[1].base_url
                    ),
                    proxy,
                    "s-keep",
                    None,
                ),
                CancellationToken::new(),
            )
            .await
            .expect("custom soft-block");
        assert_eq!(custom_resp.status, 403);
        assert_eq!(
            custom_resp.soft_block_rule.as_deref(),
            Some("custom_waf_header")
        );
        assert_eq!(engine.metrics_snapshot().soft_blocks, 2);
    }

    #[tokio::test]
    async fn v11_p2c_proxy_router_picks_healthy_proxy_on_birth_and_pins_session() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 3,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 40,
            seed: 93,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();
        let url = format!("{}/echo", manifest.origins[0].base_url);
        let pool: Vec<String> = manifest.proxies.iter().map(|p| p.url.clone()).collect();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            proxy_pool: pool.clone(),
            ..EngineConfig::default()
        })
        .expect("engine init");

        // Trip proxy 0 into OpenCircuit via explicit 502 faults.
        sim.proxy_farm.set_inject_502(0, true);
        for _ in 0..2 {
            let _ = engine
                .send(
                    test_req(url.clone(), pool[0].clone(), "s-probe-dead", None),
                    CancellationToken::new(),
                )
                .await;
        }
        // Record healthy RTT baselines on proxies 1 and 2.
        for (idx, sid) in [(1, "s-warm-1"), (2, "s-warm-2")] {
            let r = engine
                .send(
                    test_req(url.clone(), pool[idx].clone(), sid, None),
                    CancellationToken::new(),
                )
                .await
                .expect("warm proxy ok");
            assert_eq!(r.status, 200);
        }

        // Now spawn 8 new sessions WITHOUT passing proxy_url -> P2C must avoid open-circuit
        // proxy 0 and pin each session's chosen proxy immutably across subsequent requests.
        for i in 0..8 {
            let sid = format!("s-p2c-{i}");
            let r1 = engine
                .send(
                    TransportRequest {
                        url: url.clone(),
                        method: "GET".into(),
                        headers: vec![("x-sluice-session-id".into(), sid.clone())],
                        body: None,
                        session_id: Some(sid.clone()),
                        proxy_url: None,
                        exclude_proxies: Vec::new(),
                        tls_profile_hint: None,
                        ignore_tls_errors: None,
                        timeout_ms: Some(10_000),
                    },
                    CancellationToken::new(),
                )
                .await
                .expect("p2c req 1 ok");
            assert_eq!(r1.status, 200);
            let chosen = r1.proxy_url.clone().expect("p2c selected proxy");
            assert_ne!(chosen, pool[0], "P2C must exclude open-circuit proxy 0");

            // Second request on the same session must stay pinned to the exact same proxy (Law #1).
            let r2 = engine
                .send(
                    TransportRequest {
                        url: url.clone(),
                        method: "GET".into(),
                        headers: vec![("x-sluice-session-id".into(), sid.clone())],
                        body: None,
                        session_id: Some(sid),
                        proxy_url: None,
                        exclude_proxies: Vec::new(),
                        tls_profile_hint: None,
                        ignore_tls_errors: None,
                        timeout_ms: Some(10_000),
                    },
                    CancellationToken::new(),
                )
                .await
                .expect("p2c req 2 ok");
            assert_eq!(r2.proxy_url.as_deref(), Some(chosen.as_str()));
            assert!(
                r2.timings.reused,
                "2nd request on pinned P2C session must reuse warm H2 pipe"
            );
        }

        let snap = engine.metrics_snapshot();
        assert!(
            snap.proxies.iter().any(|p| p.ewma_connect_ms > 0.0),
            "healthy proxies must record non-zero cold connect EWMA"
        );
    }

    #[tokio::test]
    async fn v11_forced_h2_goaway_rolls_over_transparently_for_idempotent_get() {
        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 94,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            ..EngineConfig::default()
        })
        .expect("engine init");

        // Request 1 warms HTTP/2 Connection #1 on the dedicated GOAWAY fixture.
        let r1 = engine
            .send(
                TransportRequest {
                    url: format!("{}/warm", manifest.goaway_url),
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: Some("s-goaway".into()),
                    proxy_url: None,
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("chrome_136".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("warm req ok");
        assert_eq!(r1.status, 200);
        let j1: serde_json::Value = serde_json::from_slice(&r1.body).unwrap();
        assert_eq!(j1["conn_id"], 1);
        assert_eq!(r1.timings.http_version, "h2");

        // Request 2 hits `/trigger-goaway` on warm Connection #1 -> server sends real HTTP/2 GOAWAY
        // before headers -> Sluice transparently rolls over onto Connection #2 and returns 200 OK.
        let r2 = engine
            .send(
                TransportRequest {
                    url: format!("{}/trigger-goaway", manifest.goaway_url),
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: Some("s-goaway".into()),
                    proxy_url: None,
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("chrome_136".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("idempotent GET must survive forced H2 GOAWAY via single rollover");
        assert_eq!(r2.status, 200);
        assert_eq!(r2.timings.http_version, "h2");
        let j2: serde_json::Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(j2["conn_id"], 2);
        assert_eq!(j2["rolled_over"], true);
        assert_eq!(sim.stats().goaway_drops_injected, 1);
    }

    #[test]
    fn v11_config_validation_rejects_bad_proxy_pool_and_preserves_serde_compat() {
        // Legacy serialized EngineConfig without v1.1 fields must deserialize cleanly.
        let legacy_json = serde_json::json!({
            "max_pool_memory_mb": 128,
            "estimated_shard_memory_kb": 512,
            "pool_idle_timeout_secs": 90,
            "default_tls_profile": "chrome_136",
            "use_http2": true,
            "ignore_tls_errors": false,
            "extra_ca_pem": null,
            "aimd": AimdConfig::default(),
            "trace_file": null,
            "trace_interval_ms": 250
        });
        let parsed: EngineConfig =
            serde_json::from_value(legacy_json).expect("legacy EngineConfig serde compat");
        assert!(parsed.validate().is_ok());

        // Whitespace or malformed proxy_pool entries fail fast on validation.
        let blank_cfg = EngineConfig {
            proxy_pool: vec!["   ".into()],
            ..EngineConfig::default()
        };
        assert!(matches!(
            SluiceEngine::new(blank_cfg),
            Err(SluiceError::InvalidConfig(_))
        ));

        let malformed_cfg = EngineConfig {
            proxy_pool: vec!["://not-a-proxy".into()],
            ..EngineConfig::default()
        };
        assert!(matches!(
            SluiceEngine::new(malformed_cfg),
            Err(SluiceError::InvalidConfig(_))
        ));
    }

    #[test]
    fn v11_generation_guarded_retire_never_evicts_replacement_generation() {
        let reg = SessionRegistry::new();
        let b1 = reg.resolve_or_bind(
            "s-race",
            Some("http://127.0.0.1:9001"),
            None,
            TlsProfile::Chrome136,
        );
        assert!(reg.retire_if_generation("s-race", b1.generation).is_some());

        // Replacement session rebinds under the same ID with generation 2.
        let b2 = reg.resolve_or_bind(
            "s-race",
            Some("http://127.0.0.1:9002"),
            None,
            TlsProfile::Chrome136,
        );
        assert!(b2.generation > b1.generation);

        // Late soft-block from generation 1 must NOT retire generation 2.
        assert!(reg.retire_if_generation("s-race", b1.generation).is_none());
        assert!(reg.is_generation_active("s-race", b2.generation));
    }

    #[tokio::test]
    async fn v12_origin_aware_p2c_routes_around_per_site_block_while_preserving_healthy_site() {
        use crate::soft_block::SoftBlockConfig;

        let sim = Simulator::start(SimConfig {
            proxy_count: 2,
            origin_count: 2,
            hot_origin_count: 0,
            min_connect_ms: 3,
            max_connect_ms: 3,
            seed: 121,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();
        let pool: Vec<String> = manifest.proxies.iter().map(|p| p.url.clone()).collect();
        let o0 = manifest.origins[0].base_url.clone();
        let o1 = manifest.origins[1].base_url.clone();

        let engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            proxy_pool: pool.clone(),
            soft_block: SoftBlockConfig {
                enabled: true,
                cooldown_ms: Some(5_000),
                ..SoftBlockConfig::default()
            },
            ..EngineConfig::default()
        })
        .expect("engine init");

        // Trigger a 5s soft-block cooldown ONLY on (origin0, proxy0).
        let sb = engine
            .send(
                test_req(
                    format!("{o0}/soft-block?provider=cloudflare&status=200"),
                    pool[0].clone(),
                    "s-burnt-o0",
                    None,
                ),
                CancellationToken::new(),
            )
            .await
            .expect("soft-block ok");
        assert_eq!(sb.soft_block_rule.as_deref(), Some("cloudflare_challenge"));

        // New requests to origin0 (both new sessions & sessionless) MUST steer onto proxy1!
        for i in 0..6 {
            let sid = format!("s-fresh-o0-{i}");
            let r = engine
                .send(
                    TransportRequest {
                        url: format!("{o0}/echo"),
                        method: "GET".into(),
                        headers: vec![],
                        body: None,
                        session_id: Some(sid),
                        proxy_url: None,
                        exclude_proxies: Vec::new(),
                        tls_profile_hint: None,
                        ignore_tls_errors: None,
                        timeout_ms: Some(2_000),
                    },
                    CancellationToken::new(),
                )
                .await
                .expect("origin0 routed to clean proxy1");
            assert_eq!(
                r.proxy_url.as_deref(),
                Some(pool[1].as_str()),
                "origin0 must route around cooled-down proxy0 onto clean proxy1"
            );
        }

        // Meanwhile, proxy0 is still 100% healthy for origin1! Make proxy0 faster than proxy1
        // so P2C actively selects proxy0 for origin1.
        engine.proxy_health.record_success(&pool[0], Some(2.0));
        engine.proxy_health.record_success(&pool[1], Some(80.0));
        let r_o1 = engine
            .send(
                TransportRequest {
                    url: format!("{o1}/echo"),
                    method: "GET".into(),
                    headers: vec![],
                    body: None,
                    session_id: Some("s-healthy-o1".into()),
                    proxy_url: None,
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: None,
                    ignore_tls_errors: None,
                    timeout_ms: Some(2_000),
                },
                CancellationToken::new(),
            )
            .await
            .expect("origin1 ok");
        assert_eq!(
            r_o1.proxy_url.as_deref(),
            Some(pool[0].as_str()),
            "origin1 must still happily use proxy0 even while (origin0, proxy0) is cooled down"
        );
    }

    #[tokio::test]
    async fn v12_auto_tls_profile_mix_max_queue_wait_fail_fast_and_rotating_proxy_mode() {
        use crate::config::TlsProfileSelection;
        use std::collections::HashSet;

        let sim = Simulator::start(SimConfig {
            proxy_count: 1,
            origin_count: 1,
            hot_origin_count: 0,
            min_connect_ms: 2,
            max_connect_ms: 2,
            seed: 122,
            origin_config: OriginScenarioConfig {
                scenario: FaultScenario::Clean,
                base_ttfb_ms: 1,
                ..OriginScenarioConfig::default()
            },
        })
        .await
        .expect("sim start");
        let manifest = sim.manifest();
        let o0 = manifest.origins[0].base_url.clone();
        let p0 = manifest.proxies[0].url.clone();

        // 1. Auto weighted browser profile mix produces diverse real JA4s with 0 drift.
        let auto_engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            tls_profiles: Some(TlsProfileSelection::Auto),
            ..EngineConfig::default()
        })
        .expect("auto engine");

        let mut seen_profiles = HashSet::new();
        for i in 0..16 {
            let sid = format!("auto-s-{i}");
            let r1 = auto_engine
                .send(
                    test_req(format!("{o0}/echo"), p0.clone(), &sid, None),
                    CancellationToken::new(),
                )
                .await
                .expect("auto r1");
            let r2 = auto_engine
                .send(
                    test_req(format!("{o0}/echo"), p0.clone(), &sid, None),
                    CancellationToken::new(),
                )
                .await
                .expect("auto r2");
            assert_eq!(
                r1.tls_profile, r2.tls_profile,
                "auto profile must lock per session"
            );
            seen_profiles.insert(r1.tls_profile);
        }
        assert!(
            seen_profiles.len() >= 3,
            "Auto mix across 16 sessions should span >=3 browser profiles, got: {seen_profiles:?}"
        );
        assert_eq!(sim.stats().ja4_drift_violations, 0);
        assert_eq!(sim.stats().h2_drift_violations, 0);

        // 2. max_queue_wait_ms fails fast with LaneCooldown instead of blocking on long Retry-After.
        let fast_fail_engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            aimd: AimdConfig {
                max_queue_wait_ms: Some(150),
                ..AimdConfig::default()
            },
            ..EngineConfig::default()
        })
        .expect("fast fail engine");
        let lane = LaneKey::new(o0.clone(), Some(&p0));
        fast_fail_engine
            .aimd
            .record_rate_limit(&lane, 429, Some("10"), false);

        let t0 = Instant::now();
        let err = fast_fail_engine
            .send(
                test_req(format!("{o0}/echo"), p0.clone(), "s-ff", None),
                CancellationToken::new(),
            )
            .await
            .expect_err("must fail fast with LaneCooldown");
        assert!(matches!(err, SluiceError::LaneCooldown { .. }));
        assert_eq!(err.error_code(), "LANE_COOLDOWN");
        assert!(t0.elapsed() < Duration::from_millis(120));

        // 3. ProxyMode::Rotating disables idle connection reuse for sessionless traffic only.
        let rotating_engine = SluiceEngine::new(EngineConfig {
            extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
            proxy_mode: ProxyMode::Rotating,
            ..EngineConfig::default()
        })
        .expect("rotating engine");
        let hs_before = sim.stats().tls_handshakes_total;
        for _ in 0..3 {
            let r = rotating_engine
                .send(
                    TransportRequest {
                        url: format!("{o0}/echo"),
                        method: "GET".into(),
                        headers: vec![],
                        body: None,
                        session_id: None,
                        proxy_url: Some(p0.clone()),
                        exclude_proxies: Vec::new(),
                        tls_profile_hint: Some("chrome_136".into()),
                        ignore_tls_errors: None,
                        timeout_ms: Some(5_000),
                    },
                    CancellationToken::new(),
                )
                .await
                .expect("rotating sessionless ok");
            assert_eq!(r.status, 200);
        }
        let hs_after = sim.stats().tls_handshakes_total;
        assert_eq!(
            hs_after - hs_before,
            3,
            "ProxyMode::Rotating must open a fresh connection on every sessionless request"
        );
    }

    #[test]
    fn v12_credential_distinguished_proxy_routes_keep_isolated_lanes_and_redacted_telemetry() {
        let ctrl = AimdController::new(AimdConfig::default());
        let reg = ProxyHealthRegistry::new();
        let now = Instant::now();
        let (u1, u2, pw) = ("sess_alpha", "sess_beta", "tok_value");
        let p1 = format!("http://{u1}:{pw}@gate.sluice.test:7000");
        let p2 = format!("http://{u2}:{pw}@gate.sluice.test:7000");

        // Rate-limiting p1 on origin A must NOT mark p2 unavailable on origin A.
        let k1 = LaneKey::new("https://origin-a.test", Some(&p1));
        ctrl.record_rate_limit(&k1, 429, Some("10"), false);

        let (ready1, _) = ctrl.lane_routing_penalty("https://origin-a.test", &p1, now);
        let (ready2, _) = ctrl.lane_routing_penalty("https://origin-a.test", &p2, now);
        assert!(!ready1, "rate-limited credential route p1 must cool down");
        assert!(
            ready2,
            "sibling credential route p2 on same gateway host must remain ready"
        );

        // Proxy health also isolates p1 vs p2 while redacting credentials from snapshots.
        reg.record_fault(&p1, now);
        reg.record_fault(&p1, now);
        assert!(reg.cooldown_remaining(&p1, now) > Duration::ZERO);
        assert_eq!(reg.cooldown_remaining(&p2, now), Duration::ZERO);
        for snap in reg.snapshots() {
            assert!(!snap.proxy.contains(u1) && !snap.proxy.contains(pw));
        }
    }
}

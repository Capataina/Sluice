use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use napi::bindgen_prelude::*;
use napi_derive::napi;
use sluice_core::SluiceEngine;
use sluice_core::coherence::CoherenceMode;
use sluice_core::config::{AimdConfig, EngineConfig, ProxyMode, TlsProfile, TlsProfileSelection};
use sluice_core::error::SluiceError;
use sluice_core::proxy_health::ProxyHealthState;
use sluice_core::soft_block::{SoftBlockConfig, SoftBlockRule};
use sluice_core::substrate::TransportRequest;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

#[napi(object)]
pub struct NativeAimdConfig {
    pub initial_concurrency_per_lane: Option<u32>,
    pub min_concurrency_per_lane: Option<u32>,
    pub max_concurrency_per_lane: Option<u32>,
    pub decrease_factor: Option<f64>,
    pub ttfb_spike_multiplier: Option<f64>,
    pub ewma_alpha: Option<f64>,
    pub min_ewma_samples: Option<u32>,
    pub min_spike_floor_ms: Option<f64>,
    pub default_retry_after_ms: Option<u32>,
    pub max_retry_after_secs: Option<u32>,
    pub max_queue_wait_ms: Option<u32>,
}

#[napi(object)]
pub struct NativeSoftBlockRule {
    pub name: String,
    pub status: Option<u16>,
    pub header_name: String,
    pub header_value_contains: Option<String>,
}

#[napi(object)]
pub struct NativeSoftBlockConfig {
    pub enabled: Option<bool>,
    pub use_default_rules: Option<bool>,
    pub custom_rules: Option<Vec<NativeSoftBlockRule>>,
    pub retire_session_on_match: Option<bool>,
    pub cooldown_ms: Option<u32>,
}

#[napi(object)]
pub struct NativeEngineConfig {
    pub max_pool_memory_mb: Option<u32>,
    pub estimated_shard_memory_kb: Option<u32>,
    pub pool_idle_timeout_secs: Option<u32>,
    pub default_tls_profile: Option<String>,
    pub tls_profiles: Option<Vec<String>>,
    pub use_http2: Option<bool>,
    pub ignore_tls_errors: Option<bool>,
    pub extra_ca_pem: Option<String>,
    pub proxies: Option<Vec<String>>,
    pub proxy_mode: Option<String>,
    pub header_coherence: Option<String>,
    pub soft_block: Option<NativeSoftBlockConfig>,
    pub aimd: Option<NativeAimdConfig>,
    pub trace_file: Option<String>,
    pub trace_interval_ms: Option<u32>,
}

#[napi(object)]
pub struct NativeHeader {
    pub name: String,
    pub value: String,
}

#[napi(object)]
pub struct NativeRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<NativeHeader>,
    pub body: Option<Buffer>,
    pub session_id: Option<String>,
    pub proxy_url: Option<String>,
    pub exclude_proxies: Option<Vec<String>>,
    pub tls_profile_hint: Option<String>,
    pub ignore_tls_errors: Option<bool>,
    pub timeout_ms: Option<u32>,
    pub request_id: Option<String>,
}

#[napi(object)]
pub struct NativeTimings {
    pub connect_ms: f64,
    pub tls_ms: f64,
    pub origin_ttfb_ms: f64,
    pub total_ms: f64,
    pub reused: bool,
    pub http_version: String,
}

#[napi(object)]
pub struct NativeResponse {
    pub status: u16,
    pub headers: Vec<NativeHeader>,
    pub body: Buffer,
    pub final_url: String,
    pub session_id: String,
    pub tls_profile: String,
    pub proxy_url: Option<String>,
    pub timings: NativeTimings,
    pub soft_block_rule: Option<String>,
    pub session_retired: bool,
}

#[napi(object)]
pub struct NativeLaneMetrics {
    pub origin: String,
    pub proxy: String,
    pub cwnd: u32,
    pub inflight: u32,
    pub queued: u32,
    pub ewma_ttfb_ms: f64,
    pub cooldown_remaining_ms: f64,
    #[napi(js_name = "count2xx")]
    pub count_2xx: f64,
    pub count_429: f64,
    pub count_503: f64,
    pub tarpit_backoffs: f64,
    pub soft_blocks: f64,
}

#[napi(object)]
pub struct NativeProxyHealth {
    pub proxy: String,
    pub state: String,
    pub consecutive_failures: u32,
    pub total_failures: f64,
    pub cooldown_remaining_ms: f64,
    pub ewma_connect_ms: f64,
}

#[napi(object)]
pub struct NativeMetricsSnapshot {
    pub timestamp_ms: f64,
    pub elapsed_ms: f64,
    pub requests_total: f64,
    pub warm_hits: f64,
    pub cold_handshakes: f64,
    pub reuse_ratio: f64,
    #[napi(js_name = "status2xx")]
    pub status_2xx: f64,
    pub status_429: f64,
    pub status_503: f64,
    pub tarpit_backoffs: f64,
    pub soft_blocks: f64,
    pub coherence_warnings: f64,
    pub proxy_errors: f64,
    pub aborted_total: f64,
    pub active_sessions: u32,
    pub active_shards: u32,
    pub pinned_shards: u32,
    pub evicted_shards: f64,
    pub retired_shards: f64,
    pub est_pool_memory_bytes: f64,
    pub origin_ttfb_p50_ms: f64,
    pub origin_ttfb_p95_ms: f64,
    pub origin_ttfb_p99_ms: f64,
    pub cold_setup_p95_ms: f64,
    pub dropped_trace_events: f64,
    pub trace_write_errors: f64,
    pub lanes: Vec<NativeLaneMetrics>,
    pub proxies: Vec<NativeProxyHealth>,
}

/// Backpressured native response body reader backing JS Web `ReadableStream<Uint8Array>`.
#[napi]
pub struct SluiceNativeStream {
    rx: Arc<AsyncMutex<mpsc::Receiver<std::result::Result<Bytes, SluiceError>>>>,
    cancel: CancellationToken,
}

#[napi]
impl SluiceNativeStream {
    #[napi]
    pub async fn next_chunk(&self) -> Result<Option<Buffer>> {
        if self.cancel.is_cancelled() {
            return Err(map_err(SluiceError::Aborted));
        }
        let mut rx = self.rx.lock().await;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(map_err(SluiceError::Aborted)),
            item = rx.recv() => match item {
                // Pass `&[u8]` so N-API allocates inside V8's managed pool (fast minor-GC
                // reclamation) rather than external buffers that defer collection until major GC.
                Some(Ok(bytes)) => Ok(Some(Buffer::from(bytes.as_ref()))),
                Some(Err(err)) => Err(map_err(err)),
                None => Ok(None),
            }
        }
    }

    #[napi]
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

#[napi]
pub struct NativeStreamResponse {
    pub status: u16,
    headers: Vec<NativeHeader>,
    pub final_url: String,
    pub session_id: String,
    pub tls_profile: String,
    pub proxy_url: Option<String>,
    pub soft_block_rule: Option<String>,
    pub session_retired: bool,
    timings: NativeTimings,
    stream: Option<SluiceNativeStream>,
}

#[napi]
impl NativeStreamResponse {
    #[napi(getter)]
    pub fn headers(&self) -> Vec<NativeHeader> {
        self.headers
            .iter()
            .map(|h| NativeHeader {
                name: h.name.clone(),
                value: h.value.clone(),
            })
            .collect()
    }

    #[napi(getter)]
    pub fn timings(&self) -> NativeTimings {
        NativeTimings {
            connect_ms: self.timings.connect_ms,
            tls_ms: self.timings.tls_ms,
            origin_ttfb_ms: self.timings.origin_ttfb_ms,
            total_ms: self.timings.total_ms,
            reused: self.timings.reused,
            http_version: self.timings.http_version.clone(),
        }
    }

    #[napi]
    pub fn take_stream(&mut self) -> Option<SluiceNativeStream> {
        self.stream.take()
    }
}

struct InflightTokenGuard {
    map: Arc<DashMap<String, CancellationToken>>,
    key: Option<String>,
}

impl Drop for InflightTokenGuard {
    fn drop(&mut self) {
        if let Some(k) = &self.key {
            self.map.remove(k);
        }
    }
}

#[napi]
pub struct SluiceNativeClient {
    engine: Arc<SluiceEngine>,
    inflight_tokens: Arc<DashMap<String, CancellationToken>>,
}

#[napi]
impl SluiceNativeClient {
    #[napi(constructor)]
    pub fn new(config: Option<NativeEngineConfig>) -> Result<Self> {
        let mut cfg = EngineConfig::default();
        if let Some(c) = config {
            if let Some(v) = c.max_pool_memory_mb {
                cfg.max_pool_memory_mb = v as usize;
            }
            if let Some(v) = c.estimated_shard_memory_kb {
                cfg.estimated_shard_memory_kb = v as usize;
            }
            if let Some(v) = c.pool_idle_timeout_secs {
                cfg.pool_idle_timeout_secs = v as u64;
            }
            if let Some(p) = c.default_tls_profile {
                cfg.default_tls_profile =
                    TlsProfile::resolve_deterministic(Some(&p), "default", TlsProfile::Chrome136);
            }
            if let Some(list) = c.tls_profiles {
                if list.len() == 1 && list[0].eq_ignore_ascii_case("auto") {
                    cfg.tls_profiles = Some(TlsProfileSelection::Auto);
                } else {
                    let mut parsed = Vec::with_capacity(list.len());
                    for item in &list {
                        let resolved = parse_concrete_profile(item).ok_or_else(|| {
                            map_err(SluiceError::InvalidConfig(format!(
                                "invalid tlsProfiles entry '{item}'"
                            )))
                        })?;
                        parsed.push(resolved);
                    }
                    cfg.tls_profiles = Some(TlsProfileSelection::List(parsed));
                }
            }
            if let Some(v) = c.use_http2 {
                cfg.use_http2 = v;
            }
            if let Some(v) = c.ignore_tls_errors {
                cfg.ignore_tls_errors = v;
            }
            if let Some(pem) = c.extra_ca_pem {
                cfg.extra_ca_pem = Some(pem);
            }
            if let Some(proxies) = c.proxies {
                cfg.proxy_pool = proxies;
            }
            if let Some(pm) = c.proxy_mode {
                cfg.proxy_mode = ProxyMode::parse(&pm).ok_or_else(|| {
                    map_err(SluiceError::InvalidConfig(format!(
                        "invalid proxyMode '{pm}' (expected 'sticky' or 'rotating')"
                    )))
                })?;
            }
            if let Some(mode) = c.header_coherence {
                cfg.header_coherence = CoherenceMode::parse(&mode).ok_or_else(|| {
                    map_err(SluiceError::InvalidConfig(format!(
                        "invalid headerCoherence '{mode}' (expected 'off', 'warn', or 'enforce')"
                    )))
                })?;
            }
            if let Some(sb) = c.soft_block {
                let mut soft = SoftBlockConfig::default();
                if let Some(v) = sb.enabled {
                    soft.enabled = v;
                }
                if let Some(v) = sb.use_default_rules {
                    soft.use_default_rules = v;
                }
                if let Some(v) = sb.retire_session_on_match {
                    soft.retire_session_on_match = v;
                }
                if let Some(v) = sb.cooldown_ms {
                    soft.cooldown_ms = Some(u64::from(v));
                }
                if let Some(rules) = sb.custom_rules {
                    soft.custom_rules = rules
                        .into_iter()
                        .map(|r| SoftBlockRule {
                            name: r.name,
                            status: r.status,
                            header_name: r.header_name,
                            header_value_contains: r.header_value_contains,
                        })
                        .collect();
                }
                cfg.soft_block = soft;
            }
            if let Some(path) = c.trace_file {
                cfg.trace_file = Some(PathBuf::from(path));
            }
            if let Some(v) = c.trace_interval_ms {
                cfg.trace_interval_ms = v as u64;
            }
            if let Some(a) = c.aimd {
                let mut aimd = AimdConfig::default();
                if let Some(v) = a.initial_concurrency_per_lane {
                    aimd.initial_concurrency_per_lane = v as usize;
                }
                if let Some(v) = a.min_concurrency_per_lane {
                    aimd.min_concurrency_per_lane = v as usize;
                }
                if let Some(v) = a.max_concurrency_per_lane {
                    aimd.max_concurrency_per_lane = v as usize;
                }
                if let Some(v) = a.decrease_factor {
                    aimd.decrease_factor = v;
                }
                if let Some(v) = a.ttfb_spike_multiplier {
                    aimd.ttfb_spike_multiplier = v;
                }
                if let Some(v) = a.ewma_alpha {
                    aimd.ewma_alpha = v;
                }
                if let Some(v) = a.min_ewma_samples {
                    aimd.min_ewma_samples = v as u64;
                }
                if let Some(v) = a.min_spike_floor_ms {
                    aimd.min_spike_floor_ms = v;
                }
                if let Some(v) = a.default_retry_after_ms {
                    aimd.default_retry_after_ms = v as u64;
                }
                if let Some(v) = a.max_retry_after_secs {
                    aimd.max_retry_after_secs = v as u64;
                }
                if let Some(v) = a.max_queue_wait_ms {
                    aimd.max_queue_wait_ms = Some(u64::from(v));
                }
                cfg.aimd = aimd;
            }
        }

        let engine = SluiceEngine::new(cfg).map_err(map_err)?;
        Ok(Self {
            engine,
            inflight_tokens: Arc::new(DashMap::new()),
        })
    }

    /// Synchronously registers a cancellation token before invoking async `send()`,
    /// eliminating the race window where `abortRequest()` fires before Tokio polls `send()`.
    #[napi]
    pub fn register_abort_token(&self, request_id: String) {
        self.inflight_tokens.entry(request_id).or_default();
    }

    #[napi]
    pub async fn send(&self, req: NativeRequest) -> Result<NativeResponse> {
        let (token, _guard) = if let Some(rid) = req.request_id.clone() {
            let tok = self
                .inflight_tokens
                .entry(rid.clone())
                .or_default()
                .value()
                .clone();
            (
                tok,
                InflightTokenGuard {
                    map: Arc::clone(&self.inflight_tokens),
                    key: Some(rid),
                },
            )
        } else {
            (
                CancellationToken::new(),
                InflightTokenGuard {
                    map: Arc::clone(&self.inflight_tokens),
                    key: None,
                },
            )
        };

        let transport_req = TransportRequest {
            url: req.url,
            method: req.method,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body.map(|b| Bytes::from(b.to_vec())),
            session_id: req.session_id,
            proxy_url: req.proxy_url,
            exclude_proxies: req.exclude_proxies.unwrap_or_default(),
            tls_profile_hint: req.tls_profile_hint,
            ignore_tls_errors: req.ignore_tls_errors,
            timeout_ms: req.timeout_ms.map(u64::from),
        };

        let resp = self
            .engine
            .send(transport_req, token)
            .await
            .map_err(map_err)?;

        Ok(NativeResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| NativeHeader { name, value })
                .collect(),
            body: Buffer::from(resp.body.to_vec()),
            final_url: resp.final_url,
            session_id: resp.session_id,
            tls_profile: resp.tls_profile,
            proxy_url: resp.proxy_url,
            soft_block_rule: resp.soft_block_rule,
            session_retired: resp.session_retired,
            timings: NativeTimings {
                connect_ms: resp.timings.connect_ms,
                tls_ms: resp.timings.tls_ms,
                origin_ttfb_ms: resp.timings.origin_ttfb_ms,
                total_ms: resp.timings.total_ms,
                reused: resp.timings.reused,
                http_version: resp.timings.http_version,
            },
        })
    }

    /// Executes a request with backpressured streaming body delivery (`<=8` chunks buffered).
    #[napi]
    pub async fn send_stream(&self, req: NativeRequest) -> Result<NativeStreamResponse> {
        let (token, _guard) = if let Some(rid) = req.request_id.clone() {
            let tok = self
                .inflight_tokens
                .entry(rid.clone())
                .or_default()
                .value()
                .clone();
            (
                tok,
                InflightTokenGuard {
                    map: Arc::clone(&self.inflight_tokens),
                    key: Some(rid),
                },
            )
        } else {
            (
                CancellationToken::new(),
                InflightTokenGuard {
                    map: Arc::clone(&self.inflight_tokens),
                    key: None,
                },
            )
        };

        let transport_req = TransportRequest {
            url: req.url,
            method: req.method,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body.map(|b| Bytes::from(b.to_vec())),
            session_id: req.session_id,
            proxy_url: req.proxy_url,
            exclude_proxies: req.exclude_proxies.unwrap_or_default(),
            tls_profile_hint: req.tls_profile_hint,
            ignore_tls_errors: req.ignore_tls_errors,
            timeout_ms: req.timeout_ms.map(u64::from),
        };

        let resp = self
            .engine
            .send_stream(transport_req, token)
            .await
            .map_err(map_err)?;

        Ok(NativeStreamResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| NativeHeader { name, value })
                .collect(),
            final_url: resp.final_url,
            session_id: resp.session_id,
            tls_profile: resp.tls_profile,
            proxy_url: resp.proxy_url,
            soft_block_rule: resp.soft_block_rule,
            session_retired: resp.session_retired,
            timings: NativeTimings {
                connect_ms: resp.timings.connect_ms,
                tls_ms: resp.timings.tls_ms,
                origin_ttfb_ms: resp.timings.origin_ttfb_ms,
                total_ms: resp.timings.total_ms,
                reused: resp.timings.reused,
                http_version: resp.timings.http_version,
            },
            stream: Some(SluiceNativeStream {
                rx: Arc::new(AsyncMutex::new(resp.chunks)),
                cancel: resp.cancel,
            }),
        })
    }

    #[napi]
    pub fn abort_request(&self, request_id: String) -> bool {
        if let Some(entry) = self.inflight_tokens.get(&request_id) {
            entry.value().cancel();
            return true;
        }
        false
    }

    #[napi]
    pub fn retire_session(&self, session_id: String) -> bool {
        self.engine.retire_session(&session_id)
    }

    #[napi]
    pub fn get_metrics(&self) -> NativeMetricsSnapshot {
        let s = self.engine.metrics_snapshot();
        NativeMetricsSnapshot {
            timestamp_ms: s.timestamp_ms as f64,
            elapsed_ms: s.elapsed_ms as f64,
            requests_total: s.requests_total as f64,
            warm_hits: s.warm_hits as f64,
            cold_handshakes: s.cold_handshakes as f64,
            reuse_ratio: s.reuse_ratio,
            status_2xx: s.status_2xx as f64,
            status_429: s.status_429 as f64,
            status_503: s.status_503 as f64,
            tarpit_backoffs: s.tarpit_backoffs as f64,
            soft_blocks: s.soft_blocks as f64,
            coherence_warnings: s.coherence_warnings as f64,
            proxy_errors: s.proxy_errors as f64,
            aborted_total: s.aborted_total as f64,
            active_sessions: s.active_sessions as u32,
            active_shards: s.active_shards as u32,
            pinned_shards: s.pinned_shards as u32,
            evicted_shards: s.evicted_shards as f64,
            retired_shards: s.retired_shards as f64,
            est_pool_memory_bytes: s.est_pool_memory_bytes as f64,
            origin_ttfb_p50_ms: s.origin_ttfb_p50_ms,
            origin_ttfb_p95_ms: s.origin_ttfb_p95_ms,
            origin_ttfb_p99_ms: s.origin_ttfb_p99_ms,
            cold_setup_p95_ms: s.cold_setup_p95_ms,
            dropped_trace_events: s.dropped_trace_events as f64,
            trace_write_errors: s.trace_write_errors as f64,
            lanes: s
                .lanes
                .into_iter()
                .map(|l| NativeLaneMetrics {
                    origin: l.origin,
                    proxy: l.proxy,
                    cwnd: l.cwnd as u32,
                    inflight: l.inflight as u32,
                    queued: l.queued as u32,
                    ewma_ttfb_ms: l.ewma_ttfb_ms,
                    cooldown_remaining_ms: l.cooldown_remaining_ms as f64,
                    count_2xx: l.count_2xx as f64,
                    count_429: l.count_429 as f64,
                    count_503: l.count_503 as f64,
                    tarpit_backoffs: l.tarpit_backoffs as f64,
                    soft_blocks: l.soft_blocks as f64,
                })
                .collect(),
            proxies: s
                .proxies
                .into_iter()
                .map(|p| NativeProxyHealth {
                    proxy: p.proxy,
                    state: match p.state {
                        ProxyHealthState::Healthy => "healthy".into(),
                        ProxyHealthState::Degraded => "degraded".into(),
                        ProxyHealthState::OpenCircuit => "open_circuit".into(),
                    },
                    consecutive_failures: p.consecutive_failures,
                    total_failures: p.total_failures as f64,
                    cooldown_remaining_ms: p.cooldown_remaining_ms as f64,
                    ewma_connect_ms: p.ewma_connect_ms,
                })
                .collect(),
        }
    }

    #[napi]
    pub async fn close(&self) -> Result<()> {
        self.engine.close().await;
        Ok(())
    }
}

fn parse_concrete_profile(raw: &str) -> Option<TlsProfile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome_131" | "chrome131" => Some(TlsProfile::Chrome131),
        "chrome_136" | "chrome136" => Some(TlsProfile::Chrome136),
        "chrome_142" | "chrome142" => Some(TlsProfile::Chrome142),
        "firefox_133" | "firefox133" => Some(TlsProfile::Firefox133),
        "firefox_136" | "firefox136" => Some(TlsProfile::Firefox136),
        "firefox_144" | "firefox144" => Some(TlsProfile::Firefox144),
        "safari" | "safari_18" | "safari18" => Some(TlsProfile::Safari18),
        "edge" | "edge_136" | "edge136" => Some(TlsProfile::Edge136),
        _ => None,
    }
}

fn map_err(err: SluiceError) -> Error {
    let encoded = err.encode_structured();
    match err {
        SluiceError::InvalidConfig(_) => Error::new(Status::InvalidArg, encoded),
        SluiceError::Aborted => Error::new(Status::Cancelled, encoded),
        _ => Error::new(Status::GenericFailure, encoded),
    }
}

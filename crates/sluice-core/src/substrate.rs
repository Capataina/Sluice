use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Version};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wreq::tls::trust::CertStore;
use wreq::{Client, Proxy, redirect};

use crate::aimd::{LanePermit, redact_proxy_url};
use crate::config::EngineConfig;
use crate::error::SluiceError;
use crate::pool::{ShardKey, ShardLease};
use crate::stopwatch::{
    REQUEST_CONNECT_TRACKER, RequestConnectSlot, RequestTimings, ShardConnectTracker,
    TimingConnectorLayer,
};

#[derive(Debug, Clone)]
pub struct TransportRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
    pub session_id: Option<String>,
    pub proxy_url: Option<String>,
    /// Optional proxy URLs (raw or redacted) to exclude during Origin-Aware P2C selection
    /// on failover retry attempts so a returned HTTP 502/soft-block tries a fresh proxy.
    pub exclude_proxies: Vec<String>,
    pub tls_profile_hint: Option<String>,
    pub ignore_tls_errors: Option<bool>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub final_url: String,
    pub session_id: String,
    pub tls_profile: String,
    pub proxy_url: Option<String>,
    pub timings: RequestTimings,
    pub soft_block_rule: Option<String>,
    pub session_retired: bool,
}

/// Response head + bounded backpressured body channel (`<=8` chunks in flight)
/// keeping RAM flat even on 50 MB+ downloads while holding `LanePermit` & `ShardLease`
/// alive until the stream finishes or is cancelled.
pub struct StreamingTransportResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub final_url: String,
    pub session_id: String,
    pub tls_profile: String,
    pub proxy_url: Option<String>,
    pub timings: RequestTimings,
    pub soft_block_rule: Option<String>,
    pub session_retired: bool,
    pub chunks: mpsc::Receiver<Result<Bytes, SluiceError>>,
    pub cancel: CancellationToken,
}

/// One warm BoringSSL + HTTP/2 client shard paired with its cold-connect tracker
/// and resolved proxy URL (used for accurate proxy-vs-origin error attribution).
#[derive(Clone)]
pub struct WreqShardHandle {
    pub client: Client,
    pub connect_tracker: Arc<ShardConnectTracker>,
    pub resolved_proxy_url: Option<String>,
}

impl WreqShardHandle {
    pub fn build(key: &ShardKey, config: &EngineConfig) -> Result<Self, SluiceError> {
        let tracker = Arc::new(ShardConnectTracker::default());
        let max_idle = if key.rotating_ephemeral { 0 } else { 16 };
        let mut builder = Client::builder()
            .emulation(key.tls_profile.to_wreq_emulation())
            .redirect(redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout_secs))
            .pool_max_idle_per_host(max_idle)
            .connector_layer(TimingConnectorLayer::new(Arc::clone(&tracker)));

        if !key.use_http2 {
            builder = builder.http1_only();
        }

        if let Some(proxy_url) = &key.proxy_url {
            let proxy = Proxy::all(proxy_url).map_err(|e| {
                SluiceError::SubstrateInit(format!(
                    "invalid proxy '{}': {e}",
                    redact_proxy_url(proxy_url)
                ))
            })?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }

        if key.ignore_tls_errors {
            builder = builder.tls_cert_verification(false);
        } else if let Some(ca_pem) = &config.extra_ca_pem {
            let store = CertStore::builder()
                .set_default_paths()
                .add_stack_pem_certs(ca_pem.as_bytes())
                .build()
                .map_err(|e| SluiceError::SubstrateInit(format!("invalid extra_ca_pem: {e}")))?;
            builder = builder.tls_cert_store(store);
        }

        let client = builder
            .build()
            .map_err(|e| SluiceError::SubstrateInit(e.to_string()))?;

        Ok(Self {
            client,
            connect_tracker: tracker,
            resolved_proxy_url: key.proxy_url.clone(),
        })
    }

    fn build_wreq_request(
        &self,
        req: &TransportRequest,
    ) -> Result<wreq::RequestBuilder, SluiceError> {
        let method = Method::from_bytes(req.method.as_bytes()).map_err(|e| {
            SluiceError::InvalidRequest(format!("invalid method '{}': {e}", req.method))
        })?;

        let mut header_map = HeaderMap::with_capacity(req.headers.len());
        for (name, value) in &req.headers {
            let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                SluiceError::InvalidRequest(format!("invalid header name '{name}': {e}"))
            })?;
            let hval = HeaderValue::from_str(value).map_err(|e| {
                SluiceError::InvalidRequest(format!("invalid header value for '{name}': {e}"))
            })?;
            header_map.append(hname, hval);
        }

        let mut rb = self.client.request(method, &req.url).headers(header_map);
        if let Some(body) = &req.body {
            rb = rb.body(body.clone());
        }
        if let Some(timeout_ms) = req.timeout_ms {
            rb = rb.timeout(Duration::from_millis(timeout_ms));
        }
        Ok(rb)
    }

    /// Sends request headers and returns the raw `wreq::Response` alongside exact
    /// 3-Stopwatch cold-vs-warm timing measurements, rolling over once transparently on
    /// idempotent H2 `GOAWAY` / `REFUSED_STREAM` disconnects before headers arrive.
    async fn send_head_with_goaway_rollover(
        &self,
        req: &TransportRequest,
    ) -> Result<(wreq::Response, Instant, u64, Option<u64>), SluiceError> {
        let is_idempotent = matches!(
            req.method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        );
        let max_attempts = if is_idempotent { 2 } else { 1 };

        for attempt in 0..max_attempts {
            let rb = self.build_wreq_request(req)?;
            let req_slot = Arc::new(RequestConnectSlot::default());
            let t_start = Instant::now();

            match REQUEST_CONNECT_TRACKER
                .scope(Arc::clone(&req_slot), rb.send())
                .await
            {
                Ok(response) => {
                    let headers_us = t_start.elapsed().as_micros() as u64;
                    // Attribute cold setup strictly from this request's task-local slot so
                    // concurrent warm requests on the same shard never inherit a sibling's
                    // cold handshake time.
                    let cold_setup_us = if req_slot
                        .cold_events
                        .load(std::sync::atomic::Ordering::Relaxed)
                        > 0
                    {
                        Some(
                            req_slot
                                .cold_connect_us
                                .load(std::sync::atomic::Ordering::Relaxed),
                        )
                    } else {
                        None
                    };
                    return Ok((response, t_start, headers_us, cold_setup_us));
                }
                Err(err) => {
                    let msg = collect_error_chain(&err).to_ascii_lowercase();
                    let is_h2_rollover = msg.contains("goaway")
                        || msg.contains("refused_stream")
                        || msg.contains("connection closed before message completed");
                    if attempt + 1 < max_attempts && is_h2_rollover {
                        continue;
                    }
                    return Err(map_wreq_error(err, self.resolved_proxy_url.as_deref()));
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    /// Executes a buffered request, invoking `on_head` as soon as response headers arrive
    /// so AIMD backoff, soft-block classification, and optional session retirement apply
    /// immediately even if the response body later stalls or resets.
    pub async fn execute_with_head_hook<T, F>(
        &self,
        req: &TransportRequest,
        on_head: F,
    ) -> Result<(u16, Vec<(String, String)>, Bytes, String, RequestTimings, T), SluiceError>
    where
        F: FnOnce(u16, &[(String, String)], &RequestTimings) -> T,
    {
        let (response, t_start, headers_us, cold_setup_us) =
            self.send_head_with_goaway_rollover(req).await?;

        let status = response.status().as_u16();
        let final_url = response.uri().to_string();
        let http_version = format_version(response.version());
        let resp_headers = extract_headers(response.headers());
        let head_timings = RequestTimings::from_measurements(
            headers_us,
            headers_us,
            cold_setup_us,
            http_version.clone(),
        );
        let hook_out = on_head(status, &resp_headers, &head_timings);

        let body = response
            .bytes()
            .await
            .map_err(|e| map_wreq_error(e, self.resolved_proxy_url.as_deref()))?;
        let total_us = t_start.elapsed().as_micros() as u64;

        let timings =
            RequestTimings::from_measurements(headers_us, total_us, cold_setup_us, http_version);

        Ok((status, resp_headers, body, final_url, timings, hook_out))
    }

    /// Executes a request and pumps response body chunks over a bounded backpressured
    /// channel (`capacity = 8`), racing every send against cancellation so an aborted
    /// paused consumer releases its `LanePermit` and `ShardLease` immediately.
    pub async fn execute_stream(
        &self,
        req: &TransportRequest,
        permit: LanePermit,
        lease: ShardLease<WreqShardHandle>,
        cancel: CancellationToken,
    ) -> Result<
        (
            u16,
            Vec<(String, String)>,
            String,
            RequestTimings,
            mpsc::Receiver<Result<Bytes, SluiceError>>,
        ),
        SluiceError,
    > {
        let (response, _t_start, headers_us, cold_setup_us) =
            self.send_head_with_goaway_rollover(req).await?;

        let status = response.status().as_u16();
        let final_url = response.uri().to_string();
        let http_version = format_version(response.version());
        let resp_headers = extract_headers(response.headers());
        let timings =
            RequestTimings::from_measurements(headers_us, headers_us, cold_setup_us, http_version);

        let (tx, rx) = mpsc::channel::<Result<Bytes, SluiceError>>(8);
        let proxy_for_err = self.resolved_proxy_url.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let _lease = lease;
            let mut stream = response.bytes_stream();
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let _ = tx.try_send(Err(SluiceError::Aborted));
                        break;
                    }
                    next = stream.next() => {
                        match next {
                            Some(Ok(chunk)) => {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {
                                        let _ = tx.try_send(Err(SluiceError::Aborted));
                                        break;
                                    }
                                    sent = tx.send(Ok(chunk)) => {
                                        if sent.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                let err = map_wreq_error(e, proxy_for_err.as_deref());
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {}
                                    _ = tx.send(Err(err)) => {}
                                }
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        Ok((status, resp_headers, final_url, timings, rx))
    }
}

fn extract_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            out.push((k.as_str().to_string(), val.to_string()));
        }
    }
    out
}

fn format_version(v: Version) -> String {
    match v {
        Version::HTTP_09 => "h0.9".into(),
        Version::HTTP_10 => "h1.0".into(),
        Version::HTTP_11 => "h1.1".into(),
        Version::HTTP_2 => "h2".into(),
        Version::HTTP_3 => "h3".into(),
        _ => "unknown".into(),
    }
}

fn collect_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        parts.push(src.to_string());
        cur = src.source();
    }
    parts.join(": ")
}

fn map_wreq_error(err: wreq::Error, proxy_url: Option<&str>) -> SluiceError {
    if err.is_timeout() {
        return SluiceError::Timeout(0);
    }
    let msg = collect_error_chain(&err);
    let lower = msg.to_ascii_lowercase();
    // Never blame a healthy proxy for an origin-side TLS certificate verification failure.
    let is_origin_tls_err = lower.contains("certificate")
        || lower.contains("cert verify")
        || lower.contains("unknown issuer")
        || lower.contains("self-signed")
        || lower.contains("ssl routines");
    if !is_origin_tls_err && let Some(proxy) = proxy_url {
        if lower.contains("407")
            || lower.contains("proxy authentication")
            || lower.contains("authorization required")
            || lower.contains("auth failure")
            || lower.contains("auth failed")
            || lower.contains("authentication failed")
            || lower.contains("invalid auth")
            || lower.contains("no acceptable auth")
            || (lower.contains("socks") && (lower.contains("auth") || lower.contains("password")))
        {
            return SluiceError::ProxyAuthFailed {
                proxy: redact_proxy_url(proxy),
            };
        }
        if lower.contains("proxy")
            || lower.contains("socks")
            || lower.contains("tunnel")
            || lower.contains("502")
            || (err.is_connect() && !lower.contains("tls"))
        {
            return SluiceError::ProxyError {
                proxy: redact_proxy_url(proxy),
                message: msg,
            };
        }
    }
    SluiceError::Transport(msg)
}

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use parking_lot::{Mutex, RwLock};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::h2_fingerprint::{H2ParseStatus, parse_h2_client_fingerprint_incremental};
use crate::ja4::parse_client_hello_ja4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultScenario {
    Clean,
    Storm429,
    Tarpit,
    Thrash,
}

#[derive(Debug, Clone, Serialize)]
pub struct OriginInfo {
    pub id: usize,
    pub hostname: String,
    pub port: u16,
    pub base_url: String,
    pub is_hot: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OriginStats {
    pub id: usize,
    pub hostname: String,
    pub is_hot: bool,
    pub tls_handshakes: u64,
    pub requests: u64,
    pub responses_200: u64,
    pub responses_429: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Ja4DriftViolation {
    pub session_id: String,
    pub first_ja4: String,
    pub observed_ja4: String,
    pub origin_id: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct H2DriftViolation {
    pub session_id: String,
    pub first_h2: String,
    pub observed_h2: String,
    pub origin_id: usize,
}

#[derive(Debug, Clone)]
pub struct OriginScenarioConfig {
    pub scenario: FaultScenario,
    pub base_ttfb_ms: u64,
    pub tarpit_ttfb_ms: u64,
    pub hot_rate_limit_rps: f64,
    pub hot_burst: f64,
    pub retry_after_secs: u64,
}

impl Default for OriginScenarioConfig {
    fn default() -> Self {
        Self {
            scenario: FaultScenario::Clean,
            base_ttfb_ms: 15,
            tarpit_ttfb_ms: 1200,
            hot_rate_limit_rps: 8.0,
            hot_burst: 4.0,
            retry_after_secs: 1,
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn try_take(&mut self, rps: f64, burst: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rps).min(burst);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct OriginState {
    id: usize,
    hostname: String,
    is_hot: bool,
    tls_handshakes: AtomicU64,
    requests: AtomicU64,
    responses_200: AtomicU64,
    responses_429: AtomicU64,
    rate_bucket: Mutex<TokenBucket>,
}

impl OriginState {
    fn reset(&self, burst: f64) {
        self.tls_handshakes.store(0, Ordering::Relaxed);
        self.requests.store(0, Ordering::Relaxed);
        self.responses_200.store(0, Ordering::Relaxed);
        self.responses_429.store(0, Ordering::Relaxed);
        *self.rate_bucket.lock() = TokenBucket::new(burst);
    }
}

#[derive(Default)]
pub struct SessionIdentityAuditor {
    seen_session_ja4: Mutex<HashMap<String, String>>,
    distinct_ja4: Mutex<HashSet<String>>,
    violations: Mutex<Vec<Ja4DriftViolation>>,
    seen_session_h2: Mutex<HashMap<String, String>>,
    distinct_h2: Mutex<HashSet<String>>,
    h2_violations: Mutex<Vec<H2DriftViolation>>,
}

impl SessionIdentityAuditor {
    pub fn record_handshake(&self, ja4: &str, h2_fp: Option<&str>) {
        self.distinct_ja4.lock().insert(ja4.to_string());
        if let Some(h2) = h2_fp {
            self.distinct_h2.lock().insert(h2.to_string());
        }
    }

    pub fn audit_request(
        &self,
        session_id: &str,
        ja4: &str,
        h2_fp: Option<&str>,
        origin_id: usize,
    ) {
        let mut map = self.seen_session_ja4.lock();
        if let Some(first) = map.get(session_id) {
            if first != ja4 {
                let mut v = self.violations.lock();
                if v.len() < 100 {
                    v.push(Ja4DriftViolation {
                        session_id: session_id.to_string(),
                        first_ja4: first.clone(),
                        observed_ja4: ja4.to_string(),
                        origin_id,
                    });
                }
            }
        } else {
            map.insert(session_id.to_string(), ja4.to_string());
        }
        drop(map);

        if let Some(h2) = h2_fp {
            let mut h2_map = self.seen_session_h2.lock();
            if let Some(first_h2) = h2_map.get(session_id) {
                if first_h2 != h2 {
                    let mut v = self.h2_violations.lock();
                    if v.len() < 100 {
                        v.push(H2DriftViolation {
                            session_id: session_id.to_string(),
                            first_h2: first_h2.clone(),
                            observed_h2: h2.to_string(),
                            origin_id,
                        });
                    }
                }
            } else {
                h2_map.insert(session_id.to_string(), h2.to_string());
            }
        }
    }

    pub fn violations(&self) -> Vec<Ja4DriftViolation> {
        self.violations.lock().clone()
    }

    pub fn h2_violations(&self) -> Vec<H2DriftViolation> {
        self.h2_violations.lock().clone()
    }

    pub fn distinct_ja4_hashes(&self) -> Vec<String> {
        let mut list: Vec<String> = self.distinct_ja4.lock().iter().cloned().collect();
        list.sort();
        list
    }

    pub fn distinct_h2_fingerprints(&self) -> Vec<String> {
        let mut list: Vec<String> = self.distinct_h2.lock().iter().cloned().collect();
        list.sort();
        list
    }

    pub fn reset(&self) {
        self.seen_session_ja4.lock().clear();
        self.distinct_ja4.lock().clear();
        self.violations.lock().clear();
        self.seen_session_h2.lock().clear();
        self.distinct_h2.lock().clear();
        self.h2_violations.lock().clear();
    }
}

pub struct OriginFarm {
    pub origins: Vec<OriginInfo>,
    pub ca_cert_pem: String,
    pub goaway_url: String,
    goaway_drops: Arc<AtomicU64>,
    goaway_conn_seq: Arc<AtomicU64>,
    states: Vec<Arc<OriginState>>,
    config: Arc<RwLock<OriginScenarioConfig>>,
    auditor: Arc<SessionIdentityAuditor>,
    tasks: Vec<JoinHandle<()>>,
}

impl OriginFarm {
    pub async fn start(
        count: usize,
        hot_count: usize,
        config: OriginScenarioConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ca_cert_pem, tls_acceptor) = generate_local_tls_acceptor(count)?;

        let shared_config = Arc::new(RwLock::new(config.clone()));
        let auditor = Arc::new(SessionIdentityAuditor::default());
        let handshake_seq = Arc::new(AtomicU64::new(1));

        let mut origins = Vec::with_capacity(count);
        let mut states = Vec::with_capacity(count);
        let mut tasks = Vec::with_capacity(count);

        for id in 0..count {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr: SocketAddr = listener.local_addr()?;
            let hostname = format!("origin-{:02}.sluice.test", id + 1);
            let is_hot = id < hot_count;
            let base_url = format!("https://{hostname}:{}", addr.port());

            let state = Arc::new(OriginState {
                id,
                hostname: hostname.clone(),
                is_hot,
                tls_handshakes: AtomicU64::new(0),
                requests: AtomicU64::new(0),
                responses_200: AtomicU64::new(0),
                responses_429: AtomicU64::new(0),
                rate_bucket: Mutex::new(TokenBucket::new(config.hot_burst)),
            });

            let st = Arc::clone(&state);
            let cfg = Arc::clone(&shared_config);
            let aud = Arc::clone(&auditor);
            let acc = tls_acceptor.clone();
            let seq = Arc::clone(&handshake_seq);

            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let st_c = Arc::clone(&st);
                    let cfg_c = Arc::clone(&cfg);
                    let aud_c = Arc::clone(&aud);
                    let acc_c = acc.clone();
                    let hs_id = seq.fetch_add(1, Ordering::Relaxed);

                    tokio::spawn(async move {
                        let _ =
                            serve_tls_connection(stream, acc_c, st_c, cfg_c, aud_c, hs_id).await;
                    });
                }
            });

            origins.push(OriginInfo {
                id,
                hostname,
                port: addr.port(),
                base_url,
                is_hot,
            });
            states.push(state);
            tasks.push(handle);
        }

        // Dedicated forced-GOAWAY/rollover fixture on the same local CA so tests prove
        // `send_head_with_goaway_rollover()` recovers transparently on warm H2 disconnects.
        let goaway_listener = TcpListener::bind("127.0.0.1:0").await?;
        let goaway_port = goaway_listener.local_addr()?.port();
        let goaway_url = format!("https://localhost:{goaway_port}");
        let goaway_drops = Arc::new(AtomicU64::new(0));
        let goaway_conn_seq = Arc::new(AtomicU64::new(0));
        let goaway_drops_c = Arc::clone(&goaway_drops);
        let goaway_conn_seq_c = Arc::clone(&goaway_conn_seq);
        let goaway_acc = tls_acceptor.clone();
        let goaway_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = goaway_listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let acc = goaway_acc.clone();
                let conn_id = goaway_conn_seq_c.fetch_add(1, Ordering::Relaxed) + 1;
                let drops = Arc::clone(&goaway_drops_c);
                tokio::spawn(async move {
                    let _ = serve_goaway_connection(stream, acc, conn_id, drops).await;
                });
            }
        });
        tasks.push(goaway_task);

        Ok(Self {
            origins,
            ca_cert_pem,
            goaway_url,
            goaway_drops,
            goaway_conn_seq,
            states,
            config: shared_config,
            auditor,
            tasks,
        })
    }

    pub fn goaway_drops(&self) -> u64 {
        self.goaway_drops.load(Ordering::Relaxed)
    }

    pub fn set_config(&self, config: OriginScenarioConfig) {
        let burst = config.hot_burst;
        *self.config.write() = config;
        for st in &self.states {
            *st.rate_bucket.lock() = TokenBucket::new(burst);
        }
    }

    pub fn reset(&self) {
        let burst = self.config.read().hot_burst;
        for st in &self.states {
            st.reset(burst);
        }
        self.goaway_drops.store(0, Ordering::Relaxed);
        self.goaway_conn_seq.store(0, Ordering::Relaxed);
        self.auditor.reset();
    }

    pub fn origin_stats(&self) -> Vec<OriginStats> {
        self.states
            .iter()
            .map(|st| OriginStats {
                id: st.id,
                hostname: st.hostname.clone(),
                is_hot: st.is_hot,
                tls_handshakes: st.tls_handshakes.load(Ordering::Relaxed),
                requests: st.requests.load(Ordering::Relaxed),
                responses_200: st.responses_200.load(Ordering::Relaxed),
                responses_429: st.responses_429.load(Ordering::Relaxed),
            })
            .collect()
    }

    pub fn auditor(&self) -> &SessionIdentityAuditor {
        &self.auditor
    }

    pub fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for OriginFarm {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn serve_tls_connection(
    mut tcp: TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<OriginState>,
    config: Arc<RwLock<OriginScenarioConfig>>,
    auditor: Arc<SessionIdentityAuditor>,
    handshake_id: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Peek raw TLS ClientHello bytes before handing the stream to rustls so we
    // compute the exact server-observed JA4 fingerprint.
    let mut prefix = vec![0u8; 2048];
    let n = tcp.read(&mut prefix).await?;
    if n == 0 {
        return Ok(());
    }
    prefix.truncate(n);

    let ja4 = parse_client_hello_ja4(&prefix)
        .map(|s| s.ja4)
        .unwrap_or_else(|| "unknown".to_string());

    let prefixed = PrefixedIo::new(prefix, tcp);
    let mut tls_stream = acceptor.accept(prefixed).await?;

    // Accumulate decrypted HTTP/2 client preface + SETTINGS + WINDOW_UPDATE across
    // arbitrary TLS record boundaries so split reads never emit synthetic `|00` drift.
    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let mut h2_prefix = Vec::new();
    let mut h2_fp = None;
    if is_h2 {
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut chunk = [0u8; 512];
        while h2_prefix.len() < 4096 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, tls_stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                Ok(Ok(m)) => {
                    h2_prefix.extend_from_slice(&chunk[..m]);
                    match parse_h2_client_fingerprint_incremental(&h2_prefix) {
                        H2ParseStatus::Complete(parsed) => {
                            h2_fp = Some(parsed.fingerprint);
                            break;
                        }
                        H2ParseStatus::NotH2 => break,
                        H2ParseStatus::Incomplete => continue,
                    }
                }
            }
        }
    }

    state.tls_handshakes.fetch_add(1, Ordering::Relaxed);
    auditor.record_handshake(&ja4, h2_fp.as_deref());

    let ja4_arc = Arc::new(ja4);
    let h2_arc = Arc::new(h2_fp);
    let io = TokioIo::new(PrefixedIo::new(h2_prefix, tls_stream));
    let builder = auto::Builder::new(TokioExecutor::new());

    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let cfg = Arc::clone(&config);
        let aud = Arc::clone(&auditor);
        let ja4_str = Arc::clone(&ja4_arc);
        let h2_opt = Arc::clone(&h2_arc);
        async move { handle_http_request(req, st, cfg, aud, ja4_str, h2_opt, handshake_id).await }
    });

    let _ = builder.serve_connection(io, svc).await;
    Ok(())
}

/// Deterministic HTTP/2-only forced-GOAWAY rollover server:
/// Strictly requires negotiated ALPN `h2` (`hyper::server::conn::http2`).
/// Connection #1 serves `/warm` normally, then on `/trigger-goaway` initiates an actual
/// HTTP/2 `GOAWAY` (`graceful_shutdown()`) and aborts before headers; Connection #2+ serves 200 OK.
async fn serve_goaway_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    conn_id: u64,
    drops: Arc<AtomicU64>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls_stream = acceptor.accept(tcp).await?;
    if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Ok(());
    }
    let io = TokioIo::new(tls_stream);
    let trigger_goaway = Arc::new(tokio::sync::Notify::new());
    let trigger_srv = Arc::clone(&trigger_goaway);

    let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    let svc = service_fn(move |req: Request<Incoming>| {
        let trigger_req = Arc::clone(&trigger_goaway);
        let drops_req = Arc::clone(&drops);
        async move {
            let path = req.uri().path();
            if path == "/trigger-goaway" && conn_id == 1 {
                drops_req.fetch_add(1, Ordering::Relaxed);
                trigger_req.notify_one();
                std::future::pending::<()>().await;
            }
            let body = serde_json::json!({
                "conn_id": conn_id,
                "path": path,
                "http_version": format!("{:?}", req.version()),
                "rolled_over": conn_id > 1,
            });
            Ok::<_, hyper::Error>(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(body.to_string()))
                    .unwrap(),
            )
        }
    });

    let mut conn = Box::pin(builder.serve_connection(io, svc));
    tokio::select! {
        biased;
        _ = trigger_srv.notified() => {
            // Emit a real RFC 9113 HTTP/2 GOAWAY frame and flush briefly before closing.
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_millis(10), conn).await;
        }
        _ = &mut conn => {}
    }
    Ok(())
}

type SimBody = BoxBody<Bytes, hyper::Error>;

fn full_body(data: impl Into<Bytes>) -> SimBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

async fn handle_http_request(
    req: Request<Incoming>,
    state: Arc<OriginState>,
    config: Arc<RwLock<OriginScenarioConfig>>,
    auditor: Arc<SessionIdentityAuditor>,
    ja4: Arc<String>,
    h2_fp: Arc<Option<String>>,
    handshake_id: u64,
) -> Result<Response<SimBody>, hyper::Error> {
    state.requests.fetch_add(1, Ordering::Relaxed);

    // Audit session coherence from Cookie `sluice_sid=<id>` or header `x-sluice-session-id`.
    if let Some(sid) = extract_session_id(&req) {
        auditor.audit_request(&sid, &ja4, h2_fp.as_deref(), state.id);
    }

    let path = req.uri().path().to_string();
    let cfg = config.read().clone();

    // Test utility endpoints for L2/L3 Crawlee parity verification.
    if let Some(code_str) = path.strip_prefix("/status/")
        && let Ok(code) = code_str.parse::<u16>()
    {
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
        let mut builder = Response::builder()
            .status(status)
            .header("x-sim-ja4", ja4.as_str())
            .header("x-sim-handshake-id", handshake_id.to_string())
            .header("x-sim-origin-id", state.id.to_string());
        if status == StatusCode::TOO_MANY_REQUESTS {
            builder = builder.header(header::RETRY_AFTER, cfg.retry_after_secs.to_string());
        }
        return Ok(builder.body(full_body(format!("status:{code}"))).unwrap());
    }

    // Stream N MiB in 64 KiB chunks with zero full-payload buffering on the simulator.
    if let Some(mb_str) = path.strip_prefix("/stream-mb/")
        && let Ok(mb) = mb_str.parse::<usize>()
    {
        let total_chunks = mb.clamp(1, 100) * 16; // 16 * 64 KiB = 1 MiB
        let chunk = Bytes::from(vec![b'S'; 64 * 1024]);
        let body_stream = stream::iter(
            (0..total_chunks).map(move |_| Ok::<_, hyper::Error>(Frame::data(chunk.clone()))),
        );
        let boxed = StreamBody::new(body_stream).boxed();
        state.responses_200.fetch_add(1, Ordering::Relaxed);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-sim-ja4", ja4.as_str())
            .header("x-sim-handshake-id", handshake_id.to_string())
            .body(boxed)
            .unwrap());
    }

    // Real gzip-compressed payload ("sluice-gzip-ok") for compression parity verification.
    if path == "/compressed/gzip" {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let _ = encoder.write_all(b"sluice-gzip-ok");
        let compressed = encoder.finish().unwrap_or_default();
        state.responses_200.fetch_add(1, Ordering::Relaxed);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(full_body(compressed))
            .unwrap());
    }

    if path == "/html" {
        state.responses_200.fetch_add(1, Ordering::Relaxed);
        let html = format!(
            "<!doctype html><html><head><title>Sluice Origin {}</title></head><body><h1>Origin {}</h1><p class=\"ja4\">{}</p></body></html>",
            state.id, state.hostname, ja4
        );
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header("x-sim-ja4", ja4.as_str())
            .body(full_body(html))
            .unwrap());
    }

    if path == "/set-cookie" {
        let query = req.uri().query().unwrap_or("sid=default");
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::SET_COOKIE, format!("{query}; Path=/"))
            .header("x-sim-ja4", ja4.as_str())
            .header("x-sim-handshake-id", handshake_id.to_string())
            .body(full_body("cookie-set"))
            .unwrap();
        state.responses_200.fetch_add(1, Ordering::Relaxed);
        return Ok(resp);
    }

    if path == "/redirect" {
        let raw_target = req
            .uri()
            .query()
            .and_then(|q| q.strip_prefix("to="))
            .unwrap_or("/echo");
        let target = raw_target
            .replace("%3A", ":")
            .replace("%3a", ":")
            .replace("%2F", "/")
            .replace("%2f", "/");
        let resp = Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, target)
            .header("x-sim-ja4", ja4.as_str())
            .body(full_body("redirecting"))
            .unwrap();
        return Ok(resp);
    }

    if path == "/soft-block" {
        let query = req.uri().query().unwrap_or("");
        let params: HashMap<&str, &str> =
            query.split('&').filter_map(|p| p.split_once('=')).collect();
        let status_code = params
            .get("status")
            .and_then(|s| s.parse::<u16>().ok())
            .and_then(|c| StatusCode::from_u16(c).ok())
            .unwrap_or(StatusCode::OK);
        if status_code == StatusCode::OK {
            state.responses_200.fetch_add(1, Ordering::Relaxed);
        } else if status_code == StatusCode::TOO_MANY_REQUESTS {
            state.responses_429.fetch_add(1, Ordering::Relaxed);
        }
        let provider = params.get("provider").copied().unwrap_or("cloudflare");
        let mut builder = Response::builder()
            .status(status_code)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header("x-sim-ja4", ja4.as_str());
        builder = match provider {
            "datadome" => builder.header("x-datadome", "protected"),
            "aws" => builder.header("x-amzn-waf-action", "captcha"),
            "custom" => builder.header("x-custom-waf", "blocked"),
            _ => builder.header("cf-mitigated", "challenge"),
        };
        return Ok(builder
            .body(full_body("<html><body>challenge</body></html>"))
            .unwrap());
    }

    if path == "/echo" {
        let cookie = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let auth = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ua = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let sec_ch_ua = req
            .headers()
            .get("sec-ch-ua")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let sec_ch_ua_platform = req
            .headers()
            .get("sec-ch-ua-platform")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let payload = serde_json::json!({
            "origin_id": state.id,
            "hostname": state.hostname,
            "ja4": ja4.as_str(),
            "h2_fingerprint": h2_fp.as_deref(),
            "handshake_id": handshake_id,
            "cookie": cookie,
            "authorization": auth,
            "user_agent": ua,
            "sec_ch_ua": sec_ch_ua,
            "sec_ch_ua_platform": sec_ch_ua_platform,
            "http_version": format!("{:?}", req.version()),
        });
        state.responses_200.fetch_add(1, Ordering::Relaxed);
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-sim-ja4", ja4.as_str())
            .header("x-sim-handshake-id", handshake_id.to_string())
            .body(full_body(payload.to_string()))
            .unwrap();
        return Ok(resp);
    }

    // Apply programmable fault profile.
    if state.is_hot && cfg.scenario == FaultScenario::Storm429 {
        let allowed = state
            .rate_bucket
            .lock()
            .try_take(cfg.hot_rate_limit_rps, cfg.hot_burst);
        if !allowed {
            state.responses_429.fetch_add(1, Ordering::Relaxed);
            if cfg.base_ttfb_ms > 0 {
                tokio::time::sleep(Duration::from_millis(cfg.base_ttfb_ms.min(10))).await;
            }
            let resp = Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(header::RETRY_AFTER, cfg.retry_after_secs.to_string())
                .header("x-sim-ja4", ja4.as_str())
                .header("x-sim-handshake-id", handshake_id.to_string())
                .header("x-sim-origin-id", state.id.to_string())
                .body(full_body("rate-limited"))
                .unwrap();
            return Ok(resp);
        }
    }

    let ttfb_ms = if state.is_hot && cfg.scenario == FaultScenario::Tarpit {
        cfg.tarpit_ttfb_ms
    } else {
        cfg.base_ttfb_ms
    };
    if ttfb_ms > 0 {
        tokio::time::sleep(Duration::from_millis(ttfb_ms)).await;
    }

    state.responses_200.fetch_add(1, Ordering::Relaxed);
    let body = format!(
        r#"{{"origin":{},"host":"{}","ja4":"{}","hs":{}}}"#,
        state.id, state.hostname, ja4, handshake_id
    );
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-sim-ja4", ja4.as_str())
        .header("x-sim-handshake-id", handshake_id.to_string())
        .header("x-sim-origin-id", state.id.to_string())
        .body(full_body(body))
        .unwrap();
    Ok(resp)
}

fn extract_session_id(req: &Request<Incoming>) -> Option<String> {
    if let Some(v) = req.headers().get("x-sluice-session-id")
        && let Ok(s) = v.to_str()
        && !s.is_empty()
    {
        return Some(s.to_string());
    }
    if let Some(cookie) = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        for part in cookie.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("sluice_sid=")
                && !val.is_empty()
            {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn generate_local_tls_acceptor(
    origin_count: usize,
) -> Result<(String, TlsAcceptor), Box<dyn std::error::Error + Send + Sync>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Sluice Local Simulator CA");
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate()?;
    let mut sans = vec![
        SanType::DnsName("localhost".try_into()?),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    for i in 1..=origin_count.max(20) {
        let host = format!("origin-{i:02}.sluice.test");
        sans.push(SanType::DnsName(host.try_into()?));
    }

    let mut leaf_params = CertificateParams::new(Vec::new())?;
    leaf_params.subject_alt_names = sans;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "sluice.test");
    let leaf_cert = leaf_params.signed_by(&server_key, &issuer)?;

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca_cert.der().to_vec()),
    ];
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));

    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, priv_key)?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok((ca_pem, TlsAcceptor::from(Arc::new(server_config))))
}

/// Replays peeked prefix bytes before forwarding reads directly to the underlying async stream.
struct PrefixedIo<T> {
    prefix: Vec<u8>,
    offset: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

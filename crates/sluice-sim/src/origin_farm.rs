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
}

impl SessionIdentityAuditor {
    pub fn record_handshake(&self, ja4: &str) {
        self.distinct_ja4.lock().insert(ja4.to_string());
    }

    pub fn audit_request(&self, session_id: &str, ja4: &str, origin_id: usize) {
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
    }

    pub fn violations(&self) -> Vec<Ja4DriftViolation> {
        self.violations.lock().clone()
    }

    pub fn distinct_ja4_hashes(&self) -> Vec<String> {
        let mut list: Vec<String> = self.distinct_ja4.lock().iter().cloned().collect();
        list.sort();
        list
    }

    pub fn reset(&self) {
        self.seen_session_ja4.lock().clear();
        self.distinct_ja4.lock().clear();
        self.violations.lock().clear();
    }
}

pub struct OriginFarm {
    pub origins: Vec<OriginInfo>,
    pub ca_cert_pem: String,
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

        Ok(Self {
            origins,
            ca_cert_pem,
            states,
            config: shared_config,
            auditor,
            tasks,
        })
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

    let prefixed = PrefixedStream::new(prefix, tcp);
    let tls_stream = acceptor.accept(prefixed).await?;

    state.tls_handshakes.fetch_add(1, Ordering::Relaxed);
    auditor.record_handshake(&ja4);

    let ja4_arc = Arc::new(ja4);
    let io = TokioIo::new(tls_stream);
    let builder = auto::Builder::new(TokioExecutor::new());

    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let cfg = Arc::clone(&config);
        let aud = Arc::clone(&auditor);
        let ja4_str = Arc::clone(&ja4_arc);
        async move { handle_http_request(req, st, cfg, aud, ja4_str, handshake_id).await }
    });

    let _ = builder.serve_connection(io, svc).await;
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
    handshake_id: u64,
) -> Result<Response<SimBody>, hyper::Error> {
    state.requests.fetch_add(1, Ordering::Relaxed);

    // Audit session coherence from Cookie `sluice_sid=<id>` or header `x-sluice-session-id`.
    if let Some(sid) = extract_session_id(&req) {
        auditor.audit_request(&sid, &ja4, state.id);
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
        let payload = serde_json::json!({
            "origin_id": state.id,
            "hostname": state.hostname,
            "ja4": ja4.as_str(),
            "handshake_id": handshake_id,
            "cookie": cookie,
            "authorization": auth,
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

/// Replays peeked ClientHello bytes before forwarding reads directly to the underlying TcpStream.
struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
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

impl AsyncWrite for PrefixedStream {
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

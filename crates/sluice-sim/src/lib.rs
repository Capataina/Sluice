pub mod h2_fingerprint;
pub mod ja4;
pub mod origin_farm;
pub mod proxy_farm;
pub mod socks5_farm;

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub use origin_farm::{
    FaultScenario, H2DriftViolation, Ja4DriftViolation, OriginFarm, OriginInfo,
    OriginScenarioConfig, OriginStats,
};
pub use proxy_farm::{ProxyFarm, ProxyInfo, ProxyStats};
pub use socks5_farm::{Socks5Info, Socks5Proxy};

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub proxy_count: usize,
    pub origin_count: usize,
    pub hot_origin_count: usize,
    pub min_connect_ms: u64,
    pub max_connect_ms: u64,
    pub seed: u64,
    pub origin_config: OriginScenarioConfig,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            proxy_count: 10,
            origin_count: 20,
            hot_origin_count: 2,
            min_connect_ms: 40,
            max_connect_ms: 100,
            seed: 42,
            origin_config: OriginScenarioConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SimManifest {
    pub admin_url: String,
    pub proxies: Vec<ProxyInfo>,
    pub socks5_proxy: Socks5Info,
    pub origins: Vec<OriginInfo>,
    pub goaway_url: String,
    pub ca_cert_pem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimStats {
    pub tls_handshakes_total: u64,
    pub connect_tunnels_total: u64,
    pub requests_total: u64,
    pub responses_200: u64,
    pub responses_429: u64,
    pub healthy_origin_200s: u64,
    pub hot_origin_200s: u64,
    pub hot_origin_429s: u64,
    pub ja4_drift_violations: usize,
    pub ja4_drift_samples: Vec<Ja4DriftViolation>,
    pub distinct_ja4_hashes: Vec<String>,
    pub h2_drift_violations: usize,
    pub h2_drift_samples: Vec<H2DriftViolation>,
    pub distinct_h2_fingerprints: Vec<String>,
    pub goaway_drops_injected: u64,
    pub per_origin: Vec<OriginStats>,
    pub per_proxy: Vec<ProxyStats>,
}

pub struct Simulator {
    pub admin_addr: SocketAddr,
    pub proxy_farm: Arc<ProxyFarm>,
    pub socks5_proxy: Arc<Socks5Proxy>,
    pub origin_farm: Arc<OriginFarm>,
    admin_task: JoinHandle<()>,
}

impl Simulator {
    pub async fn start(
        config: SimConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let proxy_farm = Arc::new(
            ProxyFarm::start(
                config.proxy_count,
                config.min_connect_ms,
                config.max_connect_ms,
                config.seed,
            )
            .await?,
        );
        let socks5_proxy = Arc::new(Socks5Proxy::start("sluice", "secret").await?);
        let origin_farm = Arc::new(
            OriginFarm::start(
                config.origin_count,
                config.hot_origin_count,
                config.origin_config,
            )
            .await?,
        );

        let admin_listener = TcpListener::bind("127.0.0.1:0").await?;
        let admin_addr = admin_listener.local_addr()?;

        let pf = Arc::clone(&proxy_farm);
        let s5 = Arc::clone(&socks5_proxy);
        let of = Arc::clone(&origin_farm);
        let admin_url = format!("http://127.0.0.1:{}", admin_addr.port());

        let admin_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = admin_listener.accept().await else {
                    break;
                };
                let pf_c = Arc::clone(&pf);
                let s5_c = Arc::clone(&s5);
                let of_c = Arc::clone(&of);
                let url_c = admin_url.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let pf_i = Arc::clone(&pf_c);
                        let s5_i = Arc::clone(&s5_c);
                        let of_i = Arc::clone(&of_c);
                        let url_i = url_c.clone();
                        async move { handle_admin(req, pf_i, s5_i, of_i, url_i).await }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Ok(Self {
            admin_addr,
            proxy_farm,
            socks5_proxy,
            origin_farm,
            admin_task,
        })
    }

    pub fn manifest(&self) -> SimManifest {
        SimManifest {
            admin_url: format!("http://127.0.0.1:{}", self.admin_addr.port()),
            proxies: self.proxy_farm.proxies.clone(),
            socks5_proxy: self.socks5_proxy.info.clone(),
            origins: self.origin_farm.origins.clone(),
            goaway_url: self.origin_farm.goaway_url.clone(),
            ca_cert_pem: self.origin_farm.ca_cert_pem.clone(),
        }
    }

    pub fn stats(&self) -> SimStats {
        build_stats(&self.proxy_farm, &self.origin_farm)
    }

    pub fn reset(&self) {
        self.proxy_farm.reset();
        self.origin_farm.reset();
    }

    pub fn set_origin_config(&self, cfg: OriginScenarioConfig) {
        self.origin_farm.set_config(cfg);
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        self.admin_task.abort();
        self.proxy_farm.shutdown();
        self.socks5_proxy.shutdown();
        self.origin_farm.shutdown();
    }
}

fn build_stats(proxy_farm: &ProxyFarm, origin_farm: &OriginFarm) -> SimStats {
    let per_origin = origin_farm.origin_stats();
    let per_proxy = proxy_farm.stats();
    let violations = origin_farm.auditor().violations();
    let h2_violations = origin_farm.auditor().h2_violations();

    let tls_handshakes_total = per_origin.iter().map(|o| o.tls_handshakes).sum();
    let connect_tunnels_total = proxy_farm.total_connect_tunnels();
    let requests_total = per_origin.iter().map(|o| o.requests).sum();
    let responses_200 = per_origin.iter().map(|o| o.responses_200).sum();
    let responses_429 = per_origin.iter().map(|o| o.responses_429).sum();
    let healthy_origin_200s = per_origin
        .iter()
        .filter(|o| !o.is_hot)
        .map(|o| o.responses_200)
        .sum();
    let hot_origin_200s = per_origin
        .iter()
        .filter(|o| o.is_hot)
        .map(|o| o.responses_200)
        .sum();
    let hot_origin_429s = per_origin
        .iter()
        .filter(|o| o.is_hot)
        .map(|o| o.responses_429)
        .sum();

    SimStats {
        tls_handshakes_total,
        connect_tunnels_total,
        requests_total,
        responses_200,
        responses_429,
        healthy_origin_200s,
        hot_origin_200s,
        hot_origin_429s,
        ja4_drift_violations: violations.len(),
        ja4_drift_samples: violations,
        distinct_ja4_hashes: origin_farm.auditor().distinct_ja4_hashes(),
        h2_drift_violations: h2_violations.len(),
        h2_drift_samples: h2_violations,
        distinct_h2_fingerprints: origin_farm.auditor().distinct_h2_fingerprints(),
        goaway_drops_injected: origin_farm.goaway_drops(),
        per_origin,
        per_proxy,
    }
}

async fn handle_admin(
    req: Request<Incoming>,
    proxy_farm: Arc<ProxyFarm>,
    socks5_proxy: Arc<Socks5Proxy>,
    origin_farm: Arc<OriginFarm>,
    admin_url: String,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path();
    let query = req.uri().query().unwrap_or("");

    match (req.method(), path) {
        (&Method::GET, "/manifest") => {
            let manifest = SimManifest {
                admin_url,
                proxies: proxy_farm.proxies.clone(),
                socks5_proxy: socks5_proxy.info.clone(),
                origins: origin_farm.origins.clone(),
                goaway_url: origin_farm.goaway_url.clone(),
                ca_cert_pem: origin_farm.ca_cert_pem.clone(),
            };
            Ok(json_response(StatusCode::OK, &manifest))
        }
        (&Method::POST, "/proxy-fault") => {
            let params: std::collections::HashMap<&str, &str> =
                query.split('&').filter_map(|p| p.split_once('=')).collect();
            let id = params.get("id").and_then(|s| s.parse().ok()).unwrap_or(0);
            let enabled = params.get("enabled").copied().unwrap_or("true") == "true";
            proxy_farm.set_inject_502(id, enabled);
            Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "proxy_id": id, "inject_502": enabled }),
            ))
        }
        (&Method::GET, "/stats") => {
            let stats = build_stats(&proxy_farm, &origin_farm);
            Ok(json_response(StatusCode::OK, &stats))
        }
        (&Method::POST, "/reset") => {
            proxy_farm.reset();
            origin_farm.reset();
            Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true }),
            ))
        }
        (&Method::POST, "/scenario") => {
            let params: std::collections::HashMap<&str, &str> =
                query.split('&').filter_map(|p| p.split_once('=')).collect();
            let scenario = match params.get("mode").copied().unwrap_or("clean") {
                "storm429" => FaultScenario::Storm429,
                "tarpit" => FaultScenario::Tarpit,
                "thrash" => FaultScenario::Thrash,
                _ => FaultScenario::Clean,
            };
            let mut cfg = OriginScenarioConfig {
                scenario,
                ..OriginScenarioConfig::default()
            };
            if let Some(v) = params.get("base_ttfb_ms").and_then(|s| s.parse().ok()) {
                cfg.base_ttfb_ms = v;
            }
            if let Some(v) = params.get("tarpit_ttfb_ms").and_then(|s| s.parse().ok()) {
                cfg.tarpit_ttfb_ms = v;
            }
            if let Some(v) = params.get("hot_rps").and_then(|s| s.parse().ok()) {
                cfg.hot_rate_limit_rps = v;
            }
            if let Some(v) = params.get("hot_burst").and_then(|s| s.parse().ok()) {
                cfg.hot_burst = v;
            }
            if let Some(v) = params.get("retry_after_secs").and_then(|s| s.parse().ok()) {
                cfg.retry_after_secs = v;
            }
            origin_farm.set_config(cfg);
            proxy_farm.reset();
            origin_farm.reset();
            Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "scenario": scenario }),
            ))
        }
        _ => Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from("not found")))
            .unwrap()),
    }
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

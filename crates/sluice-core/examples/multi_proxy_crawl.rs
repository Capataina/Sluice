//! Pure-Rust multi-proxy crawl example using `sluice-core` directly (zero Node/N-API).
//!
//! Run with: `cargo run -p sluice-core --example multi_proxy_crawl`

use sluice_core::SluiceEngine;
use sluice_core::config::{AimdConfig, EngineConfig, TlsProfile};
use sluice_core::substrate::TransportRequest;
use sluice_sim::{FaultScenario, OriginScenarioConfig, SimConfig, Simulator};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sim = Simulator::start(SimConfig {
        proxy_count: 4,
        origin_count: 6,
        hot_origin_count: 1,
        min_connect_ms: 15,
        max_connect_ms: 30,
        seed: 42,
        origin_config: OriginScenarioConfig {
            scenario: FaultScenario::Clean,
            base_ttfb_ms: 5,
            ..OriginScenarioConfig::default()
        },
    })
    .await?;
    let manifest = sim.manifest();

    let engine = SluiceEngine::new(EngineConfig {
        max_pool_memory_mb: 128,
        default_tls_profile: TlsProfile::Chrome136,
        extra_ca_pem: Some(manifest.ca_cert_pem.clone()),
        aimd: AimdConfig {
            initial_concurrency_per_lane: 4,
            max_concurrency_per_lane: 16,
            ..AimdConfig::default()
        },
        ..EngineConfig::default()
    })?;

    for i in 0..40 {
        let origin = &manifest.origins[i % manifest.origins.len()];
        let proxy = &manifest.proxies[i % manifest.proxies.len()];
        let session = format!("rust-sess-{}", i % 4);
        let resp = engine
            .send(
                TransportRequest {
                    url: format!("{}/p/{i}", origin.base_url),
                    method: "GET".into(),
                    headers: vec![("x-sluice-session-id".into(), session.clone())],
                    body: None,
                    session_id: Some(session),
                    proxy_url: Some(proxy.url.clone()),
                    exclude_proxies: Vec::new(),
                    tls_profile_hint: Some("chrome".into()),
                    ignore_tls_errors: None,
                    timeout_ms: Some(10_000),
                },
                CancellationToken::new(),
            )
            .await?;
        assert_eq!(resp.status, 200);
    }

    let snap = engine.metrics_snapshot();
    let stats = sim.stats();
    println!(
        "Pure Rust Sluice complete: reqs={} warm={:.1}% server_tls_hs={} ja4_drift={}",
        snap.requests_total,
        snap.reuse_ratio * 100.0,
        stats.tls_handshakes_total,
        stats.ja4_drift_violations
    );
    assert_eq!(stats.ja4_drift_violations, 0);
    engine.close().await;
    Ok(())
}

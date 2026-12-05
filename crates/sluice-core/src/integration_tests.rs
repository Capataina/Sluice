use super::*;
use crate::config::{AimdConfig, TlsProfile};
use sluice_sim::{FaultScenario, OriginScenarioConfig, SimConfig, Simulator};

fn test_req(url: String, proxy: String, session: &str, profile: Option<&str>) -> TransportRequest {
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

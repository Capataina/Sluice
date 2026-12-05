# Sluice — Adaptive TLS-Pool & Session-Coherent Proxy Multiplexer

> **Drop-in native Rust transport for unmodified Crawlee v4: warm browser-impersonated TLS pools, deterministic per-session identity, and per-`(domain, proxy)` AIMD congestion control.**

Web crawlers running dozens of target domains across shared proxies fail at the transport seam in three coupled ways: fixed-size client caches thrash warm TLS tunnels (`apify/crawlee#4284`), loose `Session -> (Proxy, TLS Profile)` coupling causes mid-session browser-fingerprint whiplash, and global-only concurrency limits let one `429`-throttled domain starve healthy sibling domains (`apify/crawlee#3833`).

**Sluice** solves all three inside one native Rust (`napi-rs`) transport layer that plugs straight into Crawlee v4's public `IHttpClient` interface (`httpClient: new SluiceHttpClient(...)`) — zero Crawlee fork, zero upstream acceptance risk, and £0 deterministic local benchmarking.

---

## Architecture & Control Loop

Connection pooling (**Data Plane**) and session/rate routing (**Control Plane**) live in the same transport layer because the pacer needs exact socket-level timing (`cold handshake` vs. `origin TTFB`, `proxy 502` vs. `origin 429`) and the pool needs scheduler-level lifecycle control (pinning active healthy lanes and draining burned sessions cleanly):

```mermaid
flowchart LR
    C["Crawlee v4 Crawler (unmodified IHttpClient)"] --> S["Session Affinity Router (1 JA4 profile + proxy + cookie scope)"]
    S --> A["Per-(Domain, Proxy) AIMD Pacer (429 / Retry-After / origin TTFB)"]
    A --> P["Sharded Rust TLS & H2 Pool (memory-bounded by active lanes)"]
    P --> T["3-Stopwatch Telemetry (connect_ms / tls_ms / origin_ttfb_ms)"]
    T -- "separates cold TLS & proxy lag from origin 429/tarpit" --> A
    S -- "retireSession() drains burned sockets only" --> P
```

### Target Seam (1-Line Swap in Crawlee v4)

```ts
import { HttpCrawler } from '@crawlee/http';
import { SluiceHttpClient } from 'sluice-http';

const crawler = new HttpCrawler({
    httpClient: new SluiceHttpClient({
        maxPoolMemoryMb: 256,
        aimd: { initialConcurrencyPerLane: 4, maxConcurrencyPerLane: 32 },
    }),
});
```

---

## Ubiquitous Glossary

One canonical term across Rust core, TypeScript bindings, benchmarks, and docs:

- **Origin:** The target website host (`scheme + host + port`, e.g. `https://shop-a.com`).
- **Proxy endpoint:** A middleman `HTTP CONNECT`, `HTTPS`, or `SOCKS5` server providing an outbound IP address.
- **TLS profile (JA4 profile):** A concrete browser TLS `ClientHello` + HTTP/2 settings impersonation target (e.g. Chrome 136, Firefox 133) that determines the server-observed JA4 fingerprint.
- **Session:** One logical scraper visitor carrying a cookie jar, an assigned proxy endpoint, and one immutable TLS profile for its entire lifetime.
- **Lane:** One `(origin, proxy_endpoint)` pair controlled by its own independent AIMD congestion window.
- **Shard:** One warm Rust connection pool keyed strictly by `(proxy_endpoint, tls_profile, session_isolation_key)`.
- **Origin TTFB:** Time-to-first-byte spent waiting on the target website *after* TCP, proxy `CONNECT`, and TLS handshake complete (`0 ms` handshake overhead on warm reuse).
- **AIMD:** *Additive Increase, Multiplicative Decrease* congestion control — gently ramps lane concurrency (`+1` on sustained `2xx/3xx`), cuts sharply (`×0.5`) on `429`/`503` or origin-TTFB spikes, and honours `Retry-After` strictly.

---

## Bounded Scope & Finish Line (`v0.1` → `v1.0`)

Sluice has a **fixed finish line**. When Issue `#5` (`v1.0`) closes, the core project is complete and ready for public release + `capataina.dev/research`. Optional extensions (`#6`, `#7`) are tracked separately and never block `v1.0`.

| Milestone | Issues | Deliverable | Exit Proof |
|---|---|---|---|
| **v0.1 — Core Engine & Proof** | `#1`, `#2` | Rust `napi-rs` sharded TLS/H2 pool, sticky `Session -> (Proxy, JA4)` affinity + `retireSession()`, per-`(domain, proxy)` AIMD pacer, thin Crawlee `IHttpClient` (`sendRequest`), £0 local `10`-proxy / `20`-domain HTTPS benchmark suite | Head-to-head CSV/JSON traces vs. stock Crawlee v4 (`maxLength: 10`) and PR `#4570` (`maxLength: 256`): `5×–20×` lower `429` waste, `~100%` healthy-domain throughput, `0` session JA4/cookie leaks |
| **v0.5 — Production Transport Parity** | `#3`, `#4` | Backpressured `stream()` with `AbortSignal`, `SOCKS5`/`HTTPS` proxy auth, proxy-vs-origin fault taxonomy (`407`/`502` vs. `429`/`503`), H2 `MAX_CONCURRENT_STREAMS` & graceful `GOAWAY` rollover | Passes unmodified Crawlee v4 suites (`impit-http-client`, `http-crawler`, `cheerio-crawler`) with `SluiceHttpClient` swapped in |
| **v1.0 — Public Release & Research Showcase** | `#5` | `getMetrics()` + JSONL trace exporter, GitHub Actions cross-platform N-API prebuilds (`darwin-arm64`, `linux-x64/arm64`, `win32-x64`), honest-limits doc, `capataina.dev/research` trace bundle | Cold `npm install` + 1-line Crawlee drop-in on macOS/Linux; 1-command reproducible benchmarks |
| **Post-v1.0 Extensions** *(optional)* | `#6`, `#7` | `#6` standalone Node `fetch` / pure Rust crate adapters; `#7` opt-in inline ANSI terminal telemetry board (`sluice-top`) | Independent of `v1.0` completion |

---

## Planned Repository Layout

```text
Sluice/
├── crates/
│   ├── sluice-core/     # Pure Rust: sharded TLS pool, session affinity, AIMD pacer, fault taxonomy
│   └── sluice-napi/     # Thin napi-rs v3 bridge exposing async send/stream/retire/metrics to Node
├── packages/
│   └── sluice-http/     # TypeScript Crawlee v4 BaseHttpClient adapter + types
├── benchmarks/          # £0 local 10-proxy / 20-domain HTTPS simulator + head-to-head runners
├── results/             # Committed raw benchmark traces (CSV/JSON) powering Research charts
├── justfile             # Standard entry points: just test, just lint, just bench, just verify
└── README.md            # Canonical architecture, glossary, decisions, laws, and honest limits
```

---

## Decisions (Winner, Losers, Revival Condition)

- **Standalone Crawlee `IHttpClient` plugin vs. upstream PR / fork:** Chosen: standalone repo implementing Crawlee v4's public `IHttpClient` interface (`apify/crawlee#4570` already handles the narrow upstream cache-default fix). Rejected: forking Crawlee (unnecessary maintenance burden) or pitching a Rust AIMD transport upstream (high architectural rejection risk against Apify's JS `AutoscaledPool`). Revives if: Apify explicitly requests native transport integration after `v1.0` benchmarks publish.
- **Wrap existing Rust BoringSSL browser-impersonation crate vs. custom TLS stack:** Chosen: wrap an established Rust impersonation substrate (`wreq`/`wreq-util` vs. `apify/impit` git dependency, decided in `#1` Stage 0) and own the pooling, session-coherence, and AIMD control loop above it. Rejected: maintaining bespoke BoringSSL/JA4 patches from scratch (huge ongoing maintenance cost unrelated to the core systems contribution).
- **£0 deterministic local proxy-farm benchmarks vs. paid residential proxy runs:** Chosen: local multi-proxy `HTTP CONNECT` + 20-domain HTTPS simulator with realistic RTT/jitter and injectable `429`/tarpit storms. Rejected: paid residential proxies during development/CI (costly, non-deterministic, conflates IP reputation with transport mechanics).

---

## Laws

1. **Zero identity drift:** A `Session` binds to exactly one `(proxy_endpoint, tls_profile)` and isolated TLS session-ticket scope for its entire lifetime; violating this in any test fails CI immediately.
2. **Truthful telemetry:** AIMD latency signals use **origin-only TTFB** (`Stopwatch C`), never combined TCP/CONNECT/TLS cold-handshake latency.
3. **Surgical fault isolation:** Proxy-layer errors (`407`, `502`, pre-TLS resets) penalise the proxy endpoint; origin errors (`429`, `503`) penalise only the `(origin, proxy)` lane.
4. **Honest anti-bot boundaries:** Local benchmarks prove networking physics (handshakes, throughput, p95 latency, CPU/RAM, AIMD recovery, JA4/cookie coherence) — never claim closed-source Cloudflare/Akamai ML IP-reputation bypass from localhost runs.
5. **Reproducible numbers only:** Every chart and headline figure published on GitHub or `capataina.dev/research` must trace directly to a committed raw benchmark run under `results/` and a runnable command in `benchmarks/`.

---

## Planned Work

All roadmap and optional extension work is tracked in [GitHub Issues](https://github.com/Capataina/Sluice/issues) and on the personal project board (`Capataina/projects/4`).

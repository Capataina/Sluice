# Sluice — Adaptive TLS-Pool & Session-Coherent Proxy Multiplexer

> **Drop-in native Rust transport for unmodified Crawlee v4: warm browser-impersonated BoringSSL/H2 pools, deterministic per-session identity, per-`(origin, proxy)` AIMD congestion control, and backpressured streaming.**

Web crawlers running dozens of target domains across shared proxies fail at the transport seam in three coupled ways: fixed-size client caches thrash warm TLS tunnels (`apify/crawlee#4284`) — and even with PR `#4570` (`maxClientCacheSize: 256`), `ImpitHttpClient`'s `cookieJar` reference check still collides when sibling sessions share `(proxyUrl, browser)` — loose `Session -> (Proxy, TLS Profile)` coupling risks mid-session JA4 whiplash, and global-only concurrency lets one `429`-throttled domain starve healthy sibling domains (`apify/crawlee#3833`).

**Sluice** solves all three inside one native Rust (`napi-rs` v3 + `wreq` BoringSSL) transport layer that slots straight into unmodified Crawlee v4 (`httpClient: new SluiceHttpClient(...)`), plus a standalone zero-Crawlee `sluice-http/fetch` adapter, a pure-Rust `sluice-core` crate, an opt-in inline terminal board (`sluice-top`), and a £0 deterministic Rust loopback benchmark + 4-panel visual trace viewer.

---

## Headline Benchmark Results (Apple M5 · `darwin-arm64` · Node `v26.14.0`)

All figures below come directly from committed raw server-verified traces in [`results/v1.0-research-bundle.json`](results/v1.0-research-bundle.json) and [`results/latest.csv`](results/latest.csv) (`2,000` requests/scenario · `10` local `HTTP CONNECT` proxies with `40–90 ms` cold connect latency · `20` local HTTPS/H2 origins with `12 ms` base origin TTFB · raw TCP `ClientHello` server-side JA4 auditing). Reproduce with `just bench && just view`.

| Scenario (`2,000` reqs, `10` proxies, `20` origins) | Transport | Server TLS HS | Warm % | `429`s | Hot `200`s | Healthy `req/s` | `p95` ms | Peak RSS | JA4 Drift |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Clean 20-Domain Baseline** | Stock Crawlee v4 (`10`) | `1,990` | `0.5%` | `0` | `200/200` | `378.3` | `108.0` | `94.5 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `200` | `90.0%` | `0` | `200/200` | `1,345.4` | `91.8` | `102.2 MiB` | `0` |
| | **Sluice (`v1.0`)** | **`74`** (`26.9×` ↓) | **`94.4%`** | **`0`** | **`200/200`** | **`1,772.9`** (`4.7×` ↑) | **`18.4`** (`5.9×` ↓) | **`89.3 MiB`** | **`0`** |
| **Multi-Session Thrash** (`50` sessions × `10` proxies) | Stock Crawlee v4 (`10`) | `1,993` | `0.4%` | `0` | `200/200` | `378.2` | `107.6` | `95.3 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `747` | `62.6%` | `0` | `200/200` | `791.0` | `101.2` | `96.7 MiB` | `0` |
| | **Sluice (`v1.0`)** | **`105`** (`19.0×` ↓) | **`94.3%`** | **`0`** | **`200/200`** | **`1,729.3`** (`4.6×` ↑) | **`41.4`** (`2.6×` ↓) | **`90.8 MiB`** | **`0`** |
| **2-Domain `429` Storm** (`15 rps`, `Retry-After: 1s`) | Stock Crawlee v4 (`10`) | `2,299` | `20.2%` | `867` | `381/500` | `385.1` | `106.0` | `98.7 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `384` | `87.2%` | `1,200` | `292/500` | `1,414.4` | `87.7` | `108.6 MiB` | `0` |
| | **Sluice (`v1.0`)** | **`122`** (`18.8×` ↓) | **`94.2%`** | **`397`** (`3.0×` ↓) | **`500/500`** (`100%`) | **`1,707.1`** (`4.4×` ↑) | `1,017.4`¹ | **`92.7 MiB`** | **`0`** |
| **2-Domain Origin Tarpit** (`1.2 s` TTFB) | Stock Crawlee v4 (`10`) | `2,000` | `0.0%` | `0` | `500/500` | `383.9` | `1,287.0` | `90.6 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `558` | `72.1%` | `0` | `500/500` | `860.4` | `1,270.1` | `104.9 MiB` | `0` |
| | **Sluice (`v1.0`)** | **`122`** (`16.4×` ↓) | **`94.1%`** | **`0`** | **`500/500`** | **`1,577.7`** (`4.1×` ↑) | `1,205.0` | **`90.2 MiB`** | **`0`** |

<sub>¹ In `storm429`, Sluice's overall `p95` includes deliberate `Retry-After: 1s` pauses on hot origins `1–2` that enabled `500/500` (`100%`) hot requests to succeed instead of dropping `41.6%` (`292/500`) under PR `#4570`; Sluice's healthy-origin `p95` remained `64.8 ms` with `1,707.1 req/s` (`96.3%` of clean baseline).</sub>

```mermaid
xychart-beta
    title "Healthy-Domain Goodput Across Scenarios (req/s — Higher Is Faster)"
    x-axis ["Clean", "50-Session Thrash", "429 Storm", "1.2s Tarpit"]
    y-axis "Healthy Goodput (req/s)" 0 --> 2000
    bar [378, 378, 385, 384]
    bar [1345, 791, 1414, 860]
    bar [1773, 1729, 1707, 1578]
```

*(Bars left-to-right per scenario: Stock Crawlee v4, PR `#4570`, **Sluice `v1.0`**.)*

---

## Architecture & Control Loop

Connection pooling (**Data Plane**) and session/rate/proxy routing (**Control Plane**) live inside one Rust core (`sluice-core`) so the AIMD pacer reads exact socket-level timing (`origin_ttfb_ms` separated from cold `connect_ms + tls_ms`), proxy circuit-breakers stay isolated from origin rate limits, and session retirement drains only burned shards:

```mermaid
flowchart LR
    C["Crawlee v4 / sluice-http/fetch"] --> S["Session Affinity Router (1 JA4 + proxy + gen)"]
    S --> PH["ProxyHealthRegistry (407 / 502 / pre-TLS circuit-breaker)"]
    PH --> A["Per-(Origin, Proxy) AIMD Pacer (429 / Retry-After / origin TTFB)"]
    A --> P["RAM-Bounded Sharded BoringSSL/H2 Pool (active-lane pinning)"]
    P --> T["3-Stopwatch + HdrHistogram + Dedicated OS JSONL Writer"]
    T -- "origin_ttfb_ms + status ONLY" --> A
    S -- "retireSession() drains burned shard only" --> P
```

### Usage

#### 1. 1-Line Drop-In for Unmodified Crawlee v4 (`HttpCrawler` / `CheerioCrawler`)

```ts
import { HttpCrawler } from '@crawlee/http';
import { SluiceHttpClient } from 'sluice-http';

const httpClient = new SluiceHttpClient({
    maxPoolMemoryMb: 256,
    aimd: { initialConcurrencyPerLane: 4, maxConcurrencyPerLane: 32 },
    traceFile: 'results/crawl.jsonl', // optional non-blocking JSONL trace
    trace: 'off',                     // set 'terminal' for opt-in sluice-top stderr board
});

const crawler = new HttpCrawler({ httpClient, /* ... */ });
```

#### 2. Standalone Generic Node `fetch` (`sluice-http/fetch` — Zero `@crawlee/*` Dependency)

```ts
import { createSluiceFetch } from 'sluice-http/fetch';

const sluice = createSluiceFetch({ maxPoolMemoryMb: 128 });
const res = await sluice('https://example.com/data', {
    sessionId: 'visitor-1',
    proxyUrl: 'socks5h://127.0.0.1:1080',
    tlsProfile: 'chrome_136',
});
console.log(sluice.getMetrics());
await sluice.close();
```

#### 3. Pure Rust Crate (`crates/sluice-core`)

Run `just example-rust` (`cargo run -p sluice-core --example multi_proxy_crawl`) for zero-Node multi-proxy crawling directly against `SluiceEngine`.

---

## Crawlee v4 Compatibility Matrix (`@crawlee/http@4.0.0` · `@crawlee/cheerio@4.0.0`)

Verified continuously via `just verify-compat` (`tests/crawlee-compat/crawlee-v4-compat.test.ts`) and `just test` (`tests/integration/sluice-crawlee.test.ts`):

| Capability | Status | Verification & Notes |
| :--- | :---: | :--- |
| `IHttpClient.sendRequest(Request, SendRequestOptions): Promise<Response>` | Pass | `instanceof BaseHttpClient`, preserves `session.id` across `AsyncLocalStorage` |
| Backpressured Web `ReadableStream` `Response.body` + `AbortSignal` | Pass | Verified `2 × 50 MiB` (`100 MiB`) O(1) steady-state streaming + `<200 ms` abort at `5 MiB` + paused-consumer 1-slot lane permit release |
| Cookies (`tough-cookie`), redirects (`follow`/`manual`/`error`), cross-origin auth strip | Pass | Inherited from `BaseHttpClient` + mirrored in standalone `sluice-http/fetch` |
| `HTTP CONNECT`, `HTTPS`, `SOCKS5` / `SOCKS5h` + RFC 1929 auth | Pass | Verified against local Rust `sluice-sim` including wrong-credential rejection |
| Proxy-vs-Origin fault isolation (`502`/`407` vs `429`/`503`/tarpit) | Pass | Enforced circuit-breaker cooldown verified with `0` dials during open window |
| `gzip` / `brotli` / `deflate` / `zstd` decompression + `useHttp2: false` | Pass | Verified live via `flate2` gzip endpoint & HTTP/1.1 negotiation |
| Unmodified `HttpCrawler` & `CheerioCrawler` E2E crawls | Pass | `60/60` `HttpCrawler` (`22k req/min`) + `24/24` `CheerioCrawler` (`17k req/min`) |
| Intentional differences vs. `ImpitHttpClient` | Documented | Adaptive RAM-bounded active-pinned shards (replaces fixed `maxLength`), immutable per-session JA4/proxy binding, built-in per-`(origin, proxy)` AIMD pacing, rejects already-blocked sessions instead of reusing burned identities |

---

## Ubiquitous Glossary

- **Origin:** Target website host (`scheme + host + port`, e.g. `https://origin-01.sluice.test:54000`).
- **Proxy endpoint:** Middleman `HTTP CONNECT`, `HTTPS`, or `SOCKS5`/`SOCKS5h` server providing an outbound IP (credentials always redacted from telemetry).
- **TLS profile (JA4 profile):** Concrete BoringSSL `ClientHello` + HTTP/2 settings impersonation target (`chrome_131/136/142`, `firefox_133/136/144`, `safari_18`, `edge_136`).
- **Session:** One logical scraper visitor carrying a cookie jar, an assigned proxy, a monotonic `generation`, and one immutable TLS profile until retired.
- **Lane:** One `(origin, proxy_endpoint)` pair controlled by its own independent AIMD congestion window.
- **Shard:** One warm BoringSSL/H2 connection pool keyed strictly by `(proxy_endpoint, tls_profile, session_scope, session_generation, ignore_tls_errors, use_http2)`.
- **Origin TTFB:** Time-to-first-byte waiting on the target website *after* cold TCP/CONNECT/TLS completes (`0 ms` setup on warm reuse).

---

## Repository Layout & Quick Start

```text
Sluice/
├── crates/
│   ├── sluice-core/          Pure Rust engine: session, aimd, proxy_health, pool, stopwatch, substrate, telemetry
│   ├── sluice-napi/          Thin napi-rs v3 bridge + bounded streaming pump (SluiceNativeStream)
│   └── sluice-sim/           £0 Rust loopback rig: 10 HTTP CONNECT + SOCKS5 auth + 20 HTTPS/H2 + raw ClientHello JA4
├── packages/sluice-http/     Crawlee v4 SluiceHttpClient + standalone /fetch (#6) + sluice-top TUI (#7)
├── benchmarks/               Isolated-process 3-way runner + 4-panel dark/light HTML trace viewer
├── tests/                    L3 Crawlee HttpCrawler tests + upstream Crawlee v4 Cheerio/streaming compat gate
├── results/                  Committed raw traces, CSV rollups & v1.0-research-bundle.json (+ schema validator)
├── .github/workflows/        ci.yml (Linux verify) + release.yml (4-target N-API prebuild & unified tarball)
└── justfile                  Canonical entry points: build, test, lint, verify-compat, bench, view, verify
```

### Commands

```bash
just verify         # fmt, clippy -D warnings, tsc, 20 Rust tests, Crawlee HttpCrawler + Cheerio/50MB/SOCKS5 compat, pure-Rust example
just bench          # Run £0 4-scenario 3-way comparison (Stock v4 vs PR #4570 vs Sluice) -> results/v1.0-research-bundle.json
just verify-bundle  # Validate results/v1.0-research-bundle.json schema & telemetry parity
just view           # Launch local 4-panel dark/light trace viewer (prints free-port URL + PID)
```

---

## Decisions (Winner, Losers, Revival Condition)

- **Standalone Crawlee `IHttpClient` plugin vs. upstream fork:** Chosen: standalone repo implementing Crawlee v4's public `IHttpClient` interface (`apify/crawlee#4570` handles the narrow upstream cache-default fix). Revives if: Apify requests native transport integration after publication.
- **`wreq 6.0.0-rc.31` + `wreq-util 3.0.0-rc.14` behind `substrate.rs` vs. `apify/impit` git dep / custom TLS:** Chosen: `wreq` + `wreq-util` isolated behind `crates/sluice-core/src/substrate.rs` (verified on `darwin-arm64` for clean BoringSSL link under `napi-rs` v3, distinct real Chrome/Firefox JA4 hashes, SOCKS5/H2/streaming, and `ClientBuilder::connector_layer` 3-Stopwatch hooks). Revives if: a future `wreq` release regresses BoringSSL cross-compilation on any of the 4 CI targets.
- **Rust `sluice-sim` loopback rig vs. Node `node:https` simulator / paid residential proxies:** Chosen: Rust/Tokio `sluice-sim` peeking raw TCP `ClientHello` bytes for genuine server-observed JA4 hashing and `>50k req/s` zero-bottleneck fidelity at £0.
- **Zero database / zero ORM:** Live state stays 100% in Rust RAM (`DashMap`, atomics, `HdrHistogram`); offline traces use append-only `JSONL` + `CSV` + `JSON` bundles under `results/`. Revives only if a future distributed multi-node extension needs cross-machine rate coordination (via a `RateCoordinator` trait backed by Redis/Valkey, not an ORM).

---

## Laws & Honest Limits

1. **Zero identity drift:** A `Session` binds to one `(proxy_endpoint, tls_profile, generation)` until retired; `0` server-observed JA4 switches fails CI.
2. **Truthful telemetry:** AIMD latency signals use **origin-only TTFB** (`Stopwatch C`), never cold TCP/CONNECT/TLS setup latency.
3. **Surgical fault isolation:** Proxy faults (`407`, `502`, pre-TLS resets) open the proxy's circuit-breaker only; origin faults (`429`, `503`, tarpit) penalise only the `(origin, proxy)` lane.
4. **Honest anti-bot boundaries:** Local £0 benchmarks prove networking physics (TLS handshakes, warm H2 reuse, AIMD isolation, `429` waste, `p95` latency, peak RSS, and raw `ClientHello` JA4 coherence). They do **not** claim closed-source Cloudflare/Akamai ML IP-reputation bypass on residential proxies.
5. **Reproducible numbers only:** Every headline number and chart above traces directly to [`results/v1.0-research-bundle.json`](results/v1.0-research-bundle.json) and `just bench`.

## License

Apache-2.0.

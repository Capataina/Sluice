# Sluice — Adaptive Session-Coherent TLS Pool & Congestion-Controlled Proxy Multiplexer

> **Drop-in native Rust BoringSSL (`napi-rs` v3) `fetch()` and Crawlee v4 transport (`@capataina/sluice`) — zero TLS thrashing, Origin-Aware P2C proxy routing, L4–L7 browser coherence, and per-`(origin, proxy)` AIMD pacing.**

Hand Sluice your URLs and proxy pool and it handles the transport physics automatically: warm HTTP/2 BoringSSL tunnels per session, realistic weighted Chrome/Safari/Firefox/Edge browser fingerprints with matching `User-Agent` and `Sec-CH-UA*` headers, Origin-Aware Power-of-Two-Choices (P2C) routing that steers around per-website blocks without burning healthy proxies, and surgical per-`(origin, proxy)` AIMD pacing on `429`, `503`, origin tarpits, and WAF soft-blocks.

---

## Quick Start

### 1. Standalone Browser-TLS `fetch()` (Zero Crawlee Dependency)

```ts
import { createSluiceFetch } from '@capataina/sluice/fetch';

const sluice = createSluiceFetch({
    proxies: myProxyPool,          // Origin-Aware P2C routes around per-site blocks
    tlsProfiles: 'auto',           // Realistic Chrome 136/142, Safari 18, Firefox 136/144, Edge 136 mix
    headerCoherence: 'enforce',    // Auto-heals mismatched User-Agent or leaked Sec-CH-UA*
    retries: 2,                    // Auto-failover idempotent GETs to a clean proxy on 502/429/soft-block
    cookieJar: true,               // RFC 6265 per-sessionId cookie jar (wiped on retireSession)
    trace: 'terminal',             // Optional inline stderr status board ('off' by default)
});

const res = await sluice('https://example.com/catalogue', { sessionId: 'visitor-1' });
console.log(sluice.getMetrics());
await sluice.close();
```

### 2. 1-Line Drop-In for Unmodified Crawlee v4 (`HttpCrawler` / `CheerioCrawler`)

```ts
import { HttpCrawler } from '@crawlee/http';
import { SluiceHttpClient } from '@capataina/sluice';

const httpClient = new SluiceHttpClient({
    proxies: myProxyPool,
    tlsProfiles: 'auto',
    headerCoherence: 'enforce',
    aimd: { maxQueueWaitMs: 5_000 },         // Fail fast with LANE_COOLDOWN instead of blocking worker slots
    softBlock: { retireSessionOnMatch: true }, // Retires Crawlee ISession + native shard in lockstep
});

const crawler = new HttpCrawler({ httpClient, /* ... */ });
```

### 3. Pure Rust Crate (`crates/sluice-core`)

Run `just example-rust` (`cargo run -p sluice-core --example multi_proxy_crawl`) for zero-Node multi-proxy crawling directly against `SluiceEngine`.

---

## When to Use Sluice vs. Impit vs. Playwright

| Workload | Recommended Tool | Why |
| :--- | :--- | :--- |
| **Multi-domain AI / RAG / web ingestion behind a proxy pool** | **Sluice** | Origin-Aware P2C + per-`(origin, proxy)` AIMD isolate `429` storms, tarpits, and WAF soft-blocks so 1 angry site never starves 499 healthy sites sharing your proxies. |
| **High-volume e-commerce / pricing / catalogue scraping (`HttpCrawler` / `CheerioCrawler` / custom `fetch`)** | **Sluice** | Eliminates stock Crawlee's `cookieJar` client-cache thrashing (`19×–27×` fewer TLS handshakes), locks JA4 + HTTP/2 `SETTINGS` + `User-Agent`/`Sec-CH-UA*` per session, and brakes automatically on `cf-mitigated` / `x-datadome` soft-blocks. |
| **Simple 1-site, 1-proxy prototype** | **Impit / native `fetch`** | Zero extra state; stock clients only thrash once you add concurrent sessions or multiple proxies. |
| **First-load JS challenges (Cloudflare Turnstile, DataDome JS, SPAs)** | **Playwright / Camoufox** | Sluice is pure HTTP/TLS transport — zero JS execution. Use Playwright to mint session cookies/tokens once, then hand them to Sluice for high-volume fetching. |

---

## Production Recipes

- **Rotating residential proxy gateways:** Pass `proxyMode: 'rotating'` so sessionless requests open a fresh TCP/TLS tunnel per call (triggering gateway IP rotation) while explicit `sessionId` sessions remain warm and sticky.
- **Typed error handling:** Catch `SluiceTransportError` and branch cleanly on `err.code` (`LANE_COOLDOWN`, `PROXY_CIRCUIT_OPEN`, `PROXY_AUTH_FAILED`, `PROXY_ERROR`, `SOFT_BLOCKED`, `TIMEOUT`, `ABORTED`, `INVALID_CONFIG`, `INVALID_URL`) with structured `err.retryAfterMs`, `err.origin`, `err.proxy`, and `err.rule`.
- **Custom WAF soft-block rules:** Pass `softBlock: { customRules: [{ name: 'acme_gate', status: 200, headerName: 'x-acme-challenge' }], retireSessionOnMatch: true }` to feed site-specific challenge headers directly into `(origin, proxy)` AIMD without parsing HTML bodies.

---

## Verified Benchmark Results (3-Repeat Medians · Apple M5 · `darwin-arm64` · Node `v26.14.0`)

All figures below come directly from committed server-verified 3-repeat traces in [`results/v1.0-research-bundle.json`](results/v1.0-research-bundle.json) and [`results/latest.csv`](results/latest.csv) (`2,000` requests/scenario × `3` repeats · `10` local `HTTP CONNECT` proxies with `40–90 ms` cold connect latency · `20` local HTTPS/H2 origins with `12 ms` base origin TTFB · raw TCP `ClientHello` JA4 + decrypted HTTP/2 Akamai `SETTINGS|WINDOW_UPDATE` auditing). Reproduce with `just bench && just view`.

| Scenario (`2,000` reqs × `3` repeats) | Transport | Server TLS HS | Warm % | `429`s | Hot `200`s | Healthy `req/s` | `p95` ms | Peak RSS | JA4 / H2 Drift |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Clean 20-Domain Baseline** | Stock Crawlee v4 (`10`) | `1,992` | `0.4%` | `0` | `200/200` | `378.1` | `108.3` | `94.0 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `391` | `80.5%` | `0` | `200/200` | `1,152.3` | `91.9` | `101.8 MiB` | `0` |
| | **Sluice (`v1.1+`)** | **`73`** (`27.3×` ↓) | **`96.9%`** | **`0`** | **`200/200`** | **`1,845.9`** (`4.9×` ↑) | **`17.9`** (`6.1×` ↓) | **`87.9 MiB`** | **`0 / 0`** |
| **Multi-Session Thrash** (`50` sessions × `10` proxies) | Stock Crawlee v4 (`10`) | `1,998` | `0.1%` | `0` | `200/200` | `378.5` | `108.1` | `94.6 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `671` | `66.5%` | `0` | `200/200` | `858.9` | `99.3` | `94.3 MiB` | `0` |
| | **Sluice (`v1.1+`)** | **`105`** (`19.0×` ↓) | **`95.0%`** | **`0`** | **`200/200`** | **`1,672.5`** (`4.4×` ↑) | **`48.4`** (`2.2×` ↓) | **`90.7 MiB`** | **`0 / 0`** |
| **2-Domain `429` Storm** (`15 rps`, `Retry-After: 1s`) | Stock Crawlee v4 (`10`) | `2,277` | `16.7%` | `861` | `372/500` | `384.6` | `106.5` | `97.2 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `446` | `85.0%` | `1,181` | `288/500` | `1,220.2` | `95.4` | `109.0 MiB` | `0` |
| | **Sluice (`v1.1+`)** | **`121`** (`18.8×` ↓) | **`94.7%`** | **`269`** (`4.4×` ↓) | **`498/500`** (`99.6%`) | **`1,665.8`** (`4.3×` ↑) | `1,017.1`¹ | **`92.0 MiB`** | **`0 / 0`** |
| **2-Domain Origin Tarpit** (`1.2 s` TTFB) | Stock Crawlee v4 (`10`) | `2,000` | `0.0%` | `0` | `500/500` | `384.1` | `1,285.5` | `89.2 MiB` | `0` |
| | Crawlee + PR `#4570` (`256`) | `308` | `84.6%` | `0` | `500/500` | `1,207.6` | `1,203.8` | `101.8 MiB` | `0` |
| | **Sluice (`v1.1+`)** | **`123`** (`16.3×` ↓) | **`94.0%`** | **`0`** | **`500/500`** | **`1,662.2`** (`4.3×` ↑) | `1,203.8` | **`90.2 MiB`** | **`0 / 0`** |

<sub>¹ In `storm429`, Sluice's overall `p95` includes deliberate `Retry-After: 1s` pauses on hot origins `1–2` that enabled `498/500` (`99.6%`) hot requests to succeed instead of dropping `42.4%` (`288/500`) under PR `#4570`; Sluice's healthy-origin `p95` remained `64.7 ms` with `1,665.8 req/s`.</sub>

```mermaid
xychart-beta
    title "Healthy-Domain Goodput Across Scenarios — 3-Repeat Medians (req/s)"
    x-axis ["Clean", "50-Session Thrash", "429 Storm", "1.2s Tarpit"]
    y-axis "Healthy Goodput (req/s)" 0 --> 2000
    bar [378, 379, 385, 384]
    bar [1152, 859, 1220, 1208]
    bar [1846, 1673, 1666, 1662]
```

*(Bars left-to-right per scenario: Stock Crawlee v4, PR `#4570`, **Sluice**.)*

---

## Architecture & Control Loop

```mermaid
flowchart LR
    C["Crawlee v4 / @capataina/sluice/fetch"] --> P2C["Origin-Aware P2C Proxy Router (EWMA + Lane Penalty)"]
    P2C --> S["Session Affinity Router (1 JA4 + H2 + Proxy + Gen)"]
    S --> HC["L4-L7 Header Coherence Guard (off | warn | enforce)"]
    HC --> A["Per-(Origin, Proxy) AIMD Pacer (+ maxQueueWaitMs)"]
    A --> P["RAM-Bounded Sharded BoringSSL/H2 Pool (sticky | rotating)"]
    P --> SB["Zero-DOM Soft-Block Classifier + 3-Stopwatch Telemetry"]
    SB -- "origin_ttfb_ms + status + soft-block ONLY" --> A
    A -- "lane_routing_penalty(origin, proxy)" --> P2C
    S -- "generation-guarded retire" --> P
```

---

## Crawlee v4 Compatibility Matrix (`@crawlee/http@4.0.0` · `@crawlee/cheerio@4.0.0`)

Verified continuously on macOS & Linux CI via `just verify`:

| Capability | Status | Verification & Notes |
| :--- | :---: | :--- |
| `IHttpClient.sendRequest(Request, SendRequestOptions): Promise<Response>` | Pass | `instanceof BaseHttpClient`, preserves `session.id` across `AsyncLocalStorage`, lockstep `ISession.retire()` on soft-block |
| Backpressured Web `ReadableStream` `Response.body` + `AbortSignal` | Pass | Verified `3 × 50 MiB` (`150 MiB`) `O(1)` steady-state streaming + `<200 ms` abort at `5 MiB` + paused-consumer 1-slot permit release |
| Cookies, redirects (`follow`/`manual`/`error`), cross-origin auth strip | Pass | Inherited from `BaseHttpClient` + mirrored with built-in RFC 6265 `SessionCookieJar` on `@capataina/sluice/fetch` |
| `HTTP CONNECT`, `HTTPS`, `SOCKS5` / `SOCKS5h` + RFC 1929 auth | Pass | Verified against local Rust `sluice-sim` including wrong-credential rejection |
| Proxy-vs-Origin fault isolation (`502`/`407` vs `429`/`503`/tarpit/soft-block) | Pass | Enforced circuit-breaker cooldown (`0` dials during open window) + Origin-Aware P2C routing around per-site blocks |
| HTTP/2 `GOAWAY` single-rollover recovery + L4–L7 header coherence | Pass | Proven live against strict ALPN-`h2` `GOAWAY` server fixture + Chrome/Firefox/Safari wire UA/Sec-CH-UA/JA4/H2 checks |
| Unmodified `HttpCrawler` & `CheerioCrawler` E2E crawls | Pass | `60/60` `HttpCrawler` + `24/24` `CheerioCrawler` |

---

## Repository Layout & Commands

```text
Sluice/
├── crates/
│   ├── sluice-core/          Pure Rust engine: session, aimd, coherence, soft_block, proxy_health, pool, stopwatch, substrate, telemetry
│   ├── sluice-napi/          Thin napi-rs v3 bridge + bounded streaming pump + structured error envelopes
│   └── sluice-sim/           £0 Rust loopback rig: 10 CONNECT + SOCKS5 auth + 20 HTTPS/H2 + JA4 + H2 Akamai + forced GOAWAY
├── packages/sluice-http/     @capataina/sluice (Crawlee SluiceHttpClient, /fetch, cookie-jar, typed errors, sluice-top TUI)
├── benchmarks/               Isolated-process 3-way runner + 4-panel dark/light HTML trace viewer
├── tests/                    L3 Crawlee HttpCrawler tests + Crawlee v4 & v1.1/v1.2 compat gate
├── scripts/                  verify-live.mjs opt-in real-internet JA4 + Akamai H2 parity check
├── results/                  Committed raw 3-repeat traces, CSV rollups & v1.0-research-bundle.json (+ schema validator)
├── .github/workflows/        ci.yml (Linux x64 verify w/ rust-cache) + release.yml (5-OS N-API prebuild & tarball assembly)
└── justfile                  Canonical entry points (bash shell, macOS & Linux parity)
```

```bash
just verify         # fmt, clippy -D warnings, tsc, 35 Rust tests, Crawlee HttpCrawler + compat gate, pure-Rust example
just verify-live    # Opt-in live internet check against tls.peet.ws/api/all (real Chrome vs Firefox JA4 + Akamai H2)
just bench          # Run £0 4-scenario 3-way comparison -> results/v1.0-research-bundle.json
just verify-bundle  # Validate results/v1.0-research-bundle.json schema, 0 JA4/H2 drift & telemetry parity
just view           # Launch local 4-panel dark/light trace viewer (prints free-port URL + PID)
```

---

## Ubiquitous Glossary, Decisions & Honest Limits

- **Origin:** Target website host (`scheme + host + port`).
- **Proxy endpoint:** Middleman `HTTP CONNECT`, `HTTPS`, or `SOCKS5`/`SOCKS5h` server (credentials always redacted from telemetry).
- **Lane:** One `(origin, proxy_endpoint)` pair controlled by its own independent AIMD window and soft-block state.
- **Shard:** One warm BoringSSL/H2 connection pool keyed by `(proxy_endpoint, tls_profile, session_scope, session_generation, ignore_tls_errors, use_http2, rotating_ephemeral)`.
- **Decisions:** Standalone Crawlee `IHttpClient` + generic `fetch` package over forking Crawlee; `wreq 6.0.0-rc.31` + `wreq-util 3.0.0-rc.14` isolated behind `substrate.rs`; Rust loopback `sluice-sim` for £0 deterministic JA4/H2 proofs; zero database / zero ORM (RAM state + append-only JSONL/CSV/JSON traces).
- **Honest limits:** Local £0 benchmarks prove networking physics (TLS handshakes, H2 reuse, AIMD isolation, `429` waste, `p95` latency, RSS, and JA4/H2 coherence). They do **not** claim closed-source Cloudflare/Akamai ML IP-reputation bypass or JS challenge execution.

## License

Apache-2.0.

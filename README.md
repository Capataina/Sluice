# Sluice — Adaptive Session-Coherent TLS Pool & Congestion-Controlled Proxy Multiplexer

[![Interactive Lab](https://img.shields.io/badge/Interactive_Lab-capataina.dev%2Fsluice-d9383a.svg)](https://capataina.dev/sluice/)
[![npm](https://img.shields.io/npm/v/@capataina/sluice.svg?color=cb3837)](https://www.npmjs.com/package/@capataina/sluice)
[![CI (Linux x64)](https://github.com/Capataina/Sluice/actions/workflows/ci.yml/badge.svg)](https://github.com/Capataina/Sluice/actions/workflows/ci.yml)
[![White Paper](https://img.shields.io/badge/White_Paper-PDF-1A73E8.svg)](paper/sluice.pdf)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Drop-in native Rust BoringSSL (`napi-rs` v3) `fetch()` and Crawlee v4 transport (`@capataina/sluice`) — zero TLS thrashing, Origin-Aware P2C proxy routing, L4–L7 browser coherence, and per-`(origin, proxy)` AIMD pacing.**

**[Explore the Interactive Crawl Simulator & Benchmark Lab (`capataina.dev/sluice`)](https://capataina.dev/sluice/)** · **[Read the Technical White Paper (`paper/sluice.pdf`)](paper/sluice.pdf)** — live multi-proxy simulator, 3-stopwatch waterfall, L4–L7 JA4 coherence sandbox, and 9-page reproducible Apple M5 benchmark report (rebuild paper with `just paper`).

Hand Sluice your URLs and proxy pool and it handles the transport physics automatically: warm HTTP/2 BoringSSL tunnels per session, realistic weighted Chrome/Safari/Firefox/Edge browser fingerprints with matching `User-Agent` and `Sec-CH-UA*` headers, Origin-Aware Power-of-Two-Choices (P2C) routing that steers around per-website blocks without burning healthy proxies, and surgical per-`(origin, proxy)` AIMD pacing on `429`, `503`, origin tarpits, and WAF soft-blocks.

---

## Quick Start

```bash
npm install @capataina/sluice
```

*(Prebuilt native BoringSSL N-API binaries bundled for macOS `arm64`, Linux `x64`/`arm64` glibc, Linux `x64` Alpine musl, and Windows `x64` — zero Rust toolchain required.)*

### 1. Standalone Browser-TLS `fetch()` (Zero Crawlee Dependency)

```ts
import { createSluiceFetch, SluiceTransportError } from '@capataina/sluice/fetch';

const sluice = createSluiceFetch({
    proxies: myProxyPool,          // Origin-Aware P2C routes around per-site blocks
    tlsProfiles: 'auto',           // Weighted Chrome 136/142, Safari 18, Firefox 136/144, Edge 136 mix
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
    aimd: { maxQueueWaitMs: 5_000 },           // Fail fast with LANE_COOLDOWN instead of blocking workers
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
| **Multi-domain AI / RAG / web ingestion behind a proxy pool** | **Sluice** | Origin-Aware P2C + per-`(origin, proxy)` AIMD isolate `429` storms, tarpits, and WAF soft-blocks so 1 rate-limiting site never starves 499 healthy sites sharing your proxies. |
| **High-volume e-commerce / pricing / catalogue scraping (`HttpCrawler` / `CheerioCrawler` / custom `fetch`)** | **Sluice** | Eliminates stock Crawlee's `cookieJar` client-cache thrashing (`16×–27×` fewer TLS handshakes), locks JA4 + HTTP/2 `SETTINGS` + `User-Agent`/`Sec-CH-UA*` per session, and brakes automatically on `cf-mitigated` / `x-datadome` soft-blocks. |
| **Simple 1-site, 1-proxy prototype** | **Impit / native `fetch`** | Zero extra state; stock clients only thrash once you add concurrent sessions or multiple proxies. |
| **First-load JS challenges (Cloudflare Turnstile, DataDome JS, SPAs)** | **Playwright / Camoufox** | Sluice is pure HTTP/TLS transport — zero JS execution. Use Playwright to mint session cookies/tokens once, then hand them to Sluice for high-volume fetching. |

---

## Production Recipes

- **Rotating residential proxy gateways:** Pass `proxyMode: 'rotating'` so sessionless requests open a fresh TCP/TLS tunnel per call (triggering gateway IP rotation) while explicit `sessionId` sessions remain warm and sticky. Credential-distinguished gateway routes (`user-s1@gate` vs. `user-s2@gate`) automatically get independent AIMD lanes and proxy health entries while redacting credentials from telemetry.
- **Typed error handling:** Catch `SluiceTransportError` (exported from both `@capataina/sluice` and `@capataina/sluice/fetch`) and branch cleanly on `err.code` (`LANE_COOLDOWN`, `PROXY_CIRCUIT_OPEN`, `PROXY_AUTH_FAILED`, `PROXY_ERROR`, `SOFT_BLOCKED`, `TIMEOUT`, `ABORTED`, `INVALID_CONFIG`, `INVALID_URL`) with structured `err.retryAfterMs`, `err.origin`, `err.proxy`, and `err.rule`.
- **Cookie jars & Public Suffix List (PSL):** Built-in `cookieJar: true` provides a zero-dependency RFC 6265 per-session jar guarding single-label TLDs, IP literals, and ~60 common multi-label public suffixes (`co.uk`, `com.au`, `github.io`, etc.). For full Mozilla PSL compliance across arbitrary international TLDs, pass `cookieJar: () => new CookieJar()` from `tough-cookie`.
- **Custom WAF soft-block rules:** Pass `softBlock: { customRules: [{ name: 'acme_gate', status: 200, headerName: 'x-acme-challenge' }], retireSessionOnMatch: true }` to feed site-specific challenge headers directly into `(origin, proxy)` AIMD without parsing HTML bodies.

---

## Verified Benchmark Results (`v1.0.0` · 3-Repeat Medians & `[min–max]` Spreads)

![Sluice v1.0 4-Panel Trace & Benchmark Viewer (2-Domain 429 Storm)](results/viewer-preview.png)

All figures below come directly from committed server-verified 3-repeat traces in [`results/v1.0-research-bundle.json`](results/v1.0-research-bundle.json) (`v1.0-standard-2026-12-05T19-38-10`) and [`results/latest.csv`](results/latest.csv) on Apple M5 (`darwin-arm64`, Node `v26.14.0`). Reproduce locally with `just bench && just view`.

| Scenario (`2,000` reqs × `3` repeats) | Transport | Server TLS HS (`[min–max]`) | Warm % | `429`s (`[min–max]`) | Hot `200`s | Healthy `req/s` (`[min–max]`) | Healthy `p95` | Peak RSS | JA4 / H2 Drift |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Clean 20-Domain Baseline** | Stock Crawlee v4 (`10`) | `1,992` `[1,987–1,993]` | `0.4%` | `0` | `200/200` | `378.2` `[377.1–378.7]` | `109.0 ms` | `92.1 MiB` | `0 / 0` |
| | Crawlee + PR `#4570` (`256`) | `201` `[138–326]` | `90.0%` | `0` | `200/200` | `1,364.4` `[1,131.9–1,535.2]` | `93.8 ms` | `102.1 MiB` | `0 / 0` |
| | **Sluice `v1.0.0`** | **`75`** `[75–75]` (`26.6×` ↓) | **`96.9%`** | **`0`** | **`200/200`** | **`1,824.0`** `[1,787.7–1,860.7]` (`4.8×` ↑) | **`17.7 ms`** (`6.2×` ↓) | **`89.0 MiB`** | **`0 / 0`** |
| **Multi-Session Thrash** (`50` sessions × `10` proxies) | Stock Crawlee v4 (`10`) | `2,000` `[1,995–2,000]` | `0.0%` | `0` | `200/200` | `378.4` `[377.7–379.2]` | `108.8 ms` | `94.2 MiB` | `0 / 0` |
| | Crawlee + PR `#4570` (`256`) | `596` `[520–634]` | `70.2%` | `0` | `200/200` | `903.3` `[902.9–978.5]` | `99.3 ms` | `98.9 MiB` | `0 / 0` |
| | **Sluice `v1.0.0`** | **`105`** `[104–105]` (`19.0×` ↓) | **`95.0%`** | **`0`** | **`200/200`** | **`1,673.6`** `[1,658.7–1,675.1]` (`4.4×` ↑) | **`21.3 ms`** (`5.1×` ↓) | **`91.2 MiB`** | **`0 / 0`** |
| **2-Domain `429` Storm** (`15 rps`, `Retry-After: 1s`) | Stock Crawlee v4 (`10`) | `2,275` `[2,270–2,282]` | `17.1%` | `869` `[851–872]` | `376/500` | `383.9` `[383.4–385.3]` | `110.2 ms` | `98.2 MiB` | `0 / 0` |
| | Crawlee + PR `#4570` (`256`) | `332` `[324–504]` | `89.0%` | `1,235` `[1,232–1,235]` | `283/500` | `1,271.2` `[1,150.7–1,280.7]` | `93.7 ms` | `111.9 MiB` | `0 / 0` |
| | **Sluice `v1.0.0`** | **`122`** `[121–122]` (`18.6×` ↓) | **`94.8%`** | **`317`** `[284–404]` (`3.9×` ↓) | **`498/500`** (`99.6%`) | **`1,588.8`** `[1,580.0–1,592.5]` (`4.1×` ↑) | **`63.9 ms`** | **`92.7 MiB`** | **`0 / 0`** |
| **2-Domain Origin Tarpit** (`1.2 s` TTFB) | Stock Crawlee v4 (`10`) | `2,000` `[1,877–2,000]` | `0.0%` | `0` | `500/500` | `385.0` `[383.2–385.5]` | `109.5 ms` | `88.6 MiB` | `0 / 0` |
| | Crawlee + PR `#4570` (`256`) | `310` `[247–493]` | `84.5%` | `0` | `500/500` | `1,139.5` `[1,016.6–1,268.0]` | `102.4 ms` | `102.3 MiB` | `0 / 0` |
| | **Sluice `v1.0.0`** | **`121`** `[121–122]` (`16.5×` ↓) | **`94.0%`** | **`0`** | **`500/500`** | **`1,656.5`** `[1,631.7–1,689.0]` (`4.3×` ↑) | **`67.0 ms`** | **`90.2 MiB`** | **`0 / 0`** |

**Methodology & Physical-Floor Disclosure:**
- **Apples-to-apples fairness:** Every repeat runs in a fresh isolated Node child process against the same Rust loopback rig (`10` `HTTP CONNECT` proxies with `40–90 ms` seeded cold setup, `20` `rustls` HTTPS/H2 origins with `12 ms` base TTFB), using identical domain-aware worker splits (`32` healthy / `8` hot workers) for all 3 candidates. TLS handshakes, `429` counts, JA4 hashes, and HTTP/2 Akamai fingerprints are measured **server-side**, never self-reported by clients.
- **Why `storm429` total duration is longer for Sluice (`60.9 s` vs. `9.3 s` for PR `#4570`):** Two hot origins each enforce a strict `15 rps` token bucket with `Retry-After: 1s`. Delivering `500` hot requests through a `15 rps` bucket has a hard physical floor (`~33 s` minimum with zero wasted bursts). PR `#4570` only exits in `9.3 s` because it hammers `1,235` wasted `429`s and **abandons `43.4%` (`217/500`) of hot requests**, whereas Sluice obeys `Retry-After: 1s`, delivers **`498/500` (`99.6%`)** hot `200`s, and drains all `1,500` healthy requests at `1,588.8 req/s` (`63.9 ms` healthy `p95`).

```mermaid
xychart-beta
    title "Healthy-Domain Goodput Across Scenarios — 3-Repeat Medians (req/s)"
    x-axis ["Clean", "50-Session Thrash", "429 Storm", "1.2s Tarpit"]
    y-axis "Healthy Goodput (req/s)" 0 --> 2000
    bar [378, 378, 384, 385]
    bar [1364, 903, 1271, 1140]
    bar [1824, 1674, 1589, 1657]
```

*(Bars left-to-right per scenario: Stock Crawlee v4, PR `#4570`, **Sluice `v1.0.0`**.)*

---

## Real-Internet Verification (`just verify-live`)

In addition to the offline loopback rig, `just verify-live` (`scripts/verify-live.mjs`) verifies Sluice against the public internet — real OS root CA stores, real DNS, real HTTP/2 warm reuse, and real Cloudflare / Fastly / GitHub / Wikimedia edge stacks:

```text
=== 1. Live Internet JA4 + HTTP/2 Akamai Parity (https://tls.peet.ws/api/all) ===
  chrome_136   | ver=h2 | ja4=t13d1516h2_8daaf6152771_d8a2da3f94cd | h2=1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
  firefox_136  | ver=h2 | ja4=t13d1717h2_5b57614c22b0_3cbfd9057e0d | h2=1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s
✓ Live internet HTTP/2 + JA4 + Akamai H2 + UA/Sec-CH-UA parity verified.

=== 2. Polite Multi-CDN Live Internet Smoke (8 origins + warm reuse) ===
  ✓ Cloudflare (crawlee.dev)     | 200 | h2 |   53577 B | ttfb= 249 ms
  ✓ Cloudflare (cloudflare.com)  | 200 | h2 | 1358753 B | ttfb=  61 ms
  ✓ Fastly (docs.rs)             | 200 | h2 |   19599 B | ttfb= 164 ms
  ✓ Fastly (nodejs.org)          | 200 | h2 |  512442 B | ttfb= 101 ms
  ✓ GitHub (github.com)          | 200 | h2 |   30190 B | ttfb= 127 ms
  ✓ Wikimedia (wikipedia.org)    | 200 | h2 |   28027 B | ttfb=  12 ms
  ✓ IANA (example.com)           | 200 | h2 |     577 B | ttfb=  13 ms
  ✓ HTTP edge (httpbin gzip)     | 200 | h2 |     814 B | ttfb=  80 ms
  ✓ Warm H2/TLS reuse (example.com #2) | reused=true | cold_setup=0.0 ms | ttfb=14 ms
```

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

## Verification & Compatibility Matrix (`@crawlee/http@4.0.0` · `@crawlee/cheerio@4.0.0`)

Verified continuously on **macOS `arm64`** and **GitHub Actions Linux `x64` (`ubuntu-latest`)** via `just verify`:

| Capability | Status | Verification & Notes |
| :--- | :---: | :--- |
| `IHttpClient.sendRequest(Request, SendRequestOptions): Promise<Response>` | Pass | `instanceof BaseHttpClient`, preserves `session.id` across `AsyncLocalStorage`, lockstep `ISession.retire()` on soft-block |
| Backpressured Web `ReadableStream` `Response.body` + `AbortSignal` | Pass | Verified `3 × 50 MiB` (`150 MiB`) `O(1)` steady-state streaming + `<200 ms` abort at `5 MiB` + paused-consumer 1-slot permit release + post-cookie-await abort |
| Cookies, redirects (`follow`/`manual`/`error`), cross-origin auth strip | Pass | Inherited from `BaseHttpClient`; mirrored on `@capataina/sluice/fetch` with built-in RFC 6265 `SessionCookieJar`, real `tough-cookie` factory, Fetch `credentials` modes, and generation-guarded retirement |
| `HTTP CONNECT`, `HTTPS`, `SOCKS5` / `SOCKS5h` + RFC 1929 auth | Pass | Verified live against local Rust `sluice-sim`, including typed `PROXY_AUTH_FAILED` & `PROXY_CIRCUIT_OPEN` over N-API |
| Proxy-vs-Origin fault isolation (`502`/`407` vs `429`/`503`/tarpit/soft-block) | Pass | Enforced circuit-breaker cooldown (`0` dials during open window), Origin-Aware P2C routing, HTTP `502` `excludeProxies` retry failover, credential-distinguished gateway lanes |
| HTTP/2 `GOAWAY` single-rollover recovery + L4–L7 header coherence | Pass | Proven live against strict ALPN-`h2` `GOAWAY` server fixture + Chrome/Firefox/Safari wire UA/`Sec-CH-UA`/JA4/H2 checks |
| Unmodified `HttpCrawler`, `CheerioCrawler` & zero-Rust cold `npm pack` | Pass | `60/60` `HttpCrawler` + `24/24` `CheerioCrawler` + cold zero-Crawlee/zero-Rust `npm pack` install (`3.5 MB` tarball) |

---

## Repository Layout & Commands

```text
Sluice/
├── crates/
│   ├── sluice-core/          Pure Rust engine (lib.rs 760 LOC + aimd, coherence, soft_block, proxy_health, pool, session, stopwatch, substrate, telemetry, integration_tests)
│   ├── sluice-napi/          Thin napi-rs v3 bridge + bounded streaming pump + structured error envelopes
│   └── sluice-sim/           £0 Rust loopback rig: 10 CONNECT + SOCKS5 auth + 20 HTTPS/H2 + JA4 + H2 Akamai + forced GOAWAY
├── packages/sluice-http/     @capataina/sluice (Crawlee SluiceHttpClient, /fetch, cookie-jar, typed errors, sluice-top TUI)
├── benchmarks/               Isolated-process 3-way runner (3-repeat medians + spreads) + 4-panel dark/light HTML trace viewer
├── tests/                    L3 Crawlee HttpCrawler tests + Crawlee v4, tough-cookie & Production Pack compat gate
├── scripts/                  verify-live.mjs opt-in real-internet JA4/H2 + 8-CDN smoke verification
├── paper/                    Reproducible Technical White Paper (sluice.tex, generate_figures.py, vector PDFs, sluice.pdf)
├── results/                  Committed 3-repeat bundle, CSV rollups, viewer-preview.png & schema validator
├── .github/workflows/        ci.yml (Linux x64 verify w/ rust-cache) + release.yml (5-OS N-API prebuild & tarball assembly)
├── LICENSE                   Apache-2.0
└── justfile                  Canonical bash entry points (macOS & Linux parity)
```

```bash
just verify         # fmt, clippy -D warnings, tsc, 40 Rust tests, 10 Crawlee/N-API Vitest suites, pure-Rust example
just verify-live    # Opt-in real-internet check (tls.peet.ws JA4/Akamai H2 + 8-CDN warm reuse smoke)
just bench          # Run £0 4-scenario 3-way 3-repeat comparison -> results/v1.0-research-bundle.json
just verify-bundle  # Validate results/v1.0-research-bundle.json schema, 0 JA4/H2 drift & telemetry parity
just view           # Launch local 4-panel dark/light trace viewer (prints free-port URL + PID)
just paper          # Regenerate vector PDF figures from results/v1.0-research-bundle.json and compile paper/sluice.pdf
```

---

## Decisions & Honest Limits

- **Standalone plugin & generic `fetch` vs. Crawlee fork:** Chosen standalone `@capataina/sluice` implementing Crawlee v4's public `BaseHttpClient` interface alongside zero-Crawlee `@capataina/sluice/fetch` (`apify/crawlee#4570` covers the narrow upstream cache-default fix).
- **`wreq 6.0.0-rc.31` + `wreq-util 3.0.0-rc.14` behind `substrate.rs`:** Isolated behind a single internal module so BoringSSL/H2 upgrades never touch core state machines; note `wreq` is a release candidate pending 6.0 stable.
- **Platform verification status:** All 5 prebuilt N-API targets (`darwin-arm64`, `linux-x64-gnu`, `linux-arm64-gnu`, `linux-x64-musl` on `node:22-alpine` Docker, and `win32-x64-msvc`) are built, cold smoke-tested in [`.github/workflows/release.yml`](.github/workflows/release.yml), and bundled in [`@capataina/sluice@1.0.0`](https://www.npmjs.com/package/@capataina/sluice).
- **Honest anti-bot limits:** Local £0 benchmarks prove networking physics (TLS handshakes, H2 reuse, AIMD isolation, `429` waste, `p95` latency, RSS, and raw `ClientHello` JA4 / H2 Akamai coherence). They do **not** claim closed-source Cloudflare/Akamai ML IP-reputation bypass or JavaScript challenge execution.

## License

[Apache-2.0](LICENSE)

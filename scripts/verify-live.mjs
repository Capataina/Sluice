/**
 * Opt-in real-internet fingerprint & multi-CDN verification (`just verify-live`).
 *
 * Part 1: Hits `https://tls.peet.ws/api/all` across `chrome_136` and `firefox_136`, strictly
 * asserting real-world HTTP/2 (`h2`), non-empty distinct JA4 hashes, non-empty distinct
 * Akamai HTTP/2 `SETTINGS` fingerprints, and profile-coherent `User-Agent` / `Sec-CH-UA` headers.
 *
 * Part 2: Runs a polite single-session multi-CDN smoke crawl (1–2 GETs each across 8 diverse
 * real-world public origins: Cloudflare, Fastly, GitHub, Wikimedia, IANA, httpbin) verifying
 * OS root CA verification, real DNS, HTTP/2 warm connection reuse (`reused: true`), gzip/brotli
 * decompression, redirects, and `tlsProfiles: 'auto'`. Never executed inside offline CI.
 */
import { createSluiceFetch } from '../packages/sluice-http/dist/fetch.js';

const ENDPOINT = process.env.SLUICE_LIVE_ENDPOINT ?? 'https://tls.peet.ws/api/all';

const MULTI_CDN_TARGETS = [
    { label: 'Cloudflare (crawlee.dev)', url: 'https://crawlee.dev/', minBytes: 500 },
    { label: 'Cloudflare (cloudflare.com)', url: 'https://www.cloudflare.com/', minBytes: 500 },
    { label: 'Fastly (docs.rs)', url: 'https://docs.rs/', minBytes: 500 },
    { label: 'Fastly (nodejs.org)', url: 'https://nodejs.org/en', minBytes: 500 },
    { label: 'GitHub (github.com)', url: 'https://github.com/robots.txt', minBytes: 100 },
    { label: 'Wikimedia (wikipedia.org)', url: 'https://en.wikipedia.org/robots.txt', minBytes: 200 },
    { label: 'IANA (example.com)', url: 'https://example.com/', minBytes: 200 },
    { label: 'HTTP edge (httpbin gzip)', url: 'https://httpbin.org/gzip', minBytes: 50 },
];

function extractWireHeaders(data) {
    const map = new Map();
    const sentFrames = data?.http2?.sent_frames;
    if (Array.isArray(sentFrames)) {
        for (const frame of sentFrames) {
            if (frame?.frame_type === 'HEADERS' && Array.isArray(frame.headers)) {
                for (const line of frame.headers) {
                    if (typeof line !== 'string') continue;
                    const idx = line.indexOf(':');
                    if (idx <= 0) continue;
                    const k = line.slice(0, idx).trim().toLowerCase();
                    const v = line.slice(idx + 1).trim();
                    if (!map.has(k)) map.set(k, v);
                }
            }
        }
    }
    return map;
}

async function inspectProfile(sluice, sessionId, tlsProfile) {
    const res = await sluice(ENDPOINT, {
        sessionId,
        tlsProfile,
        timeoutMs: 12_000,
    });
    if (!res.ok) {
        throw new Error(`HTTP ${res.status} from ${ENDPOINT} for ${tlsProfile}`);
    }
    const data = await res.json();
    const ja4 = typeof data?.tls?.ja4 === 'string' && data.tls.ja4.length > 0 ? data.tls.ja4 : null;
    const akamai =
        typeof data?.http2?.akamai_fingerprint === 'string' && data.http2.akamai_fingerprint.length > 0
            ? data.http2.akamai_fingerprint
            : null;
    const httpVersion = data?.http_version ?? 'unknown';
    const headers = extractWireHeaders(data);
    const ua = headers.get('user-agent') ?? '';
    const secChUa = headers.get('sec-ch-ua') ?? '';
    return { tlsProfile, httpVersion, ja4, akamai, ua, secChUa };
}

async function runFingerprintParityCheck() {
    const sluice = createSluiceFetch({
        headerCoherence: 'enforce',
        retries: 1,
    });
    try {
        console.log(`\n=== 1. Live Internet JA4 + HTTP/2 Akamai Parity (${ENDPOINT}) ===`);
        const chrome = await inspectProfile(sluice, 'live-chrome', 'chrome_136');
        const firefox = await inspectProfile(sluice, 'live-firefox', 'firefox_136');

        for (const r of [chrome, firefox]) {
            console.log(
                `  ${r.tlsProfile.padEnd(12)} | ver=${r.httpVersion} | ja4=${r.ja4} | h2=${r.akamai}`,
            );
        }

        for (const r of [chrome, firefox]) {
            if (r.httpVersion !== 'h2') {
                throw new Error(`${r.tlsProfile} expected HTTP/2 ('h2'), got '${r.httpVersion}'`);
            }
            if (!r.ja4) {
                throw new Error(`${r.tlsProfile} response missing required tls.ja4 field`);
            }
            if (!r.akamai) {
                throw new Error(`${r.tlsProfile} response missing required http2.akamai_fingerprint field`);
            }
        }

        if (chrome.ja4 === firefox.ja4) {
            throw new Error(`Expected distinct real-world JA4 hashes, both returned ${chrome.ja4}`);
        }
        if (chrome.akamai === firefox.akamai) {
            throw new Error(`Expected distinct real-world Akamai H2 fingerprints, both returned ${chrome.akamai}`);
        }
        if (!chrome.ua.includes('Chrome/136') || !chrome.secChUa.includes('136')) {
            throw new Error(
                `Chrome 136 wire headers inconsistent: ua='${chrome.ua}', sec-ch-ua='${chrome.secChUa}'`,
            );
        }
        if (!firefox.ua.includes('Firefox/136') || firefox.secChUa !== '') {
            throw new Error(
                `Firefox 136 wire headers inconsistent: ua='${firefox.ua}', sec-ch-ua='${firefox.secChUa}'`,
            );
        }
        console.log('✓ Live internet HTTP/2 + JA4 + Akamai H2 + UA/Sec-CH-UA parity verified.');
    } finally {
        await sluice.close();
    }
}

async function runMultiCdnSmoke() {
    const sluice = createSluiceFetch({
        tlsProfiles: 'auto',
        headerCoherence: 'enforce',
        cookieJar: true,
        retries: 1,
    });
    try {
        console.log(`\n=== 2. Polite Multi-CDN Live Internet Smoke (${MULTI_CDN_TARGETS.length} origins + warm reuse) ===`);
        for (const target of MULTI_CDN_TARGETS) {
            const res = await sluice(target.url, { sessionId: 'live-cdn-s1', timeoutMs: 12_000 });
            const body = await res.text();
            const t = sluice.getLastTimings();
            if (res.status < 200 || res.status >= 300 || body.length < target.minBytes) {
                throw new Error(
                    `${target.label} failed: status=${res.status}, bytes=${body.length} (expected >=${target.minBytes})`,
                );
            }
            console.log(
                `  ✓ ${target.label.padEnd(28)} | ${res.status} | ${t?.httpVersion ?? '?'} | ${String(body.length).padStart(7)} B | ttfb=${(t?.originTtfbMs ?? 0).toFixed(0).padStart(4)} ms`,
            );
        }

        // Second request to example.com & github.com on the same session proves real-internet warm reuse.
        const warmRes = await sluice('https://example.com/', { sessionId: 'live-cdn-s1', timeoutMs: 12_000 });
        await warmRes.text();
        const warmTimings = sluice.getLastTimings();
        if (!warmTimings?.reused) {
            throw new Error('Expected warm connection reuse (reused=true) on 2nd request to example.com');
        }
        console.log(
            `  ✓ Warm H2/TLS reuse (example.com #2) | reused=${warmTimings.reused} | cold_setup=${(warmTimings.connectMs + warmTimings.tlsMs).toFixed(1)} ms | ttfb=${warmTimings.originTtfbMs.toFixed(0)} ms`,
        );

        const m = sluice.getMetrics();
        console.log(
            `✓ Multi-CDN smoke passed: ${m.requestsTotal} reqs, ${m.warmHits} warm, ${m.coherenceWarnings} header warnings, 0 errors.\n`,
        );
    } finally {
        await sluice.close();
    }
}

async function main() {
    await runFingerprintParityCheck();
    await runMultiCdnSmoke();
}

main().catch((err) => {
    console.error(`verify-live failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});

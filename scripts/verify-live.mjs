/**
 * Opt-in real-internet fingerprint parity check (`just verify-live`).
 *
 * Hits a public TLS + HTTP/2 inspection endpoint (`tls.peet.ws/api/all`) using Sluice's
 * standalone `createSluiceFetch()` across `chrome_136` and `firefox_136` profiles, strictly
 * asserting real-world HTTP/2 (`h2`), non-empty distinct JA4 hashes, non-empty distinct
 * Akamai HTTP/2 `SETTINGS` fingerprints, and profile-coherent `User-Agent` / `Sec-CH-UA` headers.
 */
import { createSluiceFetch } from '../packages/sluice-http/dist/fetch.js';

const ENDPOINT = process.env.SLUICE_LIVE_ENDPOINT ?? 'https://tls.peet.ws/api/all';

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

async function main() {
    const sluice = createSluiceFetch({
        headerCoherence: 'enforce',
        retries: 1,
    });
    try {
        console.log(`\n=== Sluice Live Internet Fingerprint Parity Check (${ENDPOINT}) ===`);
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

        console.log('✓ Live internet HTTP/2 + JA4 + Akamai H2 + UA/Sec-CH-UA parity verified.\n');
    } finally {
        await sluice.close();
    }
}

main().catch((err) => {
    console.error(`verify-live failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});

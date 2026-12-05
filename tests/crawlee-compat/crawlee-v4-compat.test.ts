import { spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';
import readline from 'node:readline';

import { CheerioCrawler, Configuration, ProxyConfiguration, Session, SessionPool } from '@crawlee/cheerio';
import { BaseHttpClient } from '@crawlee/http-client';
import { renderTerminalFrame, SluiceHttpClient, type MetricsSnapshot } from 'sluice-http';
import { createSluiceFetch } from 'sluice-http/fetch';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

interface SimManifest {
    admin_url: string;
    proxies: Array<{ id: number; url: string; base_connect_ms: number }>;
    socks5_proxy: { url: string; auth_url: string; username: string; password: string };
    origins: Array<{ id: number; hostname: string; port: number; base_url: string; is_hot: boolean }>;
    ca_cert_pem: string;
}

const ROOT_DIR = resolve(import.meta.dirname, '../..');
const SIM_BIN = resolve(ROOT_DIR, 'target/release/sluice-sim');

async function startSim(): Promise<{ proc: ChildProcess; manifest: SimManifest }> {
    const proc = spawn(
        SIM_BIN,
        ['--proxies', '3', '--origins', '4', '--hot-origins', '1', '--min-connect-ms', '5', '--max-connect-ms', '10', '--base-ttfb-ms', '2'],
        { stdio: ['ignore', 'pipe', 'inherit'] },
    );
    const rl = readline.createInterface({ input: proc.stdout! });
    const line = await new Promise<string>((res, rej) => {
        const t = setTimeout(() => rej(new Error('sluice-sim timeout')), 15_000);
        rl.once('line', (l) => {
            clearTimeout(t);
            res(l);
        });
    });
    rl.close();
    return { proc, manifest: JSON.parse(line) as SimManifest };
}

describe('Upstream Crawlee v4 Compliance Gate & v0.5 / Extension Verification (#3, #4, #6, #7)', () => {
    let simProc: ChildProcess;
    let manifest: SimManifest;

    beforeAll(async () => {
        const started = await startSim();
        simProc = started.proc;
        manifest = started.manifest;
    }, 30_000);

    afterAll(() => {
        simProc?.kill('SIGTERM');
    });

    it('satisfies Crawlee v4 BaseHttpClient contract (instanceof, schemes, redirects, 204 null body, gzip, HTTP/1.1 opt-out)', async () => {
        const client = new SluiceHttpClient({ extraCaPem: manifest.ca_cert_pem });
        expect(client).toBeInstanceOf(BaseHttpClient);

        const proxyUrl = manifest.proxies[0]!.url;
        const o0 = manifest.origins[0]!.base_url;
        const o1 = manifest.origins[1]!.base_url;

        // Invalid URL schemes rejected cleanly.
        await expect(client.sendRequest(new Request('ftp://example.com/a'))).rejects.toThrow(/unsupported.*scheme/i);

        // Null-body 204 status handled cleanly without Web Response TypeError.
        const r204 = await client.sendRequest(new Request(`${o0}/status/204`), { proxyUrl });
        expect(r204.status).toBe(204);
        expect(r204.body).toBeNull();

        // Redirect modes: manual returns 302 with Location header; error rejects.
        const rManual = await client.sendRequest(
            new Request(`${o0}/redirect?to=${encodeURIComponent(`${o1}/echo`)}`, { redirect: 'manual' }),
            { proxyUrl },
        );
        expect(rManual.status).toBe(302);
        expect(rManual.headers.get('location')).toBe(`${o1}/echo`);

        await expect(
            client.sendRequest(
                new Request(`${o0}/redirect?to=${encodeURIComponent(`${o1}/echo`)}`, { redirect: 'error' }),
                { proxyUrl },
            ),
        ).rejects.toThrow(/Unexpected redirect/i);

        // Gzip transparent decompression parity.
        const rGz = await client.sendRequest(new Request(`${o0}/compressed/gzip`), { proxyUrl });
        expect(await rGz.text()).toBe('sluice-gzip-ok');

        // HTTP/1.1 opt-out (`useHttp2: false`).
        const h1Client = new SluiceHttpClient({ extraCaPem: manifest.ca_cert_pem, useHttp2: false });
        const rH1 = await h1Client.sendRequest(new Request(`${o0}/echo`), { proxyUrl });
        const h1Json = (await rH1.json()) as { http_version: string };
        expect(h1Json.http_version).toContain('1.1');

        await h1Client.close();
        await client.close();
    }, 20_000);

    it('streams 100 MB (2x 50 MB) over backpressured Web ReadableStream at O(1) steady-state memory and aborts cleanly at 5 MB (B9)', async () => {
        const client = new SluiceHttpClient({ extraCaPem: manifest.ca_cert_pem, streaming: true });
        const proxyUrl = manifest.proxies[0]!.url;
        const o0 = manifest.origins[0]!.base_url;

        async function drainStream(url: string): Promise<{ bytes: number; peakRss: number }> {
            const resp = await client.sendRequest(new Request(url), { proxyUrl });
            expect(resp.status).toBe(200);
            expect(resp.body).not.toBeNull();
            let bytes = 0;
            let peakRss = process.memoryUsage().rss;
            const reader = resp.body!.getReader();
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                bytes += value.byteLength;
                const rss = process.memoryUsage().rss;
                if (rss > peakRss) peakRss = rss;
            }
            return { bytes, peakRss };
        }

        // First 50 MiB warms V8's external-buffer GC watermark; second 50 MiB proves O(1)
        // steady-state streaming (zero linear growth with payload volume).
        const run1 = await drainStream(`${o0}/stream-mb/50`);
        expect(run1.bytes).toBe(50 * 1024 * 1024);
        const rssAfterRun1 = process.memoryUsage().rss;

        const run2 = await drainStream(`${o0}/stream-mb/50`);
        expect(run2.bytes).toBe(50 * 1024 * 1024);
        const steadyStateGrowthBytes = Math.max(0, run2.peakRss - Math.max(run1.peakRss, rssAfterRun1));
        expect(steadyStateGrowthBytes).toBeLessThan(20 * 1024 * 1024);

        // Abort a third 50 MiB download at 5 MiB via AbortController.
        const ac = new AbortController();
        const resp2 = await client.sendRequest(new Request(`${o0}/stream-mb/50`), {
            proxyUrl,
            signal: ac.signal,
        });
        const reader2 = resp2.body!.getReader();
        let bytes2 = 0;
        let abortedAt = 0;
        try {
            while (true) {
                const { done, value } = await reader2.read();
                if (done) break;
                bytes2 += value.byteLength;
                if (bytes2 >= 5 * 1024 * 1024 && abortedAt === 0) {
                    abortedAt = performance.now();
                    ac.abort();
                }
            }
        } catch {
            // Expected abort error on cancelled stream.
        }
        expect(bytes2).toBeGreaterThanOrEqual(5 * 1024 * 1024);
        expect(bytes2).toBeLessThan(12 * 1024 * 1024);
        expect(performance.now() - abortedAt).toBeLessThan(200);

        await client.close();
    }, 30_000);

    it('routes over authenticated SOCKS5 proxy and isolates proxy 502 faults from sibling proxies (B10, B11)', async () => {
        const client = new SluiceHttpClient({ extraCaPem: manifest.ca_cert_pem });
        const o0 = manifest.origins[0]!.base_url;

        // SOCKS5 with RFC 1929 username/password auth.
        const s5Resp = await client.sendRequest(new Request(`${o0}/echo`), {
            proxyUrl: manifest.socks5_proxy.auth_url,
        });
        expect(s5Resp.status).toBe(200);

        // Inject 502 on proxy 0 only -> sibling proxy 1 continues at full cwnd.
        await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=true`, { method: 'POST' });
        await expect(
            client.sendRequest(new Request(`${o0}/echo`), { proxyUrl: manifest.proxies[0]!.url }),
        ).rejects.toThrow();

        const okResp = await client.sendRequest(new Request(`${o0}/echo`), {
            proxyUrl: manifest.proxies[1]!.url,
        });
        expect(okResp.status).toBe(200);

        const metrics = client.getMetrics();
        expect(metrics.proxyErrors).toBeGreaterThanOrEqual(1);
        expect(metrics.proxies.some((p) => p.totalFailures >= 1)).toBe(true);

        await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=false`, { method: 'POST' });
        await client.close();
    }, 20_000);

    it('runs unmodified Crawlee v4 CheerioCrawler end-to-end with HTML parsing and session reuse (B13)', async () => {
        const httpClient = new SluiceHttpClient({ extraCaPem: manifest.ca_cert_pem });
        const proxyConfiguration = new ProxyConfiguration({
            proxyUrls: manifest.proxies.map((p) => p.url),
        });
        const sessionPool = new SessionPool({
            maxPoolSize: 3,
            sessionReuseStrategy: 'round-robin',
            persistenceOptions: { enable: false },
            createSessionFunction: async (_pool, opts) =>
                new Session({
                    ...opts?.sessionOptions,
                    proxyInfo: await proxyConfiguration.newProxyInfo(),
                }),
        });

        const titles: string[] = [];
        const config = new Configuration({ persistStorage: false, purgeOnStart: true });
        const crawler = new CheerioCrawler(
            {
                httpClient,
                sessionPool,
                maxConcurrency: 8,
                async requestHandler({ $ }) {
                    titles.push($('title').text());
                },
            },
            config,
        );

        const urls = Array.from({ length: 24 }, (_, i) => `${manifest.origins[i % manifest.origins.length]!.base_url}/html?i=${i}`);
        await crawler.run(urls);

        expect(titles).toHaveLength(24);
        expect(titles.every((t) => t.startsWith('Sluice Origin '))).toBe(true);
        expect(httpClient.getMetrics().reuseRatio).toBeGreaterThan(0.3);
        await httpClient.close();
    }, 25_000);

    it('exposes zero-Crawlee standalone sluice-http/fetch adapter (#6) and narrow/wide sluice-top renderer (#7)', async () => {
        // Extension #6: standalone createSluiceFetch without @crawlee/*
        const sluiceFetch = createSluiceFetch({ extraCaPem: manifest.ca_cert_pem });
        const proxyUrl = manifest.proxies[0]!.url;
        const o0 = manifest.origins[0]!.base_url;
        const o1 = manifest.origins[1]!.base_url;

        const r1 = await sluiceFetch(`${o0}/echo`, {
            sessionId: 'fetch-s1',
            proxyUrl,
            tlsProfile: 'firefox_136',
        });
        expect(r1.status).toBe(200);
        const r2 = await sluiceFetch(`${o0}/redirect?to=${encodeURIComponent(`${o1}/echo`)}`, {
            sessionId: 'fetch-s1',
            proxyUrl,
            headers: { authorization: 'Bearer top-secret' },
        });
        expect(r2.url).toBe(`${o1}/echo`);
        const j2 = (await r2.json()) as { authorization: string };
        expect(j2.authorization).toBe('');
        expect(sluiceFetch.getMetrics().requestsTotal).toBe(3);

        // Extension #7: sluice-top narrow (80x24) and wide (160x40) layout invariants (zero line overflow)
        const snap: MetricsSnapshot = sluiceFetch.getMetrics();
        const narrowLines = renderTerminalFrame(snap, {
            columns: 80,
            maxRows: 6,
            maxPoolMemoryMb: 256,
            color: false,
        });
        const wideLines = renderTerminalFrame(snap, {
            columns: 160,
            maxRows: 6,
            maxPoolMemoryMb: 256,
            color: false,
        });
        expect(narrowLines.every((l) => l.length <= 80)).toBe(true);
        expect(wideLines.every((l) => l.length <= 160)).toBe(true);
        expect(narrowLines[0]).toContain('SLUICE');

        await sluiceFetch.close();
    }, 20_000);

    it('exposes v1.1 header coherence enforce, soft-block AIMD feedback, and P2C proxy routing over N-API', async () => {
        const o0 = manifest.origins[0]!.base_url;
        const o1 = manifest.origins[1]!.base_url;
        const sluiceFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies: manifest.proxies.map((p) => p.url),
            headerCoherence: 'enforce',
            softBlock: {
                enabled: true,
                useDefaultRules: true,
                cooldownMs: 250,
            },
        });

        // 1. P2C proxy routing on session birth (no proxyUrl passed) + header coherence enforce.
        const r1 = await sluiceFetch(`${o0}/echo`, {
            sessionId: 'v11-ts-s1',
            tlsProfile: 'chrome_136',
            headers: {
                'user-agent': 'curl/8.7.1',
                'sec-ch-ua': '"Chromium";v="120"',
            },
        });
        expect(r1.status).toBe(200);
        const j1 = (await r1.json()) as {
            user_agent: string;
            sec_ch_ua: string;
            h2_fingerprint: string | null;
        };
        expect(j1.user_agent).toContain('Chrome/136');
        expect(j1.sec_ch_ua).toContain('136');
        expect(j1.h2_fingerprint).toBeTruthy();

        // 2. Soft-block on origin 0 triggers isolated AIMD cooldown while sibling origin 1 stays healthy.
        const sb = await sluiceFetch(`${o0}/soft-block?provider=cloudflare&status=200`, {
            sessionId: 'v11-ts-s1',
        });
        expect(sb.status).toBe(200);

        const okSibling = await sluiceFetch(`${o1}/echo`, {
            sessionId: 'v11-ts-s1',
        });
        expect(okSibling.status).toBe(200);

        const m = sluiceFetch.getMetrics();
        expect(m.coherenceWarnings).toBeGreaterThanOrEqual(1);
        expect(m.softBlocks).toBe(1);
        expect(m.proxies.some((p) => p.ewmaConnectMs > 0)).toBe(true);

        const lane0 = m.lanes.find((l) => l.origin === o0);
        const lane1 = m.lanes.find((l) => l.origin === o1);
        expect(lane0?.softBlocks).toBe(1);
        expect(lane0?.cwnd).toBeLessThan(4);
        expect(lane1?.cwnd).toBeGreaterThanOrEqual(4);

        await sluiceFetch.close();

        // 3. Verify Crawlee Session retires in lockstep with native soft-block auto-retirement.
        const retiringClient = new SluiceHttpClient({
            extraCaPem: manifest.ca_cert_pem,
            proxies: manifest.proxies.map((p) => p.url),
            softBlock: { enabled: true, retireSessionOnMatch: true, cooldownMs: 100 },
        });
        const sessionPool = new SessionPool({ maxPoolSize: 2, persistenceOptions: { enable: false } });
        const session = await sessionPool.getSession();
        expect(session.isBlocked()).toBe(false);
        const sbCrawlee = await retiringClient.sendRequest(
            new Request(`${o0}/soft-block?provider=cloudflare&status=200`),
            { session },
        );
        expect(sbCrawlee.status).toBe(200);
        expect(session.isBlocked()).toBe(true);
        await retiringClient.close();
    }, 20_000);
});

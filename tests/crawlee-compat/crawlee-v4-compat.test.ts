import { spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';
import readline from 'node:readline';

import { CheerioCrawler, Configuration, ProxyConfiguration, Session, SessionPool } from '@crawlee/cheerio';
import { BaseHttpClient } from '@crawlee/http-client';
import { CookieJar as ToughCookieJar } from 'tough-cookie';
import {
    renderTerminalFrame,
    SluiceHttpClient,
    SluiceTransportError,
    type MetricsSnapshot,
} from '@capataina/sluice';
import {
    createSluiceFetch,
    SessionCookieJar,
    SluiceTransportError as FetchTransportError,
} from '@capataina/sluice/fetch';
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

        // First two 50 MiB passes warm V8 + OS allocator (glibc/libmalloc) watermarks;
        // third 50 MiB pass (150 MiB total streamed) proves O(1) steady-state streaming.
        const run1 = await drainStream(`${o0}/stream-mb/50`);
        expect(run1.bytes).toBe(50 * 1024 * 1024);
        const run2 = await drainStream(`${o0}/stream-mb/50`);
        expect(run2.bytes).toBe(50 * 1024 * 1024);
        const baselinePeak = Math.max(run1.peakRss, run2.peakRss, process.memoryUsage().rss);

        const run3 = await drainStream(`${o0}/stream-mb/50`);
        expect(run3.bytes).toBe(50 * 1024 * 1024);
        const steadyStateGrowthBytes = Math.max(0, run3.peakRss - baselinePeak);
        expect(steadyStateGrowthBytes).toBeLessThan(25 * 1024 * 1024);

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

    it('supports v1.2 Production Pack: cookieJar, auto-failover retries, tlsProfiles auto, maxQueueWaitMs, and typed SluiceTransportError', async () => {
        const o0 = manifest.origins[0]!.base_url;
        const o1 = manifest.origins[1]!.base_url;
        const proxies = manifest.proxies.map((p) => p.url);

        // 1. Standalone fetch per-session RFC 6265 cookieJar + isolation + retireSession wipe.
        const jarFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            tlsProfiles: 'auto',
            cookieJar: true,
            headerCoherence: 'enforce',
        });

        await jarFetch(`${o0}/set-cookie?sluice_sid=jar-s1&token=alpha`, { sessionId: 'jar-s1' });
        const echo1 = await (await jarFetch(`${o0}/echo`, { sessionId: 'jar-s1' })).json() as {
            cookie: string;
        };
        expect(echo1.cookie).toContain('sluice_sid=jar-s1');

        // Sibling session has an isolated cookie jar.
        const echoSibling = await (await jarFetch(`${o0}/echo`, { sessionId: 'jar-s2' })).json() as {
            cookie: string;
        };
        expect(echoSibling.cookie).toBe('');

        // Retiring session wipes its stored cookies too.
        jarFetch.retireSession('jar-s1');
        const echoAfterRetire = await (await jarFetch(`${o0}/echo`, { sessionId: 'jar-s1' })).json() as {
            cookie: string;
        };
        expect(echoAfterRetire.cookie).toBe('');
        await jarFetch.close();

        // 2. Auto-failover retries on 502 proxy fault steer sessionless GET onto healthy sibling proxy.
        await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=true`, { method: 'POST' });
        const failoverFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            retries: 3,
            softBlock: { enabled: true, cooldownMs: 500 },
        });
        try {
            for (let i = 0; i < 6; i++) {
                const ok = await failoverFetch(`${o1}/echo`);
                expect(ok.status).toBe(200);
            }
        } finally {
            await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=false`, { method: 'POST' });
            await failoverFetch.close();
        }

        // 3. throwOnSoftBlock throws typed SluiceTransportError(code='SOFT_BLOCKED').
        const strictSoftFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies: [proxies[0]!],
            throwOnSoftBlock: true,
            softBlock: { enabled: true, cooldownMs: 5_000 },
            aimd: { maxQueueWaitMs: 120 },
        });
        let caughtSoft: unknown;
        try {
            await strictSoftFetch(`${o0}/soft-block?provider=cloudflare&status=200`);
        } catch (err) {
            caughtSoft = err;
        }
        expect(caughtSoft).toBeInstanceOf(SluiceTransportError);
        expect((caughtSoft as SluiceTransportError).code).toBe('SOFT_BLOCKED');
        expect((caughtSoft as SluiceTransportError).rule).toBe('cloudflare_challenge');

        // 4. Subsequent request hitting the 5s cooled-down lane fails fast with LANE_COOLDOWN (<120ms).
        const t0 = performance.now();
        let caughtCooldown: unknown;
        try {
            await strictSoftFetch(`${o0}/echo`);
        } catch (err) {
            caughtCooldown = err;
        }
        expect(performance.now() - t0).toBeLessThan(120);
        expect(caughtCooldown).toBeInstanceOf(SluiceTransportError);
        expect(caughtCooldown).toBeInstanceOf(FetchTransportError);
        expect((caughtCooldown as SluiceTransportError).code).toBe('LANE_COOLDOWN');
        expect((caughtCooldown as SluiceTransportError).retryAfterMs).toBeGreaterThan(1000);

        await strictSoftFetch.close();

        // 5. Public-suffix supercookie guard (Domain=co.uk rejected), credentials:'omit',
        //    anonymous vs '__default__' isolation, strict 1/2-arg tough-cookie adapter, and typed INVALID_CONFIG.
        const pslJar = new SessionCookieJar();
        pslJar.setCookieForSession('evil=1; Domain=co.uk; Path=/', 'https://first.co.uk/a', 's-psl');
        expect(pslJar.getCookieStringForSession('https://second.co.uk/a', 's-psl')).toBe('');

        let invalidCfgErr: unknown;
        try {
            createSluiceFetch({ tlsProfiles: ['not_a_browser' as never] });
        } catch (err) {
            invalidCfgErr = err;
        }
        expect(invalidCfgErr).toBeInstanceOf(FetchTransportError);
        expect((invalidCfgErr as SluiceTransportError).code).toBe('INVALID_CONFIG');

        const strictSingleJarCalls: number[] = [];
        const toughCookieShapedFactory = () => {
            const inner = new SessionCookieJar();
            const sym = Symbol('single');
            return {
                getCookieString(url: string) {
                    if (arguments.length !== 1) throw new Error('Expected exactly 1 arg (tough-cookie contract)');
                    strictSingleJarCalls.push(1);
                    return inner.getCookieStringForSession(url, sym);
                },
                setCookie(header: string, url: string) {
                    if (arguments.length !== 2) throw new Error('Expected exactly 2 args (tough-cookie contract)');
                    strictSingleJarCalls.push(2);
                    inner.setCookieForSession(header, url, sym);
                },
            };
        };

        const credFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            cookieJar: toughCookieShapedFactory,
        });
        // Anonymous cookie must NEVER bleed into explicit sessionId='__default__'
        await credFetch(`${o0}/set-cookie?anon_tag=secret`);
        const explicitDefault = (await (
            await credFetch(`${o0}/echo`, { sessionId: '__default__' })
        ).json()) as { cookie: string };
        expect(explicitDefault.cookie).toBe('');

        // credentials: 'omit' neither sends nor stores cookies
        await credFetch(`${o0}/set-cookie?keep=yes`, { sessionId: 'cred-s1' });
        const omittedEcho = (await (
            await credFetch(`${o0}/echo`, { sessionId: 'cred-s1', credentials: 'omit' })
        ).json()) as { cookie: string };
        expect(omittedEcho.cookie).toBe('');
        const includedEcho = (await (
            await credFetch(`${o0}/echo`, { sessionId: 'cred-s1', credentials: 'same-origin' })
        ).json()) as { cookie: string };
        expect(includedEcho.cookie).toContain('keep=yes');
        expect(strictSingleJarCalls.length).toBeGreaterThanOrEqual(4);
        await credFetch.close();

        // 6. Real `tough-cookie` CookieJar integration via factory (full Mozilla PSL compliance).
        const toughFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            cookieJar: () => new ToughCookieJar(),
        });
        await toughFetch(`${o0}/set-cookie?tc_val=real_tough`, { sessionId: 'tc-s1' });
        const tcEcho = (await (
            await toughFetch(`${o0}/echo`, { sessionId: 'tc-s1' })
        ).json()) as { cookie: string };
        expect(tcEcho.cookie).toContain('tc_val=real_tough');
        const tcSibling = (await (
            await toughFetch(`${o0}/echo`, { sessionId: 'tc-s2' })
        ).json()) as { cookie: string };
        expect(tcSibling.cookie).toBe('');
        await toughFetch.close();

        // 7. HTTP 502 response retry failover (`excludeProxies` ensures retry hits sibling proxy, not same proxy).
        const beforeStats = (await (await fetch(`${manifest.admin_url}/stats`)).json()) as {
            per_proxy: Array<{ connect_tunnels_total: number }>;
        };
        const t0Before = beforeStats.per_proxy[0]!.connect_tunnels_total;
        const t1Before = beforeStats.per_proxy[1]!.connect_tunnels_total;
        const http502Fetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies: [proxies[0]!, proxies[1]!],
            retries: 1,
        });
        const r502 = await http502Fetch(`${o0}/status/502`);
        expect(r502.status).toBe(502);
        const afterStats = (await (await fetch(`${manifest.admin_url}/stats`)).json()) as {
            per_proxy: Array<{ connect_tunnels_total: number }>;
        };
        expect(afterStats.per_proxy[0]!.connect_tunnels_total).toBeGreaterThan(t0Before);
        expect(afterStats.per_proxy[1]!.connect_tunnels_total).toBeGreaterThan(t1Before);
        await http502Fetch.close();

        // 8. Post-cookie-await AbortSignal (zero native dispatches) + in-flight retireSession cookie-race guard.
        const abortController = new AbortController();
        const abortDuringJarFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            cookieJar: {
                async getCookieString() {
                    abortController.abort();
                    return 'should-never-send=1';
                },
                async setCookie() {},
            },
        });
        let abortJarErr: unknown;
        try {
            await abortDuringJarFetch(`${o0}/echo`, { signal: abortController.signal });
        } catch (err) {
            abortJarErr = err;
        }
        expect(abortJarErr).toBeInstanceOf(FetchTransportError);
        expect((abortJarErr as SluiceTransportError).code).toBe('ABORTED');
        expect(abortDuringJarFetch.getMetrics().requestsTotal).toBe(0);
        await abortDuringJarFetch.close();

        // In-flight retireSession during active Set-Cookie request discards stale Set-Cookie.
        let releaseLookup!: () => void;
        const lookupBlocked = new Promise<void>((res) => {
            releaseLookup = res;
        });
        let lookupStarted!: () => void;
        const onLookupStarted = new Promise<void>((res) => {
            lookupStarted = res;
        });
        const raceInner = new SessionCookieJar();
        let pauseFirst = true;
        const raceFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            proxies,
            cookieJar: {
                async getCookieStringForSession(url, key) {
                    if (pauseFirst) {
                        pauseFirst = false;
                        lookupStarted();
                        await lookupBlocked;
                    }
                    return raceInner.getCookieStringForSession(url, key);
                },
                setCookieForSession(h, url, key) {
                    raceInner.setCookieForSession(h, url, key);
                },
                clearSession(key) {
                    raceInner.clearSession(key);
                },
            },
        });
        const inflightReq = raceFetch(`${o0}/set-cookie?stale=poison`, { sessionId: 'race-s1' });
        await onLookupStarted;
        raceFetch.retireSession('race-s1');
        releaseLookup();
        await inflightReq;
        const postRetireEcho = (await (
            await raceFetch(`${o0}/echo`, { sessionId: 'race-s1' })
        ).json()) as { cookie: string };
        expect(postRetireEcho.cookie).toBe('');
        await raceFetch.close();

        // 9. Typed PROXY_AUTH_FAILED & PROXY_CIRCUIT_OPEN over N-API.
        const errFetch = createSluiceFetch({
            extraCaPem: manifest.ca_cert_pem,
            aimd: { maxQueueWaitMs: 50 },
        });
        let authErr: unknown;
        try {
            await errFetch(`${o0}/echo`, {
                proxyUrl: manifest.socks5_proxy.auth_url.replace('secret', 'badpass'),
            });
        } catch (err) {
            authErr = err;
        }
        expect(authErr).toBeInstanceOf(FetchTransportError);
        expect((authErr as SluiceTransportError).code).toBe('PROXY_AUTH_FAILED');

        await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=true`, { method: 'POST' });
        try {
            await errFetch(`${o0}/echo`, { proxyUrl: proxies[0]! }).catch(() => {});
            let circuitErr: unknown;
            try {
                await errFetch(`${o0}/echo`, { proxyUrl: proxies[0]! });
            } catch (err) {
                circuitErr = err;
            }
            expect(circuitErr).toBeInstanceOf(FetchTransportError);
            expect((circuitErr as SluiceTransportError).code).toBe('PROXY_CIRCUIT_OPEN');
            expect((circuitErr as SluiceTransportError).retryAfterMs).toBeGreaterThan(0);
        } finally {
            await fetch(`${manifest.admin_url}/proxy-fault?id=0&enabled=false`, { method: 'POST' });
            await errFetch.close();
        }
    }, 25_000);
});

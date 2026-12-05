import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import readline from 'node:readline';

import { Configuration, HttpCrawler, ProxyConfiguration, Session, SessionPool } from '@crawlee/http';
import { SluiceHttpClient } from '@capataina/sluice';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

interface SimManifest {
    admin_url: string;
    proxies: Array<{ id: number; url: string; base_connect_ms: number }>;
    origins: Array<{ id: number; hostname: string; port: number; base_url: string; is_hot: boolean }>;
    ca_cert_pem: string;
}

interface SimStats {
    tls_handshakes_total: number;
    connect_tunnels_total: number;
    requests_total: number;
    responses_200: number;
    responses_429: number;
    healthy_origin_200s: number;
    hot_origin_429s: number;
    ja4_drift_violations: number;
    distinct_ja4_hashes: string[];
}

const ROOT_DIR = resolve(import.meta.dirname, '../..');
const SIM_BIN = resolve(ROOT_DIR, 'target/release/sluice-sim');

async function startSimulator(extraArgs: string[] = []): Promise<{ proc: ChildProcess; manifest: SimManifest }> {
    const proc = spawn(SIM_BIN, extraArgs, { stdio: ['ignore', 'pipe', 'inherit'] });
    const rl = readline.createInterface({ input: proc.stdout! });
    const firstLine = await new Promise<string>((resolveLine, rejectLine) => {
        const timer = setTimeout(() => rejectLine(new Error('sluice-sim startup timed out')), 15_000);
        rl.once('line', (line) => {
            clearTimeout(timer);
            resolveLine(line);
        });
        proc.once('exit', (code) => {
            clearTimeout(timer);
            rejectLine(new Error(`sluice-sim exited prematurely with code ${code}`));
        });
    });
    rl.close();
    return { proc, manifest: JSON.parse(firstLine) as SimManifest };
}

async function fetchStats(adminUrl: string): Promise<SimStats> {
    const res = await fetch(`${adminUrl}/stats`);
    return (await res.json()) as SimStats;
}

async function resetSim(adminUrl: string, query?: string): Promise<void> {
    const url = query ? `${adminUrl}/scenario?${query}` : `${adminUrl}/reset`;
    await fetch(url, { method: 'POST' });
}

describe('SluiceHttpClient x unmodified Crawlee v4 HttpCrawler (L3 Integration)', () => {
    let simProc: ChildProcess;
    let manifest: SimManifest;

    beforeAll(async () => {
        const started = await startSimulator([
            '--proxies',
            '4',
            '--origins',
            '6',
            '--hot-origins',
            '1',
            '--min-connect-ms',
            '15',
            '--max-connect-ms',
            '25',
            '--base-ttfb-ms',
            '5',
            '--scenario',
            'clean',
        ]);
        simProc = started.proc;
        manifest = started.manifest;
    }, 30_000);

    afterAll(() => {
        simProc?.kill('SIGTERM');
    });

    it('drops straight into unmodified Crawlee v4 HttpCrawler with warm reuse, 0 JA4 drift, and JSONL traces (B1, B3, B8)', async () => {
        await resetSim(manifest.admin_url, 'mode=clean&base_ttfb_ms=5');
        const tmpDir = mkdtempSync(join(tmpdir(), 'sluice-l3-'));
        const traceFile = join(tmpDir, 'trace.jsonl');

        const httpClient = new SluiceHttpClient({
            maxPoolMemoryMb: 128,
            extraCaPem: manifest.ca_cert_pem,
            traceFile,
            traceIntervalMs: 50,
            aimd: { initialConcurrencyPerLane: 4, maxConcurrencyPerLane: 16 },
        });

        const observedStatuses: number[] = [];
        const config = new Configuration({
            persistStorage: false,
            purgeOnStart: true,
        });

        const proxyConfiguration = new ProxyConfiguration({
            proxyUrls: manifest.proxies.map((p) => p.url),
        });

        const sessionPool = new SessionPool({
            maxPoolSize: 4,
            sessionReuseStrategy: 'round-robin',
            persistenceOptions: { enable: false },
            createSessionFunction: async (_pool, opts) =>
                new Session({
                    ...opts?.sessionOptions,
                    proxyInfo: await proxyConfiguration.newProxyInfo(),
                }),
        });

        const crawler = new HttpCrawler(
            {
                httpClient,
                sessionPool,
                maxConcurrency: 12,
                preNavigationHooks: [
                    ({ request, session }) => {
                        if (session) {
                            request.headers = {
                                ...request.headers,
                                'x-sluice-session-id': session.id,
                            };
                        }
                    },
                ],
                async requestHandler({ response, body }) {
                    observedStatuses.push(response.statusCode ?? 200);
                    expect(body.toString()).toContain('"origin"');
                },
            },
            config,
        );

        const urls: string[] = [];
        for (let i = 0; i < 60; i++) {
            const origin = manifest.origins[i % manifest.origins.length]!;
            urls.push(`${origin.base_url}/item/${i}`);
        }

        await crawler.run(urls);
        const metrics = httpClient.getMetrics();
        await httpClient.close();

        const simStats = await fetchStats(manifest.admin_url);
        const traceLines = readFileSync(traceFile, 'utf8')
            .trim()
            .split('\n')
            .filter(Boolean)
            .map((l) => JSON.parse(l) as { kind: string });

        rmSync(tmpDir, { recursive: true, force: true });

        expect(observedStatuses).toHaveLength(60);
        expect(observedStatuses.every((s) => s === 200)).toBe(true);
        // Algebraic parity + runtime schema verification (`status2xx` / `count2xx` camelCase).
        expect(metrics.warmHits + metrics.coldHandshakes).toBe(metrics.requestsTotal);
        expect(metrics.requestsTotal).toBe(60);
        expect(metrics.status2xx).toBe(60);
        expect(metrics.traceWriteErrors).toBe(0);
        expect(metrics.lanes.length).toBeGreaterThan(0);
        expect(metrics.lanes.reduce((acc, l) => acc + l.count2xx, 0)).toBe(60);
        expect(metrics.reuseRatio).toBeGreaterThan(0.35);
        expect(simStats.ja4_drift_violations).toBe(0);
        expect(traceLines.some((r) => r.kind === 'tick')).toBe(true);
    }, 30_000);

    it('preserves cookies, follows redirects, strips cross-origin Authorization, and isolates sibling sessions (B2, B4)', async () => {
        await resetSim(manifest.admin_url, 'mode=clean&base_ttfb_ms=2');

        const httpClient = new SluiceHttpClient({
            extraCaPem: manifest.ca_cert_pem,
        });

        const proxyUrl = manifest.proxies[0]!.url;
        const originA = manifest.origins[0]!.base_url;
        const originB = manifest.origins[1]!.base_url;

        const { CookieJar } = await import('tough-cookie');
        const jarA = new CookieJar();
        const jarB = new CookieJar();

        const makeSession = (id: string, cookieJar: InstanceType<typeof CookieJar>) => ({
            id,
            cookieJar,
            proxyInfo: { url: proxyUrl, hostname: '127.0.0.1', port: 0, password: '' },
            fingerprint: { browser: 'chrome' as const },
            isUsable: () => true,
            isBlocked: () => false,
            markGood: () => {},
            markBad: () => {},
            retire: () => {},
        });

        const sessionA = makeSession('sess-alpha', jarA);
        const sessionB = makeSession('sess-beta', jarB);

        // Set distinct cookies on each sibling session over the SAME proxy & browser.
        await httpClient.sendRequest(new Request(`${originA}/set-cookie?sluice_sid=alpha`), { session: sessionA });
        await httpClient.sendRequest(new Request(`${originA}/set-cookie?sluice_sid=beta`), { session: sessionB });

        // Both sessions must stay warm and never bleed cookies across sessions.
        const respA = await httpClient.sendRequest(new Request(`${originA}/echo`), { session: sessionA });
        const respB = await httpClient.sendRequest(new Request(`${originA}/echo`), { session: sessionB });
        const jsonA = (await respA.json()) as { cookie: string; handshake_id: number };
        const jsonB = (await respB.json()) as { cookie: string; handshake_id: number };

        expect(jsonA.cookie).toContain('sluice_sid=alpha');
        expect(jsonA.cookie).not.toContain('beta');
        expect(jsonB.cookie).toContain('sluice_sid=beta');
        expect(jsonB.cookie).not.toContain('alpha');
        expect(jsonA.handshake_id).not.toBe(jsonB.handshake_id);

        // Repeated calls keep the exact same warm handshake_id for BOTH sibling sessions.
        const respA2 = await httpClient.sendRequest(new Request(`${originA}/echo`), { session: sessionA });
        const respB2 = await httpClient.sendRequest(new Request(`${originA}/echo`), { session: sessionB });
        expect(((await respA2.json()) as { handshake_id: number }).handshake_id).toBe(jsonA.handshake_id);
        expect(((await respB2.json()) as { handshake_id: number }).handshake_id).toBe(jsonB.handshake_id);

        // Cross-origin redirect must follow and strip Authorization header (BaseHttpClient contract).
        const redirResp = await httpClient.sendRequest(
            new Request(`${originA}/redirect?to=${encodeURIComponent(`${originB}/echo`)}`, {
                headers: { authorization: 'Bearer secret-token' },
            }),
            { session: sessionA },
        );
        expect(redirResp.url).toBe(`${originB}/echo`);
        const redirJson = (await redirResp.json()) as { authorization: string };
        expect(redirJson.authorization).toBe('');

        // Retiring sessionA must drop only sessionA while sessionB stays warm.
        expect(httpClient.retireSession('sess-alpha')).toBe(true);
        const respB3 = await httpClient.sendRequest(new Request(`${originA}/echo`), { session: sessionB });
        expect(((await respB3.json()) as { handshake_id: number }).handshake_id).toBe(jsonB.handshake_id);

        await httpClient.close();
    }, 20_000);

    it('honours AbortSignal promptly when queued behind a Retry-After cooldown (B7)', async () => {
        await resetSim(manifest.admin_url, 'mode=storm429&base_ttfb_ms=2&hot_rps=0.1&hot_burst=1&retry_after_secs=10');

        const httpClient = new SluiceHttpClient({
            extraCaPem: manifest.ca_cert_pem,
        });
        const proxyUrl = manifest.proxies[0]!.url;
        const hotUrl = `${manifest.origins[0]!.base_url}/hot`;

        // Burn burst token and trigger 429 Retry-After: 10.
        await httpClient.sendRequest(new Request(hotUrl), { proxyUrl });
        const r429 = await httpClient.sendRequest(new Request(hotUrl), { proxyUrl });
        expect(r429.status).toBe(429);

        // Next request is queued behind the 10s cooldown; abort after 40ms.
        const controller = new AbortController();
        setTimeout(() => controller.abort(), 40);

        const t0 = performance.now();
        await expect(
            httpClient.sendRequest(new Request(hotUrl), {
                proxyUrl,
                signal: controller.signal,
            }),
        ).rejects.toMatchObject({ name: 'AbortError' });

        expect(performance.now() - t0).toBeLessThan(400);
        expect(httpClient.getMetrics().abortedTotal).toBeGreaterThanOrEqual(1);
        await httpClient.close();
    }, 15_000);
});

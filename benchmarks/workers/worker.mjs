import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';

import { LruCache } from '@apify/datastructures';
import { BaseHttpClient, ResponseWithUrl } from '@crawlee/http-client';
import { ImpitHttpClient } from '@crawlee/impit-client';
import { Impit } from 'impit';
import { CookieJar } from 'tough-cookie';
import { SluiceHttpClient } from '@capataina/sluice';

/**
 * Exact replica of apify/crawlee PR #4570 (`1200bb92b`): identical to published
 * Crawlee v4.0.0 `ImpitHttpClient`, with `maxClientCacheSize` raised from 10 -> 256.
 * Retains ImpitHttpClient's exact `cacheKey = JSON.stringify(rest)` + `cookieJar` check
 * so multi-session proxy sharing behaves identically to upstream PR #4570.
 */
class Pr4570ImpitHttpClient extends BaseHttpClient {
    #impitOptions;
    #clientCache;
    #browserByFp = new WeakMap();

    static VERSIONS = {
        chrome: ['chrome131', 'chrome136', 'chrome142'],
        firefox: ['firefox133', 'firefox135', 'firefox144'],
    };

    constructor(options = {}) {
        super();
        const { maxClientCacheSize = 256, ...impitOptions } = options;
        this.#impitOptions = impitOptions;
        this.#clientCache = new LruCache({ maxLength: maxClientCacheSize });
    }

    #getClient(options) {
        const { cookieJar, ...rest } = options;
        const cacheKey = JSON.stringify(rest);
        const existing = this.#clientCache.get(cacheKey);
        if (existing && (!cookieJar || existing.cookieJar === cookieJar)) {
            return existing.client;
        }
        const client = new Impit(options);
        this.#clientCache.add(cacheKey, { client, cookieJar });
        return client;
    }

    #resolveBrowser(fingerprint) {
        if (!fingerprint?.browser) return undefined;
        const cached = this.#browserByFp.get(fingerprint);
        if (cached) return cached;
        const versions = Pr4570ImpitHttpClient.VERSIONS[fingerprint.browser] ?? Pr4570ImpitHttpClient.VERSIONS.chrome;
        const picked = versions[Math.floor(Math.random() * versions.length)];
        this.#browserByFp.set(fingerprint, picked);
        return picked;
    }

    async fetch(request, options = {}) {
        const { proxyUrl, redirect, signal, fingerprint, ignoreTlsErrors, cookieJar } = options;
        const impitBrowser = this.#impitOptions.browser ? undefined : this.#resolveBrowser(fingerprint);
        const impit = this.#getClient({
            ...this.#impitOptions,
            ...(impitBrowser ? { browser: impitBrowser } : {}),
            ...(ignoreTlsErrors ? { ignoreTlsErrors: true } : {}),
            proxyUrl,
            cookieJar,
            followRedirects: redirect === 'follow',
        });
        const response = await impit.fetch(request, {
            signal: signal ?? undefined,
            ...(signal ? { timeout: null } : {}),
        });
        return new ResponseWithUrl(response.body, response);
    }
}

function parseArgs(argv) {
    const out = {};
    for (let i = 2; i < argv.length; i++) {
        const k = argv[i];
        if (k.startsWith('--')) {
            out[k.slice(2)] = argv[++i];
        }
    }
    return out;
}

function quantile(sorted, q) {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length - 1) * q)));
    return sorted[idx];
}

async function main() {
    const args = parseArgs(process.argv);
    const candidate = args.candidate; // stock | pr4570 | sluice
    const scenario = args.scenario; // clean | thrash | storm429 | tarpit
    const totalRequests = Number(args.requests ?? 1000);
    const concurrency = Number(args.concurrency ?? 40);
    const manifestPath = args.manifest;
    const resultOut = args['result-out'];
    const tickOut = args['tick-out'];
    const sluiceTraceOut = args['sluice-trace-out'];

    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    const proxies = manifest.proxies;
    const origins = manifest.origins;
    const sessionCount = scenario === 'thrash' ? 50 : 30;

    // Build deterministic Crawlee-shaped Sessions across proxies and browser families.
    const sessions = [];
    for (let i = 0; i < sessionCount; i++) {
        const proxy = proxies[i % proxies.length];
        const browser = i % 3 === 0 ? 'firefox' : 'chrome';
        sessions.push({
            id: `sess-${String(i + 1).padStart(2, '0')}`,
            cookieJar: new CookieJar(),
            proxyInfo: {
                url: proxy.url,
                hostname: '127.0.0.1',
                port: 0,
                password: '',
                ignoreTlsErrors: true,
            },
            fingerprint: { browser },
            isUsable: () => true,
            isBlocked: () => false,
            markGood: () => {},
            markBad: () => {},
            retire: () => {},
        });
    }

    let client;
    if (candidate === 'stock') {
        client = new ImpitHttpClient({ ignoreTlsErrors: true });
    } else if (candidate === 'pr4570') {
        client = new Pr4570ImpitHttpClient({ ignoreTlsErrors: true, maxClientCacheSize: 256 });
    } else if (candidate === 'sluice') {
        client = new SluiceHttpClient({
            maxPoolMemoryMb: 256,
            extraCaPem: manifest.ca_cert_pem,
            traceFile: sluiceTraceOut,
            traceIntervalMs: 250,
            aimd: {
                initialConcurrencyPerLane: 4,
                maxConcurrencyPerLane: 24,
                minSpikeFloorMs: 120,
                defaultRetryAfterMs: 500,
            },
        });
    } else {
        throw new Error(`Unknown candidate: ${candidate}`);
    }

    // Build deterministic task queue:
    // - clean/thrash: uniform spread across all 20 origins
    // - storm429/tarpit: 25% targets BOTH hot origins (0 & 1 equally), 75% targets the 18 healthy origins
    const tasks = [];
    const perOriginTaskCount = new Array(origins.length).fill(0);
    let hotSlot = 0;
    for (let i = 0; i < totalRequests; i++) {
        let originIdx;
        if (scenario === 'storm429' || scenario === 'tarpit') {
            if (i % 4 === 0) {
                originIdx = hotSlot++ % 2; // alternates evenly between origin-01 (0) and origin-02 (1)
            } else {
                originIdx = 2 + (i % (origins.length - 2)); // healthy domains 2..19
            }
        } else {
            originIdx = i % origins.length;
        }
        perOriginTaskCount[originIdx]++;
        const session = sessions[i % sessions.length];
        tasks.push({
            id: i,
            origin: origins[originIdx],
            url: `${origins[originIdx].base_url}/p/${i}`,
            session,
        });
    }
    if ((scenario === 'storm429' || scenario === 'tarpit') && (perOriginTaskCount[0] === 0 || perOriginTaskCount[1] === 0)) {
        throw new Error(`Hot-origin distribution bug: origin0=${perOriginTaskCount[0]}, origin1=${perOriginTaskCount[1]}`);
    }
    const healthyTasks = tasks.filter((t) => !t.origin.is_hot);
    const hotTasks = tasks.filter((t) => t.origin.is_hot);
    const healthyTaskTotal = healthyTasks.length;

    const elMonitor = monitorEventLoopDelay({ resolution: 10 });
    elMonitor.enable();
    const startCpu = process.cpuUsage();
    const startedMs = performance.now();

    let nextHealthyIdx = 0;
    let nextHotIdx = 0;
    let healthy200 = 0;
    let hot200 = 0;
    let status429 = 0;
    let exhausted429 = 0;
    let errors = 0;
    let healthyDrainMs = null;
    let peakRssBytes = process.memoryUsage().rss;

    const allLatenciesMs = [];
    const healthyLatenciesMs = [];
    const hotLatenciesMs = [];
    const ticks = [];

    let prevTickMs = startedMs;
    let prevHealthy200 = 0;
    let prevHot200 = 0;
    let prev429 = 0;

    const sampleTick = () => {
        const now = performance.now();
        const dtSec = Math.max(0.05, (now - prevTickMs) / 1000);
        const rss = process.memoryUsage().rss;
        if (rss > peakRssBytes) peakRssBytes = rss;

        const dHealthy = healthy200 - prevHealthy200;
        const dHot = hot200 - prevHot200;
        const d429 = status429 - prev429;
        prevTickMs = now;
        prevHealthy200 = healthy200;
        prevHot200 = hot200;
        prev429 = status429;

        const tick = {
            elapsed_ms: Math.round(now - startedMs),
            healthy_rps: Number((dHealthy / dtSec).toFixed(2)),
            hot_rps: Number((dHot / dtSec).toFixed(2)),
            total_200_rps: Number(((dHealthy + dHot) / dtSec).toFixed(2)),
            status_429_delta: d429,
            status_429_cum: status429,
            rss_mib: Number((rss / (1024 * 1024)).toFixed(2)),
            el_lag_p99_ms: Number((elMonitor.percentile(99) / 1e6).toFixed(2)),
        };

        if (candidate === 'sluice') {
            const m = client.getMetrics();
            tick.warm_ratio = Number(m.reuseRatio.toFixed(4));
            tick.active_shards = m.activeShards;
            tick.origin_ttfb_p95_ms = Number(m.originTtfbP95Ms.toFixed(2));
            tick.cold_setup_p95_ms = Number(m.coldSetupP95Ms.toFixed(2));
            // Aggregate hot vs healthy mean cwnd for Panel 2 AIMD chart.
            let hotCwndSum = 0;
            let hotLaneCnt = 0;
            let hotCooling = 0;
            let healthyCwndSum = 0;
            let healthyLaneCnt = 0;
            const hotSet = new Set(origins.filter((o) => o.is_hot).map((o) => o.base_url));
            for (const lane of m.lanes) {
                if (hotSet.has(lane.origin)) {
                    hotCwndSum += lane.cwnd;
                    hotLaneCnt++;
                    if (lane.cooldownRemainingMs > 0) hotCooling++;
                } else {
                    healthyCwndSum += lane.cwnd;
                    healthyLaneCnt++;
                }
            }
            tick.hot_mean_cwnd = hotLaneCnt > 0 ? Number((hotCwndSum / hotLaneCnt).toFixed(2)) : 0;
            tick.healthy_mean_cwnd = healthyLaneCnt > 0 ? Number((healthyCwndSum / healthyLaneCnt).toFixed(2)) : 0;
            tick.hot_cooling_lanes = hotCooling;
        }

        ticks.push(tick);
    };

    const tickTimer = setInterval(sampleTick, 250);

    const maxRetriesOn429 = scenario === 'storm429' ? 3 : 0;

    async function runQueueWorker(queue, nextFn) {
        while (true) {
            const idx = nextFn();
            if (idx >= queue.length) return;
            const task = queue[idx];

            let settled = false;
            for (let attempt = 0; attempt <= maxRetriesOn429; attempt++) {
                const reqStart = performance.now();
                try {
                    const req = new Request(task.url, {
                        method: 'GET',
                        headers: {
                            'x-sluice-session-id': task.session.id,
                        },
                    });
                    const resp = await client.sendRequest(req, {
                        session: task.session,
                        timeoutMillis: 15_000,
                    });
                    await resp.text();
                    const latMs = performance.now() - reqStart;
                    allLatenciesMs.push(latMs);

                    if (resp.status === 429) {
                        status429++;
                        if (attempt < maxRetriesOn429 && candidate !== 'sluice') {
                            await new Promise((r) => setTimeout(r, 40));
                        }
                        continue;
                    }

                    if (resp.status >= 200 && resp.status < 300) {
                        if (task.origin.is_hot) {
                            hot200++;
                            hotLatenciesMs.push(latMs);
                        } else {
                            healthy200++;
                            healthyLatenciesMs.push(latMs);
                            if (healthyDrainMs === null && healthy200 >= healthyTaskTotal) {
                                healthyDrainMs = performance.now() - startedMs;
                            }
                        }
                        settled = true;
                        break;
                    }
                    errors++;
                    settled = true;
                    break;
                } catch {
                    errors++;
                    settled = true;
                    break;
                }
            }
            if (!settled) {
                exhausted429++;
            }
        }
    }

    // Fair domain-aware concurrency split identical for all 3 candidates (total = concurrency):
    // prevents JS-loop head-of-line blocking so transport physics are measured cleanly.
    const hotWorkerCount = hotTasks.length > 0 ? Math.max(4, Math.round(concurrency * 0.2)) : 0;
    const healthyWorkerCount = Math.max(1, concurrency - hotWorkerCount);
    await Promise.all([
        ...Array.from({ length: healthyWorkerCount }, () =>
            runQueueWorker(healthyTasks, () => nextHealthyIdx++),
        ),
        ...Array.from({ length: hotWorkerCount }, () => runQueueWorker(hotTasks, () => nextHotIdx++)),
    ]);
    clearInterval(tickTimer);
    sampleTick();

    if (healthy200 + hot200 + errors + exhausted429 !== totalRequests) {
        throw new Error(
            `Task outcome accounting mismatch: ${healthy200} + ${hot200} + ${errors} + ${exhausted429} != ${totalRequests}`,
        );
    }

    const durationMs = performance.now() - startedMs;
    const effectiveHealthyDurationSec = Math.max(0.001, (healthyDrainMs ?? durationMs) / 1000);
    const cpuDelta = process.cpuUsage(startCpu);
    const cpuMs = (cpuDelta.user + cpuDelta.system) / 1000;
    const sluiceMetrics = candidate === 'sluice' ? client.getMetrics() : null;
    if (candidate === 'sluice') {
        await client.close();
    }

    allLatenciesMs.sort((a, b) => a - b);
    healthyLatenciesMs.sort((a, b) => a - b);
    hotLatenciesMs.sort((a, b) => a - b);

    const durationSec = Math.max(0.001, durationMs / 1000);
    const result = {
        candidate,
        scenario,
        total_tasks: totalRequests,
        concurrency,
        session_count: sessionCount,
        duration_ms: Number(durationMs.toFixed(2)),
        healthy_drain_ms: Number((healthyDrainMs ?? durationMs).toFixed(2)),
        healthy_200: healthy200,
        hot_200: hot200,
        status_429: status429,
        exhausted_429: exhausted429,
        errors,
        total_goodput_rps: Number(((healthy200 + hot200) / durationSec).toFixed(2)),
        healthy_goodput_rps: Number((healthy200 / effectiveHealthyDurationSec).toFixed(2)),
        latency_p50_ms: Number(quantile(allLatenciesMs, 0.5).toFixed(2)),
        latency_p95_ms: Number(quantile(allLatenciesMs, 0.95).toFixed(2)),
        latency_p99_ms: Number(quantile(allLatenciesMs, 0.99).toFixed(2)),
        healthy_p95_ms: Number(quantile(healthyLatenciesMs, 0.95).toFixed(2)),
        hot_p95_ms: Number(quantile(hotLatenciesMs, 0.95).toFixed(2)),
        peak_rss_mib: Number((peakRssBytes / (1024 * 1024)).toFixed(2)),
        cpu_ms: Number(cpuMs.toFixed(1)),
        el_lag_p99_ms: Number((elMonitor.percentile(99) / 1e6).toFixed(2)),
        sluice_metrics: sluiceMetrics,
    };

    mkdirSync(dirname(resultOut), { recursive: true });
    writeFileSync(resultOut, JSON.stringify(result, null, 2));
    if (tickOut) {
        mkdirSync(dirname(tickOut), { recursive: true });
        writeFileSync(tickOut, ticks.map((t) => JSON.stringify(t)).join('\n') + '\n');
    }

    elMonitor.disable();
    process.exit(0);
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});

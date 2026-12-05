import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { join, resolve } from 'node:path';
import readline from 'node:readline';

const ROOT_DIR = resolve(import.meta.dirname, '..');
const SIM_BIN = resolve(ROOT_DIR, 'target/release/sluice-sim');
const WORKER_SCRIPT = resolve(ROOT_DIR, 'benchmarks/workers/worker.mjs');
const RESULTS_ROOT = resolve(ROOT_DIR, 'results');

const SCENARIOS = [
    {
        id: 'clean',
        label: 'Clean 20-Domain Baseline',
        simQuery: 'mode=clean&base_ttfb_ms=12',
        description: '20 healthy HTTPS origins (12 ms TTFB) across 10 HTTP CONNECT proxies (40-90 ms cold setup) and 30 sessions.',
    },
    {
        id: 'thrash',
        label: 'Multi-Session Proxy-Sharing Thrash',
        simQuery: 'mode=thrash&base_ttfb_ms=12',
        description: '50 sibling sessions sharing 10 proxies + 2 browser profiles (exposes ImpitHttpClient cookieJar cache collision even at 256 slots).',
    },
    {
        id: 'storm429',
        label: '2-Domain 429 Storm + Retry-After',
        simQuery: 'mode=storm429&base_ttfb_ms=12&hot_rps=15&hot_burst=4&retry_after_secs=1',
        description: 'Origins 1-2 enforce strict 15 rps + Retry-After: 1s while origins 3-20 stay healthy.',
    },
    {
        id: 'tarpit',
        label: '2-Domain Origin Tarpit (1.2s TTFB)',
        simQuery: 'mode=tarpit&base_ttfb_ms=12&tarpit_ttfb_ms=1200',
        description: 'Origins 1-2 spike origin TTFB from 12 ms -> 1,200 ms while origins 3-20 stay at 12 ms.',
    },
];

const CANDIDATES = ['stock', 'pr4570', 'sluice'];

function parseArgs(argv) {
    const out = { scale: 'standard', repeats: 1 };
    for (let i = 2; i < argv.length; i++) {
        if (argv[i] === '--scale') out.scale = argv[++i];
        else if (argv[i] === '--repeats') out.repeats = Number(argv[++i]);
        else if (argv[i] === '--requests') out.requests = Number(argv[++i]);
        else if (argv[i] === '--scenarios') out.scenarios = argv[++i].split(',');
    }
    return out;
}

async function startSimulator() {
    const proc = spawn(
        SIM_BIN,
        [
            '--proxies',
            '10',
            '--origins',
            '20',
            '--hot-origins',
            '2',
            '--min-connect-ms',
            '40',
            '--max-connect-ms',
            '90',
            '--base-ttfb-ms',
            '12',
            '--seed',
            '42',
        ],
        { stdio: ['ignore', 'pipe', 'inherit'] },
    );
    const rl = readline.createInterface({ input: proc.stdout });
    const line = await new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('sluice-sim start timeout')), 15_000);
        rl.once('line', (l) => {
            clearTimeout(t);
            res(l);
        });
        proc.once('exit', (code) => {
            clearTimeout(t);
            rej(new Error(`sluice-sim exited early: ${code}`));
        });
    });
    rl.close();
    return { proc, manifest: JSON.parse(line) };
}

function runWorkerProcess(args) {
    return new Promise((res, rej) => {
        const child = spawn(process.execPath, [WORKER_SCRIPT, ...args], {
            stdio: 'inherit',
        });
        child.once('exit', (code) => {
            if (code === 0) res();
            else rej(new Error(`worker exited with code ${code}`));
        });
    });
}

function median(values) {
    if (values.length === 0) return 0;
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

async function main() {
    const opts = parseArgs(process.argv);
    const requestsPerScenario =
        opts.requests ?? (opts.scale === 'quick' ? 600 : opts.scale === 'full' ? 10000 : 2000);
    const scenariosToRun = opts.scenarios
        ? SCENARIOS.filter((s) => opts.scenarios.includes(s.id))
        : SCENARIOS;

    const runId = `v1.0-${opts.scale}-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}`;
    const runDir = join(RESULTS_ROOT, runId);
    mkdirSync(runDir, { recursive: true });

    console.log(`\n=== Sluice Benchmark Suite (${runId}) ===`);
    console.log(`Workloads: ${requestsPerScenario} reqs/scenario · ${opts.repeats} repeat(s) · 10 proxies · 20 HTTPS origins\n`);

    const { proc: simProc, manifest } = await startSimulator();
    const manifestPath = join(runDir, 'sim-manifest.json');
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const summary = {
        run_id: runId,
        generated_at: new Date().toISOString(),
        scale: opts.scale,
        requests_per_scenario: requestsPerScenario,
        repeats: opts.repeats,
        environment: {
            platform: `${os.platform()}-${os.arch()}`,
            cpu: os.cpus()[0]?.model ?? 'unknown',
            cores: os.cpus().length,
            total_mem_gib: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
            node_version: process.version,
        },
        honest_limits:
            'Local £0 loopback benchmarks prove transport physics (TLS handshakes, H2 reuse, AIMD isolation, p95 latency, RSS, and JA4 coherence). They do not measure closed-source WAF IP-reputation ML scores on residential proxies.',
        scenarios: {},
    };

    const csvRows = [
        'scenario,candidate,requests,duration_ms,server_tls_handshakes,server_connect_tunnels,healthy_200,hot_200,server_429s,healthy_goodput_rps,total_goodput_rps,p50_ms,p95_ms,p99_ms,healthy_p95_ms,peak_rss_mib,el_lag_p99_ms,ja4_drift_violations,warm_reuse_ratio',
    ];

    try {
        for (const sc of scenariosToRun) {
            console.log(`▶ Scenario: ${sc.label} (${sc.id})`);
            summary.scenarios[sc.id] = {
                id: sc.id,
                label: sc.label,
                description: sc.description,
                candidates: {},
            };

            for (const candidate of CANDIDATES) {
                const repeatRuns = [];
                let lastTicks = [];
                let lastSluiceEvents = [];

                for (let r = 0; r < opts.repeats; r++) {
                    await fetch(`${manifest.admin_url}/scenario?${sc.simQuery}`, { method: 'POST' });

                    const resultOut = join(runDir, `${sc.id}-${candidate}-r${r + 1}.json`);
                    const tickOut = join(runDir, `${sc.id}-${candidate}-r${r + 1}.ticks.jsonl`);
                    const sluiceTraceOut = join(runDir, `${sc.id}-sluice-r${r + 1}.engine.jsonl`);

                    const workerArgs = [
                        '--candidate',
                        candidate,
                        '--scenario',
                        sc.id,
                        '--requests',
                        String(requestsPerScenario),
                        '--concurrency',
                        '40',
                        '--manifest',
                        manifestPath,
                        '--result-out',
                        resultOut,
                        '--tick-out',
                        tickOut,
                    ];
                    if (candidate === 'sluice') {
                        workerArgs.push('--sluice-trace-out', sluiceTraceOut);
                    }

                    await runWorkerProcess(workerArgs);
                    const clientRes = JSON.parse(readFileSync(resultOut, 'utf8'));
                    const simStats = await (await fetch(`${manifest.admin_url}/stats`)).json();

                    // Hard invariant gate: Sluice must NEVER emit a mid-session JA4 or H2 Akamai switch.
                    if (candidate === 'sluice' && simStats.ja4_drift_violations > 0) {
                        throw new Error(
                            `FAIL: Sluice recorded ${simStats.ja4_drift_violations} server-side JA4 drift violations in ${sc.id}!`,
                        );
                    }
                    if (candidate === 'sluice' && (simStats.h2_drift_violations ?? 0) > 0) {
                        throw new Error(
                            `FAIL: Sluice recorded ${simStats.h2_drift_violations} server-side H2 Akamai drift violations in ${sc.id}!`,
                        );
                    }

                    // Algebraic parity gate for Sluice telemetry.
                    if (candidate === 'sluice' && clientRes.sluice_metrics) {
                        const m = clientRes.sluice_metrics;
                        if (m.warmHits + m.coldHandshakes !== m.requestsTotal) {
                            throw new Error(
                                `FAIL: Sluice telemetry parity mismatch (${m.warmHits} + ${m.coldHandshakes} != ${m.requestsTotal})`,
                            );
                        }
                    }

                    repeatRuns.push({ client: clientRes, server: simStats });
                    lastTicks = readFileSync(tickOut, 'utf8')
                        .trim()
                        .split('\n')
                        .filter(Boolean)
                        .map((l) => JSON.parse(l));

                    if (candidate === 'sluice') {
                        try {
                            lastSluiceEvents = readFileSync(sluiceTraceOut, 'utf8')
                                .trim()
                                .split('\n')
                                .filter(Boolean)
                                .map((l) => JSON.parse(l))
                                .filter((e) => e.kind === 'event')
                                .slice(0, 120);
                        } catch {
                            lastSluiceEvents = [];
                        }
                    }
                }

                const agg = {
                    candidate,
                    repeats: opts.repeats,
                    duration_ms: Number(median(repeatRuns.map((x) => x.client.duration_ms)).toFixed(1)),
                    healthy_drain_ms: Number(
                        median(repeatRuns.map((x) => x.client.healthy_drain_ms ?? x.client.duration_ms)).toFixed(1),
                    ),
                    server_tls_handshakes: Math.round(
                        median(repeatRuns.map((x) => x.server.tls_handshakes_total)),
                    ),
                    server_connect_tunnels: Math.round(
                        median(repeatRuns.map((x) => x.server.connect_tunnels_total)),
                    ),
                    healthy_200: Math.round(median(repeatRuns.map((x) => x.client.healthy_200))),
                    hot_200: Math.round(median(repeatRuns.map((x) => x.client.hot_200))),
                    exhausted_429: Math.round(median(repeatRuns.map((x) => x.client.exhausted_429 ?? 0))),
                    server_429s: Math.round(median(repeatRuns.map((x) => x.server.responses_429))),
                    client_429s: Math.round(median(repeatRuns.map((x) => x.client.status_429))),
                    healthy_goodput_rps: Number(
                        median(repeatRuns.map((x) => x.client.healthy_goodput_rps)).toFixed(2),
                    ),
                    total_goodput_rps: Number(
                        median(repeatRuns.map((x) => x.client.total_goodput_rps)).toFixed(2),
                    ),
                    latency_p50_ms: Number(median(repeatRuns.map((x) => x.client.latency_p50_ms)).toFixed(2)),
                    latency_p95_ms: Number(median(repeatRuns.map((x) => x.client.latency_p95_ms)).toFixed(2)),
                    latency_p99_ms: Number(median(repeatRuns.map((x) => x.client.latency_p99_ms)).toFixed(2)),
                    healthy_p95_ms: Number(median(repeatRuns.map((x) => x.client.healthy_p95_ms)).toFixed(2)),
                    peak_rss_mib: Number(median(repeatRuns.map((x) => x.client.peak_rss_mib)).toFixed(2)),
                    cpu_ms: Number(median(repeatRuns.map((x) => x.client.cpu_ms)).toFixed(1)),
                    el_lag_p99_ms: Number(median(repeatRuns.map((x) => x.client.el_lag_p99_ms)).toFixed(2)),
                    ja4_drift_violations: Math.max(...repeatRuns.map((x) => x.server.ja4_drift_violations)),
                    distinct_ja4_hashes: repeatRuns[0].server.distinct_ja4_hashes,
                    h2_drift_violations: Math.max(...repeatRuns.map((x) => x.server.h2_drift_violations ?? 0)),
                    distinct_h2_fingerprints: repeatRuns[0].server.distinct_h2_fingerprints ?? [],
                    spread: {
                        server_tls_handshakes: [
                            Math.min(...repeatRuns.map((x) => x.server.tls_handshakes_total)),
                            Math.max(...repeatRuns.map((x) => x.server.tls_handshakes_total)),
                        ],
                        healthy_goodput_rps: [
                            Number(Math.min(...repeatRuns.map((x) => x.client.healthy_goodput_rps)).toFixed(2)),
                            Number(Math.max(...repeatRuns.map((x) => x.client.healthy_goodput_rps)).toFixed(2)),
                        ],
                        latency_p95_ms: [
                            Number(Math.min(...repeatRuns.map((x) => x.client.latency_p95_ms)).toFixed(2)),
                            Number(Math.max(...repeatRuns.map((x) => x.client.latency_p95_ms)).toFixed(2)),
                        ],
                        healthy_p95_ms: [
                            Number(Math.min(...repeatRuns.map((x) => x.client.healthy_p95_ms)).toFixed(2)),
                            Number(Math.max(...repeatRuns.map((x) => x.client.healthy_p95_ms)).toFixed(2)),
                        ],
                        server_429s: [
                            Math.min(...repeatRuns.map((x) => x.server.responses_429)),
                            Math.max(...repeatRuns.map((x) => x.server.responses_429)),
                        ],
                        peak_rss_mib: [
                            Number(Math.min(...repeatRuns.map((x) => x.client.peak_rss_mib)).toFixed(2)),
                            Number(Math.max(...repeatRuns.map((x) => x.client.peak_rss_mib)).toFixed(2)),
                        ],
                    },
                    warm_reuse_ratio:
                        candidate === 'sluice'
                            ? Number(
                                  median(
                                      repeatRuns.map((x) => x.client.sluice_metrics?.reuseRatio ?? 0),
                                  ).toFixed(4),
                              )
                            : Number(
                                  Math.max(
                                      0,
                                      1 -
                                          median(repeatRuns.map((x) => x.server.tls_handshakes_total)) /
                                              Math.max(1, median(repeatRuns.map((x) => x.server.requests_total))),
                                  ).toFixed(4),
                              ),
                    sluice_metrics: repeatRuns[repeatRuns.length - 1].client.sluice_metrics,
                    ticks: lastTicks,
                    events: lastSluiceEvents,
                };

                summary.scenarios[sc.id].candidates[candidate] = agg;

                csvRows.push(
                    [
                        sc.id,
                        candidate,
                        requestsPerScenario,
                        agg.duration_ms,
                        agg.server_tls_handshakes,
                        agg.server_connect_tunnels,
                        agg.healthy_200,
                        agg.hot_200,
                        agg.server_429s,
                        agg.healthy_goodput_rps,
                        agg.total_goodput_rps,
                        agg.latency_p50_ms,
                        agg.latency_p95_ms,
                        agg.latency_p99_ms,
                        agg.healthy_p95_ms,
                        agg.peak_rss_mib,
                        agg.el_lag_p99_ms,
                        agg.ja4_drift_violations,
                        agg.warm_reuse_ratio,
                    ].join(','),
                );

                console.log(
                    `   ${candidate.padEnd(7)} | hs=${String(agg.server_tls_handshakes).padStart(5)} | 429s=${String(agg.server_429s).padStart(4)} | hot200=${String(agg.hot_200).padStart(3)} | healthy=${String(agg.healthy_goodput_rps).padStart(7)} rps | p95=${String(agg.latency_p95_ms).padStart(6)} ms | rss=${agg.peak_rss_mib} MiB | ja4_drift=${agg.ja4_drift_violations}`,
                );
            }
            // Checkpoint summary after each completed scenario so partial runs remain inspectable.
            writeFileSync(join(runDir, 'summary.json'), JSON.stringify(summary, null, 2));
            console.log('');
        }
    } finally {
        simProc.kill('SIGTERM');
    }

    const summaryPath = join(runDir, 'summary.json');
    const csvPath = join(runDir, 'summary.csv');
    const summaryJson = JSON.stringify(summary, null, 2);
    writeFileSync(summaryPath, summaryJson);
    writeFileSync(csvPath, csvRows.join('\n') + '\n');

    const isCompleteCanonicalRun = SCENARIOS.every((s) => Boolean(summary.scenarios[s.id]));
    if (isCompleteCanonicalRun) {
        const latestPath = join(RESULTS_ROOT, 'latest.json');
        const latestCsvPath = join(RESULTS_ROOT, 'latest.csv');
        const bundlePath = join(RESULTS_ROOT, 'v1.0-research-bundle.json');
        writeFileSync(latestPath, summaryJson);
        writeFileSync(latestCsvPath, csvRows.join('\n') + '\n');
        writeFileSync(bundlePath, summaryJson);
        console.log(`✓ Saved raw traces & summary to ${runDir}`);
        console.log(`✓ Updated canonical ${latestPath} and ${bundlePath} — run \`just view\` to inspect.`);
    } else {
        console.log(`✓ Saved partial scenario run to ${runDir} (canonical bundle preserved).`);
    }
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});

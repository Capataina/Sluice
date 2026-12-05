import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const bundlePath = process.argv[2] ?? resolve(import.meta.dirname, '../v1.0-research-bundle.json');
const bundle = JSON.parse(readFileSync(bundlePath, 'utf8'));

function assert(cond, msg) {
    if (!cond) throw new Error(`Bundle validation failed: ${msg}`);
}

assert(typeof bundle.run_id === 'string' && bundle.run_id.length > 0, 'missing run_id');
assert(typeof bundle.generated_at === 'string', 'missing generated_at');
assert(typeof bundle.honest_limits === 'string' && bundle.honest_limits.length > 20, 'missing honest_limits');
assert(bundle.environment && typeof bundle.environment.platform === 'string', 'missing environment');
assert(bundle.scenarios && typeof bundle.scenarios === 'object', 'missing scenarios');

const expectedScenarios = ['clean', 'thrash', 'storm429', 'tarpit'];
for (const scId of expectedScenarios) {
    const sc = bundle.scenarios[scId];
    assert(sc, `missing scenario '${scId}'`);
    for (const cand of ['stock', 'pr4570', 'sluice']) {
        const c = sc.candidates?.[cand];
        assert(c, `missing candidate '${cand}' in scenario '${scId}'`);
        assert(typeof c.server_tls_handshakes === 'number', `missing server_tls_handshakes in ${scId}/${cand}`);
        assert(typeof c.healthy_goodput_rps === 'number', `missing healthy_goodput_rps in ${scId}/${cand}`);
        assert(typeof c.latency_p95_ms === 'number', `missing latency_p95_ms in ${scId}/${cand}`);
        assert(Array.isArray(c.ticks) && c.ticks.length > 0, `missing time-series ticks in ${scId}/${cand}`);
        if (cand === 'sluice') {
            assert(c.ja4_drift_violations === 0, `Sluice recorded JA4 drift in ${scId}`);
            if (typeof c.h2_drift_violations === 'number') {
                assert(c.h2_drift_violations === 0, `Sluice recorded H2 Akamai drift in ${scId}`);
            }
            assert(
                c.sluice_metrics &&
                    c.sluice_metrics.warmHits + c.sluice_metrics.coldHandshakes === c.sluice_metrics.requestsTotal,
                `Sluice telemetry parity mismatch in ${scId}`,
            );
        }
    }
}

console.log(`✓ Research bundle valid (${bundle.run_id}): ${expectedScenarios.length} scenarios × 3 candidates, 0 JA4 drift, telemetry parity verified.`);

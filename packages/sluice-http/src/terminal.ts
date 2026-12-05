import type { LaneMetrics, MetricsSnapshot } from './types.js';

export interface TerminalBoardOptions {
    /** Snapshot polling interval in milliseconds (default: 350 ms). */
    intervalMs?: number;
    /** Maximum number of origin rows rendered in the inline table (default: 8). */
    maxRows?: number;
    /** Target writable stream (defaults to `process.stderr`; never pollutes `stdout`). */
    stream?: NodeJS.WriteStream;
    /** Configured pool memory ceiling (MiB) for the header bar. */
    maxPoolMemoryMb?: number;
}

const ANSI = {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    dim: '\x1b[2m',
    green: '\x1b[32m',
    yellow: '\x1b[33m',
    red: '\x1b[31m',
    cyan: '\x1b[36m',
    hideCursor: '\x1b[?25l',
    showCursor: '\x1b[?25h',
    clearLine: '\x1b[2K',
};

function truncate(text: string, maxLen: number): string {
    if (text.length <= maxLen) return text;
    if (maxLen <= 1) return text.slice(0, maxLen);
    return `${text.slice(0, maxLen - 1)}…`;
}

function summarizeOrigins(lanes: LaneMetrics[]): Array<{
    origin: string;
    state: string;
    cwndSum: number;
    cwndMax: number;
    ttfbMs: number;
    count429: number;
    count2xx: number;
    cooling: boolean;
}> {
    const byOrigin = new Map<
        string,
        {
            cwndSum: number;
            lanes: number;
            ttfbSum: number;
            ttfbCnt: number;
            count429: number;
            count2xx: number;
            maxCooldownMs: number;
        }
    >();

    for (const lane of lanes) {
        const entry = byOrigin.get(lane.origin) ?? {
            cwndSum: 0,
            lanes: 0,
            ttfbSum: 0,
            ttfbCnt: 0,
            count429: 0,
            count2xx: 0,
            maxCooldownMs: 0,
        };
        entry.cwndSum += lane.cwnd;
        entry.lanes += 1;
        if (lane.ewmaTtfbMs > 0) {
            entry.ttfbSum += lane.ewmaTtfbMs;
            entry.ttfbCnt += 1;
        }
        entry.count429 += lane.count429;
        entry.count2xx += lane.count2xx;
        if (lane.cooldownRemainingMs > entry.maxCooldownMs) {
            entry.maxCooldownMs = lane.cooldownRemainingMs;
        }
        byOrigin.set(lane.origin, entry);
    }

    const rows = [...byOrigin.entries()].map(([origin, agg]) => {
        const cooling = agg.maxCooldownMs > 0;
        const state = cooling
            ? `backoff ${(agg.maxCooldownMs / 1000).toFixed(1)}s`
            : agg.count429 > 0
              ? 'recovering'
              : 'healthy';
        return {
            origin: origin.replace(/^https?:\/\//, ''),
            state,
            cwndSum: agg.cwndSum,
            cwndMax: agg.lanes,
            ttfbMs: agg.ttfbCnt > 0 ? agg.ttfbSum / agg.ttfbCnt : 0,
            count429: agg.count429,
            count2xx: agg.count2xx,
            cooling,
        };
    });

    // Prioritize cooling / 429-heavy origins, then highest traffic.
    rows.sort((a, b) => Number(b.cooling) - Number(a.cooling) || b.count429 - a.count429 || b.count2xx - a.count2xx);
    return rows;
}

/**
 * Pure frame renderer for `sluice-top` so narrow (`80x24`) and wide (`160x40`)
 * terminal layouts can be unit-tested deterministically without PTY flakiness.
 */
export function renderTerminalFrame(
    snap: MetricsSnapshot,
    options: { columns: number; maxRows: number; maxPoolMemoryMb: number; color: boolean },
): string[] {
    const width = Math.max(60, options.columns);
    const narrow = width < 92;
    const c = (code: string, s: string) => (options.color ? `${code}${s}${ANSI.reset}` : s);

    const origins = summarizeOrigins(snap.lanes);
    const proxies = new Set(snap.lanes.map((l) => l.proxy));
    const memMib = (snap.estPoolMemoryBytes / (1024 * 1024)).toFixed(1);
    const warmPct = (snap.reuseRatio * 100).toFixed(1);
    const elapsedSec = Math.max(0.1, snap.elapsedMs / 1000);
    const overallRps = (snap.status2xx / elapsedSec).toFixed(0);

    const header = truncate(
        `SLUICE  ${origins.length} origins · ${proxies.size} proxies · ${warmPct}% warm · ${memMib}/${options.maxPoolMemoryMb} MiB · ${overallRps} rps`,
        width,
    );
    const rule = '─'.repeat(Math.min(width, 96));

    const lines: string[] = [c(ANSI.bold + ANSI.cyan, header), c(ANSI.dim, rule)];

    const colOrigin = narrow ? 20 : 28;
    const colState = 12;
    const tableHead = narrow
        ? `  ${'ORIGIN'.padEnd(colOrigin)} ${'STATE'.padEnd(colState)} ${'CWND'.padStart(6)} ${'TTFB'.padStart(7)} ${'429s'.padStart(5)}`
        : `  ${'ORIGIN'.padEnd(colOrigin)} ${'STATE'.padEnd(colState)} ${'CWND'.padStart(7)} ${'TTFB'.padStart(8)} ${'429s'.padStart(6)} ${'2XX'.padStart(8)}`;
    lines.push(c(ANSI.dim, truncate(tableHead, width)));

    const visible = origins.slice(0, options.maxRows);
    if (visible.length === 0) {
        lines.push(c(ANSI.dim, '  (waiting for requests...)'));
    } else {
        for (const row of visible) {
            const name = truncate(row.origin, colOrigin).padEnd(colOrigin);
            const stateRaw = truncate(row.state, colState).padEnd(colState);
            const stateColored = row.cooling
                ? c(ANSI.red, stateRaw)
                : row.count429 > 0
                  ? c(ANSI.yellow, stateRaw)
                  : c(ANSI.green, stateRaw);
            const avgCwnd = (row.cwndSum / Math.max(1, row.cwndMax)).toFixed(1);
            const ttfb = `${row.ttfbMs.toFixed(0)} ms`;

            const line = narrow
                ? `  ${name} ${stateColored} ${avgCwnd.padStart(6)} ${ttfb.padStart(7)} ${String(row.count429).padStart(5)}`
                : `  ${name} ${stateColored} ${avgCwnd.padStart(7)} ${ttfb.padStart(8)} ${String(row.count429).padStart(6)} ${String(row.count2xx).padStart(8)}`;
            lines.push(line);
        }
    }

    const extraCounters = [
        snap.softBlocks > 0 ? `soft=${snap.softBlocks}` : '',
        snap.coherenceWarnings > 0 ? `hdr_warn=${snap.coherenceWarnings}` : '',
    ]
        .filter(Boolean)
        .join(' ');
    const footer = truncate(
        `  reqs=${snap.requestsTotal} warm=${snap.warmHits} cold=${snap.coldHandshakes} 429s=${snap.status429}${extraCounters ? ` ${extraCounters}` : ''} origin_p95=${snap.originTtfbP95Ms.toFixed(1)}ms`,
        width,
    );
    lines.push(c(ANSI.dim, rule));
    lines.push(c(ANSI.dim, footer));

    return lines;
}

/**
 * Blaze-inspired inline ANSI terminal board (`trace: 'terminal'`, strictly `'off'` by default).
 * Writes only to `stderr` on a non-blocking timer reading `getMetrics()`, never hijacking the
 * alternate screen and auto-degrading to clean plain-text lines when `stderr` is not a TTY.
 */
export class SluiceTerminalBoard {
    readonly #getMetrics: () => MetricsSnapshot;
    readonly #stream: NodeJS.WriteStream;
    readonly #intervalMs: number;
    readonly #maxRows: number;
    readonly #maxPoolMemoryMb: number;
    #timer?: NodeJS.Timeout;
    #lastLineCount = 0;
    #started = false;
    #sigintHandler?: () => void;
    #sigtermHandler?: () => void;
    #exitHandler?: () => void;

    constructor(getMetrics: () => MetricsSnapshot, options?: TerminalBoardOptions) {
        this.#getMetrics = getMetrics;
        this.#stream = options?.stream ?? process.stderr;
        this.#intervalMs = Math.max(150, options?.intervalMs ?? 350);
        this.#maxRows = Math.max(2, options?.maxRows ?? 8);
        this.#maxPoolMemoryMb = options?.maxPoolMemoryMb ?? 256;
    }

    start(): void {
        if (this.#started) return;
        this.#started = true;

        if (this.#stream.isTTY) {
            this.#stream.write(ANSI.hideCursor);
            // Restore cursor cleanly while preserving Node's default termination semantics.
            this.#sigintHandler = () => {
                this.stop();
                process.kill(process.pid, 'SIGINT');
            };
            this.#sigtermHandler = () => {
                this.stop();
                process.kill(process.pid, 'SIGTERM');
            };
            this.#exitHandler = () => this.stop();
            process.once('SIGINT', this.#sigintHandler);
            process.once('SIGTERM', this.#sigtermHandler);
            process.once('exit', this.#exitHandler);
        }

        const tickMs = this.#stream.isTTY ? this.#intervalMs : Math.max(1500, this.#intervalMs * 4);
        this.#timer = setInterval(() => this.renderOnce(), tickMs);
        this.#timer.unref();
    }

    renderOnce(): void {
        const snap = this.#getMetrics();
        if (!this.#stream.isTTY) {
            const warmPct = (snap.reuseRatio * 100).toFixed(1);
            this.#stream.write(
                `[sluice] reqs=${snap.requestsTotal} warm=${warmPct}% 429s=${snap.status429} shards=${snap.activeShards} origin_p95=${snap.originTtfbP95Ms.toFixed(1)}ms\n`,
            );
            return;
        }

        const columns = this.#stream.columns || 100;
        const lines = renderTerminalFrame(snap, {
            columns,
            maxRows: this.#maxRows,
            maxPoolMemoryMb: this.#maxPoolMemoryMb,
            color: true,
        });

        let out = '';
        if (this.#lastLineCount > 0) {
            out += `\x1b[${this.#lastLineCount}A`;
        }
        for (const line of lines) {
            out += `\r${ANSI.clearLine}${line}\n`;
        }
        // Clear any leftover rows if table shrank.
        for (let i = lines.length; i < this.#lastLineCount; i++) {
            out += `\r${ANSI.clearLine}\n`;
        }
        this.#lastLineCount = lines.length;
        this.#stream.write(out);
    }

    stop(): void {
        if (!this.#started) return;
        this.#started = false;
        if (this.#timer) {
            clearInterval(this.#timer);
            this.#timer = undefined;
        }
        if (this.#stream.isTTY) {
            this.renderOnce();
            this.#stream.write(ANSI.showCursor);
        }
        if (this.#sigintHandler) {
            process.removeListener('SIGINT', this.#sigintHandler);
            this.#sigintHandler = undefined;
        }
        if (this.#sigtermHandler) {
            process.removeListener('SIGTERM', this.#sigtermHandler);
            this.#sigtermHandler = undefined;
        }
        if (this.#exitHandler) {
            process.removeListener('exit', this.#exitHandler);
            this.#exitHandler = undefined;
        }
    }
}

import type { CrawleeLogger } from '@crawlee/types';

export type TlsProfileName =
    | 'chrome_131'
    | 'chrome_136'
    | 'chrome_142'
    | 'firefox_133'
    | 'firefox_136'
    | 'firefox_144'
    | 'safari_18'
    | 'edge_136';

export interface SluiceAimdOptions {
    initialConcurrencyPerLane?: number;
    minConcurrencyPerLane?: number;
    maxConcurrencyPerLane?: number;
    decreaseFactor?: number;
    ttfbSpikeMultiplier?: number;
    ewmaAlpha?: number;
    minEwmaSamples?: number;
    minSpikeFloorMs?: number;
    defaultRetryAfterMs?: number;
    maxRetryAfterSecs?: number;
}

export interface SluiceHttpClientOptions {
    /** Maximum estimated RAM budget for warm BoringSSL/H2 shards (default: 256 MiB). */
    maxPoolMemoryMb?: number;
    /** Estimated memory footprint per shard for LRU budgeting (default: 512 KiB). */
    estimatedShardMemoryKb?: number;
    /** Idle connection timeout inside each shard pool (default: 90 s). */
    poolIdleTimeoutSecs?: number;
    /** Fallback TLS impersonation profile when Crawlee session carries no browser hint. */
    defaultTlsProfile?: TlsProfileName;
    /** Enable HTTP/2 multiplexing (default: true; set false to force HTTP/1.1). */
    useHttp2?: boolean;
    /** Stream response bodies through a backpressured Web ReadableStream (default: true). */
    streaming?: boolean;
    /** Disable TLS certificate validation (use only for MITM proxies or local testing). */
    ignoreTlsErrors?: boolean;
    /** Optional extra PEM CA certificate bundle trusted by all shards (e.g. local simulators). */
    extraCaPem?: string;
    /** Per-(origin, proxy) AIMD congestion control parameters. */
    aimd?: SluiceAimdOptions;
    /** Optional path for non-blocking JSONL time-series trace output. */
    traceFile?: string;
    /** Trace snapshot interval in milliseconds (default: 250 ms). */
    traceIntervalMs?: number;
    /** Optional inline terminal telemetry board ('off' by default; never writes to stdout). */
    trace?: 'off' | 'terminal';
    /** Optional Crawlee logger passed to BaseHttpClient. */
    logger?: CrawleeLogger;
}

export interface RequestTimings {
    connectMs: number;
    tlsMs: number;
    originTtfbMs: number;
    totalMs: number;
    reused: boolean;
    httpVersion: string;
}

export interface LaneMetrics {
    origin: string;
    proxy: string;
    cwnd: number;
    inflight: number;
    queued: number;
    ewmaTtfbMs: number;
    cooldownRemainingMs: number;
    count2xx: number;
    count429: number;
    count503: number;
    tarpitBackoffs: number;
}

export interface ProxyHealthMetrics {
    proxy: string;
    state: 'healthy' | 'degraded' | 'open_circuit';
    consecutiveFailures: number;
    totalFailures: number;
    cooldownRemainingMs: number;
}

export interface MetricsSnapshot {
    timestampMs: number;
    elapsedMs: number;
    requestsTotal: number;
    warmHits: number;
    coldHandshakes: number;
    reuseRatio: number;
    status2xx: number;
    status429: number;
    status503: number;
    tarpitBackoffs: number;
    proxyErrors: number;
    abortedTotal: number;
    activeSessions: number;
    activeShards: number;
    pinnedShards: number;
    evictedShards: number;
    retiredShards: number;
    estPoolMemoryBytes: number;
    originTtfbP50Ms: number;
    originTtfbP95Ms: number;
    originTtfbP99Ms: number;
    coldSetupP95Ms: number;
    droppedTraceEvents: number;
    traceWriteErrors: number;
    lanes: LaneMetrics[];
    proxies: ProxyHealthMetrics[];
}

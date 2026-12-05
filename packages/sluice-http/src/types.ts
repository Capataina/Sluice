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

export type ProxyMode = 'sticky' | 'rotating';

export type TlsProfileSelectionOption = 'auto' | TlsProfileName[];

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
    /**
     * Optional fail-fast queue wait cap in milliseconds. When a lane cooldown or slot wait
     * exceeds this budget, Sluice immediately throws `SluiceTransportError` (`code: 'LANE_COOLDOWN'`)
     * instead of blocking caller worker slots (recommended: `5000` for flat Crawlee pools).
     */
    maxQueueWaitMs?: number;
}

export type HeaderCoherenceMode = 'off' | 'warn' | 'enforce';

export interface SoftBlockRule {
    name: string;
    status?: number;
    headerName: string;
    headerValueContains?: string;
}

export interface SluiceSoftBlockOptions {
    /** Enable header/status WAF soft-block detection into AIMD (default: true). */
    enabled?: boolean;
    /** Include built-in Cloudflare/DataDome/AWS-WAF/PerimeterX header rules (default: true). */
    useDefaultRules?: boolean;
    /** Additional user-defined header/status soft-block rules evaluated before built-ins. */
    customRules?: SoftBlockRule[];
    /** Surgically retire an explicit session when a soft-block triggers (default: false). */
    retireSessionOnMatch?: boolean;
    /** Explicit cooldown duration in ms on soft-block (default: aimd.defaultRetryAfterMs). */
    cooldownMs?: number;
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
    /**
     * Realistic browser profile selection strategy for new sessions ('auto' assigns a weighted
     * Chrome 136/142, Safari 18, Firefox 136/144, Edge 136 mix; or pass an explicit profile list).
     */
    tlsProfiles?: TlsProfileSelectionOption;
    /** Enable HTTP/2 multiplexing (default: true; set false to force HTTP/1.1). */
    useHttp2?: boolean;
    /** Stream response bodies through a backpressured Web ReadableStream (default: true). */
    streaming?: boolean;
    /** Disable TLS certificate validation (use only for MITM proxies or local testing). */
    ignoreTlsErrors?: boolean;
    /** Optional extra PEM CA certificate bundle trusted by all shards (e.g. local simulators). */
    extraCaPem?: string;
    /**
     * Optional proxy pool used for Origin-Aware Power-of-Two-Choices (P2C) routing
     * at session birth (or for sessionless requests) when no explicit `proxyUrl` is passed.
     */
    proxies?: string[];
    /**
     * Proxy connection reuse mode ('sticky' default; set 'rotating' for rotating residential
     * proxy gateways so sessionless calls open a fresh exit IP per request).
     */
    proxyMode?: ProxyMode;
    /** L4–L7 User-Agent & Sec-CH-UA* coherence guard ('warn' default; 'enforce' heals mismatches). */
    headerCoherence?: HeaderCoherenceMode;
    /** Transport-layer header/status WAF soft-block classifier feeding into AIMD. */
    softBlock?: SluiceSoftBlockOptions;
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
    softBlocks: number;
}

export interface ProxyHealthMetrics {
    proxy: string;
    state: 'healthy' | 'degraded' | 'open_circuit';
    consecutiveFailures: number;
    totalFailures: number;
    cooldownRemainingMs: number;
    ewmaConnectMs: number;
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
    softBlocks: number;
    coherenceWarnings: number;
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

import type { SluiceHttpClientOptions } from './types.js';

/**
 * Canonical mapper from TypeScript `SluiceHttpClientOptions` to N-API `NativeEngineConfig`,
 * shared by `SluiceHttpClient` and standalone `createSluiceFetch()` so option seams never drift.
 */
export function buildNativeEngineConfig(
    options?: Omit<SluiceHttpClientOptions, 'logger'>,
): Record<string, unknown> {
    const nativeConfig: Record<string, unknown> = {};
    if (!options) return nativeConfig;

    if (options.maxPoolMemoryMb !== undefined) {
        nativeConfig.maxPoolMemoryMb = options.maxPoolMemoryMb;
    }
    if (options.estimatedShardMemoryKb !== undefined) {
        nativeConfig.estimatedShardMemoryKb = options.estimatedShardMemoryKb;
    }
    if (options.poolIdleTimeoutSecs !== undefined) {
        nativeConfig.poolIdleTimeoutSecs = options.poolIdleTimeoutSecs;
    }
    if (options.defaultTlsProfile !== undefined) {
        nativeConfig.defaultTlsProfile = options.defaultTlsProfile;
    }
    if (options.tlsProfiles !== undefined) {
        nativeConfig.tlsProfiles =
            options.tlsProfiles === 'auto' ? ['auto'] : [...options.tlsProfiles];
    }
    if (options.useHttp2 !== undefined) {
        nativeConfig.useHttp2 = options.useHttp2;
    }
    if (options.ignoreTlsErrors !== undefined) {
        nativeConfig.ignoreTlsErrors = options.ignoreTlsErrors;
    }
    if (options.extraCaPem !== undefined) {
        nativeConfig.extraCaPem = options.extraCaPem;
    }
    if (options.proxies !== undefined) {
        nativeConfig.proxies = [...options.proxies];
    }
    if (options.proxyMode !== undefined) {
        nativeConfig.proxyMode = options.proxyMode;
    }
    if (options.headerCoherence !== undefined) {
        nativeConfig.headerCoherence = options.headerCoherence;
    }
    if (options.softBlock !== undefined) {
        nativeConfig.softBlock = {
            ...options.softBlock,
            customRules: options.softBlock.customRules?.map((r) => ({ ...r })),
        };
    }
    if (options.traceFile !== undefined) {
        nativeConfig.traceFile = options.traceFile;
    }
    if (options.traceIntervalMs !== undefined) {
        nativeConfig.traceIntervalMs = options.traceIntervalMs;
    }
    if (options.aimd !== undefined) {
        nativeConfig.aimd = { ...options.aimd };
    }
    return nativeConfig;
}

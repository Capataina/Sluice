import { createRequire } from 'node:module';

import { SluiceTerminalBoard } from './terminal.js';
import type {
    MetricsSnapshot,
    RequestTimings,
    SluiceHttpClientOptions,
    TlsProfileName,
} from './types.js';

interface NativeStreamHandle {
    nextChunk(): Promise<Buffer | null>;
    cancel(): void;
}

interface NativeStreamResponseHandle {
    status: number;
    headers: Array<{ name: string; value: string }>;
    finalUrl: string;
    sessionId: string;
    tlsProfile: string;
    proxyUrl?: string | null;
    timings: RequestTimings;
    takeStream(): NativeStreamHandle | null;
}

interface NativeRequestPayload {
    url: string;
    method: string;
    headers: Array<{ name: string; value: string }>;
    body?: Buffer;
    sessionId?: string;
    proxyUrl?: string;
    tlsProfileHint?: string;
    ignoreTlsErrors?: boolean;
    timeoutMs?: number;
    requestId?: string;
}

interface NativeClientHandle {
    registerAbortToken(requestId: string): void;
    send(req: NativeRequestPayload): Promise<{
        status: number;
        headers: Array<{ name: string; value: string }>;
        body: Buffer;
        finalUrl: string;
        sessionId: string;
        tlsProfile: string;
        proxyUrl?: string | null;
        timings: RequestTimings;
    }>;
    sendStream(req: NativeRequestPayload): Promise<NativeStreamResponseHandle>;
    abortRequest(requestId: string): boolean;
    retireSession(sessionId: string): boolean;
    getMetrics(): MetricsSnapshot;
    close(): Promise<void>;
}

const require = createRequire(import.meta.url);
const nativeModule = require('../native/index.cjs') as {
    SluiceNativeClient: new (config?: Record<string, unknown>) => NativeClientHandle;
};

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const ALLOWED_SCHEMES = new Set(['http:', 'https:']);

export interface SluiceFetchInit extends RequestInit {
    sessionId?: string;
    proxyUrl?: string;
    tlsProfile?: TlsProfileName | 'chrome' | 'firefox' | 'safari' | 'edge';
    ignoreTlsErrors?: boolean;
    timeoutMs?: number;
    maxRedirects?: number;
}

export interface SluiceFetch {
    (input: string | URL | Request, init?: SluiceFetchInit): Promise<Response>;
    retireSession(sessionId: string): boolean;
    getMetrics(): MetricsSnapshot;
    getLastTimings(): RequestTimings | undefined;
    close(): Promise<void>;
}

/**
 * Standalone WHATWG-style `fetch` adapter powered by Sluice's native Rust TLS pool,
 * session affinity router, backpressured streaming pump, and per-(origin, proxy) AIMD
 * pacer — zero `@crawlee/*` runtime dependency.
 */
export function createSluiceFetch(options?: Omit<SluiceHttpClientOptions, 'logger'>): SluiceFetch {
    const nativeConfig: Record<string, unknown> = {};
    if (options?.maxPoolMemoryMb !== undefined) nativeConfig.maxPoolMemoryMb = options.maxPoolMemoryMb;
    if (options?.estimatedShardMemoryKb !== undefined) nativeConfig.estimatedShardMemoryKb = options.estimatedShardMemoryKb;
    if (options?.poolIdleTimeoutSecs !== undefined) nativeConfig.poolIdleTimeoutSecs = options.poolIdleTimeoutSecs;
    if (options?.defaultTlsProfile !== undefined) nativeConfig.defaultTlsProfile = options.defaultTlsProfile;
    if (options?.useHttp2 !== undefined) nativeConfig.useHttp2 = options.useHttp2;
    if (options?.ignoreTlsErrors !== undefined) nativeConfig.ignoreTlsErrors = options.ignoreTlsErrors;
    if (options?.extraCaPem !== undefined) nativeConfig.extraCaPem = options.extraCaPem;
    if (options?.traceFile !== undefined) nativeConfig.traceFile = options.traceFile;
    if (options?.traceIntervalMs !== undefined) nativeConfig.traceIntervalMs = options.traceIntervalMs;
    if (options?.aimd !== undefined) nativeConfig.aimd = { ...options.aimd };

    const streaming = options?.streaming ?? true;
    const native = new nativeModule.SluiceNativeClient(nativeConfig);
    const terminalBoard =
        options?.trace === 'terminal'
            ? new SluiceTerminalBoard(() => native.getMetrics(), {
                  maxPoolMemoryMb: options.maxPoolMemoryMb ?? 256,
              })
            : undefined;
    terminalBoard?.start();

    let seq = 0;
    let lastTimings: RequestTimings | undefined;

    const sluiceFetch = async (input: string | URL | Request, init?: SluiceFetchInit): Promise<Response> => {
        // Normalize into a single Request object (preserving Node `duplex: 'half'` for streaming uploads).
        const normalizedReq =
            input instanceof Request && init === undefined
                ? input
                : new Request(input instanceof Request ? input : input.toString(), init);

        const redirectMode = init?.redirect ?? normalizedReq.redirect ?? 'follow';
        const maxRedirects = init?.maxRedirects ?? 10;
        const signal = init?.signal ?? normalizedReq.signal;

        let currentUrl = normalizedReq.url;
        let currentMethod = normalizedReq.method.toUpperCase();
        const currentHeaders = new Headers(normalizedReq.headers);
        let bodyBuf: Buffer | undefined;

        if (currentMethod !== 'GET' && currentMethod !== 'HEAD' && normalizedReq.body !== null) {
            const ab = await normalizedReq.arrayBuffer();
            if (signal?.aborted) {
                const err = new Error('The operation was aborted');
                err.name = 'AbortError';
                throw err;
            }
            if (ab.byteLength > 0) {
                bodyBuf = Buffer.from(ab);
            }
        }

        for (let hops = 0; hops <= maxRedirects; hops++) {
            const parsed = new URL(currentUrl);
            if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
                throw new Error(`Unsupported URL scheme '${parsed.protocol}' for '${currentUrl}'`);
            }
            if (signal?.aborted) {
                const err = new Error('The operation was aborted');
                err.name = 'AbortError';
                throw err;
            }

            const hdrs: Array<{ name: string; value: string }> = [];
            currentHeaders.forEach((value, name) => hdrs.push({ name, value }));

            const requestId = signal ? `sf-${++seq}` : undefined;
            const onAbort = signal && requestId ? () => native.abortRequest(requestId) : undefined;
            if (signal && requestId && onAbort) {
                native.registerAbortToken(requestId);
                signal.addEventListener('abort', onAbort, { once: true });
            }

            const payload: NativeRequestPayload = {
                url: currentUrl,
                method: currentMethod,
                headers: hdrs,
                body: bodyBuf,
                sessionId: init?.sessionId,
                proxyUrl: init?.proxyUrl,
                tlsProfileHint: init?.tlsProfile,
                ignoreTlsErrors: init?.ignoreTlsErrors,
                timeoutMs: init?.timeoutMs,
                requestId,
            };

            try {
                let status: number;
                let finalUrl: string;
                const respHeaders = new Headers();
                let streamHandle: NativeStreamHandle | null = null;
                let bufferedBody: Buffer | null = null;

                if (streaming) {
                    const sResp = await native.sendStream(payload);
                    status = sResp.status;
                    finalUrl = sResp.finalUrl || currentUrl;
                    lastTimings = sResp.timings;
                    for (const { name, value } of sResp.headers) respHeaders.append(name, value);
                    streamHandle = sResp.takeStream();
                } else {
                    const bResp = await native.send(payload);
                    status = bResp.status;
                    finalUrl = bResp.finalUrl || currentUrl;
                    lastTimings = bResp.timings;
                    for (const { name, value } of bResp.headers) respHeaders.append(name, value);
                    bufferedBody = bResp.body;
                }

                const location = respHeaders.get('location');
                if (REDIRECT_STATUSES.has(status) && location) {
                    if (redirectMode === 'manual') {
                        return buildFinalResponse(status, respHeaders, finalUrl, hops > 0, streamHandle, bufferedBody, signal);
                    }
                    streamHandle?.cancel();
                    if (redirectMode === 'error') {
                        throw new Error(`Unexpected redirect (${status}) while requesting ${currentUrl}`);
                    }
                    if (hops === maxRedirects) {
                        throw new Error(`Too many redirects (${maxRedirects}) while requesting ${currentUrl}`);
                    }
                    const nextUrl = new URL(location, currentUrl);
                    if (nextUrl.origin !== parsed.origin) {
                        currentHeaders.delete('authorization');
                        currentHeaders.delete('proxy-authorization');
                        currentHeaders.delete('cookie');
                    }
                    if (
                        (status === 303 && currentMethod !== 'HEAD') ||
                        ((status === 301 || status === 302) && currentMethod === 'POST')
                    ) {
                        currentMethod = 'GET';
                        bodyBuf = undefined;
                        currentHeaders.delete('content-length');
                        currentHeaders.delete('content-type');
                        currentHeaders.delete('content-encoding');
                        currentHeaders.delete('transfer-encoding');
                    }
                    currentUrl = nextUrl.toString();
                    continue;
                }

                return buildFinalResponse(status, respHeaders, finalUrl, hops > 0, streamHandle, bufferedBody, signal);
            } catch (err) {
                if (signal?.aborted || (err instanceof Error && err.message.includes('AbortError'))) {
                    const abortErr = new Error('The operation was aborted');
                    abortErr.name = 'AbortError';
                    throw abortErr;
                }
                throw err;
            } finally {
                if (signal && onAbort) {
                    signal.removeEventListener('abort', onAbort);
                }
            }
        }

        throw new Error(`Too many redirects (${maxRedirects})`);
    };

    sluiceFetch.retireSession = (sessionId: string) => native.retireSession(sessionId);
    sluiceFetch.getMetrics = () => native.getMetrics();
    sluiceFetch.getLastTimings = () => lastTimings;
    sluiceFetch.close = async () => {
        terminalBoard?.stop();
        await native.close();
    };

    return sluiceFetch;
}

function buildFinalResponse(
    status: number,
    headers: Headers,
    url: string,
    redirected: boolean,
    streamHandle: NativeStreamHandle | null,
    bufferedBody: Buffer | null,
    signal?: AbortSignal,
): Response {
    let body: BodyInit | null = null;
    if (NULL_BODY_STATUSES.has(status)) {
        streamHandle?.cancel();
        body = null;
    } else if (streamHandle) {
        const onAbort = () => streamHandle.cancel();
        if (signal) {
            if (signal.aborted) streamHandle.cancel();
            else signal.addEventListener('abort', onAbort, { once: true });
        }
        body = new ReadableStream<Uint8Array>({
            async pull(controller) {
                try {
                    const chunk = await streamHandle.nextChunk();
                    if (chunk === null) {
                        signal?.removeEventListener('abort', onAbort);
                        controller.close();
                    } else {
                        controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
                    }
                } catch (err) {
                    signal?.removeEventListener('abort', onAbort);
                    controller.error(err);
                }
            },
            cancel() {
                signal?.removeEventListener('abort', onAbort);
                streamHandle.cancel();
            },
        });
    } else if (bufferedBody) {
        body = new Uint8Array(bufferedBody);
    }

    const response = new Response(body, { status, headers });
    Object.defineProperty(response, 'url', { value: url });
    Object.defineProperty(response, 'redirected', { value: redirected });
    return response;
}

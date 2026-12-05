import { createRequire } from 'node:module';

import type { CookieJarOption, SessionCookieJarLike, SingleCookieJarLike } from './cookie-jar.js';
import { isPublicSuffix, resolveCookieJarOption, SessionCookieJar } from './cookie-jar.js';
import type { SluiceErrorCode, SluiceErrorMetadata } from './errors.js';
import { decodeNativeError, SluiceTransportError } from './errors.js';
import { buildNativeEngineConfig } from './native-config.js';
import { SluiceTerminalBoard } from './terminal.js';
import type {
    MetricsSnapshot,
    RequestTimings,
    SluiceHttpClientOptions,
    TlsProfileName,
} from './types.js';

export { decodeNativeError, isPublicSuffix, SessionCookieJar, SluiceTransportError };
export type {
    CookieJarOption,
    SessionCookieJarLike,
    SingleCookieJarLike,
    SluiceErrorCode,
    SluiceErrorMetadata,
};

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
    softBlockRule?: string | null;
    sessionRetired: boolean;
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
    excludeProxies?: string[];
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
        softBlockRule?: string | null;
        sessionRetired: boolean;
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
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const RETRYABLE_ERROR_CODES = new Set([
    'PROXY_ERROR',
    'PROXY_CIRCUIT_OPEN',
    'LANE_COOLDOWN',
    'TRANSPORT_ERROR',
]);
// Private symbol keeps anonymous traffic completely outside the caller string `sessionId` namespace.
const ANONYMOUS_SESSION_KEY = Symbol('sluice-anonymous-session');

export interface SluiceFetchOptions extends Omit<SluiceHttpClientOptions, 'logger'> {
    /**
     * Automatic idempotent failover retries (default: `0`). On proxy errors, `502`/`503`/`429`,
     * or WAF soft-blocks, Origin-Aware P2C automatically steers retries onto a clean proxy.
     */
    retries?: number;
    /**
     * Optional per-session RFC 6265 cookie jar (`true` enables Sluice's built-in jar, or pass
     * a `() => new toughCookie.CookieJar()` factory / single jar instance).
     */
    cookieJar?: CookieJarOption;
    /**
     * If `true`, throws `SluiceTransportError` (`code: 'SOFT_BLOCKED'`) when a response matches
     * a soft-block rule after exhausting retries (default: `false`, returning the response).
     */
    throwOnSoftBlock?: boolean;
}

export interface SluiceFetchInit extends RequestInit {
    sessionId?: string;
    proxyUrl?: string;
    tlsProfile?: TlsProfileName | 'chrome' | 'firefox' | 'safari' | 'edge';
    ignoreTlsErrors?: boolean;
    timeoutMs?: number;
    maxRedirects?: number;
    /** Per-request override for automatic failover retry count. */
    retries?: number;
}

export interface SluiceFetch {
    (input: string | URL | Request, init?: SluiceFetchInit): Promise<Response>;
    retireSession(sessionId: string): boolean;
    getMetrics(): MetricsSnapshot;
    getLastTimings(): RequestTimings | undefined;
    close(): Promise<void>;
}

function shouldUseCookiesForHop(
    credentialsMode: RequestCredentials,
    initialOrigin: string,
    hopOrigin: string,
): boolean {
    if (credentialsMode === 'omit') return false;
    if (credentialsMode === 'include') return true;
    return hopOrigin === initialOrigin;
}

/**
 * Standalone WHATWG-style `fetch` adapter powered by Sluice's native Rust TLS pool,
 * Origin-Aware P2C proxy router, weighted browser profile mix, optional per-session cookie jar,
 * smart failover retries, and per-(origin, proxy) AIMD pacer — zero `@crawlee/*` dependency.
 */
export function createSluiceFetch(options?: SluiceFetchOptions): SluiceFetch {
    const nativeConfig = buildNativeEngineConfig(options);

    const streaming = options?.streaming ?? true;
    const defaultRetries = Math.max(0, Math.floor(options?.retries ?? 0));
    const throwOnSoftBlock = options?.throwOnSoftBlock ?? false;
    const cookieJar: SessionCookieJarLike | undefined = resolveCookieJarOption(options?.cookieJar);

    let native: NativeClientHandle;
    try {
        native = new nativeModule.SluiceNativeClient(nativeConfig);
    } catch (err) {
        throw decodeNativeError(err);
    }

    const terminalBoard =
        options?.trace === 'terminal'
            ? new SluiceTerminalBoard(() => native.getMetrics(), {
                  maxPoolMemoryMb: options.maxPoolMemoryMb ?? 256,
              })
            : undefined;
    terminalBoard?.start();

    let seq = 0;
    let lastTimings: RequestTimings | undefined;
    // Monotonic per-session generation counters prevent an in-flight response from writing
    // stale Set-Cookie headers back into a session that was retired while the request ran.
    const sessionGenerations = new Map<string | symbol, number>();
    const currentSessionGen = (key: string | symbol): number => sessionGenerations.get(key) ?? 0;
    const bumpAndClearSessionJar = (key: string | symbol): void => {
        sessionGenerations.set(key, currentSessionGen(key) + 1);
        cookieJar?.clearSession(key);
    };

    const executeWithRedirects = async (
        initialUrl: string,
        initialMethod: string,
        initialHeaders: Headers,
        initialBody: Buffer | undefined,
        redirectMode: RequestRedirect,
        credentialsMode: RequestCredentials,
        maxRedirects: number,
        signal: AbortSignal | undefined,
        init: SluiceFetchInit | undefined,
        excludeProxies: string[],
    ): Promise<{
        response: Response;
        status: number;
        softBlockRule: string | null;
        sessionRetired: boolean;
        proxyUrl: string | null;
        finalUrl: string;
        cancelStream?: () => void;
    }> => {
        const initialOrigin = new URL(initialUrl).origin;
        let currentUrl = initialUrl;
        let currentMethod = initialMethod;
        const currentHeaders = new Headers(initialHeaders);
        let bodyBuf = initialBody;
        const sessionKey: string | symbol = init?.sessionId ? init.sessionId : ANONYMOUS_SESSION_KEY;
        const startGen = currentSessionGen(sessionKey);

        for (let hops = 0; hops <= maxRedirects; hops++) {
            const parsed = new URL(currentUrl);
            if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
                throw new SluiceTransportError(
                    'INVALID_URL',
                    `Unsupported URL scheme '${parsed.protocol}' for '${currentUrl}'`,
                );
            }
            if (signal?.aborted) {
                throw new SluiceTransportError('ABORTED', 'The operation was aborted');
            }

            const hdrs: Array<{ name: string; value: string }> = [];
            currentHeaders.forEach((value, name) => hdrs.push({ name, value }));

            const allowCookies =
                cookieJar !== undefined &&
                shouldUseCookiesForHop(credentialsMode, initialOrigin, parsed.origin);

            if (allowCookies && !currentHeaders.has('cookie') && currentSessionGen(sessionKey) === startGen) {
                const cookieStr = await cookieJar.getCookieStringForSession(currentUrl, sessionKey);
                // Recheck abort signal after async cookie jar lookup before dispatching natively.
                if (signal?.aborted) {
                    throw new SluiceTransportError('ABORTED', 'The operation was aborted');
                }
                if (cookieStr && currentSessionGen(sessionKey) === startGen) {
                    hdrs.push({ name: 'cookie', value: cookieStr });
                }
            }

            const requestId = signal ? `sf-${++seq}` : undefined;
            const onAbort = signal && requestId ? () => native.abortRequest(requestId) : undefined;
            if (signal && requestId && onAbort) {
                native.registerAbortToken(requestId);
                signal.addEventListener('abort', onAbort, { once: true });
                if (signal.aborted) {
                    native.abortRequest(requestId);
                    signal.removeEventListener('abort', onAbort);
                    throw new SluiceTransportError('ABORTED', 'The operation was aborted');
                }
            }

            const payload: NativeRequestPayload = {
                url: currentUrl,
                method: currentMethod,
                headers: hdrs,
                body: bodyBuf,
                sessionId: init?.sessionId,
                proxyUrl: init?.proxyUrl,
                excludeProxies: excludeProxies.length > 0 ? [...excludeProxies] : undefined,
                tlsProfileHint: init?.tlsProfile,
                ignoreTlsErrors: init?.ignoreTlsErrors,
                timeoutMs: init?.timeoutMs,
                requestId,
            };

            try {
                let status: number;
                let finalUrl: string;
                let rawHeaders: Array<{ name: string; value: string }>;
                let softBlockRule: string | null = null;
                let sessionRetired = false;
                let proxyUrl: string | null = null;
                let streamHandle: NativeStreamHandle | null = null;
                let bufferedBody: Buffer | null = null;

                if (streaming) {
                    const sResp = await native.sendStream(payload);
                    status = sResp.status;
                    finalUrl = sResp.finalUrl || currentUrl;
                    rawHeaders = sResp.headers;
                    softBlockRule = sResp.softBlockRule ?? null;
                    sessionRetired = sResp.sessionRetired;
                    proxyUrl = sResp.proxyUrl ?? null;
                    lastTimings = sResp.timings;
                    streamHandle = sResp.takeStream();
                } else {
                    const bResp = await native.send(payload);
                    status = bResp.status;
                    finalUrl = bResp.finalUrl || currentUrl;
                    rawHeaders = bResp.headers;
                    softBlockRule = bResp.softBlockRule ?? null;
                    sessionRetired = bResp.sessionRetired;
                    proxyUrl = bResp.proxyUrl ?? null;
                    lastTimings = bResp.timings;
                    bufferedBody = bResp.body;
                }

                if (sessionRetired && init?.sessionId) {
                    bumpAndClearSessionJar(init.sessionId);
                }

                const respHeaders = new Headers();
                const canWriteCookies =
                    allowCookies && !sessionRetired && currentSessionGen(sessionKey) === startGen;
                for (const { name, value } of rawHeaders) {
                    respHeaders.append(name, value);
                    if (canWriteCookies && name.toLowerCase() === 'set-cookie') {
                        await cookieJar.setCookieForSession(value, currentUrl, sessionKey);
                    }
                }

                const location = respHeaders.get('location');
                if (REDIRECT_STATUSES.has(status) && location) {
                    if (redirectMode === 'manual') {
                        return {
                            response: buildFinalResponse(
                                status,
                                respHeaders,
                                finalUrl,
                                hops > 0,
                                streamHandle,
                                bufferedBody,
                                signal,
                            ),
                            status,
                            softBlockRule,
                            sessionRetired,
                            proxyUrl,
                            finalUrl,
                            cancelStream: streamHandle ? () => streamHandle.cancel() : undefined,
                        };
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

                return {
                    response: buildFinalResponse(
                        status,
                        respHeaders,
                        finalUrl,
                        hops > 0,
                        streamHandle,
                        bufferedBody,
                        signal,
                    ),
                    status,
                    softBlockRule,
                    sessionRetired,
                    proxyUrl,
                    finalUrl,
                    cancelStream: streamHandle ? () => streamHandle.cancel() : undefined,
                };
            } catch (err) {
                if (signal?.aborted) {
                    throw new SluiceTransportError('ABORTED', 'The operation was aborted');
                }
                throw decodeNativeError(err);
            } finally {
                if (signal && onAbort) {
                    signal.removeEventListener('abort', onAbort);
                }
            }
        }

        throw new Error(`Too many redirects (${maxRedirects})`);
    };

    const sluiceFetch = async (input: string | URL | Request, init?: SluiceFetchInit): Promise<Response> => {
        const normalizedReq =
            input instanceof Request && init === undefined
                ? input
                : new Request(input instanceof Request ? input : input.toString(), init);

        const redirectMode = init?.redirect ?? normalizedReq.redirect ?? 'follow';
        const credentialsMode: RequestCredentials =
            init?.credentials ?? normalizedReq.credentials ?? 'same-origin';
        const maxRedirects = init?.maxRedirects ?? 10;
        const signal = init?.signal ?? normalizedReq.signal;
        const initialUrl = normalizedReq.url;
        const initialMethod = normalizedReq.method.toUpperCase();
        const initialHeaders = new Headers(normalizedReq.headers);
        let bodyBuf: Buffer | undefined;

        if (initialMethod !== 'GET' && initialMethod !== 'HEAD' && normalizedReq.body !== null) {
            const ab = await normalizedReq.arrayBuffer();
            if (signal?.aborted) {
                throw new SluiceTransportError('ABORTED', 'The operation was aborted');
            }
            if (ab.byteLength > 0) {
                bodyBuf = Buffer.from(ab);
            }
        }

        const requestedRetries = Math.max(0, Math.floor(init?.retries ?? defaultRetries));
        const maxAttempts = IDEMPOTENT_METHODS.has(initialMethod) ? 1 + requestedRetries : 1;
        const triedProxies: string[] = [];

        for (let attempt = 0; attempt < maxAttempts; attempt++) {
            const hasMoreAttempts = attempt + 1 < maxAttempts;
            try {
                const outcome = await executeWithRedirects(
                    initialUrl,
                    initialMethod,
                    initialHeaders,
                    bodyBuf,
                    redirectMode,
                    credentialsMode,
                    maxRedirects,
                    signal,
                    init,
                    triedProxies,
                );

                const isRetryableOutcome =
                    outcome.softBlockRule !== null ||
                    outcome.status === 429 ||
                    outcome.status === 502 ||
                    outcome.status === 503;

                const canFailoverRetry =
                    hasMoreAttempts &&
                    isRetryableOutcome &&
                    !signal?.aborted &&
                    (!init?.sessionId || outcome.sessionRetired);

                if (canFailoverRetry) {
                    if (outcome.proxyUrl && !triedProxies.includes(outcome.proxyUrl)) {
                        triedProxies.push(outcome.proxyUrl);
                    }
                    outcome.cancelStream?.();
                    await outcome.response.body?.cancel().catch(() => {});
                    continue;
                }

                if (throwOnSoftBlock && outcome.softBlockRule) {
                    outcome.cancelStream?.();
                    await outcome.response.body?.cancel().catch(() => {});
                    throw new SluiceTransportError(
                        'SOFT_BLOCKED',
                        `Soft-block matched rule '${outcome.softBlockRule}' (HTTP ${outcome.status})`,
                        {
                            rule: outcome.softBlockRule,
                            status: outcome.status,
                            origin: new URL(outcome.finalUrl).origin,
                            proxy: outcome.proxyUrl ?? undefined,
                        },
                    );
                }

                return outcome.response;
            } catch (err) {
                const decoded = decodeNativeError(err);
                const isRetryableErr =
                    decoded instanceof SluiceTransportError &&
                    RETRYABLE_ERROR_CODES.has(decoded.code);
                if (hasMoreAttempts && isRetryableErr && !signal?.aborted && !init?.sessionId) {
                    if (decoded.proxy && !triedProxies.includes(decoded.proxy)) {
                        triedProxies.push(decoded.proxy);
                    }
                    continue;
                }
                throw decoded;
            }
        }

        throw new SluiceTransportError('TRANSPORT_ERROR', 'Exhausted all failover retry attempts');
    };

    sluiceFetch.retireSession = (sessionId: string) => {
        bumpAndClearSessionJar(sessionId);
        return native.retireSession(sessionId);
    };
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
                    controller.error(decodeNativeError(err));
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

    const res = new Response(body, { status, headers });
    Object.defineProperty(res, 'url', { value: url, configurable: true });
    Object.defineProperty(res, 'redirected', { value: redirected, configurable: true });
    return res;
}

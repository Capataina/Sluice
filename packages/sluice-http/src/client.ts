import { AsyncLocalStorage } from 'node:async_hooks';
import { createRequire } from 'node:module';

import type { CustomFetchOptions } from '@crawlee/http-client';
import { BaseHttpClient, ResponseWithUrl } from '@crawlee/http-client';
import type { SendRequestOptions } from '@crawlee/types';

import { SessionLifecycleWatcher } from './lifecycle.js';
import { SluiceTerminalBoard } from './terminal.js';
import type {
    MetricsSnapshot,
    RequestTimings,
    SluiceHttpClientOptions,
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

interface NativeBindingModule {
    SluiceNativeClient: new (config?: Record<string, unknown>) => NativeClientHandle;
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
const nativeModule = require('../native/index.cjs') as NativeBindingModule;

interface RequestContextScope {
    sessionId?: string;
    timeoutMillis?: number;
}

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);

/**
 * Drop-in native Rust HTTP/TLS transport for unmodified Crawlee v4 (`IHttpClient`).
 *
 * Bridges Crawlee's `BaseHttpClient` redirect/cookie lifecycle directly onto Sluice's
 * BoringSSL/H2 sharded pool, deterministic session identity table, proxy circuit-breaker,
 * backpressured streaming body pump, and per-(origin, proxy) AIMD congestion controller.
 */
export class SluiceHttpClient extends BaseHttpClient {
    readonly #native: NativeClientHandle;
    readonly #contextStore = new AsyncLocalStorage<RequestContextScope>();
    readonly #lifecycle: SessionLifecycleWatcher;
    readonly #streaming: boolean;
    readonly #terminalBoard?: SluiceTerminalBoard;
    #requestSeq = 0;

    /** Last request's 3-Stopwatch timings for quick inspection/debugging. */
    #lastTimings?: RequestTimings;

    constructor(options?: SluiceHttpClientOptions) {
        super({ logger: options?.logger });

        const nativeConfig: Record<string, unknown> = {};
        if (options?.maxPoolMemoryMb !== undefined) {
            nativeConfig.maxPoolMemoryMb = options.maxPoolMemoryMb;
        }
        if (options?.estimatedShardMemoryKb !== undefined) {
            nativeConfig.estimatedShardMemoryKb = options.estimatedShardMemoryKb;
        }
        if (options?.poolIdleTimeoutSecs !== undefined) {
            nativeConfig.poolIdleTimeoutSecs = options.poolIdleTimeoutSecs;
        }
        if (options?.defaultTlsProfile !== undefined) {
            nativeConfig.defaultTlsProfile = options.defaultTlsProfile;
        }
        if (options?.useHttp2 !== undefined) {
            nativeConfig.useHttp2 = options.useHttp2;
        }
        if (options?.ignoreTlsErrors !== undefined) {
            nativeConfig.ignoreTlsErrors = options.ignoreTlsErrors;
        }
        if (options?.extraCaPem !== undefined) {
            nativeConfig.extraCaPem = options.extraCaPem;
        }
        if (options?.traceFile !== undefined) {
            nativeConfig.traceFile = options.traceFile;
        }
        if (options?.traceIntervalMs !== undefined) {
            nativeConfig.traceIntervalMs = options.traceIntervalMs;
        }
        if (options?.aimd !== undefined) {
            nativeConfig.aimd = { ...options.aimd };
        }

        this.#streaming = options?.streaming ?? true;
        this.#native = new nativeModule.SluiceNativeClient(nativeConfig);
        this.#lifecycle = new SessionLifecycleWatcher((sid) => {
            this.#native.retireSession(sid);
        });

        if (options?.trace === 'terminal') {
            this.#terminalBoard = new SluiceTerminalBoard(() => this.getMetrics(), {
                maxPoolMemoryMb: options.maxPoolMemoryMb ?? 256,
            });
            this.#terminalBoard.start();
        }
    }

    /**
     * Preserves `options.session.id` across `BaseHttpClient.sendRequest()` (which otherwise
     * drops `session.id` before calling `protected fetch()`), while retaining 100% of
     * Crawlee's cookie jar and redirect semantics.
     */
    override async sendRequest(initialRequest: Request, options?: SendRequestOptions): Promise<Response> {
        const session = options?.session;
        if (session) {
            if (session.isBlocked()) {
                this.retireSession(session.id);
                throw new Error(`Session "${session.id}" is blocked/retired and cannot be reused`);
            }
            this.#lifecycle.track(session);
        }

        return this.#contextStore.run(
            {
                sessionId: session?.id,
                timeoutMillis: options?.timeoutMillis,
            },
            () => super.sendRequest(initialRequest, options),
        );
    }

    protected override async fetch(request: Request, options?: RequestInit & CustomFetchOptions): Promise<Response> {
        const scope = this.#contextStore.getStore();
        const signal = options?.signal ?? request.signal;

        if (signal?.aborted) {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            throw err;
        }

        const headers: Array<{ name: string; value: string }> = [];
        request.headers.forEach((value, name) => {
            headers.push({ name, value });
        });

        let bodyBuf: Buffer | undefined;
        if (request.body !== null && request.method !== 'GET' && request.method !== 'HEAD') {
            const ab = await request.arrayBuffer();
            if (signal?.aborted) {
                const err = new Error('The operation was aborted');
                err.name = 'AbortError';
                throw err;
            }
            if (ab.byteLength > 0) {
                bodyBuf = Buffer.from(ab);
            }
        }

        const requestId = signal ? `r-${++this.#requestSeq}` : undefined;
        const onAbort =
            signal && requestId
                ? () => {
                      this.#native.abortRequest(requestId);
                  }
                : undefined;

        if (signal && requestId && onAbort) {
            // Register synchronously before attaching the listener and invoking async send()
            // so an immediate abort on the next microtask can never race token creation.
            this.#native.registerAbortToken(requestId);
            signal.addEventListener('abort', onAbort, { once: true });
            if (signal.aborted) {
                this.#native.abortRequest(requestId);
                signal.removeEventListener('abort', onAbort);
                const err = new Error('The operation was aborted');
                err.name = 'AbortError';
                throw err;
            }
        }

        try {
            const payload: NativeRequestPayload = {
                url: request.url,
                method: request.method || 'GET',
                headers,
                body: bodyBuf,
                sessionId: scope?.sessionId,
                proxyUrl: options?.proxyUrl,
                tlsProfileHint: options?.fingerprint?.browser,
                ignoreTlsErrors: options?.ignoreTlsErrors,
                timeoutMs: scope?.timeoutMillis,
                requestId,
            };

            if (this.#streaming) {
                const streamResp = await this.#native.sendStream(payload);
                this.#lastTimings = streamResp.timings;

                const respHeaders = new Headers();
                for (const { name, value } of streamResp.headers) {
                    respHeaders.append(name, value);
                }

                const nativeStream = streamResp.takeStream();
                if (NULL_BODY_STATUSES.has(streamResp.status) || !nativeStream) {
                    nativeStream?.cancel();
                    return new ResponseWithUrl(null, {
                        status: streamResp.status,
                        headers: respHeaders,
                        url: streamResp.finalUrl || request.url,
                    });
                }

                const onStreamAbort = () => nativeStream.cancel();
                if (signal) {
                    if (signal.aborted) {
                        nativeStream.cancel();
                    } else {
                        signal.addEventListener('abort', onStreamAbort, { once: true });
                    }
                }

                const webStream = new ReadableStream<Uint8Array>({
                    async pull(controller) {
                        try {
                            const chunk = await nativeStream.nextChunk();
                            if (chunk === null) {
                                signal?.removeEventListener('abort', onStreamAbort);
                                controller.close();
                            } else {
                                // Zero-copy Uint8Array view over the N-API Buffer so 50 MB+
                                // streams avoid doubling V8 external memory allocations.
                                controller.enqueue(
                                    new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength),
                                );
                            }
                        } catch (err) {
                            signal?.removeEventListener('abort', onStreamAbort);
                            controller.error(err);
                        }
                    },
                    cancel() {
                        signal?.removeEventListener('abort', onStreamAbort);
                        nativeStream.cancel();
                    },
                });

                return new ResponseWithUrl(webStream, {
                    status: streamResp.status,
                    headers: respHeaders,
                    url: streamResp.finalUrl || request.url,
                });
            }

            const nativeResp = await this.#native.send(payload);
            this.#lastTimings = nativeResp.timings;

            const respHeaders = new Headers();
            for (const { name, value } of nativeResp.headers) {
                respHeaders.append(name, value);
            }

            const respBody = NULL_BODY_STATUSES.has(nativeResp.status)
                ? null
                : new Uint8Array(nativeResp.body);

            const baseResponse = new Response(respBody, {
                status: nativeResp.status,
                headers: respHeaders,
            });

            return new ResponseWithUrl(baseResponse.body, {
                status: baseResponse.status,
                statusText: baseResponse.statusText,
                headers: baseResponse.headers,
                url: nativeResp.finalUrl || request.url,
            });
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

    /** Surgically drains a burned session's TLS shard and identity binding. */
    retireSession(sessionId: string): boolean {
        this.#lifecycle.markRetired(sessionId);
        return this.#native.retireSession(sessionId);
    }

    /** Returns a point-in-time snapshot of transport metrics, AIMD lanes, and proxy health. */
    getMetrics(): MetricsSnapshot {
        this.#lifecycle.sweepBlocked();
        return this.#native.getMetrics();
    }

    /** Returns the 3-Stopwatch timings recorded for the most recent request on this client. */
    getLastTimings(): RequestTimings | undefined {
        return this.#lastTimings;
    }

    /** Flushes any active JSONL trace writer, stops terminal board, and closes Rust tasks. */
    async close(): Promise<void> {
        this.#terminalBoard?.stop();
        await this.#native.close();
    }
}

export type SluiceErrorCode =
    | 'INVALID_CONFIG'
    | 'INVALID_URL'
    | 'INVALID_REQUEST'
    | 'ABORTED'
    | 'TIMEOUT'
    | 'SUBSTRATE_INIT'
    | 'LANE_COOLDOWN'
    | 'PROXY_CIRCUIT_OPEN'
    | 'PROXY_AUTH_FAILED'
    | 'PROXY_ERROR'
    | 'SOFT_BLOCKED'
    | 'TRANSPORT_ERROR';

export interface SluiceErrorMetadata {
    retryAfterMs?: number;
    timeoutMs?: number;
    origin?: string;
    proxy?: string;
    rule?: string;
    status?: number;
}

/**
 * Structured error thrown by Sluice native transport seams so callers can branch on
 * `err.code` (`LANE_COOLDOWN`, `PROXY_CIRCUIT_OPEN`, `SOFT_BLOCKED`, `TIMEOUT`, etc.)
 * instead of fragile message-substring matching.
 */
export class SluiceTransportError extends Error {
    readonly code: SluiceErrorCode;
    readonly retryAfterMs?: number;
    readonly timeoutMs?: number;
    readonly origin?: string;
    readonly proxy?: string;
    readonly rule?: string;
    readonly status?: number;

    constructor(code: SluiceErrorCode, message: string, meta?: SluiceErrorMetadata) {
        super(message);
        this.name = code === 'ABORTED' ? 'AbortError' : 'SluiceTransportError';
        this.code = code;
        this.retryAfterMs = meta?.retryAfterMs;
        this.timeoutMs = meta?.timeoutMs;
        this.origin = meta?.origin;
        this.proxy = meta?.proxy;
        this.rule = meta?.rule;
        this.status = meta?.status;
    }
}

const ENVELOPE_PREFIX = 'SLUICE_ERR:';

/**
 * Decodes a structured Rust N-API error envelope (`SLUICE_ERR:<CODE>|<json_meta>|<msg>`)
 * into a typed `SluiceTransportError` (preserving `name === 'AbortError'` on aborts).
 */
export function decodeNativeError(err: unknown): Error {
    if (err instanceof SluiceTransportError) return err;
    const rawMsg = err instanceof Error ? err.message : String(err);
    const idx = rawMsg.indexOf(ENVELOPE_PREFIX);
    if (idx !== -1) {
        const rest = rawMsg.slice(idx + ENVELOPE_PREFIX.length);
        const firstPipe = rest.indexOf('|');
        const secondPipe = firstPipe !== -1 ? rest.indexOf('|', firstPipe + 1) : -1;
        if (firstPipe !== -1 && secondPipe !== -1) {
            const code = rest.slice(0, firstPipe) as SluiceErrorCode;
            const metaJson = rest.slice(firstPipe + 1, secondPipe);
            const message = rest.slice(secondPipe + 1);
            let meta: SluiceErrorMetadata | undefined;
            try {
                meta = JSON.parse(metaJson) as SluiceErrorMetadata;
            } catch {
                meta = undefined;
            }
            return new SluiceTransportError(code, message, meta);
        }
    }
    if (rawMsg.includes('AbortError')) {
        return new SluiceTransportError('ABORTED', 'The operation was aborted');
    }
    return err instanceof Error ? err : new Error(rawMsg);
}

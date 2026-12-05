/**
 * Standard single-jar cookie interface compatible with `tough-cookie`'s `CookieJar`
 * (`getCookieString(url)` and `setCookie(cookie, url)` with standard 1- and 2-argument calls).
 */
export interface SingleCookieJarLike {
    getCookieString(url: string): string | Promise<string>;
    setCookie(setCookieHeader: string, url: string): unknown | Promise<unknown>;
}

/**
 * Multi-session cookie jar interface owned by `createSluiceFetch()`.
 */
export interface SessionCookieJarLike {
    getCookieStringForSession(url: string, sessionKey: string | symbol): string | Promise<string>;
    setCookieForSession(
        setCookieHeader: string,
        url: string,
        sessionKey: string | symbol,
    ): void | Promise<void>;
    clearSession(sessionKey: string | symbol): void;
}

export type CookieJarOption =
    | boolean
    | SessionCookieJarLike
    | SingleCookieJarLike
    | (() => SingleCookieJarLike);

interface StoredCookie {
    name: string;
    value: string;
    domain: string;
    hostOnly: boolean;
    path: string;
    secure: boolean;
    expiresAtMs?: number;
}

const MAX_COOKIES_PER_SESSION = 512;
const MAX_SESSIONS_TRACKED = 2048;

/**
 * Common multi-label public suffixes rejected as cookie `Domain=` attributes so a host
 * like `first.co.uk` can never set a supercookie for `co.uk` leaked to `second.co.uk`.
 */
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    'co.uk',
    'org.uk',
    'gov.uk',
    'ac.uk',
    'me.uk',
    'net.uk',
    'plc.uk',
    'ltd.uk',
    'com.au',
    'net.au',
    'org.au',
    'edu.au',
    'gov.au',
    'co.nz',
    'net.nz',
    'org.nz',
    'co.jp',
    'ne.jp',
    'or.jp',
    'ac.jp',
    'go.jp',
    'com.br',
    'net.br',
    'org.br',
    'com.cn',
    'net.cn',
    'org.cn',
    'com.hk',
    'com.tw',
    'com.sg',
    'com.my',
    'com.mx',
    'com.ar',
    'com.tr',
    'co.in',
    'net.in',
    'org.in',
    'co.za',
    'co.kr',
    'co.id',
    'co.il',
    'com.ua',
    'com.pl',
    'com.es',
    'com.pt',
    'com.sa',
    'com.eg',
    'com.ng',
    'com.pk',
    'com.vn',
    'com.ph',
    'co.th',
    'github.io',
    'githubusercontent.com',
    'herokuapp.com',
    'pages.dev',
    'workers.dev',
    'vercel.app',
    'netlify.app',
    'amazonaws.com',
    'appspot.com',
    'cloudfront.net',
]);

function isIpLiteral(host: string): boolean {
    if (host.includes(':')) return true;
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

/**
 * Rejects single-label TLDs (`com`, `uk`, `localhost`), IP literals, and well-known
 * multi-label public suffixes (`co.uk`, `com.au`, `github.io`, etc.) per RFC 6265 §5.3.
 */
export function isPublicSuffix(domain: string): boolean {
    const normalized = domain.toLowerCase().replace(/^\.+|\.+$/g, '');
    if (!normalized || !normalized.includes('.')) return true;
    if (isIpLiteral(normalized)) return true;
    return MULTI_LABEL_PUBLIC_SUFFIXES.has(normalized);
}

function defaultPath(urlPath: string): string {
    if (!urlPath || !urlPath.startsWith('/')) return '/';
    if (urlPath === '/') return '/';
    const lastSlash = urlPath.lastIndexOf('/');
    return lastSlash <= 0 ? '/' : urlPath.slice(0, lastSlash);
}

function domainMatches(host: string, cookieDomain: string, hostOnly: boolean): boolean {
    const h = host.toLowerCase();
    const d = cookieDomain.toLowerCase();
    if (hostOnly) return h === d;
    return h === d || h.endsWith(`.${d}`);
}

function pathMatches(reqPath: string, cookiePath: string): boolean {
    if (reqPath === cookiePath) return true;
    if (!reqPath.startsWith(cookiePath)) return false;
    return cookiePath.endsWith('/') || reqPath[cookiePath.length] === '/';
}

/**
 * Zero-dependency RFC 6265 in-memory per-session cookie jar for standalone `createSluiceFetch()`.
 * Keeps cookies isolated by session key (supporting both string `sessionId` and a private
 * anonymous `Symbol`), rejects common public-suffix supercookies (`Domain=co.uk`), and wipes
 * state on retirement. For full Mozilla Public Suffix List (PSL) compliance, pass
 * `cookieJar: () => new CookieJar()` from `tough-cookie`.
 */
export class SessionCookieJar implements SessionCookieJarLike {
    readonly #sessions = new Map<string | symbol, Map<string, StoredCookie>>();

    getCookieStringForSession(rawUrl: string, sessionKey: string | symbol): string {
        const jar = this.#sessions.get(sessionKey);
        if (!jar || jar.size === 0) return '';

        const parsed = new URL(rawUrl);
        const now = Date.now();
        const isHttps = parsed.protocol === 'https:';
        const matched: StoredCookie[] = [];

        for (const [key, cookie] of jar.entries()) {
            if (cookie.expiresAtMs !== undefined && cookie.expiresAtMs <= now) {
                jar.delete(key);
                continue;
            }
            if (cookie.secure && !isHttps) continue;
            if (!domainMatches(parsed.hostname, cookie.domain, cookie.hostOnly)) continue;
            if (!pathMatches(parsed.pathname || '/', cookie.path)) continue;
            matched.push(cookie);
        }

        // RFC 6265 §5.4: longer paths first.
        matched.sort((a, b) => b.path.length - a.path.length);
        return matched.map((c) => `${c.name}=${c.value}`).join('; ');
    }

    setCookieForSession(
        setCookieHeader: string,
        rawUrl: string,
        sessionKey: string | symbol,
    ): void {
        const parts = setCookieHeader.split(';').map((p) => p.trim());
        const nameValue = parts[0];
        if (!nameValue) return;
        const eqIdx = nameValue.indexOf('=');
        if (eqIdx <= 0) return;

        const name = nameValue.slice(0, eqIdx).trim();
        const value = nameValue.slice(eqIdx + 1).trim();
        if (!name) return;

        const parsed = new URL(rawUrl);
        const reqHost = parsed.hostname.toLowerCase();
        let domain = reqHost;
        let hostOnly = true;
        let path = defaultPath(parsed.pathname);
        let secure = false;
        let expiresAtMs: number | undefined;

        for (let i = 1; i < parts.length; i++) {
            const attr = parts[i]!;
            if (!attr) continue;
            const attrEq = attr.indexOf('=');
            const attrKey = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
            const attrVal = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

            if (attrKey === 'domain' && attrVal) {
                const normalized = attrVal.replace(/^\.+|\.+$/g, '').toLowerCase();
                if (isIpLiteral(reqHost) && normalized !== reqHost) {
                    return;
                }
                if (isPublicSuffix(normalized)) {
                    // Reject public-suffix supercookies unless exact host match (RFC 6265 §5.3 step 5).
                    if (normalized === reqHost) {
                        domain = reqHost;
                        hostOnly = true;
                    } else {
                        return;
                    }
                } else if (reqHost === normalized || reqHost.endsWith(`.${normalized}`)) {
                    domain = normalized;
                    hostOnly = false;
                } else {
                    return;
                }
            } else if (attrKey === 'path' && attrVal.startsWith('/')) {
                path = attrVal;
            } else if (attrKey === 'secure') {
                secure = true;
            } else if (attrKey === 'max-age') {
                const secs = Number.parseInt(attrVal, 10);
                if (Number.isFinite(secs)) {
                    expiresAtMs = secs <= 0 ? 0 : Date.now() + secs * 1000;
                }
            } else if (attrKey === 'expires' && expiresAtMs === undefined) {
                const ts = Date.parse(attrVal);
                if (!Number.isNaN(ts)) {
                    expiresAtMs = ts;
                }
            }
        }

        let jar = this.#sessions.get(sessionKey);
        if (!jar) {
            if (this.#sessions.size >= MAX_SESSIONS_TRACKED) {
                const oldestKey = this.#sessions.keys().next().value;
                if (oldestKey !== undefined) this.#sessions.delete(oldestKey);
            }
            jar = new Map();
            this.#sessions.set(sessionKey, jar);
        }

        const storageKey = `${domain}\0${path}\0${name}`;
        if (expiresAtMs !== undefined && expiresAtMs <= Date.now()) {
            jar.delete(storageKey);
            return;
        }
        if (jar.size >= MAX_COOKIES_PER_SESSION && !jar.has(storageKey)) {
            const oldest = jar.keys().next().value;
            if (oldest !== undefined) jar.delete(oldest);
        }
        jar.set(storageKey, { name, value, domain, hostOnly, path, secure, expiresAtMs });
    }

    clearSession(sessionKey: string | symbol): void {
        this.#sessions.delete(sessionKey);
    }
}

/**
 * Adapts a single-jar factory (e.g. `() => new toughCookie.CookieJar()`) or a shared
 * `SingleCookieJarLike` instance into a `SessionCookieJarLike` without passing extra
 * non-standard arguments to `tough-cookie`'s `getCookieString(url)` / `setCookie(cookie, url)`.
 */
export function resolveCookieJarOption(
    opt: CookieJarOption | undefined,
): SessionCookieJarLike | undefined {
    if (!opt) return undefined;
    if (opt === true) return new SessionCookieJar();

    if (typeof opt === 'function') {
        const factory = opt;
        const jars = new Map<string | symbol, SingleCookieJarLike>();
        const getOrCreate = (key: string | symbol): SingleCookieJarLike => {
            let jar = jars.get(key);
            if (!jar) {
                if (jars.size >= MAX_SESSIONS_TRACKED) {
                    const oldest = jars.keys().next().value;
                    if (oldest !== undefined) jars.delete(oldest);
                }
                jar = factory();
                jars.set(key, jar);
            }
            return jar;
        };
        return {
            async getCookieStringForSession(url, sessionKey) {
                return await getOrCreate(sessionKey).getCookieString(url);
            },
            async setCookieForSession(header, url, sessionKey) {
                await getOrCreate(sessionKey).setCookie(header, url);
            },
            clearSession(sessionKey) {
                jars.delete(sessionKey);
            },
        };
    }

    if ('getCookieStringForSession' in opt && 'setCookieForSession' in opt) {
        return opt;
    }

    // Single shared tough-cookie-shaped jar: invoke strictly with 1- and 2-argument signatures.
    const single = opt as SingleCookieJarLike;
    return {
        async getCookieStringForSession(url) {
            return await single.getCookieString(url);
        },
        async setCookieForSession(header, url) {
            await single.setCookie(header, url);
        },
        clearSession() {
            // Shared external jar lifecycle is owned by caller.
        },
    };
}

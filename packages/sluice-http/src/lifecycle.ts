import type { ISession } from '@crawlee/types';

/**
 * Observes Crawlee `ISession` instances without holding strong references so
 * retired or garbage-collected sessions automatically drain their Rust TLS shards.
 */
export class SessionLifecycleWatcher {
    readonly #refs = new Map<string, WeakRef<ISession>>();
    readonly #finalizer: FinalizationRegistry<string>;
    readonly #onRetire: (sessionId: string) => void;
    #sweepCounter = 0;

    constructor(onRetire: (sessionId: string) => void) {
        this.#onRetire = onRetire;
        this.#finalizer = new FinalizationRegistry<string>((sessionId) => {
            this.#refs.delete(sessionId);
            this.#onRetire(sessionId);
        });
    }

    track(session: ISession): void {
        if (!this.#refs.has(session.id)) {
            this.#refs.set(session.id, new WeakRef(session));
            this.#finalizer.register(session, session.id, session);
        }

        // Periodically sweep for sessions marked blocked/retired via Crawlee's `session.retire()`.
        if (++this.#sweepCounter % 16 === 0) {
            this.sweepBlocked();
        }
    }

    markRetired(sessionId: string): void {
        const ref = this.#refs.get(sessionId);
        const obj = ref?.deref();
        if (obj) {
            this.#finalizer.unregister(obj);
        }
        this.#refs.delete(sessionId);
    }

    sweepBlocked(): number {
        let retired = 0;
        for (const [id, ref] of this.#refs.entries()) {
            const session = ref.deref();
            if (!session || session.isBlocked()) {
                this.#refs.delete(id);
                if (session) {
                    this.#finalizer.unregister(session);
                }
                this.#onRetire(id);
                retired++;
            }
        }
        return retired;
    }
}

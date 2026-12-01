export type Mode = "query" | "mutation" | "action";

const RANK: Record<Mode, number> = { query: 0, mutation: 1, action: 2 };

export class Escalation extends Error {
  constructor(
    readonly to: Mode,
    reason: string,
  ) {
    super(`ironlatch: needs ${to} (${reason})`);
  }
}

/**
 * Per-request bookkeeping. Better Auth may catch errors from our adapter, so
 * escalations and rollbacks are recorded here and acted on after the handler.
 */
export class RequestState {
  escalateTo: Mode | null = null;
  reason = "";
  rollback = false;
  /** Rate-limit hits counted in this request, replayed if the mutation rolls back. */
  rateLimits: { key: string; window: number; max: number }[] = [];

  constructor(readonly mode: Mode) {}

  /** Records that this request needs a higher mode, without throwing. */
  need(to: Mode, reason: string) {
    if (RANK[to] <= RANK[this.mode]) return;
    if (!this.escalateTo || RANK[to] > RANK[this.escalateTo]) {
      this.escalateTo = to;
      this.reason = reason;
    }
  }

  escalate(to: Mode, reason: string): never {
    this.need(to, reason);
    throw new Escalation(to, reason);
  }

  /**
   * Convex refuses some APIs in queries and mutations ("Can't use fetch() in
   * queries and mutations", "Can't use cryptographic randomness in queries
   * and mutations"). Better Auth catches and logs these, so they are spotted
   * here and turned into an escalation.
   */
  noteRuntimeError(error: unknown) {
    const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
    const m = /Can't use (.+?) in queries( and mutations)?/i.exec(message);
    if (m) this.need(m[2] ? "action" : "mutation", m[1]!);
  }
}

export function higher(a: Mode, b: Mode): Mode {
  return RANK[a] >= RANK[b] ? a : b;
}

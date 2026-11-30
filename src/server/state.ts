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

  escalate(to: Mode, reason: string): never {
    if (!this.escalateTo || RANK[to] > RANK[this.escalateTo]) {
      this.escalateTo = to;
      this.reason = reason;
    }
    throw new Escalation(to, reason);
  }
}

export function higher(a: Mode, b: Mode): Mode {
  return RANK[a] >= RANK[b] ? a : b;
}

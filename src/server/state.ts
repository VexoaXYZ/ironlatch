/** "node" is an action in Convex's Node runtime, for plugins that need Node built-ins. */
export type Mode = "query" | "mutation" | "action" | "node";

const RANK: Record<Mode, number> = { query: 0, mutation: 1, action: 2, node: 3 };

/** Actions (V8 or Node) can fetch and use randomness, but share no transaction. */
export const isAction = (mode: Mode) => mode === "action" || mode === "node";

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
  /** Set when password verification matched a legacy scrypt hash that should be upgraded to Argon2id. */
  rehashNeeded = false;
  /** Per-request read cache (queries and mutations only, where Convex guarantees snapshot isolation). */
  reads: Map<string, Map<string, unknown>> | null = null;
  /** Per-model write generation so an in-flight read never caches pre-write data. */
  readGen: Map<string, number> | null = null;
  /** Better Auth background tasks; awaited before the Convex function returns. */
  background: Promise<unknown>[] = [];
  /**
   * A rate-limit hit a mutation needs counted first. Counting inside the main
   * mutation makes parallel requests from one IP conflict on the counter row
   * until Convex gives up, so the HTTP route counts it in its own short
   * mutation and runs the request again with the hit granted.
   */
  rateLimitHit: { key: string; window: number; max: number } | null = null;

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
    // Only real runtime errors count. Log text and Better Auth's APIError can
    // carry request input, which must never be able to steer escalation.
    if (!(error instanceof Error) || error.name === "APIError") return;
    const m = /^Can't use (.+?) in queries( and mutations)?/i.exec(error.message);
    if (m) this.need(m[2] ? "action" : "mutation", m[1]!);
  }
}

type LogLevel = "debug" | "info" | "warn" | "error";
type UserLogger = {
  disabled?: boolean;
  log?: (level: LogLevel, message: string, ...args: any[]) => void;
};

/**
 * A Better Auth `log` function that reports Convex runtime refusals to the
 * request state, then logs as the user configured. Better Auth passes errors
 * either as extra arguments or as the message itself (`logger.error(e)`).
 */
export function escalationLog(state: RequestState, user?: UserLogger) {
  return (level: LogLevel, message: string, ...args: any[]) => {
    state.noteRuntimeError(message);
    for (const arg of args) state.noteRuntimeError(arg);
    if (user?.log) user.log(level, message, ...args);
    else if (!user?.disabled) {
      const out = level === "error" ? console.error : level === "warn" ? console.warn : console.log;
      out("[Better Auth]", message, ...args);
    }
  };
}

export function higher(a: Mode, b: Mode): Mode {
  return RANK[a] >= RANK[b] ? a : b;
}

import { betterAuth } from "better-auth/minimal";
import type { BetterAuthOptions, BetterAuthPlugin } from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  getSessionFromCtx,
} from "better-auth/api";
import { haveIBeenPwned } from "better-auth/plugins/haveibeenpwned";
import {
  createFunctionHandle,
  httpActionGeneric,
  internalActionGeneric,
  internalMutationGeneric,
  internalQueryGeneric,
  type Auth,
  type FunctionReference,
  type GenericActionCtx,
  type GenericDataModel,
  type GenericMutationCtx,
  type GenericQueryCtx,
  type HttpRouter,
} from "convex/server";
import { ConvexError, v } from "convex/values";
import type { ComponentApi } from "../component/_generated/component.js";
import {
  createPooledAdapter,
  createSentinelAdapter,
  type ActiveAdapterEnv,
  type StoreCaller,
  type TriggerEvent,
  type TriggerSink,
} from "./adapter.js";
import {
  applyTrustedProxy,
  requestValidator,
  serializeRequest,
  serializeResponse,
  toRequest,
  toResponse,
  type SerializedRequest,
  type SerializedResponse,
} from "./http.js";
import { hashPassword, needsRehash, verifyPassword } from "./password.js";
import { escalationLog, Escalation, higher, isAction, RequestState, type Mode } from "./state.js";

type Row = Record<string, any>;

/** What to run when Better Auth writes one model. */
export type ModelTriggers<DM extends GenericDataModel = GenericDataModel> = {
  onCreate?: (ctx: GenericMutationCtx<DM>, doc: Row) => Promise<void> | void;
  onUpdate?: (ctx: GenericMutationCtx<DM>, doc: Row, prev: Row) => Promise<void> | void;
  onDelete?: (ctx: GenericMutationCtx<DM>, prev: Row) => Promise<void> | void;
};

export type IronlatchConfig<DM extends GenericDataModel = GenericDataModel> = {
  /**
   * Run your own code when Better Auth writes a model, keyed by model name
   * ("user", "session", "organization", ...; the database name if you renamed
   * one). The usual use is mirroring users into your own table. Triggers get
   * your mutation `ctx` and run in the same transaction as the write, so a
   * failed sign-up leaves no mirrored row behind. Requests that run as
   * actions (those that need the network) have no transaction: there each
   * trigger runs as its own mutation right after its write.
   */
  triggers?: Record<string, ModelTriggers<DM>>;
  /**
   * Your Better Auth options, minus `database`. Evaluated lazily once per
   * Convex isolate and reused by every Better Auth instance in that isolate
   * (including the plugin objects it returns). Read secrets from `process.env`
   * here; do not compute per-request state here.
   */
  options: () => Omit<BetterAuthOptions, "database">;
  /** Convex token lifetime. Default 900 seconds. Convex allows at most 3600. */
  tokenTtlSeconds?: number;
  /** `aud` of Convex tokens; must match `ironlatchAuthProvider`. Default "ironlatch". */
  audience?: string;
  /**
   * "live" (default): `getSession` reads the session row, so revoking a session
   * signs out every client at once. "token": trust the token until it expires,
   * which saves one read per call.
   */
  sessionCheck?: "live" | "token";
  /** Check new passwords against Have I Been Pwned. Default true. */
  leakedPasswordCheck?: boolean;
  /** Hash new passwords with Argon2id and upgrade scrypt hashes on sign-in. Default true. */
  argon2?: boolean;
};

export type IronlatchFunctions = {
  ironlatchQuery: FunctionReference<"query", "internal">;
  ironlatchMutation: FunctionReference<"mutation", "internal">;
  ironlatchAction: FunctionReference<"action", "internal">;
  /** Needed when `triggers` is set. */
  ironlatchTrigger?: FunctionReference<"mutation", "internal">;
};

type ActiveRun = ActiveAdapterEnv & {
  sign?: Signer;
  granted: string[];
};

type PooledAuth = {
  auth: ReturnType<typeof betterAuth>;
  slot: { active: ActiveRun | null };
};

// Sentinel errors for the httpAction fast paths (never logged or returned).
const PROBE_DONE = new Error("ironlatch: probe done");
const FAST_NEEDS_DB = new Error("ironlatch: fast path needs db");

type Signer = (claims: { sub: string; sid: string }) => Promise<string>;

type AnyCtx =
  | GenericQueryCtx<GenericDataModel>
  | GenericMutationCtx<GenericDataModel>
  | GenericActionCtx<GenericDataModel>;

type ErrorData =
  | { ironlatch: "escalate"; to: Mode; reason: string }
  | { ironlatch: "rollback"; response: SerializedResponse }
  | { ironlatch: "ratelimit"; hit: { key: string; window: number; max: number } };

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const;

type Hit = { key: string; window: number; max: number };
type Verdict = { allowed: boolean; retryAfter: number | null };

/** A grant names the exact rule it was counted under. */
const grantId = (h: Hit) => `${h.key}|${h.window}|${h.max}`;

/**
 * Counts one rate-limit hit in its own short mutation. If so many requests
 * hit one counter at once that Convex runs out of conflict retries, that
 * burst is itself over the limit, so it is refused rather than failed.
 */
async function countHit(run: (h: Hit) => Promise<Verdict>, hit: Hit): Promise<Verdict> {
  try {
    return await run(hit);
  } catch (e) {
    if (!/changed while this mutation was being run/.test(String(e))) throw e;
    return { allowed: false, retryAfter: 1 };
  }
}

// Paths that must start above their default mode.
const ROUTE_HINTS: Record<string, Mode> = { "/convex/token": "mutation" };
// Learned per isolate: the mode a route last needed. Entries expire so a
// one-off escalation (such as creating a signing key once) does not pin a
// route to a slower mode for good, and the map is capped so random paths
// cannot grow isolate memory without bound.
const LEARN_MS = 5 * 60 * 1000;
const LEARN_MAX = 256;

const REHASH_PATHS = new Set(["/sign-in/email", "/sign-in/username", "/sign-in/phone-number"]);

function isLoopbackHost(host: string) {
  let name = host.toLowerCase();
  if (name.startsWith("[")) {
    name = name.replace(/^\[|\](:\d+)?$/g, "");
  } else if (name.indexOf(":") === name.lastIndexOf(":")) {
    name = name.replace(/:\d+$/, "");
  }
  return (
    name === "localhost" ||
    name === "::1" ||
    name.endsWith(".localhost") ||
    /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(name)
  );
}

function normalizeOrigin(value: string) {
  return value.replace(/\/+$/, "");
}

/** Matches an Origin header against Better Auth's `trustedOrigins` and `baseURL` (static or dynamic). */
export async function isOriginTrusted(
  origin: string,
  options: Pick<BetterAuthOptions, "trustedOrigins" | "baseURL">,
  request: Request,
  fallbackBaseUrl?: string,
): Promise<boolean> {
  let host: string;
  try {
    host = new URL(origin).host;
  } catch {
    return false; // "null" or malformed Origin
  }
  const configured =
    typeof options.trustedOrigins === "function"
      ? await options.trustedOrigins(request)
      : (options.trustedOrigins ?? []);
  const list = configured.filter((x): x is string => typeof x === "string" && x.length > 0);
  const envOrigins = process.env.BETTER_AUTH_TRUSTED_ORIGINS;
  if (envOrigins) {
    for (const entry of envOrigins.split(",")) {
      const trimmed = entry.trim();
      if (trimmed) list.push(trimmed);
    }
  }
  const base = options.baseURL ?? fallbackBaseUrl;
  if (typeof base === "string") {
    try {
      list.push(new URL(base).origin);
    } catch {}
  } else if (base && typeof base === "object" && Array.isArray(base.allowedHosts)) {
    const proto = base.protocol;
    for (const h of base.allowedHosts) {
      if (h.includes("://")) {
        list.push(h);
      } else {
        if (!proto || proto === "https" || proto === "auto") list.push(`https://${h}`);
        if (proto === "http" || proto === "auto" || isLoopbackHost(h)) list.push(`http://${h}`);
      }
    }
    if (base.fallback) {
      try {
        list.push(new URL(base.fallback).origin);
      } catch {}
    }
  }
  const target = normalizeOrigin(origin);
  return list.some((raw) => {
    const pattern = normalizeOrigin(raw);
    if (!pattern.includes("*")) return pattern === target;
    const re = new RegExp(
      `^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*")}$`,
    );
    return re.test(pattern.includes("://") ? target : host);
  });
}

/**
 * Actions write and trigger in separate transactions, so two requests can
 * trigger out of order. A trigger run from an action gets the row as it is
 * now (read in the trigger's own transaction), so whichever runs last mirrors
 * the latest state. A row deleted since is left to its delete trigger (null).
 */
export async function withCurrentRow(
  e: TriggerEvent,
  read: (where: { field: string; operator: string; value: unknown }[]) => Promise<Row | null>,
): Promise<TriggerEvent | null> {
  if (e.op === "delete") return e;
  const current = await read([{ field: "id", operator: "eq", value: e.doc!.id }]);
  return current ? { ...e, doc: current } : null;
}

export function ironlatchAuthProvider(opts: { audience?: string } = {}) {
  const url = process.env.CONVEX_CLOUD_URL!;
  return {
    type: "customJwt" as const,
    issuer: url,
    jwks: `${url}/.well-known/jwks.json`,
    algorithm: "ES256" as const,
    applicationID: opts.audience ?? "ironlatch",
  };
}

export function createIronlatch<DM extends GenericDataModel = GenericDataModel>(
  component: ComponentApi,
  config: IronlatchConfig<DM>,
) {
  const rawTtl = config.tokenTtlSeconds ?? 900;
  const ttl = Number.isFinite(rawTtl) ? Math.max(1, Math.min(3600, Math.floor(rawTtl))) : 900;
  const audience = config.audience ?? "ironlatch";
  const useArgon = config.argon2 !== false;

  // Lazily evaluate `config.options()` once per isolate so hot paths
  // (`getSession`, CORS, cached Better Auth instances) do not re-instantiate
  // plugins on every call. `process.env` is immutable within a Convex isolate.
  let cachedUserOptions: Omit<BetterAuthOptions, "database"> | null = null;
  const getUserOptions = () => (cachedUserOptions ??= config.options());

  let cachedSessionMeta: { model: string; userId: string; expiresAt: string } | null = null;
  const getSessionMeta = () => {
    if (!cachedSessionMeta) {
      const s = getUserOptions().session;
      const fields = s?.fields as Record<string, string> | undefined;
      cachedSessionMeta = {
        model: s?.modelName ?? "session",
        userId: fields?.userId ?? "userId",
        expiresAt: fields?.expiresAt ?? "expiresAt",
      };
    }
    return cachedSessionMeta;
  };

  async function dispatch(ctx: GenericMutationCtx<DM>, e: TriggerEvent) {
    const t = config.triggers?.[e.model];
    if (e.op === "create") await t?.onCreate?.(ctx, e.doc!);
    else if (e.op === "update") await t?.onUpdate?.(ctx, e.doc!, e.prev!);
    else await t?.onDelete?.(ctx, e.prev!);
  }

  function triggerSink(mode: Mode, ctx: AnyCtx, handle: string | undefined): TriggerSink | undefined {
    const triggers = config.triggers;
    if (!triggers) return undefined;
    return {
      has: (model) => model in triggers,
      fire: async (e) => {
        // Queries never get here: their first write escalates to a mutation.
        if (mode === "mutation") return dispatch(ctx as unknown as GenericMutationCtx<DM>, e);
        if (!handle) throw new Error("ironlatch: triggers are set, so export ironlatchTrigger from functions()");
        await (ctx as GenericActionCtx<GenericDataModel>).runMutation(handle as any, e);
      },
    };
  }

  function callerFor(ctx: AnyCtx): StoreCaller {
    return {
      query: (fn, args) => ctx.runQuery((component.store as any)[fn], args),
      mutation: (fn, args) => {
        if (!("runMutation" in ctx)) throw new Error("ironlatch: write outside a mutation");
        return (ctx as GenericMutationCtx<GenericDataModel>).runMutation(
          (component.store as any)[fn],
          args,
        );
      },
    };
  }

  function ironlatchPlugin(getActive: () => ActiveRun, hasCustomVerify: boolean) {
    return {
      id: "ironlatch",
      endpoints: {
        ironlatchToken: createAuthEndpoint(
          "/convex/token",
          { method: "GET" },
          async (c) => {
            const { state, sign } = getActive();
            // Never mint from the cookie cache: a revoked session must not get a token.
            const session = await getSessionFromCtx(c, { disableCookieCache: true });
            if (!session) throw new APIError("UNAUTHORIZED");
            if (!sign) {
              if (isAction(state.mode)) {
                throw new Error(
                  "ironlatch: /convex/token requires mutation mode to sign JWTs (avoid network calls in session hooks)",
                );
              }
              return state.escalate("mutation", "signJwt");
            }
            const token = await sign({ sub: session.user.id, sid: session.session.id });
            c.setHeader("cache-control", "no-store");
            return c.json({ token, expiresInSeconds: ttl });
          },
        ),
      },
      hooks: {
        after: [
          {
            matcher: (c) => useArgon && !hasCustomVerify && !!c.path && REHASH_PATHS.has(c.path),
            handler: createAuthMiddleware(async (c) => {
              // Only touch the DB when verifyPassword actually saw a legacy
              // non-Argon2id hash; avoids a wasted `findAccounts` round-trip
              // on every normal Argon2id sign-in.
              if (!getActive().state.rehashNeeded) return;
              const userId = c.context.newSession?.user.id;
              const password = (c.body as { password?: unknown } | undefined)?.password;
              if (!userId || typeof password !== "string") return;
              await c.context.internalAdapter.updatePassword(
                userId,
                await hashPassword(password),
              );
            }),
          },
        ],
      },
    } satisfies BetterAuthPlugin;
  }

  function buildPooled(mode: Mode, extra: BetterAuthPlugin[] = []): PooledAuth {
    const slot: { active: ActiveRun | null } = { active: null };
    const getActive = () => {
      if (!slot.active) throw new Error("ironlatch: no active request");
      return slot.active;
    };
    const user = getUserOptions();
    const hasCustomVerify = typeof user.emailAndPassword?.password?.verify === "function";
    const plugins = [...(user.plugins ?? []), ...extra, ironlatchPlugin(getActive, hasCustomVerify)];
    if (config.leakedPasswordCheck !== false) plugins.push(haveIBeenPwned() as any);
    const options: BetterAuthOptions = {
      ...user,
      baseURL: user.baseURL ?? process.env.CONVEX_SITE_URL,
      database: createPooledAdapter(mode, getActive),
      emailAndPassword: user.emailAndPassword && {
        ...user.emailAndPassword,
        password: useArgon
          ? {
              hash: hashPassword,
              verify: async (input) => {
                const ok = await verifyPassword(input);
                if (ok && needsRehash(input.hash)) getActive().state.rehashNeeded = true;
                return ok;
              },
              ...user.emailAndPassword.password,
            }
          : user.emailAndPassword.password,
      },
      rateLimit: {
        ...user.rateLimit,
        customStorage: user.rateLimit?.customStorage ?? {
          consume: async (key, rule) => {
            const { caller, state, granted } = getActive();
            const hit = { key, window: rule.window, max: rule.max };
            // Reads cannot change state, so queries skip the counter. A hit the
            // HTTP route already counted under this exact rule is not counted
            // twice; a different rule (say, a Node plugin's) counts again.
            if (mode === "query" || granted.includes(grantId(hit))) {
              return { allowed: true, retryAfter: null };
            }
            if (mode === "mutation") {
              state.rateLimitHit = hit;
              throw new Escalation("mutation", "rate limit hit counted outside");
            }
            // Actions have no transaction, so the counter is its own mutation.
            return countHit((h) => caller.mutation("rateLimit", h), hit);
          },
        },
      },
      session: {
        ...user.session,
        cookieCache: { enabled: true, maxAge: 300, ...user.session?.cookieCache },
      },
      telemetry: { enabled: false, ...user.telemetry },
      logger: {
        ...user.logger,
        log: (level, message, ...args) => {
          if (slot.active) {
            escalationLog(slot.active.state, user.logger)(level, message, ...args);
          } else if (user.logger?.log) {
            user.logger.log(level, message, ...args);
          } else if (!user.logger?.disabled) {
            const out = level === "error" ? console.error : level === "warn" ? console.warn : console.log;
            out("[Better Auth]", message, ...args);
          }
        },
      },
      advanced: {
        ...user.advanced,
        // A Convex function ends when its handler returns, so background work
        // must finish inside it: collect it and await it in run().
        backgroundTasks: {
          handler: (promise) => {
            const state = getActive().state;
            // Handle the rejection now, so no task is ever left unhandled
            // while the drain is still awaiting an earlier one.
            state.background.push(promise.then(undefined, (error) => state.noteRuntimeError(error)));
            user.advanced?.backgroundTasks?.handler(promise);
          },
        },
      },
      plugins,
    };
    return { auth: betterAuth(options), slot };
  }

  // Pool only `query` and `mutation` (which never overlap within a Convex
  // isolate and have deterministic teardown). Actions and Node actions build a
  // fresh instance per request so stray unawaited promises can never attach to
  // another request, and multiple `nodeFunctions` plugin sets stay isolated.
  // If a pooled instance's `$context` init rejects, evict it so one failure
  // never poisons the isolate.
  const pool = new Map<Mode, PooledAuth>();
  function acquire(mode: Mode, extraPlugins?: () => BetterAuthPlugin[]): PooledAuth {
    if (isAction(mode)) return buildPooled(mode, extraPlugins?.() ?? []);
    const cached = pool.get(mode);
    if (cached && cached.slot.active === null) return cached;
    const fresh = buildPooled(mode, extraPlugins?.() ?? []);
    if (!cached) {
      pool.set(mode, fresh);
      void (fresh.auth.$context as Promise<unknown>).catch(() => {
        if (pool.get(mode) === fresh) pool.delete(mode);
      });
    }
    return fresh;
  }

  /** Runs one Better Auth request inside the current Convex function. */
  async function run(
    mode: Mode,
    ctx: AnyCtx,
    req: SerializedRequest,
    extraPlugins?: () => BetterAuthPlugin[],
  ): Promise<SerializedResponse> {
    const sign: Signer | undefined =
      mode === "mutation"
        ? (claims) =>
            (ctx.auth as Auth & { signJwt: Function }).signJwt({
              claims: { ...claims, aud: audience },
              expiresInSeconds: ttl,
            })
        : undefined;
    const state = new RequestState(mode);
    const active: ActiveRun = {
      caller: callerFor(ctx),
      state,
      sign,
      granted: req.granted ?? [],
      triggers: triggerSink(mode, ctx, req.trigger),
    };
    const pooled = acquire(mode, extraPlugins);
    pooled.slot.active = active;

    // Queries and mutations cannot fetch. Catch the attempt so the request is
    // retried as an action instead of failing inside Better Auth.
    // Timers are refused too, and Convex fails the whole function the moment
    // one is called, even if the error is caught (the Stripe SDK sets a
    // request timeout before it fetches).
    const real = {
      fetch: globalThis.fetch,
      setTimeout: globalThis.setTimeout,
      setInterval: globalThis.setInterval,
    };
    if (!isAction(mode)) {
      globalThis.fetch = (async (input: unknown) =>
        state.escalate("action", `fetch ${String(input)}`)) as typeof fetch;
      globalThis.setTimeout = (() => state.escalate("action", "setTimeout")) as unknown as typeof setTimeout;
      globalThis.setInterval = (() => state.escalate("action", "setInterval")) as unknown as typeof setInterval;
    }
    let res: Response;
    try {
      res = await pooled.auth.handler(toRequest(req));
    } catch (error) {
      state.noteRuntimeError(error);
      if (!(error instanceof Escalation) && !state.escalateTo) throw error;
      res = new Response(null, { status: 500 });
    } finally {
      // Drain background tasks on every path, while the guards and active slot
      // are still in place. Indexing (not a snapshot) also awaits tasks queued
      // during the drain.
      try {
        for (let i = 0; i < state.background.length; i++) await state.background[i];
      } finally {
        pooled.slot.active = null;
        Object.assign(globalThis, real);
      }
    }

    if (state.rateLimitHit) {
      throw new ConvexError({ ironlatch: "ratelimit", hit: state.rateLimitHit } satisfies ErrorData);
    }
    if (state.escalateTo && state.escalateTo !== mode) {
      throw new ConvexError({
        ironlatch: "escalate",
        to: state.escalateTo,
        reason: state.reason,
      } satisfies ErrorData);
    }
    const out = await serializeResponse(res);
    if (state.rollback && mode === "mutation") {
      throw new ConvexError({ ironlatch: "rollback", response: out } satisfies ErrorData);
    }
    return out;
  }

  /**
   * The signed-in user for a Convex query, mutation or action, or null.
   * In "live" mode the session row is read reactively: revoking the session
   * makes subscribed queries return null at once.
   */
  async function getSession(ctx: { auth: Auth; runQuery: AnyCtx["runQuery"] }) {
    const identity = await ctx.auth.getUserIdentity();
    if (!identity || identity.issuer !== process.env.CONVEX_CLOUD_URL) return null;
    const aud = identity.aud;
    if (aud !== undefined && !(aud === audience || (Array.isArray(aud) && aud.includes(audience)))) {
      return null;
    }
    const sessionId = identity.sid;
    if (typeof sessionId !== "string") return null;
    if (config.sessionCheck === "token") {
      return { userId: identity.subject, sessionId };
    }
    const meta = getSessionMeta();
    const session = await ctx.runQuery(component.store.findOne, {
      model: meta.model,
      where: [{ field: "id", operator: "eq", value: sessionId }],
    });
    if (!session) return null;
    if (session[meta.userId] !== identity.subject) return null;
    const expires = Date.parse(session[meta.expiresAt]);
    if (!(expires > Date.now())) return null;
    return { userId: identity.subject, sessionId };
  }

  return {
    getSession,

    async requireSession(ctx: { auth: Auth; runQuery: AnyCtx["runQuery"] }) {
      const session = await getSession(ctx);
      if (!session) throw new ConvexError({ code: "UNAUTHENTICATED" });
      return session;
    },

    /** Deletes expired rate-limit rows in bounded batches (e.g. from a cron). */
    pruneRateLimits(
      ctx: { runMutation: GenericMutationCtx<GenericDataModel>["runMutation"] },
      opts: { olderThanMs?: number; limit?: number } = {},
    ) {
      return ctx.runMutation(component.store.pruneRateLimits, opts);
    },

    /** Export these from a Convex module (for example `convex/auth.ts`). */
    functions() {
      return {
        ironlatchQuery: internalQueryGeneric({
          args: requestValidator,
          handler: (ctx, req) => run("query", ctx, req),
        }),
        ironlatchMutation: internalMutationGeneric({
          args: requestValidator,
          handler: (ctx, req) => run("mutation", ctx, req),
        }),
        ironlatchAction: internalActionGeneric({
          args: requestValidator,
          handler: (ctx, req) => run("action", ctx, req),
        }),
        /** Runs `triggers` for requests that run as actions. */
        ironlatchTrigger: internalMutationGeneric({
          args: {
            model: v.string(),
            op: v.union(v.literal("create"), v.literal("update"), v.literal("delete")),
            doc: v.union(v.any(), v.null()),
            prev: v.union(v.any(), v.null()),
          },
          handler: async (ctx, e) => {
            const event = await withCurrentRow(e, (where) =>
              ctx.runQuery(component.store.findOne, { model: e.model, where }),
            );
            if (event) await dispatch(ctx as unknown as GenericMutationCtx<DM>, event);
          },
        }),
      };
    },

    /**
     * For plugins that need Node built-ins (such as `@better-auth/sso`, which
     * bundles SAML). Export the result from a `"use node"` module and pass it
     * to `registerRoutes` as `node`; keep those plugins out of `options` so the
     * default runtime never imports them. Routes the default runtime does not
     * know are retried here.
     */
    nodeFunctions(extra: { plugins: () => BetterAuthPlugin[] }) {
      return {
        ironlatchNode: internalActionGeneric({
          args: requestValidator,
          handler: (ctx, req) => run("node", ctx, req, extra.plugins),
        }),
      };
    },

    /**
     * Mounts Better Auth under `basePath` (default "/api/auth"). GET requests
     * start as queries and POST requests as mutations; a request that writes in
     * a query or fetches in a mutation is retried one level up.
     */
    registerRoutes(
      http: HttpRouter,
      fns: IronlatchFunctions,
      opts: {
        basePath?: string;
        cors?: boolean;
        /** `ironlatchNode` from `nodeFunctions`, if any plugin needs Node. */
        node?: FunctionReference<"action", "internal">;
      } = {},
    ) {
      const basePath = (opts.basePath ?? "/api/auth").replace(/\/+$/, "");
      // Per mount, so another router (or one without a Node action) never
      // reuses a mode learned here.
      const learned = new Map<string, { mode: Mode; until: number }>();
      const remember = (key: string, mode: Mode) => {
        const now = Date.now();
        if (learned.size >= LEARN_MAX && !learned.has(key)) {
          for (const [k, v] of learned) {
            if (v.until <= now) learned.delete(k);
          }
          if (learned.size >= LEARN_MAX) {
            const oldest = learned.keys().next().value;
            if (oldest !== undefined) learned.delete(oldest);
          }
        }
        learned.delete(key);
        learned.set(key, { mode, until: now + LEARN_MS });
      };
      // Fast zero-DB GET /get-session runner (serves cookie-cache hits and
      // signed-out reads directly in the httpAction, skipping the ctx.runQuery
      // hop). Any DB touch sets `fastTouchedDb` and falls through to
      // ironlatchQuery cleanly; concurrent calls fall through when busy.
      let fastAuth: { handler: (req: Request) => Promise<Response>; $context: Promise<unknown> } | null = null;
      let fastBusy = false;
      let fastTouchedDb = false;
      let fastBg: Promise<unknown>[] = [];
      const tryFastGetSession = async (req: SerializedRequest): Promise<Response | null> => {
        const user = getUserOptions();
        if (user.session?.cookieCache?.enabled === false || fastBusy) return null;
        // Better Auth's jwt plugin reads the JWKS table on every signed-in
        // /get-session to attach set-auth-jwt, so skip the zero-DB attempt
        // when cookies are present and jwt() is installed.
        if (
          (user.plugins ?? []).some((p) => p.id === "jwt") &&
          req.headers.some(([k]) => k!.toLowerCase() === "cookie")
        ) {
          return null;
        }
        if (!fastAuth) {
          const fastOptions: BetterAuthOptions = {
            ...user,
            baseURL: user.baseURL ?? process.env.CONVEX_SITE_URL,
            database: createSentinelAdapter(() => {
              fastTouchedDb = true;
            }, FAST_NEEDS_DB),
            rateLimit: { ...user.rateLimit, enabled: false },
            session: {
              ...user.session,
              cookieCache: { enabled: true, maxAge: 300, ...user.session?.cookieCache },
            },
            telemetry: { enabled: false, ...user.telemetry },
            logger: { ...user.logger, disabled: true },
            advanced: {
              ...user.advanced,
              backgroundTasks: {
                handler: (p) => {
                  fastBg.push(p.then(undefined, () => { fastTouchedDb = true; }));
                },
              },
            },
          };
          const created = betterAuth(fastOptions);
          fastAuth = created;
          void (created.$context as Promise<unknown>).catch(() => {
            if (fastAuth === created) fastAuth = null;
          });
        }
        const auth = fastAuth;
        fastBusy = true;
        fastTouchedDb = false;
        fastBg = [];
        try {
          const res = await auth.handler(toRequest(req));
          for (let i = 0; i < fastBg.length; i++) await fastBg[i];
          if (fastTouchedDb || res.status !== 200) return null;
          return res;
        } catch {
          return null;
        } finally {
          fastBg = [];
          fastBusy = false;
        }
      };

      // Pre-computes Better Auth's exact rate-limit `{ key, window, max }` in
      // ~0.05 ms inside the httpAction so writes count once and run
      // ironlatchMutation once, eliminating the thrown Attempt-0 mutation.
      let probeAuth: { handler: (req: Request) => Promise<Response>; $context: Promise<unknown> } | null = null;
      let probeBusy = false;
      let probedHit: Hit | null = null;
      const probeRateLimit = async (req: SerializedRequest, path: string): Promise<Hit | null> => {
        const user = getUserOptions();
        if (user.rateLimit?.customStorage || user.rateLimit?.enabled === false || probeBusy) {
          return null;
        }
        // Disabled paths return 404 before rate limiting in Better Auth.
        if (user.disabledPaths?.includes(path)) return null;
        // Skip pre-probe if customRules uses dynamic functions so we never
        // evaluate user customRule callbacks twice for one request.
        if (
          user.rateLimit?.customRules &&
          Object.values(user.rateLimit.customRules).some((r) => typeof r === "function")
        ) {
          return null;
        }
        if (!probeAuth) {
          const stopEarly: BetterAuthPlugin = {
            id: "ironlatch-rate-probe",
            onRequest: async () => {
              throw PROBE_DONE;
            },
          };
          // `onRequestRateLimit` only reads `plugin.rateLimit` (before
          // `stopEarly.onRequest` exits), so strip plugin endpoints/hooks/schemas
          // to avoid compiling 100+ plugin routes on every probe.
          const ratePlugins: BetterAuthPlugin[] = [stopEarly];
          for (const p of user.plugins ?? []) {
            if (p.rateLimit) ratePlugins.push({ id: p.id, rateLimit: p.rateLimit });
          }
          const probeOptions: BetterAuthOptions = {
            secret: user.secret,
            baseURL: user.baseURL ?? process.env.CONVEX_SITE_URL,
            basePath: user.basePath,
            disabledPaths: user.disabledPaths,
            advanced: user.advanced,
            database: createSentinelAdapter(() => {}, PROBE_DONE),
            rateLimit: {
              ...user.rateLimit,
              customStorage: {
                consume: async (key, rule) => {
                  probedHit = { key, window: rule.window, max: rule.max };
                  throw PROBE_DONE;
                },
              },
            },
            telemetry: { enabled: false },
            logger: { disabled: true },
            plugins: ratePlugins,
          };
          const created = betterAuth(probeOptions);
          probeAuth = created;
          void (created.$context as Promise<unknown>).catch(() => {
            if (probeAuth === created) probeAuth = null;
          });
        }
        const auth = probeAuth;
        probeBusy = true;
        probedHit = null;
        try {
          await auth.handler(toRequest(req));
        } catch {
          // PROBE_DONE (expected) or any probe error -> fall through cleanly.
        } finally {
          probeBusy = false;
        }
        return probedHit;
      };

      const corsHeaders = async (request: Request) => {
        const headers = new Headers();
        if (opts.cors === false) return headers;
        // Always vary on Origin when CORS is enabled so caches do not mix
        // trusted and untrusted responses.
        headers.set("vary", "Origin");
        const origin = request.headers.get("origin");
        if (
          origin &&
          (await isOriginTrusted(origin, getUserOptions(), request, process.env.CONVEX_SITE_URL))
        ) {
          headers.set("access-control-allow-origin", origin);
          headers.set("access-control-allow-credentials", "true");
        }
        return headers;
      };

      const handler = httpActionGeneric(async (ctx, request) => {
        const req = await serializeRequest(request);
        applyTrustedProxy(req, process.env.IRONLATCH_PROXY_SECRET);
        const parsedUrl = new URL(request.url);
        const path = parsedUrl.pathname.slice(basePath.length) || "/";

        // Fast zero-DB path for cookie-cached or signed-out GET /get-session.
        if (
          request.method === "GET" &&
          path === "/get-session" &&
          !parsedUrl.searchParams.has("disableCookieCache")
        ) {
          const fast = await tryFastGetSession(req);
          if (fast) return toResponse(await serializeResponse(fast), await corsHeaders(request));
        }

        const key = `${request.method} ${path}`;
        const memo = learned.get(key);
        const now = Date.now();
        if (memo && memo.until <= now) learned.delete(key);
        let mode: Mode =
          (memo && memo.until > now ? memo.mode : undefined) ??
          ROUTE_HINTS[path] ??
          (request.method === "GET" ? "query" : "mutation");

        // Pre-count rate limits for V8 writes (`mutation` / `action`) so we
        // reject 429s before starting any auth function and skip Attempt-0
        // throws. Skip for learned `node` routes so Node-only plugin rate-limit
        // rules cannot be double-counted.
        if (mode === "mutation" || mode === "action") {
          const hit = await probeRateLimit(req, path);
          if (hit) {
            const verdict = await countHit(
              (h) => ctx.runMutation(component.store.rateLimit, h),
              hit,
            );
            if (!verdict.allowed) {
              const headers = await corsHeaders(request);
              const retry = String(verdict.retryAfter ?? hit.window);
              headers.set("content-type", "application/json");
              headers.set("retry-after", retry);
              headers.set("x-retry-after", retry);
              return new Response(
                JSON.stringify({ message: "Too many requests. Please try again later." }),
                { status: 429, headers },
              );
            }
            req.granted = [grantId(hit)];
          }
        }
        let triedNode = false;
        for (let attempt = 0; attempt < 6; attempt++) {
          try {
            // Actions have no ctx.db, so they run triggers through this mutation.
            if (config.triggers && isAction(mode) && !req.trigger) {
              if (!fns.ironlatchTrigger) {
                throw new Error("ironlatch: triggers are set, so export ironlatchTrigger from functions()");
              }
              req.trigger = await createFunctionHandle(fns.ironlatchTrigger);
            }
            const res: SerializedResponse =
              mode === "query"
                ? await ctx.runQuery(fns.ironlatchQuery, req)
                : mode === "mutation"
                  ? await ctx.runMutation(fns.ironlatchMutation, req)
                  : mode === "action"
                    ? await ctx.runAction(fns.ironlatchAction, req)
                    : await ctx.runAction(opts.node!, req);
            // Better Auth's router answers an unknown path with an empty 404;
            // that endpoint may belong to a Node plugin. Endpoint errors carry
            // a JSON body and are returned as they are.
            if (res.status === 404 && res.body === "" && opts.node && mode !== "node") {
              mode = "node";
              triedNode = true;
              continue;
            }
            if (triedNode && !(res.status === 404 && res.body === "")) {
              remember(key, "node");
            }
            return toResponse(res, await corsHeaders(request));
          } catch (error) {
            const data = (error instanceof ConvexError ? error.data : null) as ErrorData | null;
            if (data?.ironlatch === "escalate") {
              mode = higher(mode, data.to);
              // Never pin a mutation-only route (like /convex/token) to an
              // action after a one-off escalation.
              if (!(ROUTE_HINTS[path] === "mutation" && isAction(mode))) {
                remember(key, mode);
              }
              continue;
            }
            if (data?.ironlatch === "ratelimit") {
              // Count the hit in its own short mutation, outside the request's
              // transaction, so it commits even if the request rolls back.
              const verdict = await countHit(
                (h) => ctx.runMutation(component.store.rateLimit, h),
                data.hit,
              );
              if (!verdict.allowed) {
                const headers = await corsHeaders(request);
                const retry = String(verdict.retryAfter ?? data.hit.window);
                headers.set("content-type", "application/json");
                headers.set("retry-after", retry);
                headers.set("x-retry-after", retry);
                return new Response(
                  JSON.stringify({ message: "Too many requests. Please try again later." }),
                  { status: 429, headers },
                );
              }
              req.granted = [...(req.granted ?? []), grantId(data.hit)];
              continue;
            }
            if (data?.ironlatch === "rollback") {
              return toResponse(data.response, await corsHeaders(request));
            }
            throw error;
          }
        }
        return new Response("ironlatch: could not route request", { status: 500 });
      });

      const preflight = httpActionGeneric(async (_ctx, request) => {
        const headers = await corsHeaders(request);
        if (!headers.has("access-control-allow-origin")) {
          return new Response(null, { status: 403, headers });
        }
        headers.set("access-control-allow-methods", [...METHODS, "OPTIONS"].join(", "));
        headers.set(
          "access-control-allow-headers",
          request.headers.get("access-control-request-headers") ?? "content-type",
        );
        headers.set("access-control-max-age", "86400");
        headers.set("vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
        return new Response(null, { status: 204, headers });
      });

      // Plugins such as SCIM use PUT, PATCH and DELETE as well.
      for (const method of METHODS) http.route({ pathPrefix: `${basePath}/`, method, handler });
      http.route({ pathPrefix: `${basePath}/`, method: "OPTIONS", handler: preflight });
    },
  };
}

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
  ironlatchAdapter,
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
   * Your Better Auth options, minus `database`. Called per request, so read
   * secrets from `process.env` here.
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
// route to a slower mode for good.
const LEARN_MS = 5 * 60 * 1000;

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
  const ttl = Math.min(config.tokenTtlSeconds ?? 900, 3600);
  const audience = config.audience ?? "ironlatch";
  const useArgon = config.argon2 !== false;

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

  function ironlatchPlugin(state: RequestState, sign: Signer | undefined) {
    return {
      id: "ironlatch",
      endpoints: {
        ironlatchToken: createAuthEndpoint(
          "/convex/token",
          { method: "GET" },
          async (c) => {
            // Never mint from the cookie cache: a revoked session must not get a token.
            const session = await getSessionFromCtx(c, { disableCookieCache: true });
            if (!session) throw new APIError("UNAUTHORIZED");
            if (!sign) state.escalate("mutation", "signJwt");
            const token = await sign({ sub: session.user.id, sid: session.session.id });
            return c.json({ token, expiresInSeconds: ttl });
          },
        ),
      },
      hooks: {
        after: [
          {
            matcher: (c) => useArgon && c.path === "/sign-in/email",
            handler: createAuthMiddleware(async (c) => {
              const userId = c.context.newSession?.user.id;
              const password = (c.body as { password?: unknown } | undefined)?.password;
              if (!userId || typeof password !== "string") return;
              const accounts = await c.context.internalAdapter.findAccounts(userId);
              const credential = accounts.find((a) => a.providerId === "credential");
              if (credential?.password && needsRehash(credential.password)) {
                await c.context.internalAdapter.updatePassword(
                  userId,
                  await hashPassword(password),
                );
              }
            }),
          },
        ],
      },
    } satisfies BetterAuthPlugin;
  }

  function build(
    mode: Mode,
    caller: StoreCaller,
    sign?: Signer,
    extra: BetterAuthPlugin[] = [],
    granted: string[] = [],
    triggers?: TriggerSink,
  ) {
    const state = new RequestState(mode);
    const user = config.options();
    const plugins = [...(user.plugins ?? []), ...extra, ironlatchPlugin(state, sign)];
    if (config.leakedPasswordCheck !== false) plugins.push(haveIBeenPwned() as any);
    const options: BetterAuthOptions = {
      ...user,
      baseURL: user.baseURL ?? process.env.CONVEX_SITE_URL,
      database: ironlatchAdapter(caller, state, triggers),
      emailAndPassword: user.emailAndPassword && {
        ...user.emailAndPassword,
        password: useArgon
          ? { hash: hashPassword, verify: verifyPassword, ...user.emailAndPassword.password }
          : user.emailAndPassword.password,
      },
      rateLimit: {
        ...user.rateLimit,
        customStorage: user.rateLimit?.customStorage ?? {
          consume: async (key, rule) => {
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
      logger: { ...user.logger, log: escalationLog(state, user.logger) },
      advanced: {
        ...user.advanced,
        // A Convex function ends when its handler returns, so background work
        // must finish inside it: collect it and await it in run().
        backgroundTasks: {
          handler: (promise) => {
            // Handle the rejection now, so no task is ever left unhandled
            // while the drain is still awaiting an earlier one.
            state.background.push(promise.then(undefined, (error) => state.noteRuntimeError(error)));
            user.advanced?.backgroundTasks?.handler(promise);
          },
        },
      },
      plugins,
    };
    return { auth: betterAuth(options), state };
  }

  /** Runs one Better Auth request inside the current Convex function. */
  async function run(
    mode: Mode,
    ctx: AnyCtx,
    req: SerializedRequest,
    extra?: BetterAuthPlugin[],
  ): Promise<SerializedResponse> {
    const sign: Signer | undefined =
      mode === "mutation"
        ? (claims) =>
            (ctx.auth as Auth & { signJwt: Function }).signJwt({
              claims: { ...claims, aud: audience },
              expiresInSeconds: ttl,
            })
        : undefined;
    const { auth, state } = build(
      mode,
      callerFor(ctx),
      sign,
      extra,
      req.granted,
      triggerSink(mode, ctx, req.trigger),
    );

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
      res = await auth.handler(toRequest(req));
    } catch (error) {
      state.noteRuntimeError(error);
      if (!(error instanceof Escalation) && !state.escalateTo) throw error;
      res = new Response(null, { status: 500 });
    } finally {
      // Drain background tasks on every path, while the guards are in place.
      // Indexing (not a snapshot) also awaits tasks queued during the drain.
      for (let i = 0; i < state.background.length; i++) await state.background[i];
      Object.assign(globalThis, real);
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

  const sessionModel = () => config.options().session?.modelName ?? "session";
  const sessionField = (field: "userId" | "expiresAt") =>
    (config.options().session?.fields as Record<string, string> | undefined)?.[field] ?? field;

  /**
   * The signed-in user for a Convex query, mutation or action, or null.
   * In "live" mode the session row is read reactively: revoking the session
   * makes subscribed queries return null at once.
   */
  async function getSession(ctx: { auth: Auth; runQuery: AnyCtx["runQuery"] }) {
    const identity = await ctx.auth.getUserIdentity();
    if (!identity || identity.issuer !== process.env.CONVEX_CLOUD_URL) return null;
    const sessionId = identity.sid;
    if (typeof sessionId !== "string") return null;
    if (config.sessionCheck === "token") {
      return { userId: identity.subject, sessionId };
    }
    const session = await ctx.runQuery(component.store.findOne, {
      model: sessionModel(),
      where: [{ field: "id", operator: "eq", value: sessionId }],
    });
    if (!session) return null;
    if (session[sessionField("userId")] !== identity.subject) return null;
    const expires = Date.parse(session[sessionField("expiresAt")]);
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
          handler: (ctx, req) => run("node", ctx, req, extra.plugins()),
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
      const basePath = opts.basePath ?? "/api/auth";
      // Per mount, so another router (or one without a Node action) never
      // reuses a mode learned here.
      const learned = new Map<string, { mode: Mode; until: number }>();
      // Same sources as Better Auth: a list or a per-request function, with "*" wildcards.
      const isTrusted = async (origin: string, request: Request) => {
        const o = config.options();
        const configured =
          typeof o.trustedOrigins === "function"
            ? await o.trustedOrigins(request)
            : (o.trustedOrigins ?? []);
        const list = configured.filter((x): x is string => typeof x === "string");
        const base = o.baseURL ?? process.env.CONVEX_SITE_URL;
        if (typeof base === "string") list.push(new URL(base).origin);
        let host: string;
        try {
          host = new URL(origin).host;
        } catch {
          return false; // "null" or malformed Origin
        }
        return list.some((pattern) => {
          if (!pattern.includes("*")) return pattern === origin;
          const re = new RegExp(
            `^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*")}$`,
          );
          return re.test(pattern.includes("://") ? origin : host);
        });
      };
      const corsHeaders = async (request: Request) => {
        const headers = new Headers();
        const origin = request.headers.get("origin");
        if (opts.cors !== false && origin && (await isTrusted(origin, request))) {
          headers.set("access-control-allow-origin", origin);
          headers.set("access-control-allow-credentials", "true");
          headers.set("vary", "origin");
        }
        return headers;
      };

      const handler = httpActionGeneric(async (ctx, request) => {
        const req = await serializeRequest(request);
        applyTrustedProxy(req, process.env.IRONLATCH_PROXY_SECRET);
        const path = new URL(request.url).pathname.slice(basePath.length) || "/";
        const key = `${request.method} ${path}`;
        const memo = learned.get(key);
        let mode: Mode =
          (memo && memo.until > Date.now() ? memo.mode : undefined) ??
          ROUTE_HINTS[path] ??
          (request.method === "GET" ? "query" : "mutation");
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
              learned.set(key, { mode, until: Date.now() + LEARN_MS });
              continue;
            }
            return toResponse(res, await corsHeaders(request));
          } catch (error) {
            const data = (error instanceof ConvexError ? error.data : null) as ErrorData | null;
            if (data?.ironlatch === "escalate") {
              mode = higher(mode, data.to);
              learned.set(key, { mode, until: Date.now() + LEARN_MS });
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
                headers.set("content-type", "application/json");
                headers.set("x-retry-after", String(verdict.retryAfter ?? data.hit.window));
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
        if (!headers.has("access-control-allow-origin")) return new Response(null, { status: 403 });
        headers.set("access-control-allow-methods", [...METHODS, "OPTIONS"].join(", "));
        headers.set(
          "access-control-allow-headers",
          request.headers.get("access-control-request-headers") ?? "content-type",
        );
        headers.set("access-control-max-age", "86400");
        return new Response(null, { status: 204, headers });
      });

      // Plugins such as SCIM use PUT, PATCH and DELETE as well.
      for (const method of METHODS) http.route({ pathPrefix: `${basePath}/`, method, handler });
      http.route({ pathPrefix: `${basePath}/`, method: "OPTIONS", handler: preflight });
    },
  };
}

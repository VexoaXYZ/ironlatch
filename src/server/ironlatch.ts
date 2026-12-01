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
import { ConvexError } from "convex/values";
import type { ComponentApi } from "../component/_generated/component.js";
import { ironlatchAdapter, type StoreCaller } from "./adapter.js";
import {
  requestValidator,
  serializeRequest,
  serializeResponse,
  toRequest,
  toResponse,
  type SerializedRequest,
  type SerializedResponse,
} from "./http.js";
import { hashPassword, needsRehash, verifyPassword } from "./password.js";
import { Escalation, higher, RequestState, type Mode } from "./state.js";

export type IronlatchConfig = {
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
};

type Signer = (claims: { sub: string; sid: string }) => Promise<string>;

type AnyCtx =
  | GenericQueryCtx<GenericDataModel>
  | GenericMutationCtx<GenericDataModel>
  | GenericActionCtx<GenericDataModel>;

type ErrorData =
  | { ironlatch: "escalate"; to: Mode; reason: string }
  | {
      ironlatch: "rollback";
      response: SerializedResponse;
      rateLimits: { key: string; window: number; max: number }[];
    };

// Paths that must start above their default mode.
const ROUTE_HINTS: Record<string, Mode> = { "/convex/token": "mutation" };
// Learned per isolate: the mode a route last needed. Entries expire so a
// one-off escalation (such as creating a signing key once) does not pin a
// route to a slower mode for good.
const LEARN_MS = 5 * 60 * 1000;
const learned = new Map<string, { mode: Mode; until: number }>();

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

export function createIronlatch(component: ComponentApi, config: IronlatchConfig) {
  const ttl = Math.min(config.tokenTtlSeconds ?? 900, 3600);
  const audience = config.audience ?? "ironlatch";
  const useArgon = config.argon2 !== false;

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

  function build(mode: Mode, caller: StoreCaller, sign?: Signer) {
    const state = new RequestState(mode);
    const user = config.options();
    const plugins = [...(user.plugins ?? []), ironlatchPlugin(state, sign)];
    if (config.leakedPasswordCheck !== false) plugins.push(haveIBeenPwned() as any);
    const options: BetterAuthOptions = {
      ...user,
      baseURL: user.baseURL ?? process.env.CONVEX_SITE_URL,
      database: ironlatchAdapter(caller, state),
      emailAndPassword: user.emailAndPassword && {
        ...user.emailAndPassword,
        password: useArgon
          ? { hash: hashPassword, verify: verifyPassword, ...user.emailAndPassword.password }
          : user.emailAndPassword.password,
      },
      rateLimit: {
        ...user.rateLimit,
        customStorage: user.rateLimit?.customStorage ?? {
          // Reads cannot change state, so queries skip the counter.
          consume: async (key, rule) => {
            if (mode === "query") return { allowed: true, retryAfter: null };
            const hit = { key, window: rule.window, max: rule.max };
            state.rateLimits.push(hit);
            return caller.mutation("rateLimit", hit);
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
          for (const arg of args) state.noteRuntimeError(arg);
          state.noteRuntimeError(message);
          if (user.logger?.log) user.logger.log(level, message, ...args);
          else if (!user.logger?.disabled) {
            (level === "error" ? console.error : level === "warn" ? console.warn : console.log)(
              `[Better Auth] ${message}`,
              ...args,
            );
          }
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
  ): Promise<SerializedResponse> {
    const sign: Signer | undefined =
      mode === "mutation"
        ? (claims) =>
            (ctx.auth as Auth & { signJwt: Function }).signJwt({
              claims: { ...claims, aud: audience },
              expiresInSeconds: ttl,
            })
        : undefined;
    const { auth, state } = build(mode, callerFor(ctx), sign);

    // Queries and mutations cannot fetch. Catch the attempt so the request is
    // retried as an action instead of failing inside Better Auth.
    const realFetch = globalThis.fetch;
    if (mode !== "action") {
      globalThis.fetch = (async (input: unknown) =>
        state.escalate("action", `fetch ${String(input)}`)) as typeof fetch;
    }
    let res: Response;
    try {
      res = await auth.handler(toRequest(req));
    } catch (error) {
      state.noteRuntimeError(error);
      if (!(error instanceof Escalation) && !state.escalateTo) throw error;
      res = new Response(null, { status: 500 });
    } finally {
      globalThis.fetch = realFetch;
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
      throw new ConvexError({
        ironlatch: "rollback",
        response: out,
        rateLimits: state.rateLimits,
      } satisfies ErrorData);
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
      opts: { basePath?: string; cors?: boolean } = {},
    ) {
      const basePath = opts.basePath ?? "/api/auth";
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
        const path = new URL(request.url).pathname.slice(basePath.length) || "/";
        const key = `${request.method} ${path}`;
        const memo = learned.get(key);
        let mode: Mode =
          (memo && memo.until > Date.now() ? memo.mode : undefined) ??
          ROUTE_HINTS[path] ??
          (request.method === "GET" ? "query" : "mutation");
        for (let attempt = 0; attempt < 3; attempt++) {
          try {
            const res: SerializedResponse =
              mode === "query"
                ? await ctx.runQuery(fns.ironlatchQuery, req)
                : mode === "mutation"
                  ? await ctx.runMutation(fns.ironlatchMutation, req)
                  : await ctx.runAction(fns.ironlatchAction, req);
            return toResponse(res, await corsHeaders(request));
          } catch (error) {
            const data = (error instanceof ConvexError ? error.data : null) as ErrorData | null;
            if (data?.ironlatch === "escalate") {
              mode = higher(mode, data.to);
              learned.set(key, { mode, until: Date.now() + LEARN_MS });
              continue;
            }
            if (data?.ironlatch === "rollback") {
              // The rollback undid this request's rate-limit hits; count them
              // again so failing requests cannot bypass the limit.
              for (const hit of data.rateLimits) {
                await ctx.runMutation(component.store.rateLimit, hit);
              }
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
        headers.set("access-control-allow-methods", "GET, POST, OPTIONS");
        headers.set(
          "access-control-allow-headers",
          request.headers.get("access-control-request-headers") ?? "content-type",
        );
        headers.set("access-control-max-age", "86400");
        return new Response(null, { status: 204, headers });
      });

      http.route({ pathPrefix: `${basePath}/`, method: "GET", handler });
      http.route({ pathPrefix: `${basePath}/`, method: "POST", handler });
      http.route({ pathPrefix: `${basePath}/`, method: "OPTIONS", handler: preflight });
    },
  };
}

import { hashPassword as scryptHash } from "better-auth/crypto";
import { anyApi, httpRouter } from "convex/server";
import { convexTest } from "convex-test";
import { afterEach, describe, expect, it, vi } from "vitest";
import schema from "../src/component/schema";
import { ironlatchAdapter, type StoreCaller } from "../src/server/adapter";
import { toResponse } from "../src/server/http";
import { createIronlatch, isOriginTrusted } from "../src/server/ironlatch";
import { RequestState } from "../src/server/state";

const modules = import.meta.glob("../src/component/**/*.ts");

describe("isOriginTrusted", () => {
  const req = new Request("https://dep.convex.site/api/auth/get-session");

  afterEach(() => {
    delete process.env.BETTER_AUTH_TRUSTED_ORIGINS;
  });

  it("matches static origins, trailing slashes, wildcards and rejects lookalikes", async () => {
    const opts = {
      baseURL: "https://dep.convex.site",
      trustedOrigins: ["https://app.example.com/", "https://*.ironlatch.dev"],
    };
    expect(await isOriginTrusted("https://dep.convex.site", opts, req)).toBe(true);
    expect(await isOriginTrusted("https://app.example.com", opts, req)).toBe(true);
    expect(await isOriginTrusted("https://preview.ironlatch.dev", opts, req)).toBe(true);
    expect(await isOriginTrusted("https://ironlatch.dev.evil.com", opts, req)).toBe(false);
    expect(await isOriginTrusted("https://evil.example.com", opts, req)).toBe(false);
    expect(await isOriginTrusted("null", opts, req)).toBe(false);
  });

  it("expands dynamic baseURL allowedHosts and fallback to match Better Auth", async () => {
    const defaultProto = {
      baseURL: {
        allowedHosts: ["myapp.com", "*.vercel.app", "localhost:3000", "127.0.0.2:3000", "[::1]:3000"],
        fallback: "https://dep.convex.site",
      },
    };
    expect(await isOriginTrusted("https://myapp.com", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("http://myapp.com", defaultProto, req)).toBe(false);
    expect(await isOriginTrusted("https://pr-12.vercel.app", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("http://localhost:3000", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("https://localhost:3000", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("http://127.0.0.2:3000", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("http://[::1]:3000", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("https://dep.convex.site", defaultProto, req)).toBe(true);
    expect(await isOriginTrusted("https://other.com", defaultProto, req)).toBe(false);

    // Explicit protocol: "auto" allows both http and https, matching Better Auth.
    const autoProto = {
      baseURL: { allowedHosts: ["myapp.com"], protocol: "auto" as const },
    };
    expect(await isOriginTrusted("https://myapp.com", autoProto, req)).toBe(true);
    expect(await isOriginTrusted("http://myapp.com", autoProto, req)).toBe(true);
  });

  it("honors trustedOrigins callback and BETTER_AUTH_TRUSTED_ORIGINS", async () => {
    process.env.BETTER_AUTH_TRUSTED_ORIGINS = "https://env.example.com, https://env2.example.com/";
    const opts = {
      trustedOrigins: async () => ["https://cb.example.com"],
    };
    expect(await isOriginTrusted("https://cb.example.com", opts, req)).toBe(true);
    expect(await isOriginTrusted("https://env.example.com", opts, req)).toBe(true);
    expect(await isOriginTrusted("https://env2.example.com", opts, req)).toBe(true);
  });
});

describe("toResponse", () => {
  it("merges Vary headers without clobbering existing values", () => {
    const res = toResponse(
      { status: 200, headers: [["vary", "Cookie"], ["content-type", "application/json"]], body: "{}" },
      new Headers({ vary: "Origin, Cookie", "access-control-allow-origin": "https://app.example" }),
    );
    expect(res.headers.get("vary")).toBe("Cookie, Origin");
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.example");
  });
});

describe("getSession and requireSession", () => {
  const prevUrl = process.env.CONVEX_CLOUD_URL;

  afterEach(() => {
    if (prevUrl === undefined) delete process.env.CONVEX_CLOUD_URL;
    else process.env.CONVEX_CLOUD_URL = prevUrl;
  });

  it("verifies issuer, audience and live session row", async () => {
    process.env.CONVEX_CLOUD_URL = "https://dep.convex.cloud";
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    const auth = createIronlatch(comp, {
      audience: "my-app",
      options: () => ({ secret: "test-secret-0123456789abcdef0123456789" }),
    });

    await t.mutation((anyApi as any).store.create, {
      model: "session",
      data: {
        id: "s1",
        userId: "u1",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
      indexed: [],
      unique: [],
    });

    const makeCtx = (identity: Record<string, unknown> | null) => ({
      auth: { getUserIdentity: async () => identity as any },
      runQuery: (fn: any, args: any) => t.query(fn, args),
    });

    // Valid token with matching audience
    expect(
      await auth.getSession(makeCtx({ issuer: "https://dep.convex.cloud", subject: "u1", sid: "s1", aud: "my-app" })),
    ).toEqual({ userId: "u1", sessionId: "s1" });

    // Valid token with audience array
    expect(
      await auth.getSession(makeCtx({ issuer: "https://dep.convex.cloud", subject: "u1", sid: "s1", aud: ["other", "my-app"] })),
    ).toEqual({ userId: "u1", sessionId: "s1" });

    // Wrong audience is rejected
    expect(
      await auth.getSession(makeCtx({ issuer: "https://dep.convex.cloud", subject: "u1", sid: "s1", aud: "wrong-app" })),
    ).toBeNull();

    // Wrong issuer is rejected
    expect(
      await auth.getSession(makeCtx({ issuer: "https://evil.convex.cloud", subject: "u1", sid: "s1", aud: "my-app" })),
    ).toBeNull();

    // Mismatched userId on session row is rejected
    expect(
      await auth.getSession(makeCtx({ issuer: "https://dep.convex.cloud", subject: "u2", sid: "s1", aud: "my-app" })),
    ).toBeNull();

    // requireSession throws UNAUTHENTICATED when signed out
    await expect(auth.requireSession(makeCtx(null))).rejects.toThrow();

    // Revoking the session row immediately invalidates getSession
    await t.mutation((anyApi as any).store.deleteOne, {
      model: "session",
      where: [{ field: "id", operator: "eq", value: "s1" }],
    });
    expect(
      await auth.getSession(makeCtx({ issuer: "https://dep.convex.cloud", subject: "u1", sid: "s1", aud: "my-app" })),
    ).toBeNull();
  });

  it("normalizes trailing slash on basePath in registerRoutes and exposes pruneRateLimits", async () => {
    const comp = { store: (anyApi as any).store } as any;
    const auth = createIronlatch(comp, {
      options: () => ({ secret: "test-secret-0123456789abcdef0123456789" }),
    });
    const http = httpRouter();
    auth.registerRoutes(http, {
      ironlatchQuery: (anyApi as any).auth.ironlatchQuery,
      ironlatchMutation: (anyApi as any).auth.ironlatchMutation,
      ironlatchAction: (anyApi as any).auth.ironlatchAction,
    }, { basePath: "/custom/auth/" });
    expect(http.lookup("/custom/auth/get-session", "GET")).not.toBeNull();
    expect(http.lookup("/custom/auth/sign-in/email", "OPTIONS")).not.toBeNull();

    const runMutation = vi.fn(async () => ({ deleted: 3, hasMore: false }));
    const res = await auth.pruneRateLimits({ runMutation } as any, { olderThanMs: 1000, limit: 10 });
    expect(res).toEqual({ deleted: 3, hasMore: false });
    expect(runMutation).toHaveBeenCalledWith(comp.store.pruneRateLimits, { olderThanMs: 1000, limit: 10 });
  });

  it("mints /convex/token with Cache-Control: no-store and clamps tokenTtlSeconds", async () => {
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    const auth = createIronlatch(comp, {
      tokenTtlSeconds: 99_999,
      leakedPasswordCheck: false,
      argon2: false,
      options: () => ({
        baseURL: "https://dep.convex.site",
        secret: "test-secret-0123456789abcdef0123456789",
        emailAndPassword: { enabled: true },
        rateLimit: { enabled: false },
      }),
    });
    const fns = auth.functions();
    const runMut = (fns.ironlatchMutation as any)._handler;
    const signJwt = vi.fn(async () => "header.payload.sig");
    const ctx = {
      auth: { signJwt },
      runQuery: (fn: any, args: any) => t.query(fn, args),
      runMutation: (fn: any, args: any) => t.mutation(fn, args),
    };

    const signUp = await runMut(ctx, {
      method: "POST",
      url: "https://dep.convex.site/api/auth/sign-up/email",
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ email: "tok@example.com", password: "password123", name: "Tok" }),
    });
    expect(signUp.status).toBe(200);
    const cookies = (signUp.headers as string[][])
      .filter(([k]) => k!.toLowerCase() === "set-cookie")
      .map(([, v]) => v!.split(";")[0])
      .join("; ");

    const tok = await runMut(ctx, {
      method: "GET",
      url: "https://dep.convex.site/api/auth/convex/token",
      headers: [["cookie", cookies]],
      body: null,
    });
    expect(tok.status).toBe(200);
    const cc = (tok.headers as string[][]).find(([k]) => k!.toLowerCase() === "cache-control")?.[1];
    expect(cc).toBe("no-store");
    expect(JSON.parse(tok.body)).toEqual({ token: "header.payload.sig", expiresInSeconds: 3600 });
    expect(signJwt).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresInSeconds: 3600,
        claims: expect.objectContaining({ aud: "ironlatch" }),
      }),
    );
  });

  it("caches reads per model within a mutation, clones results, invalidates on write, and never caches in actions", async () => {
    const t = convexTest(schema, modules);
    const querySpy = vi.fn((fn: string, args: any) => t.query((anyApi as any).store[fn], args));
    const caller: StoreCaller = {
      query: querySpy,
      mutation: (fn, args) => t.mutation((anyApi as any).store[fn], args),
    };
    const now = new Date();
    const mutDb = ironlatchAdapter(caller, new RequestState("mutation"))({});
    await mutDb.create({
      model: "user",
      data: { id: "u1", name: "Alice", email: "a@x.com", emailVerified: false, createdAt: now, updatedAt: now },
      forceAllowId: true,
    });

    // Two identical reads in one mutation hit the component only once, and
    // mutating the first returned object does not corrupt the cache.
    const first = await mutDb.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: "u1" }] });
    first!.name = "MutatedLocally";
    const second = await mutDb.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: "u1" }] });
    expect(second?.name).toBe("Alice");
    expect(querySpy).toHaveBeenCalledTimes(1);

    // Writing to the model invalidates its read cache immediately.
    await mutDb.update({ model: "user", where: [{ field: "id", value: "u1" }], update: { name: "Alicia" } });
    const third = await mutDb.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: "u1" }] });
    expect(third?.name).toBe("Alicia");
    expect(querySpy).toHaveBeenCalledTimes(2);

    // Action mode never caches reads across calls.
    querySpy.mockClear();
    const actDb = ironlatchAdapter(caller, new RequestState("action"))({});
    await actDb.findOne({ model: "user", where: [{ field: "id", value: "u1" }] });
    await actDb.findOne({ model: "user", where: [{ field: "id", value: "u1" }] });
    expect(querySpy).toHaveBeenCalledTimes(2);
  });

  it("evaluates config.options once, skips redundant rehash DB reads for Argon2id, and upgrades scrypt", async () => {
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    const optionsSpy = vi.fn(() => ({
      baseURL: "https://dep.convex.site",
      secret: "test-secret-0123456789abcdef0123456789",
      emailAndPassword: { enabled: true },
      rateLimit: { enabled: false },
    }));
    const auth = createIronlatch(comp, {
      leakedPasswordCheck: false,
      options: optionsSpy,
    });
    const runMut = (auth.functions().ironlatchMutation as any)._handler;
    const querySpy = vi.fn((fn: any, args: any) => t.query(fn, args));
    const ctx = {
      auth: { signJwt: vi.fn(async () => "h.p.s") },
      runQuery: querySpy,
      runMutation: (fn: any, args: any) => t.mutation(fn, args),
    };

    // Sign up (stores Argon2id hash).
    const up = await runMut(ctx, {
      method: "POST",
      url: "https://dep.convex.site/api/auth/sign-up/email",
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ email: "argon@example.com", password: "password123", name: "Argon" }),
    });
    expect(up.status).toBe(200);

    // Sign in with Argon2id: only queries user + accounts once (no extra rehash findAccounts).
    querySpy.mockClear();
    const inArgon = await runMut(ctx, {
      method: "POST",
      url: "https://dep.convex.site/api/auth/sign-in/email",
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ email: "argon@example.com", password: "password123" }),
    });
    expect(inArgon.status).toBe(200);
    const accountQueries = querySpy.mock.calls.filter(([, a]) => a?.model === "account");
    expect(accountQueries).toHaveLength(1);
    expect(optionsSpy).toHaveBeenCalledTimes(1);

    // Replace stored password with a legacy scrypt hash and sign in -> upgrades to Argon2id.
    const legacy = await scryptHash("password123");
    await t.mutation((anyApi as any).store.update, {
      model: "account",
      where: [{ field: "providerId", operator: "eq", value: "credential" }],
      update: { password: legacy },
      indexed: [],
      unique: [],
    });
    const inLegacy = await runMut(ctx, {
      method: "POST",
      url: "https://dep.convex.site/api/auth/sign-in/email",
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ email: "argon@example.com", password: "password123" }),
    });
    expect(inLegacy.status).toBe(200);
    const upgraded = await t.query((anyApi as any).store.findOne, {
      model: "account",
      where: [{ field: "providerId", operator: "eq", value: "credential" }],
    });
    expect(upgraded.password.startsWith("$argon2id$")).toBe(true);
  });

  it("serves cookie-cached GET /get-session directly in httpAction and pre-counts rate limits before mutations", async () => {
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    const auth = createIronlatch(comp, {
      leakedPasswordCheck: false,
      argon2: false,
      options: () => ({
        baseURL: "https://dep.convex.site",
        secret: "test-secret-0123456789abcdef0123456789",
        emailAndPassword: { enabled: true },
        rateLimit: {
          enabled: true,
          customRules: { "/sign-in/email": { window: 60, max: 1 } },
        },
      }),
    });
    const fns = auth.functions();
    const http = httpRouter();
    auth.registerRoutes(http, {
      ironlatchQuery: "q" as any,
      ironlatchMutation: "m" as any,
      ironlatchAction: "a" as any,
    });

    const runQuery = vi.fn(async (fn: any, args: any) =>
      fn === "q"
        ? (fns.ironlatchQuery as any)._handler(innerCtx, args)
        : t.query(fn, args),
    );
    const runMutation = vi.fn(async (fn: any, args: any) =>
      fn === "m"
        ? (fns.ironlatchMutation as any)._handler(innerCtx, args)
        : t.mutation(fn, args),
    );
    const innerCtx = {
      auth: { signJwt: vi.fn(async () => "h.p.s") },
      runQuery: (fn: any, args: any) => t.query(fn, args),
      runMutation: (fn: any, args: any) => t.mutation(fn, args),
    };
    const httpCtx = { runQuery, runMutation, runAction: vi.fn() };

    const getHandler = (http.lookup("/api/auth/get-session", "GET")![0] as any)._handler;
    const postHandler = (http.lookup("/api/auth/sign-in/email", "POST")![0] as any)._handler;

    // 1. Unsigned GET /get-session is served directly in httpAction (0 runQuery calls).
    const r0: Response = await getHandler(httpCtx, new Request("https://dep.convex.site/api/auth/get-session"));
    expect(r0.status).toBe(200);
    expect(await r0.text()).toBe("null");
    expect(runQuery).not.toHaveBeenCalled();

    // 2. Sign up to get real session_token + session_data cookies.
    const upRes: Response = await postHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.1" },
        body: JSON.stringify({ email: "fast@example.com", password: "password123", name: "Fast" }),
      }),
    );
    expect(upRes.status).toBe(200);
    const cookies = upRes.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");

    // 3. Signed-in GET /get-session hits cookie cache directly in httpAction (0 runQuery calls!).
    runQuery.mockClear();
    const r1: Response = await getHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/get-session", { headers: { cookie: cookies } }),
    );
    expect(r1.status).toBe(200);
    expect((await r1.json()).user.email).toBe("fast@example.com");
    expect(runQuery).not.toHaveBeenCalled();

    // 4. disableCookieCache=true bypasses fast path and calls ironlatchQuery.
    const r2: Response = await getHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/get-session?disableCookieCache=true", {
        headers: { cookie: cookies },
      }),
    );
    expect(r2.status).toBe(200);
    expect(runQuery).toHaveBeenCalledTimes(1);

    // 5. POST /sign-in/email pre-counts rate limit once and runs ironlatchMutation ONCE (no Attempt-0 throw).
    runMutation.mockClear();
    const s1: Response = await postHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.2" },
        body: JSON.stringify({ email: "fast@example.com", password: "password123" }),
      }),
    );
    expect(s1.status).toBe(200);
    const mutCalls1 = runMutation.mock.calls.filter(([fn]) => fn === "m");
    expect(mutCalls1).toHaveLength(1);
    expect(mutCalls1[0]![1].granted).toHaveLength(1);

    // 6. Second sign-in within the 1/60s limit returns 429 WITHOUT calling ironlatchMutation at all!
    runMutation.mockClear();
    const s2: Response = await postHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.2" },
        body: JSON.stringify({ email: "fast@example.com", password: "password123" }),
      }),
    );
    expect(s2.status).toBe(429);
    expect(s2.headers.get("retry-after")).not.toBeNull();
    expect(runMutation.mock.calls.filter(([fn]) => fn === "m")).toHaveLength(0);

    // 7. Revoking the session in DB + calling ?disableCookieCache=true returns null immediately.
    await t.mutation((anyApi as any).store.deleteMany, { model: "session", where: [] });
    const rRevoked: Response = await getHandler(
      httpCtx,
      new Request("https://dep.convex.site/api/auth/get-session?disableCookieCache=true", {
        headers: { cookie: cookies },
      }),
    );
    expect(rRevoked.status).toBe(200);
    expect(await rRevoked.text()).toBe("null");
  });

  it("evicts a pooled instance if Better Auth init fails, and isolates overlapping action calls", async () => {
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    let initAttempts = 0;
    const auth = createIronlatch(comp, {
      leakedPasswordCheck: false,
      argon2: false,
      options: () => ({
        baseURL: "https://dep.convex.site",
        secret: "test-secret-0123456789abcdef0123456789",
        emailAndPassword: { enabled: true },
        rateLimit: { enabled: false },
        plugins: [
          {
            id: "flaky-init",
            init: async () => {
              if (++initAttempts === 1) throw new Error("transient init failure");
            },
          },
        ],
      }),
    });
    const fns = auth.functions();
    const runQ = (fns.ironlatchQuery as any)._handler;
    const runA = (fns.ironlatchAction as any)._handler;
    const ctx = {
      auth: { signJwt: vi.fn() },
      runQuery: (fn: any, args: any) => t.query(fn, args),
      runMutation: (fn: any, args: any) => t.mutation(fn, args),
    };

    // First query fails during plugin init -> rejected $context must be evicted.
    await expect(
      runQ(ctx, {
        method: "GET",
        url: "https://dep.convex.site/api/auth/get-session",
        headers: [],
        body: null,
      }),
    ).rejects.toThrow("transient init failure");

    // Next query builds a fresh instance and succeeds!
    const ok = await runQ(ctx, {
      method: "GET",
      url: "https://dep.convex.site/api/auth/get-session",
      headers: [],
      body: null,
    });
    expect(ok.status).toBe(200);

    // Overlapping concurrent action runs stay isolated (each uses its own instance).
    const [a1, a2] = await Promise.all([
      runA(ctx, { method: "GET", url: "https://dep.convex.site/api/auth/ok", headers: [], body: null }),
      runA(ctx, { method: "GET", url: "https://dep.convex.site/api/auth/get-session", headers: [], body: null }),
    ]);
    expect(a1.status).toBe(200);
    expect(a2.status).toBe(200);
  });

  it("does not rate-limit-count disabledPaths in the pre-probe and guards read cache against concurrent writes and bigint", async () => {
    const t = convexTest(schema, modules);
    const comp = { store: (anyApi as any).store } as any;
    const auth = createIronlatch(comp, {
      leakedPasswordCheck: false,
      argon2: false,
      options: () => ({
        baseURL: "https://dep.convex.site",
        secret: "test-secret-0123456789abcdef0123456789",
        emailAndPassword: { enabled: true },
        disabledPaths: ["/sign-up/email"],
        rateLimit: { enabled: true },
      }),
    });
    const fns = auth.functions();
    const http = httpRouter();
    auth.registerRoutes(http, {
      ironlatchQuery: "q" as any,
      ironlatchMutation: "m" as any,
      ironlatchAction: "a" as any,
    });
    const innerCtx = {
      auth: { signJwt: vi.fn() },
      runQuery: (fn: any, args: any) => t.query(fn, args),
      runMutation: (fn: any, args: any) => t.mutation(fn, args),
    };
    const runMutation = vi.fn(async (fn: any, args: any) =>
      fn === "m" ? (fns.ironlatchMutation as any)._handler(innerCtx, args) : t.mutation(fn, args),
    );
    const postHandler = (http.lookup("/api/auth/sign-up/email", "POST")![0] as any)._handler;
    const res: Response = await postHandler(
      { runQuery: vi.fn(), runMutation, runAction: vi.fn() },
      new Request("https://dep.convex.site/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.9" },
        body: JSON.stringify({ email: "x@y.com", password: "password123", name: "X" }),
      }),
    );
    expect(res.status).toBe(404);
    // Neither probe nor mutation should have hit component.store.rateLimit for a disabled path.
    expect(runMutation.mock.calls.filter(([fn]) => fn === comp.store.rateLimit)).toHaveLength(0);

    // Concurrent read + write in one mutation: read started before write must not cache stale row.
    let releaseRead!: () => void;
    const gate = new Promise<void>((r) => (releaseRead = r));
    let call = 0;
    const caller: StoreCaller = {
      query: vi.fn(async (_fn, _args) => {
        if (call++ === 0) {
          await gate;
          return { id: "u1", name: "Stale" };
        }
        return { id: "u1", name: "Fresh" };
      }),
      mutation: vi.fn(async () => ({ id: "u1", name: "Fresh" })),
    };
    const db = ironlatchAdapter(caller, new RequestState("mutation"))({});
    const pendingRead = db.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: "u1" }] });
    await db.update({ model: "user", where: [{ field: "id", value: "u1" }], update: { name: "Fresh" } });
    releaseRead();
    expect((await pendingRead)?.name).toBe("Stale");
    // Next read must NOT receive the stale pre-write value from cache.
    expect((await db.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: "u1" }] }))?.name).toBe("Fresh");
    // Bigint in where clause does not throw in cache key serialization.
    await expect(
      db.findOne({ model: "user", where: [{ field: "id", value: 123n as any }] }),
    ).resolves.toBeDefined();
  });
});

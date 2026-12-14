import { anyApi, httpRouter } from "convex/server";
import { convexTest } from "convex-test";
import { afterEach, describe, expect, it, vi } from "vitest";
import schema from "../src/component/schema";
import { toResponse } from "../src/server/http";
import { createIronlatch, isOriginTrusted } from "../src/server/ironlatch";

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
});

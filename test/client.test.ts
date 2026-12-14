import { afterEach, describe, expect, it, vi } from "vitest";
import { createConvexTokens } from "../src/client";
import { authProxy, getToken } from "../src/proxy";
import { applyTrustedProxy, type SerializedRequest } from "../src/server/http";

const b64url = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const jwt = (sid: string, expSeconds: number) =>
  `${b64url({ alg: "ES256" })}.${b64url({ sub: "u", sid, exp: Math.floor(Date.now() / 1000) + expSeconds })}.sig`;

const decodeSid = (token: string | null) => {
  if (!token) return null;
  const part = token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(part.padEnd(Math.ceil(part.length / 4) * 4, "="))).sid;
};

function fakeAuth(tokens: (string | null)[]) {
  const $fetch = vi.fn(async () => {
    const token = tokens.shift() ?? null;
    return token ? { data: { token }, error: null } : { data: null, error: { status: 401 } };
  });
  return { $fetch };
}

describe("createConvexTokens", () => {
  it("reuses a token for its own session and refetches when forced", async () => {
    const auth = fakeAuth([jwt("s1", 900), jwt("s1", 900)]);
    const fetchFor = createConvexTokens(auth).forSession("s1");
    const a = await fetchFor();
    expect(await fetchFor()).toBe(a);
    expect(auth.$fetch).toHaveBeenCalledTimes(1);
    const b = await fetchFor({ forceRefreshToken: true });
    expect(auth.$fetch).toHaveBeenCalledTimes(2);
    expect(b).not.toBeNull();
  });

  it("never hands one session's token to another", async () => {
    const auth = fakeAuth([jwt("s1", 900), jwt("s2", 900)]);
    const tokens = createConvexTokens(auth);
    const first = await tokens.forSession("s1")();
    const second = await tokens.forSession("s2")();
    expect(second).not.toBe(first);
    expect(auth.$fetch).toHaveBeenCalledTimes(2);
  });

  it("uses the server-rendered token while the session loads, and refetches near expiry", async () => {
    const seeded = jwt("s1", 900);
    const auth = fakeAuth([jwt("s1", 900)]);
    const tokens = createConvexTokens(auth, { initialToken: seeded });
    expect(await tokens.forSession(null)()).toBe(seeded);
    expect(await tokens.forSession("s1")()).toBe(seeded);
    expect(auth.$fetch).not.toHaveBeenCalled();

    const stale = createConvexTokens(fakeAuth([]), { initialToken: jwt("s1", 10) });
    expect(await stale.forSession("s1")()).toBeNull();
  });

  it("never reuses a token once signed out, even while a refetch is pending", async () => {
    // A was server rendered, used, then signed out; the cookie is gone.
    const auth = fakeAuth([null]);
    const tokens = createConvexTokens(auth, { initialToken: jwt("sA", 900) });
    expect(await tokens.forSession("sA")()).not.toBeNull();
    tokens.dropSeed();
    tokens.clear();
    expect(await tokens.forSession(null)()).toBeNull();
    expect(auth.$fetch).toHaveBeenCalledTimes(1);
  });

  it("stops standing in with the seed once the session has loaded", async () => {
    const auth = fakeAuth([null]);
    const tokens = createConvexTokens(auth, { initialToken: jwt("sA", 900) });
    tokens.dropSeed();
    expect(await tokens.forSession(null)()).toBeNull();
  });

  it("does not hand a session a token from a request sent with the previous cookie", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let calls = 0;
    const auth = {
      $fetch: vi.fn(async () => {
        // The first request carries A's cookie and is slow; later ones carry B's.
        const first = calls++ === 0;
        if (first) await gate;
        return { data: { token: jwt(first ? "sA" : "sB", 900) }, error: null };
      }),
    };
    const tokens = createConvexTokens(auth);
    const forA = tokens.forSession("sA")({ forceRefreshToken: true }); // in flight with A's cookie
    const forB = tokens.forSession("sB")(); // the account switched meanwhile
    release();
    expect(decodeSid(await forA)).toBe("sA");
    expect(decodeSid(await forB)).toBe("sB");
  });

  it("shares one request between concurrent callers and returns null when signed out", async () => {
    const auth = fakeAuth([jwt("s1", 900)]);
    const fetchFor = createConvexTokens(auth).forSession("s1");
    const [a, b] = await Promise.all([fetchFor(), fetchFor()]);
    expect(a).toBe(b);
    expect(auth.$fetch).toHaveBeenCalledTimes(1);
    expect(await createConvexTokens(fakeAuth([null])).forSession("s9")()).toBeNull();
  });

  it("reports hasSeed accurately and decodes UTF-8 JWT claims", async () => {
    const valid = createConvexTokens(fakeAuth([]), { initialToken: jwt("s1", 900) });
    expect(valid.hasSeed()).toBe(true);
    valid.dropSeed();
    expect(valid.hasSeed()).toBe(false);

    // Near-expiry seed is still structurally valid (avoids SSR hydration
    // mismatch), while forSession still refuses to send it without refreshing.
    const nearExpiry = createConvexTokens(fakeAuth([null]), { initialToken: jwt("s1", 10) });
    expect(nearExpiry.hasSeed()).toBe(true);
    expect(await nearExpiry.forSession(null)()).toBeNull();
    expect(createConvexTokens(fakeAuth([]), { initialToken: "not-a-jwt" }).hasSeed()).toBe(false);

    // UTF-8 payload claim (e.g. non-ASCII user metadata) decodes cleanly.
    const bytes = new TextEncoder().encode(
      JSON.stringify({ sub: "u", sid: "s-utf8", name: "Åsa 日本語", exp: Math.floor(Date.now() / 1000) + 900 }),
    );
    const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const utf8Jwt = `${b64url({ alg: "ES256" })}.${b64}.sig`;
    const t = createConvexTokens(fakeAuth([]), { initialToken: utf8Jwt });
    expect(t.hasSeed()).toBe(true);
    expect(await t.forSession("s-utf8")()).toBe(utf8Jwt);
  });
});

describe("applyTrustedProxy", () => {
  const req = (headers: string[][]): SerializedRequest => ({ method: "POST", url: "https://x/api/auth/a", headers, body: null });
  const xff = (r: SerializedRequest) => r.headers.filter(([k]) => k === "x-forwarded-for").map(([, v]) => v);

  it("takes the forwarded IP and host from a proxy that knows the secret", () => {
    const r = req([
      ["x-forwarded-for", "10.0.0.1"],
      ["x-forwarded-host", "dep.convex.site"],
      ["x-ironlatch-proxy", "s3cret"],
      ["x-ironlatch-client-ip", "203.0.113.7"],
      ["x-ironlatch-forwarded-host", "app.example"],
      ["x-ironlatch-forwarded-proto", "https"],
    ]);
    applyTrustedProxy(r, "s3cret");
    expect(xff(r)).toEqual(["203.0.113.7"]);
    expect(r.headers.filter(([k]) => k === "x-forwarded-host")).toEqual([["x-forwarded-host", "app.example"]]);
    expect(r.headers.filter(([k]) => k === "x-forwarded-proto")).toEqual([["x-forwarded-proto", "https"]]);
    expect(r.headers.some(([k]) => k!.startsWith("x-ironlatch-"))).toBe(false);
  });

  it("ignores and strips the claim otherwise", () => {
    for (const secret of ["other", undefined]) {
      const r = req([["x-forwarded-for", "10.0.0.1"], ["x-ironlatch-proxy", "s3cret"], ["x-ironlatch-client-ip", "203.0.113.7"]]);
      applyTrustedProxy(r, secret);
      expect(xff(r)).toEqual(["10.0.0.1"]);
      expect(r.headers.some(([k]) => k!.startsWith("x-ironlatch-"))).toBe(false);
    }
  });
});

describe("authProxy", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("forwards to the deployment and drops headers that no longer apply", async () => {
    const seen: { url: string; headers: Headers }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        seen.push({ url, headers: new Headers(init.headers) });
        const headers = new Headers({ "content-encoding": "gzip", "content-type": "application/json" });
        headers.append("set-cookie", "a=1; Path=/; HttpOnly");
        headers.append("set-cookie", "b=2; Path=/; HttpOnly");
        return new Response("{}", { status: 200, headers });
      }),
    );
    const proxy = authProxy({ convexSiteUrl: "https://dep.convex.site/", proxySecret: "s3cret" });
    const res = await proxy(
      new Request("https://app.example/api/auth/get-session?x=1", {
        // The visitor wrote 6.6.6.6; the load balancer appended the real IP.
        headers: {
          cookie: "c=1",
          "accept-encoding": "zstd",
          "x-forwarded-for": "6.6.6.6, 203.0.113.7",
          "x-ironlatch-client-ip": "6.6.6.6",
        },
      }),
    );
    expect(seen[0]!.url).toBe("https://dep.convex.site/api/auth/get-session?x=1");
    expect(seen[0]!.headers.get("x-ironlatch-client-ip")).toBe("203.0.113.7");
    expect(seen[0]!.headers.get("x-ironlatch-proxy")).toBe("s3cret");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-host")).toBe("app.example");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-proto")).toBe("https");
    expect(seen[0]!.headers.get("cookie")).toBe("c=1");
    expect(seen[0]!.headers.get("accept-encoding")).toBeNull();
    expect(res.headers.get("content-encoding")).toBeNull();
    expect(res.headers.getSetCookie()).toHaveLength(2);

    expect((await proxy(new Request("https://app.example/other"))).status).toBe(404);

    // Without a secret, nothing a visitor sends as x-ironlatch-* gets through.
    await authProxy({ convexSiteUrl: "https://dep.convex.site" })(
      new Request("https://app.example/api/auth/get-session", {
        headers: { "x-ironlatch-proxy": "guess", "x-ironlatch-client-ip": "6.6.6.6" },
      }),
    );
    expect([...seen[1]!.headers.keys()].filter((k) => k.startsWith("x-ironlatch-"))).toEqual([]);
  });

  it("getToken asks the deployment with the request's cookies and respects trustForwardedHost", async () => {
    const seen: Headers[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        const h = new Headers(init.headers);
        seen.push(h);
        if (h.get("cookie") === "s=badjson") return new Response("not json", { status: 200 });
        return h.get("cookie") === "s=1"
          ? Response.json({ token: "t" })
          : new Response(null, { status: 401 });
      }),
    );
    const opts = { convexSiteUrl: "https://dep.convex.site", proxySecret: "s3cret" };
    // Default (trustForwardedHost off): ignores spoofed x-forwarded-host/proto.
    expect(
      await getToken(
        {
          headers: new Headers({
            cookie: "s=1",
            host: "real.example.com",
            "x-forwarded-host": "attacker.vercel.app",
            "x-forwarded-proto": "http",
            "x-forwarded-for": "6.6.6.6, 203.0.113.7, ",
          }),
        },
        opts,
      ),
    ).toBe("t");
    expect(seen[0]!.get("x-ironlatch-forwarded-host")).toBe("real.example.com");
    expect(seen[0]!.get("x-ironlatch-forwarded-proto")).toBeNull();
    expect(seen[0]!.get("x-ironlatch-client-ip")).toBe("203.0.113.7");

    // Opt-in trustForwardedHost: uses proxy's forwarded host/proto.
    expect(
      await getToken(
        {
          headers: new Headers({
            cookie: "s=1",
            host: "localhost:3000",
            "x-forwarded-host": "app.example.com",
            "x-forwarded-proto": "https",
          }),
        },
        { ...opts, trustForwardedHost: true },
      ),
    ).toBe("t");
    expect(seen[1]!.get("x-ironlatch-forwarded-host")).toBe("app.example.com");
    expect(seen[1]!.get("x-ironlatch-forwarded-proto")).toBe("https");

    expect(await getToken({ headers: new Headers({ cookie: "s=2" }) }, opts)).toBeNull();
    expect(await getToken({ headers: new Headers({ cookie: "s=badjson" }) }, opts)).toBeNull();
    expect(await getToken({ headers: new Headers() }, opts)).toBeNull();
  });

  it("ignores spoofed x-forwarded-host by default, honors trustForwardedHost when opted in, and rejects .convex.cloud", async () => {
    const seen: { url: string; headers: Headers; body: unknown }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        seen.push({ url, headers: new Headers(init.headers), body: init.body });
        return new Response(null, { status: 204 });
      }),
    );
    const defaultProxy = authProxy({
      convexSiteUrl: "https://dep.convex.site/",
      basePath: "/api/auth/",
      proxySecret: "s3cret",
    });
    // Default: client-supplied x-forwarded-host/proto cannot spoof request.url.
    await defaultProxy(
      new Request("https://app.example/api/auth/session", {
        method: "DELETE",
        headers: {
          "x-forwarded-host": "attacker.vercel.app",
          "x-forwarded-proto": "http",
        },
      }),
    );
    expect(seen[0]!.url).toBe("https://dep.convex.site/api/auth/session");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-host")).toBe("app.example");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-proto")).toBe("https");
    expect(seen[0]!.body).toBeUndefined();

    // Explicit opt-in behind a reverse proxy that strips/overwrites x-forwarded-*.
    const trustedProxy = authProxy({
      convexSiteUrl: "https://dep.convex.site/",
      basePath: "/api/auth/",
      proxySecret: "s3cret",
      trustForwardedHost: true,
    });
    await trustedProxy(
      new Request("http://localhost:3000/api/auth/session", {
        method: "DELETE",
        headers: {
          "x-forwarded-host": "evil.test, myapp.com",
          "x-forwarded-proto": "http, https",
        },
      }),
    );
    expect(seen[1]!.headers.get("x-ironlatch-forwarded-host")).toBe("myapp.com");
    expect(seen[1]!.headers.get("x-ironlatch-forwarded-proto")).toBe("https");

    // Passing .convex.cloud instead of .convex.site fails loudly with guidance.
    await expect(
      authProxy({ convexSiteUrl: "https://dep.convex.cloud" })(
        new Request("https://app.example/api/auth/get-session"),
      ),
    ).rejects.toThrow(/\.convex\.site/);
  });
});

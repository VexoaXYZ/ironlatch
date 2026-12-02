import { afterEach, describe, expect, it, vi } from "vitest";
import { createConvexTokens } from "../src/client";
import { authProxy, getToken } from "../src/proxy";
import { applyTrustedProxy, type SerializedRequest } from "../src/server/http";

const b64url = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const jwt = (sid: string, expSeconds: number) =>
  `${b64url({ alg: "ES256" })}.${b64url({ sub: "u", sid, exp: Math.floor(Date.now() / 1000) + expSeconds })}.sig`;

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

  it("shares one request between concurrent callers and returns null when signed out", async () => {
    const auth = fakeAuth([jwt("s1", 900)]);
    const fetchFor = createConvexTokens(auth).forSession("s1");
    const [a, b] = await Promise.all([fetchFor(), fetchFor()]);
    expect(a).toBe(b);
    expect(auth.$fetch).toHaveBeenCalledTimes(1);
    expect(await createConvexTokens(fakeAuth([null])).forSession("s9")()).toBeNull();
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
        headers: { cookie: "c=1", "x-forwarded-for": "203.0.113.7, 10.0.0.1", "x-ironlatch-client-ip": "6.6.6.6" },
      }),
    );
    expect(seen[0]!.url).toBe("https://dep.convex.site/api/auth/get-session?x=1");
    expect(seen[0]!.headers.get("x-ironlatch-client-ip")).toBe("203.0.113.7");
    expect(seen[0]!.headers.get("x-ironlatch-proxy")).toBe("s3cret");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-host")).toBe("app.example");
    expect(seen[0]!.headers.get("x-ironlatch-forwarded-proto")).toBe("https");
    expect(seen[0]!.headers.get("cookie")).toBe("c=1");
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

  it("getToken asks the deployment with the request's cookies", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) =>
        new Headers(init.headers).get("cookie") === "s=1"
          ? Response.json({ token: "t" })
          : new Response(null, { status: 401 }),
      ),
    );
    const opts = { convexSiteUrl: "https://dep.convex.site" };
    expect(await getToken({ headers: new Headers({ cookie: "s=1" }) }, opts)).toBe("t");
    expect(await getToken({ headers: new Headers({ cookie: "s=2" }) }, opts)).toBeNull();
    expect(await getToken({ headers: new Headers() }, opts)).toBeNull();
  });
});

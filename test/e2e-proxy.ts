/**
 * Behind an app's proxy every visitor reaches Convex from the proxy's IP. With
 * IRONLATCH_PROXY_SECRET set on both sides, the deployment rate limits by the
 * IP the proxy forwards; without the secret, a forwarded IP is ignored.
 *
 * Run: IRONLATCH_PROXY_SECRET=<same as deployment> bun test/e2e-proxy.ts [app-url]
 * With an app URL (a running example), the last check goes through its proxy.
 * Uses /is-username-available, limited to 3 per 60 s in example/convex/auth.ts.
 */
import { readFileSync } from "node:fs";
import { authProxy } from "../src/proxy";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;
const SECRET = process.env.IRONLATCH_PROXY_SECRET!;
const APP = process.argv[2];
let failures = 0;
const check = (label: string, ok: boolean, detail: unknown = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}  ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
  if (!ok) failures++;
};

// A distinct IP per run, so runs do not share buckets.
const octet = () => 1 + Math.floor(Math.random() * 250);
const ip = () => `198.51.${octet()}.${octet()}`;

const ask = (headers: Record<string, string>, base = SITE) =>
  fetch(`${base}/api/auth/is-username-available`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "http://localhost:3000", ...headers },
    body: JSON.stringify({ username: `u${Date.now()}` }),
  }).then((r) => r.status);

const burst = async (n: number, headers: () => Record<string, string>, base?: string) => {
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push(await ask(headers(), base));
  return out;
};

// 1. A proxy that knows the secret: each forwarded IP gets its own bucket.
const a = ip();
const first = await burst(4, () => ({ "x-ironlatch-proxy": SECRET, "x-ironlatch-client-ip": a }));
check("forwarded IP is limited on its own", first.slice(0, 3).every((s) => s === 200) && first[3] === 429, first);
const other = await burst(1, () => ({ "x-ironlatch-proxy": SECRET, "x-ironlatch-client-ip": ip() }));
check("another forwarded IP is not", other[0] === 200, other);

// 2. Without the secret the claimed IP is ignored: rotating it does not escape
// the caller's own bucket (this machine's IP).
const spoofed = await burst(5, () => ({ "x-ironlatch-proxy": "wrong", "x-ironlatch-client-ip": ip() }));
check("forwarded IP ignored without the secret", spoofed.includes(429), spoofed);
const bare = await burst(4, () => ({ "x-ironlatch-client-ip": ip() }));
check("and without any proxy header", bare.includes(429), bare);

// 3. The real proxy code, in process: distinct visitors stay distinct.
const proxy = authProxy({ convexSiteUrl: SITE, proxySecret: SECRET });
const viaProxy = (visitor: string) =>
  proxy(
    new Request("http://app.test/api/auth/is-username-available", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:3000", "x-forwarded-for": visitor },
      body: JSON.stringify({ username: `u${Date.now()}` }),
    }),
  ).then((r) => r.status);
const v = ip();
const mine: number[] = [];
for (let i = 0; i < 4; i++) mine.push(await viaProxy(v));
const yours = await viaProxy(ip());
check("authProxy forwards each visitor's IP", mine[3] === 429 && mine.slice(0, 3).every((s) => s === 200) && yours === 200, { mine, yours });

// 4. Through a running example app's proxy route, as if behind a load
// balancer that appends the real IP: the visitor rotates the entry they
// control, which must not buy a fresh bucket.
if (APP) {
  const w = ip();
  const app = await burst(4, () => ({ "x-forwarded-for": `${ip()}, ${w}` }), APP);
  const next = await burst(1, () => ({ "x-forwarded-for": `${ip()}, ${ip()}` }), APP);
  check(`${APP} limits by the IP the load balancer added`, app[3] === 429 && app.slice(0, 3).every((s) => s === 200) && next[0] === 200, { app, next });
}

// 5. A redirect flow through the app: OAuth callbacks must come back to the
// app's origin, so the session cookie lands there.
if (APP) {
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const i = pair!.indexOf("=");
      jar.set(pair!.slice(0, i), pair!.slice(i + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const addr = `proxy-oauth+${Date.now()}@example.com`;
  const start = await fetch(`${APP}/api/auth/sign-in/social`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: APP },
    body: JSON.stringify({ provider: "mock", callbackURL: `${APP}/after-oauth` }),
  });
  keep(start);
  const authorize = new URL(((await start.json()) as { url: string }).url);
  const redirectUri = authorize.searchParams.get("redirect_uri") ?? "";
  check("OAuth redirect_uri points at the app", redirectUri.startsWith(`${APP}/api/auth/`), redirectUri);
  authorize.searchParams.set("login_hint", addr);
  const idp = await fetch(authorize, { redirect: "manual" });
  const callback = idp.headers.get("location")!;
  const back = await fetch(callback, { headers: { cookie: cookie() }, redirect: "manual" });
  keep(back);
  check("callback through the app redirects to it", back.status === 302 && back.headers.get("location") === `${APP}/after-oauth`, `${back.status} ${back.headers.get("location")}`);
  const session = (await (await fetch(`${APP}/api/auth/get-session`, { headers: { cookie: cookie() } })).json()) as {
    user?: { email?: string };
  } | null;
  check("signed in on the app's origin", session?.user?.email === addr, session?.user?.email);
  const tokenRes = await fetch(`${APP}/api/auth/convex/token`, { headers: { cookie: cookie() } });
  const token = await tokenRes.json();
  check(
    "Convex token through the app (no-store)",
    typeof (token as { token?: unknown }).token === "string" && tokenRes.headers.get("cache-control") === "no-store",
    tokenRes.headers.get("cache-control"),
  );
  // Signed-in SSR page render sees the authenticated user (proves getToken() + proxy headers + React.cache).
  const ssrHtml = await (await fetch(APP, { headers: { cookie: cookie() } })).text();
  if (ssrHtml.includes('data-testid="ssr"')) {
    const match = ssrHtml.match(/data-testid="ssr">([^<]+)</);
    check("SSR sees signed-in user", !!match && match[1] !== "nobody", match?.[1]);
  }
}

process.exit(failures ? 1 : 0);

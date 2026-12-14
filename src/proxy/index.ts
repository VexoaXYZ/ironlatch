/**
 * Server side of a web app: serve Better Auth from your own origin by
 * proxying `/api/auth/*` to the Convex deployment, and mint Convex tokens
 * while server rendering. Works in any runtime with `fetch` and `Request`.
 *
 * Why a proxy: session cookies set by your own origin are first-party and
 * httpOnly, so they survive third-party cookie blocking and never reach
 * page scripts.
 */

/** Anything with get, such as Headers or Next's ReadonlyHeaders. */
export type HeadersLike = { get(name: string): string | null };

export type ProxyOptions = {
  /** `https://<deployment>.convex.site`. Default: `CONVEX_SITE_URL`, then `NEXT_PUBLIC_CONVEX_SITE_URL`, then `VITE_CONVEX_SITE_URL`. */
  convexSiteUrl?: string;
  /** Where Better Auth is mounted, on both sides. Default "/api/auth". */
  basePath?: string;
  /**
   * Shared with the deployment's `IRONLATCH_PROXY_SECRET`. Convex sees every
   * proxied request coming from this server, so without it all users share
   * one IP for rate limiting. With it, the deployment trusts the client IP
   * this proxy forwards. Default: `IRONLATCH_PROXY_SECRET`.
   */
  proxySecret?: string;
  /**
   * The visitor's IP. Default: the last `x-forwarded-for` entry (the one the
   * proxy or load balancer in front of your app added), then `x-real-ip`.
   * If nothing in front of your app sets `x-forwarded-for` (say, `next start`
   * exposed directly), visitors control it, so pass your platform's own
   * header here instead (for example `cf-connecting-ip` behind Cloudflare).
   */
  clientIp?: (request: { headers: HeadersLike }) => string | null;
  /**
   * Trust `x-forwarded-host` and `x-forwarded-proto` from a reverse proxy in
   * front of this app when naming the app's public origin to Convex. Off by
   * default (uses `request.url` / `host`) because proxies such as nginx pass
   * client-supplied `x-forwarded-host` headers through untouched unless
   * explicitly overwritten. Only enable when your proxy guarantees those
   * headers cannot come from visitors.
   */
  trustForwardedHost?: boolean;
};

const env = (name: string) =>
  (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env?.[name];

function lastHeader(headers: HeadersLike, name: string): string | null {
  return headers.get(name)?.split(",").map((s) => s.trim()).filter(Boolean).at(-1) ?? null;
}

function forwardedOrigin(headers: HeadersLike, url: URL | undefined, trustForwarded: boolean) {
  const host =
    (trustForwarded ? lastHeader(headers, "x-forwarded-host") : null) ||
    url?.host ||
    headers.get("host")?.trim() ||
    null;
  const rawProto = trustForwarded ? lastHeader(headers, "x-forwarded-proto")?.toLowerCase() : null;
  const proto =
    rawProto === "http" || rawProto === "https"
      ? rawProto
      : url?.protocol.replace(":", "") || null;
  return { host, proto };
}

function settings(opts: ProxyOptions) {
  const site =
    opts.convexSiteUrl ??
    env("CONVEX_SITE_URL") ??
    env("NEXT_PUBLIC_CONVEX_SITE_URL") ??
    env("VITE_CONVEX_SITE_URL");
  if (!site) throw new Error("ironlatch: set convexSiteUrl or CONVEX_SITE_URL");
  const normalized = site.replace(/\/+$/, "");
  if (normalized.endsWith(".convex.cloud")) {
    throw new Error(
      `ironlatch: convexSiteUrl must be your Convex site URL (.convex.site), not ${normalized}`,
    );
  }
  return {
    site: normalized,
    basePath: (opts.basePath ?? "/api/auth").replace(/\/+$/, ""),
    secret: opts.proxySecret ?? env("IRONLATCH_PROXY_SECRET"),
    trustForwardedHost: opts.trustForwardedHost === true,
    clientIp:
      opts.clientIp ??
      // The last entry is the one the nearest proxy added; earlier ones can
      // come from the visitor.
      ((r: { headers: HeadersLike }) =>
        lastHeader(r.headers, "x-forwarded-for") || r.headers.get("x-real-ip")?.trim() || null),
  };
}

// Hop-by-hop headers, ones fetch() recomputes, and ironlatch's own (a visitor
// must never be able to send those through).
// accept-encoding goes too: fetch() negotiates and decodes what it supports.
const DROP_REQUEST = ["host", "connection", "keep-alive", "transfer-encoding", "content-length", "accept-encoding"];
// fetch() already decoded the body, so its encoding and length no longer apply.
const DROP_RESPONSE = ["content-encoding", "content-length", "transfer-encoding", "connection"];

function forwardHeaders(from: Headers, s: ReturnType<typeof settings>, request: { headers: Headers; url: string }) {
  const headers = new Headers(from);
  for (const h of DROP_REQUEST) headers.delete(h);
  for (const h of [...headers.keys()]) if (h.startsWith("x-ironlatch-")) headers.delete(h);
  if (s.secret) {
    // Convex replaces x-forwarded-*, so these carry the visitor's IP and this
    // app's host; the deployment trusts them only with the secret.
    const { host, proto } = forwardedOrigin(request.headers, new URL(request.url), s.trustForwardedHost);
    headers.set("x-ironlatch-proxy", s.secret);
    if (host) headers.set("x-ironlatch-forwarded-host", host);
    if (proto) headers.set("x-ironlatch-forwarded-proto", proto);
    const ip = s.clientIp(request);
    if (ip) headers.set("x-ironlatch-client-ip", ip);
  }
  return headers;
}

/** A `(Request) => Response` handler for every method under `basePath`. */
export function authProxy(opts: ProxyOptions = {}) {
  return async (request: Request): Promise<Response> => {
    const s = settings(opts);
    const url = new URL(request.url);
    if (!url.pathname.startsWith(`${s.basePath}/`)) return new Response(null, { status: 404 });
    let body: ArrayBuffer | undefined;
    if (request.method !== "GET" && request.method !== "HEAD") {
      const buf = await request.arrayBuffer();
      if (buf.byteLength > 0) body = buf;
    }
    const res = await fetch(`${s.site}${url.pathname}${url.search}`, {
      method: request.method,
      headers: forwardHeaders(request.headers, s, request),
      body,
      redirect: "manual",
    });
    const headers = new Headers(res.headers);
    for (const h of DROP_RESPONSE) headers.delete(h);
    return new Response(res.status === 204 || res.status === 304 ? null : res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  };
}

/**
 * The Convex token for the session in an incoming request's cookies, or
 * null. For server rendering: pass it to `fetchQuery`/`preloadQuery`, and to
 * `IronlatchProvider` as `initialToken`.
 */
export async function getToken(
  request: { headers: HeadersLike; url?: string },
  opts: ProxyOptions = {},
): Promise<string | null> {
  const cookie = request.headers.get("cookie");
  if (!cookie) return null;
  const s = settings(opts);
  const headers = new Headers({ cookie });
  if (s.secret) {
    const url = request.url ? new URL(request.url) : undefined;
    const { host, proto } = forwardedOrigin(request.headers, url, s.trustForwardedHost);
    headers.set("x-ironlatch-proxy", s.secret);
    if (host) headers.set("x-ironlatch-forwarded-host", host);
    if (proto) headers.set("x-ironlatch-forwarded-proto", proto);
    const ip = s.clientIp(request);
    if (ip) headers.set("x-ironlatch-client-ip", ip);
  }
  const res = await fetch(`${s.site}${s.basePath}/convex/token`, { headers });
  if (!res.ok) return null;
  try {
    const data = (await res.json()) as { token?: unknown };
    return typeof data.token === "string" ? data.token : null;
  } catch {
    return null;
  }
}

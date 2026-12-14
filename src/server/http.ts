import { v, type Infer } from "convex/values";

export const requestValidator = v.object({
  method: v.string(),
  url: v.string(),
  headers: v.array(v.array(v.string())),
  body: v.union(v.string(), v.null()),
  // Rate-limit keys the HTTP route already counted and allowed for this request.
  granted: v.optional(v.array(v.string())),
  // Function handle of `ironlatchTrigger`, for actions, which have no `ctx.db`.
  trigger: v.optional(v.string()),
});
export type SerializedRequest = Infer<typeof requestValidator>;

export type SerializedResponse = {
  status: number;
  headers: string[][];
  body: string;
};

export async function serializeRequest(request: Request): Promise<SerializedRequest> {
  const headers: string[][] = [];
  request.headers.forEach((value, key) => headers.push([key, value]));
  const body =
    request.method === "GET" || request.method === "HEAD" ? null : await request.text();
  return { method: request.method, url: request.url, headers, body };
}

function sameSecret(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Behind an app's own proxy (`ironlatch/proxy`), Convex sees the proxy's IP
 * for every visitor, so rate limits would be shared by all of them, and it
 * overwrites `x-forwarded-host` with its own. A proxy that proves it knows
 * `secret` may name the visitor's IP and the app's host and protocol instead
 * (the host only counts with a dynamic `baseURL` and
 * `advanced.trustedProxyHeaders`). The proxy headers are always stripped, so
 * nothing else can claim them.
 */
export function applyTrustedProxy(req: SerializedRequest, secret: string | undefined) {
  const get = (name: string) => req.headers.find(([k]) => k!.toLowerCase() === name)?.[1];
  const claimed = get("x-ironlatch-proxy");
  const forwarded = {
    "x-forwarded-for": get("x-ironlatch-client-ip"),
    "x-forwarded-host": get("x-ironlatch-forwarded-host"),
    "x-forwarded-proto": get("x-ironlatch-forwarded-proto"),
  };
  req.headers = req.headers.filter(([k]) => !k!.toLowerCase().startsWith("x-ironlatch-"));
  if (!secret || !claimed || !sameSecret(claimed, secret)) return;
  for (const [name, value] of Object.entries(forwarded)) {
    if (!value) continue;
    req.headers = req.headers.filter(([k]) => k!.toLowerCase() !== name);
    req.headers.push([name, value]);
  }
}

export function toRequest(req: SerializedRequest): Request {
  const headers = new Headers();
  for (const [k, val] of req.headers) headers.append(k!, val!);
  return new Request(req.url, { method: req.method, headers, body: req.body ?? undefined });
}

export async function serializeResponse(res: Response): Promise<SerializedResponse> {
  const headers: string[][] = [];
  res.headers.forEach((value, key) => {
    if (key !== "set-cookie") headers.push([key, value]);
  });
  const cookies =
    typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  for (const c of cookies) headers.push(["set-cookie", c]);
  return { status: res.status, headers, body: await res.text() };
}

export function toResponse(res: SerializedResponse, extra?: Headers): Response {
  const headers = new Headers();
  for (const [k, val] of res.headers) headers.append(k!, val!);
  extra?.forEach((val, k) => {
    if (k.toLowerCase() === "vary") {
      const existing = headers.get("vary");
      if (existing) {
        const seen = new Set(existing.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
        const added = val.split(",").map((s) => s.trim()).filter((s) => s && !seen.has(s.toLowerCase()));
        if (added.length > 0) headers.set("vary", `${existing}, ${added.join(", ")}`);
        return;
      }
    }
    headers.set(k, val);
  });
  const empty = res.status === 204 || res.status === 304 || (res.status >= 300 && res.status < 400 && res.body === "");
  return new Response(empty ? null : res.body, { status: res.status, headers });
}

/**
 * Next.js (App Router).
 *
 *   // app/api/auth/[...all]/route.ts
 *   export const { GET, POST, PUT, PATCH, DELETE } = authRouteHandlers();
 *
 *   // any server component, route handler or server action
 *   const token = await getToken();
 *   const data = await fetchQuery(api.x.y, {}, { token: token ?? undefined });
 */
import { headers } from "next/headers.js";
import * as React from "react";
import { authProxy, getToken as tokenFor, type ProxyOptions } from "../proxy/index.js";

export type { ProxyOptions } from "../proxy/index.js";

// Deduplicates repeated `getToken()` calls across layout, page and nested
// server components within one Next.js render.
const dedupe =
  typeof React.cache === "function"
    ? React.cache
    : <T extends (...args: any[]) => any>(fn: T) => fn;

const cachedDefaultToken = dedupe(async (): Promise<string | null> =>
  tokenFor({ headers: await headers() }),
);

/** Route handlers that serve Better Auth from this app's origin. */
export function authRouteHandlers(opts: ProxyOptions = {}) {
  const handler = authProxy(opts);
  return {
    GET: handler,
    POST: handler,
    PUT: handler,
    PATCH: handler,
    DELETE: handler,
    OPTIONS: handler,
  };
}

/** The Convex token for the current request's session, or null. */
export async function getToken(opts?: ProxyOptions): Promise<string | null> {
  if (!opts || Object.keys(opts).length === 0) return cachedDefaultToken();
  return tokenFor({ headers: await headers() }, opts);
}

/**
 * TanStack Start.
 *
 *   // src/routes/api/auth/$.ts
 *   export const Route = createFileRoute("/api/auth/$")({ server: { handlers: authRouteHandlers() } });
 *
 *   // in a server function
 *   const token = await getToken();
 */
import { getRequest } from "@tanstack/react-start/server";
import { authProxy, getToken as tokenFor, type ProxyOptions } from "../proxy/index.js";

export type { ProxyOptions } from "../proxy/index.js";

type Handler = (ctx: { request: Request }) => Promise<Response>;

/** Server route handlers that serve Better Auth from this app's origin. */
export function authRouteHandlers(opts: ProxyOptions = {}) {
  const proxy = authProxy(opts);
  const handler: Handler = ({ request }) => proxy(request);
  return { GET: handler, POST: handler, PUT: handler, PATCH: handler, DELETE: handler };
}

/** The Convex token for the current request's session, or null. Call it on the server. */
export async function getToken(opts: ProxyOptions = {}): Promise<string | null> {
  return tokenFor(getRequest(), opts);
}

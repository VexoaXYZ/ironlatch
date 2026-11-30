import { betterAuth } from "better-auth/minimal";
import type { GenericDatabaseWriter } from "convex/server";
import { genericAdapter } from "./adapter";

export const BASE = "http://localhost:3000";

export const makeAuth = (db: GenericDatabaseWriter<any>) =>
  betterAuth({
    baseURL: BASE,
    secret: "spike-only-secret-0123456789abcdef0123456789abcdef",
    database: genericAdapter(db),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    telemetry: { enabled: false },
    advanced: { disableCSRFCheck: true, disableOriginCheck: true },
  });

export async function runHandler(
  db: GenericDatabaseWriter<any>,
  method: string,
  path: string,
  body?: unknown,
  cookie?: string,
) {
  const auth = makeAuth(db);
  const headers: Record<string, string> = { origin: BASE };
  if (body) headers["content-type"] = "application/json";
  if (cookie) headers.cookie = cookie;
  const res = await auth.handler(
    new Request(`${BASE}/api/auth${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    }),
  );
  return {
    status: res.status,
    setCookie: res.headers.get("set-cookie"),
    body: await res.text(),
  };
}

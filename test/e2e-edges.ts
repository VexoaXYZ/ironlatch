/**
 * Phase "rollback" (run with IRONLATCH_TEST_FAIL_ACCOUNT=on on the deployment):
 *   sign-up fails while creating the account; the user row must not survive.
 * Phase "cors": preflight from trusted, wildcard and untrusted origins.
 * Run: bun test/e2e-edges.ts rollback|cors
 */
import { readFileSync } from "node:fs";
import { ConvexHttpClient } from "convex/browser";
import { api } from "../example/convex/_generated/api";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;
const convex = new ConvexHttpClient(env.match(/CONVEX_URL=(\S+)/)![1]!);
const phase = process.argv[2];
let failures = 0;
const check = (label: string, ok: boolean, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}  ${detail}`);
  if (!ok) failures++;
};

if (phase === "rollback") {
  const email = `rollback+${Date.now()}@example.com`;
  const res = await fetch(`${SITE}/api/auth/sign-up/email`, {
    method: "POST",
    headers: { origin: "http://localhost:5173", "content-type": "application/json" },
    body: JSON.stringify({ email, password: `rb-${crypto.randomUUID()}`, name: "Rollback" }),
  });
  check("sign-up fails", res.status >= 400, `${res.status} ${(await res.text()).slice(0, 100)}`);
  // The user trigger ran inside the failed transaction, so its row is gone too.
  const mirror = await convex.query(api.testing.mirrored, { email });
  check("no mirrored user left", mirror.length === 0, JSON.stringify(mirror));
  console.log(`EMAIL ${email}`);
}

if (phase === "cors") {
  const preflight = (origin: string) =>
    fetch(`${SITE}/api/auth/sign-in/email`, {
      method: "OPTIONS",
      headers: {
        origin,
        "access-control-request-method": "POST",
        "access-control-request-headers": "content-type",
      },
    });
  const listed = await preflight("http://localhost:5173");
  check("listed origin allowed", listed.status === 204 && listed.headers.get("access-control-allow-origin") === "http://localhost:5173", `${listed.status}`);
  const wild = await preflight("https://app.ironlatch.dev");
  check("wildcard origin allowed", wild.status === 204 && wild.headers.get("access-control-allow-credentials") === "true", `${wild.status}`);
  const evil = await preflight("https://evil.example.com");
  check("untrusted origin refused", evil.status === 403 && !evil.headers.get("access-control-allow-origin"), `${evil.status}`);
  const sneaky = await preflight("https://ironlatch.dev.evil.com");
  check("lookalike origin refused", sneaky.status === 403, `${sneaky.status}`);
  const opaque = await preflight("null");
  check("null origin refused", opaque.status === 403, `${opaque.status}`);
}

process.exit(failures ? 1 : 0);

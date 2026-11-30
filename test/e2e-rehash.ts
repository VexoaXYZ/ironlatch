/**
 * Phase "signup": create a user while IRONLATCH_ARGON=off (Better Auth scrypt).
 * Phase "signin": sign in with Argon2id enabled; the hash must be upgraded.
 * Run: bun test/e2e-rehash.ts signup|signin <email>
 */
import { readFileSync } from "node:fs";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;
const [phase, email] = process.argv.slice(2);
const password = "rehash-test-password-7f3a";

const path = phase === "signup" ? "/sign-up/email" : "/sign-in/email";
const res = await fetch(`${SITE}/api/auth${path}`, {
  method: "POST",
  headers: { origin: "http://localhost:5173", "content-type": "application/json" },
  body: JSON.stringify({ email, password, name: "Rehash" }),
});
const json: any = await res.json();
console.log(phase, res.status, json.user?.id ?? JSON.stringify(json));

/**
 * End-to-end check against a real Convex deployment running example/convex.
 * Run: bun test/e2e.ts   (reads CONVEX_URL and CONVEX_SITE_URL from .env.local)
 */
import { readFileSync } from "node:fs";
import { ConvexClient } from "convex/browser";
import { api } from "../example/convex/_generated/api";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const CLOUD = env.match(/CONVEX_URL=(\S+)/)![1]!;
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;
const ORIGIN = "http://localhost:5173";

let failures = 0;
function check(label: string, ok: boolean, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  ${detail}` : ""}`);
  if (!ok) failures++;
}

const jar = new Map<string, string>();
const cookieHeader = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
function keepCookies(res: Response) {
  for (const c of res.headers.getSetCookie()) {
    const [pair] = c.split(";");
    const i = pair!.indexOf("=");
    const name = pair!.slice(0, i);
    const value = pair!.slice(i + 1);
    if (value === "" || /max-age=0/i.test(c)) jar.delete(name);
    else jar.set(name, value);
  }
}

async function call(method: string, path: string, body?: unknown) {
  const t = performance.now();
  const res = await fetch(`${SITE}/api/auth${path}`, {
    method,
    headers: {
      origin: ORIGIN,
      ...(body ? { "content-type": "application/json" } : {}),
      ...(jar.size ? { cookie: cookieHeader() } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const ms = performance.now() - t;
  keepCookies(res);
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { res, json, text, ms: Math.round(ms) };
}

const email = `e2e+${Date.now()}@example.com`;
const password = `ironlatch-${crypto.randomUUID()}`;

// Leaked password: Have I Been Pwned needs fetch, so this runs as an action.
const leaked = await call("POST", "/sign-up/email", {
  email: `leaked+${Date.now()}@example.com`,
  password: "password123456",
  name: "Leaked",
});
check("leaked password rejected", leaked.res.status === 400, `${leaked.res.status} ${leaked.text.slice(0, 120)}`);
jar.clear();

const up = await call("POST", "/sign-up/email", { email, password, name: "E2E" });
check("sign-up", up.res.status === 200 && up.json?.user?.email === email, `${up.res.status} ${up.ms}ms`);

const dup = await call("POST", "/sign-up/email", { email, password, name: "Dup" });
check("duplicate email rejected", dup.res.status >= 400, `${dup.res.status}`);

jar.clear();
const bad = await call("POST", "/sign-in/email", { email, password: "wrong-password-123" });
check("wrong password rejected", bad.res.status === 401, `${bad.res.status}`);

const signInTimes: number[] = [];
let signIn = await call("POST", "/sign-in/email", { email, password });
signInTimes.push(signIn.ms);
check("sign-in", signIn.res.status === 200 && !!jar.size, `${signIn.res.status} ${signIn.ms}ms`);

const sessTimes: number[] = [];
let sess = await call("GET", "/get-session");
for (let i = 0; i < 9; i++) {
  sess = await call("GET", "/get-session");
  sessTimes.push(sess.ms);
}
check("get-session", sess.res.status === 200 && sess.json?.user?.email === email, `median ${sessTimes.sort((a, b) => a - b)[4]}ms`);

const tok = await call("GET", "/convex/token");
check("convex token", tok.res.status === 200 && typeof tok.json?.token === "string", `${tok.res.status} ${tok.ms}ms`);
const claims = JSON.parse(atob(tok.json.token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
check(
  "lean claims",
  claims.sub === sess.json.user.id && claims.sid === sess.json.session.id && claims.aud === "ironlatch" && !("email" in claims),
  JSON.stringify(Object.keys(claims)),
);

// Reactive revocation: subscribe as the user, sign out, watch the query flip.
const client = new ConvexClient(CLOUD);
client.setAuth(async () => tok.json.token);
const updates: unknown[] = [];
let resolveSignedIn!: () => void;
let resolveSignedOut!: () => void;
const signedIn = new Promise<void>((r) => (resolveSignedIn = r));
const signedOut = new Promise<void>((r) => (resolveSignedOut = r));
const unsubscribe = client.onUpdate(api.me.whoami, {}, (value) => {
  updates.push(value);
  if (value && (value as any).userId === claims.sub) resolveSignedIn();
  if (value === null && updates.some((u) => u !== null)) resolveSignedOut();
});
const timeout = (ms: number) => new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), ms));
try {
  await Promise.race([signedIn, timeout(15000)]);
  check("whoami over websocket", true, JSON.stringify(updates.at(-1)));
  const out = await call("POST", "/sign-out", {});
  const t = performance.now();
  await Promise.race([signedOut, timeout(15000)]);
  check("sign-out revokes live query", true, `${out.res.status}, query flipped to null in ${Math.round(performance.now() - t)}ms`);
} catch (e) {
  check("reactive revocation", false, String(e));
}
unsubscribe();
await client.close();

const after = await call("GET", "/convex/token");
check("no token after sign-out", after.res.status === 401, `${after.res.status}`);

// Warm sign-in timings.
for (let i = 0; i < 4; i++) {
  jar.clear();
  signIn = await call("POST", "/sign-in/email", { email, password });
  signInTimes.push(signIn.ms);
}
console.log(`sign-in times ${signInTimes.join(", ")}ms`);
console.log(`user ${claims.sub}`);
console.log(failures === 0 ? "ALL PASS" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);

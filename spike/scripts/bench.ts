import { readFileSync } from "node:fs";
import { ConvexHttpClient } from "convex/browser";
import { api } from "../convex/_generated/api";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const url = env.match(/CONVEX_URL=(\S+)/)![1];
const client = new ConvexHttpClient(url);

async function time<T>(label: string, n: number, fn: () => Promise<T>) {
  const ms: number[] = [];
  let last: T | undefined;
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    last = await fn();
    ms.push(performance.now() - t);
  }
  const s = [...ms].sort((a, b) => a - b);
  const med = s[Math.floor(s.length / 2)];
  const p90 = s[Math.min(s.length - 1, Math.floor(s.length * 0.9))];
  console.log(
    `${label.padEnd(28)} n=${String(n).padStart(2)} first=${ms[0].toFixed(0).padStart(5)}ms  median=${med.toFixed(0).padStart(5)}ms  p90=${p90.toFixed(0).padStart(5)}ms`,
  );
  return { med, last: last as T };
}

const email = `spike+${Date.now()}@example.com`;
const password = "correct-horse-battery-staple";

const base = await time("noop mutation", 20, () => client.mutation(api.bench.noopM, {}));
const baseQ = await time("noop query", 20, () => client.query(api.bench.noopQ, {}));

const up = await time("sign-up (handler in mutation)", 1, () =>
  client.mutation(api.bench.signUp, { email, password }),
);
console.log("  sign-up status", up.last.status, up.last.body.slice(0, 120));

const signIn = await time("sign-in (handler in mutation)", 10, () =>
  client.mutation(api.bench.signIn, { email, password }),
);
console.log("  sign-in status", signIn.last.status);
const cookie = (signIn.last.setCookie ?? "").split(";")[0];

const sess = await time("get-session (handler in query)", 20, () =>
  client.query(api.bench.getSession, { cookie }),
);
console.log("  get-session status", sess.last.status, sess.last.body.slice(0, 100));

const sh = await time("scrypt hash", 5, () => client.mutation(api.bench.scryptHash, { password }));
await time("scrypt verify", 5, () => client.mutation(api.bench.scryptVerify, { password, hash: sh.last }));
const ah = await time("argon2id hash (16MiB,t3)", 5, () => client.mutation(api.bench.argonHash, { password }));
const av = await time("argon2id verify", 5, () => client.mutation(api.bench.argonVerify, { password, hash: ah.last }));
console.log("  argon verify ok", av.last);

const c0 = await time("component calls n=0", 10, () => client.mutation(api.bench.componentCalls, { n: 0 }));
const c50 = await time("component calls n=50", 10, () => client.mutation(api.bench.componentCalls, { n: 50 }));
console.log(`  per component call ~${((c50.med - c0.med) / 50).toFixed(2)}ms`);

const mint = await time("signJwt mint", 10, () => client.mutation(api.bench.mint, {}));
const anon = await time("whoami unauthenticated", 20, () => client.query(api.bench.whoami, {}));
const authed = new ConvexHttpClient(url);
authed.setAuth(mint.last);
const who = await time("whoami with signJwt token", 20, () => authed.query(api.bench.whoami, {}));
console.log("  identity", JSON.stringify(who.last));
console.log(
  `\nnet of baseline: sign-in ${(signIn.med - base.med).toFixed(0)}ms, get-session ${(sess.med - baseQ.med).toFixed(0)}ms, token verify ${(who.med - anon.med).toFixed(0)}ms`,
);

/**
 * Every Better Auth flow and plugin in example/convex/auth.ts, end to end
 * against a real Convex deployment. Needs IRONLATCH_TEST_MODE=on there.
 * Run: bun test/e2e-full.ts
 */
import { readFileSync } from "node:fs";
import { ConvexHttpClient } from "convex/browser";
import { api } from "../example/convex/_generated/api";
import Stripe from "stripe";
import { SoftAuthenticator } from "./webauthn";
import { createMockIdp, IDP_ENTITY, IDP_SSO } from "./saml-idp";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const CLOUD = env.match(/CONVEX_URL=(\S+)/)![1]!;
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;
const ORIGIN = "http://localhost:5173";
const convex = new ConvexHttpClient(CLOUD);
const run = Date.now();
const email = (tag: string) => `${tag}+${run}@example.com`;
const pw = () => `pw-${crypto.randomUUID()}`;

// ------------------------------------------------------------ harness

let failures = 0;
let passes = 0;
function check(label: string, ok: boolean, detail: unknown = "") {
  const d = typeof detail === "string" ? detail : JSON.stringify(detail);
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${d ? `  ${d.slice(0, 160)}` : ""}`);
  ok ? passes++ : failures++;
}
// E2E_ONLY=<text> runs only the sections whose name contains it.
async function section(name: string, fn: () => Promise<void>) {
  if (process.env.E2E_ONLY && !name.includes(process.env.E2E_ONLY)) return;
  console.log(`\n== ${name}`);
  try {
    await fn();
  } catch (e) {
    check(`${name} threw`, false, String((e as Error)?.stack ?? e));
  }
}

type Res = { status: number; json: any; text: string; headers: Headers; ms: number };

class Agent {
  jar = new Map<string, string>();
  headers: Record<string, string> = {};
  keep(res: Response) {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const i = pair!.indexOf("=");
      const name = pair!.slice(0, i);
      const value = pair!.slice(i + 1);
      if (value === "" || /max-age=0/i.test(c)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }
  async fetch(url: string, init: Omit<RequestInit, "body"> & { body?: unknown } = {}): Promise<Res> {
    const t = performance.now();
    const headers: Record<string, string> = { origin: ORIGIN, ...this.headers, ...(init.headers as any) };
    if (this.jar.size) headers.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
    let body: string | undefined;
    if (typeof init.body === "string") body = init.body;
    else if (init.body !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(init.body);
    }
    const res = await fetch(url, { ...init, headers, body, redirect: "manual" });
    this.keep(res);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, json, text, headers: res.headers, ms: Math.round(performance.now() - t) };
  }
  get(path: string, headers?: Record<string, string>) {
    return this.fetch(path.startsWith("http") ? path : `${SITE}/api/auth${path}`, { headers });
  }
  post(path: string, body: unknown = {}, headers?: Record<string, string>) {
    return this.fetch(`${SITE}/api/auth${path}`, { method: "POST", body, headers });
  }
  async session() {
    return (await this.get("/get-session?disableCookieCache=true")).json;
  }
}

async function outbox(to: string, kind: string) {
  for (let i = 0; i < 20; i++) {
    const msg = await convex.query(api.testing.latest, { to, kind });
    if (msg) return msg;
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`no ${kind} message for ${to}`);
}

async function signUp(agent: Agent, address: string, password: string, extra: object = {}) {
  return agent.post("/sign-up/email", { email: address, password, name: address.split("@")[0], ...extra });
}

// RFC 6238 TOTP (SHA-1, 6 digits, 30 s) for the two-factor tests.
function base32(s: string) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return out;
}
async function totp(secret: string, offset = 0) {
  const counter = Math.floor(Date.now() / 1000 / 30) + offset;
  const msg = new ArrayBuffer(8);
  new DataView(msg).setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey("raw", base32(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[h.length - 1]! & 0xf;
  const n = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(n % 1_000_000).padStart(6, "0");
}

// ------------------------------------------------------------ core flows

await section("account lifecycle", async () => {
  const a = new Agent();
  const addr = email("life");
  let password = pw();
  const up = await signUp(a, addr, password);
  check("sign-up", up.status === 200, `${up.status} ${up.ms}ms`);

  const upd = await a.post("/update-user", { name: "Renamed" });
  check("update-user", upd.status === 200 && (await a.session())?.user?.name === "Renamed", upd.status);

  const sent = await a.post("/send-verification-email", { email: addr, callbackURL: `${ORIGIN}/verified` });
  check("send-verification-email", sent.status === 200, sent.status);
  const verify = await outbox(addr, "verify");
  const v = await a.get(verify.url!);
  check("verify-email link", v.status === 302 || v.status === 200, v.status);
  check("email verified", (await a.session())?.user?.emailVerified === true);

  // Second session, then change password and revoke the others.
  const b = new Agent();
  check("second sign-in", (await b.post("/sign-in/email", { email: addr, password })).status === 200);
  const sessions = await a.get("/list-sessions");
  check("list-sessions", sessions.status === 200 && sessions.json.length >= 2, sessions.json?.length);
  const next = pw();
  const changed = await a.post("/change-password", { currentPassword: password, newPassword: next, revokeOtherSessions: true });
  check("change-password", changed.status === 200, `${changed.status} ${changed.text.slice(0, 80)}`);
  check("other session revoked", (await b.session()) === null);
  check("old password rejected", (await new Agent().post("/sign-in/email", { email: addr, password })).status === 401);
  password = next;
  check("new password works", (await new Agent().post("/sign-in/email", { email: addr, password })).status === 200);

  const reset = await new Agent().post("/request-password-reset", { email: addr, redirectTo: `${ORIGIN}/reset` });
  check("request-password-reset", reset.status === 200, reset.status);
  const mail = await outbox(addr, "reset");
  const fresh = pw();
  const done = await new Agent().post("/reset-password", { newPassword: fresh, token: mail.token });
  check("reset-password", done.status === 200, `${done.status} ${done.text.slice(0, 80)}`);
  check("reset password works", (await new Agent().post("/sign-in/email", { email: addr, password: fresh })).status === 200);
  password = fresh;

  const c = new Agent();
  await c.post("/sign-in/email", { email: addr, password });
  const list = await c.get("/list-sessions");
  const other = list.json.find((s: any) => s.token !== c.jar.get("__Secure-better-auth.session_token")?.split(".")[0]);
  const revoked = await c.post("/revoke-session", { token: other?.token });
  check("revoke-session", revoked.status === 200 && !!other, revoked.status);
  const rest = await c.post("/revoke-other-sessions");
  check("revoke-other-sessions", rest.status === 200, rest.status);

  // The address is verified, so Better Auth confirms the change by mail.
  const newAddr = email("life-moved");
  const ce = await c.post("/change-email", { newEmail: newAddr, callbackURL: `${ORIGIN}/moved` });
  check("change-email", ce.status === 200, `${ce.status} ${ce.text.slice(0, 80)}`);
  const confirmMail = await outbox(newAddr, "verify");
  const moved = await c.get(confirmMail.url!);
  check("change-email confirmed", moved.status === 302 && (await c.session())?.user?.email === newAddr, moved.status);

  const del = await c.post("/delete-user", { password });
  check("delete-user", del.status === 200, `${del.status} ${del.text.slice(0, 80)}`);
  check("deleted user cannot sign in", (await new Agent().post("/sign-in/email", { email: newAddr, password })).status === 401);
});

await section("convex identity", async () => {
  const a = new Agent();
  await signUp(a, email("cvx"), pw());
  const tok = await a.get("/convex/token");
  check("token minted", tok.status === 200 && !!tok.json?.token, tok.status);
  const client = new ConvexHttpClient(CLOUD);
  client.setAuth(tok.json.token);
  const who = await client.query(api.me.whoami, {});
  check("whoami matches session", who?.userId === (await a.session())?.user?.id, who);
  await a.post("/sign-out");
  check("revoked session reads as signed out", (await client.query(api.me.whoami, {})) === null);
  check("anonymous caller is null", (await convex.query(api.me.whoami, {})) === null);
});

// ------------------------------------------------------------ plugins

await section("username", async () => {
  const a = new Agent();
  const name = `user_${run}`;
  const password = pw();
  const up = await signUp(a, email("uname"), password, { username: name });
  check("sign-up with username", up.status === 200, up.text.slice(0, 80));
  const signIn = await new Agent().post("/sign-in/username", { username: name, password });
  check("sign-in/username", signIn.status === 200, signIn.status);
  const taken = await new Agent().post("/is-username-available", { username: name });
  check("is-username-available", taken.status === 200 && taken.json?.available === false, taken.json);
});

await section("rate limit", async () => {
  const a = new Agent();
  const codes: number[] = [];
  for (let i = 0; i < 5; i++) codes.push((await a.post("/is-username-available", { username: `free_${run}_${i}` })).status);
  check("limited after 3 per minute", codes.filter((c) => c === 429).length >= 2 && codes[0] === 200, codes);
});

await section("two-factor", async () => {
  const a = new Agent();
  const addr = email("2fa");
  const password = pw();
  await signUp(a, addr, password);
  const enable = await a.post("/two-factor/enable", { password });
  check("enable", enable.status === 200 && !!enable.json?.totpURI, `${enable.status} ${enable.text.slice(0, 80)}`);
  const secret = new URL(enable.json.totpURI).searchParams.get("secret")!;
  const confirm = await a.post("/two-factor/verify-totp", { code: await totp(secret) });
  check("confirm with TOTP", confirm.status === 200, `${confirm.status} ${confirm.text.slice(0, 80)}`);
  check("two-factor enabled", (await a.session())?.user?.twoFactorEnabled === true);

  const b = new Agent();
  const first = await b.post("/sign-in/email", { email: addr, password });
  check("sign-in asks for second factor", first.json?.twoFactorRedirect === true, first.json);
  const second = await b.post("/two-factor/verify-totp", { code: await totp(secret, 1) });
  check("TOTP completes sign-in", second.status === 200 && (await b.session())?.user?.email === addr, second.status);

  const c = new Agent();
  await c.post("/sign-in/email", { email: addr, password });
  const backup = await c.post("/two-factor/verify-backup-code", { code: enable.json.backupCodes[0] });
  check("backup code completes sign-in", backup.status === 200 && (await c.session())?.user?.email === addr, backup.status);
  const reuse = new Agent();
  await reuse.post("/sign-in/email", { email: addr, password });
  check("backup code is single use", (await reuse.post("/two-factor/verify-backup-code", { code: enable.json.backupCodes[0] })).status !== 200);
});

await section("organization", async () => {
  const owner = new Agent();
  const member = new Agent();
  const memberAddr = email("member");
  await signUp(owner, email("owner"), pw());
  await signUp(member, memberAddr, pw());
  const org = await owner.post("/organization/create", { name: "Acme", slug: `acme-${run}` });
  check("create organization", org.status === 200 && !!org.json?.id, `${org.status} ${org.text.slice(0, 80)}`);
  const dup = await owner.post("/organization/create", { name: "Acme 2", slug: `acme-${run}` });
  check("duplicate slug rejected", dup.status >= 400, dup.status);
  const invite = await owner.post("/organization/invite-member", { email: memberAddr, role: "member", organizationId: org.json.id });
  check("invite-member", invite.status === 200, `${invite.status} ${invite.text.slice(0, 80)}`);
  const msg = await outbox(memberAddr, "invite");
  const accept = await member.post("/organization/accept-invitation", { invitationId: msg.token });
  check("accept-invitation", accept.status === 200, `${accept.status} ${accept.text.slice(0, 80)}`);
  const members = await owner.get(`/organization/list-members?organizationId=${org.json.id}`);
  check("two members", members.json?.members?.length === 2, members.json?.total);
  const active = await member.post("/organization/set-active", { organizationId: org.json.id });
  check("set-active", active.status === 200, active.status);
  const full = await member.get("/organization/get-full-organization");
  check("get-full-organization", full.json?.id === org.json.id, full.status);
});

await section("admin", async () => {
  const boss = new Agent();
  const victim = new Agent();
  const victimAddr = email("victim");
  const victimPw = pw();
  await signUp(boss, email("admin"), pw());
  const up = await signUp(victim, victimAddr, victimPw);
  check("admin role from hook", (await boss.session())?.user?.role === "admin");
  const list = await boss.get("/admin/list-users?limit=5");
  check("list-users", list.status === 200 && Array.isArray(list.json?.users), list.status);
  const ban = await boss.post("/admin/ban-user", { userId: up.json.user.id, banReason: "test" });
  check("ban-user", ban.status === 200, `${ban.status} ${ban.text.slice(0, 80)}`);
  const blocked = await new Agent().post("/sign-in/email", { email: victimAddr, password: victimPw });
  check("banned user cannot sign in", blocked.status === 403, blocked.status);
  await boss.post("/admin/unban-user", { userId: up.json.user.id });
  check("unbanned user signs in", (await new Agent().post("/sign-in/email", { email: victimAddr, password: victimPw })).status === 200);
  const plain = await victim.get("/admin/list-users");
  check("non-admin refused", plain.status === 403 || plain.status === 401, plain.status);
});

await section("anonymous", async () => {
  const a = new Agent();
  const res = await a.post("/sign-in/anonymous");
  check("sign-in/anonymous", res.status === 200 && (await a.session())?.user?.isAnonymous === true, res.status);
});

await section("magic link", async () => {
  const addr = email("magic");
  const a = new Agent();
  const res = await a.post("/sign-in/magic-link", { email: addr, callbackURL: `${ORIGIN}/after` });
  check("send", res.status === 200, `${res.status} ${res.text.slice(0, 80)}`);
  const msg = await outbox(addr, "magic");
  const go = await a.get(msg.url!);
  check("verify link redirects", go.status === 302, go.status);
  check("signed in by link", (await a.session())?.user?.email === addr);
  check("link is single use", (await new Agent().get(msg.url!)).headers.get("location")?.includes("error") ?? false);
});

await section("email OTP", async () => {
  const addr = email("otp");
  const a = new Agent();
  const sent = await a.post("/email-otp/send-verification-otp", { email: addr, type: "sign-in" });
  check("send", sent.status === 200, `${sent.status} ${sent.text.slice(0, 80)}`);
  const msg = await outbox(addr, "otp-sign-in");
  const wrong = await new Agent().post("/sign-in/email-otp", { email: addr, otp: "000000" });
  check("wrong code rejected", wrong.status >= 400, wrong.status);
  const ok = await a.post("/sign-in/email-otp", { email: addr, otp: msg.code });
  check("sign-in/email-otp", ok.status === 200 && (await a.session())?.user?.email === addr, `${ok.status} ${ok.text.slice(0, 80)}`);
});

await section("phone number", async () => {
  const phone = `+1555${String(run).slice(-7)}`;
  const a = new Agent();
  const sent = await a.post("/phone-number/send-otp", { phoneNumber: phone });
  check("send-otp", sent.status === 200, `${sent.status} ${sent.text.slice(0, 80)}`);
  const msg = await outbox(phone, "sms");
  const ok = await a.post("/phone-number/verify", { phoneNumber: phone, code: msg.code });
  check("verify signs up and in", ok.status === 200 && (await a.session())?.user?.phoneNumber === phone, `${ok.status} ${ok.text.slice(0, 80)}`);
});

await section("device authorization", async () => {
  const user = new Agent();
  await signUp(user, email("device"), pw());
  const tv = new Agent();
  const code = await tv.post("/device/code", { client_id: "tv-app" });
  check("device/code", code.status === 200 && !!code.json?.user_code, `${code.status} ${code.text.slice(0, 80)}`);
  const claim = await user.get(`/device?user_code=${code.json.user_code}`);
  check("device claimed by user", claim.status === 200, `${claim.status} ${claim.text.slice(0, 80)}`);
  const approve = await user.post("/device/approve", { userCode: code.json.user_code });
  check("device/approve", approve.status === 200, `${approve.status} ${approve.text.slice(0, 80)}`);
  const token = await tv.post("/device/token", {
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    device_code: code.json.device_code,
    client_id: "tv-app",
  });
  check("device/token", token.status === 200 && !!token.json?.access_token, `${token.status} ${token.text.slice(0, 80)}`);
});

await section("one-time token", async () => {
  const a = new Agent();
  await signUp(a, email("ott"), pw());
  const gen = await a.get("/one-time-token/generate");
  check("generate", gen.status === 200 && !!gen.json?.token, gen.status);
  const b = new Agent();
  const ver = await b.post("/one-time-token/verify", { token: gen.json.token });
  check("verify", ver.status === 200 && ver.json?.user?.id === (await a.session())?.user?.id, `${ver.status} ${ver.text.slice(0, 80)}`);
  check("single use", (await new Agent().post("/one-time-token/verify", { token: gen.json.token })).status >= 400);
});

await section("multi-session", async () => {
  const a = new Agent();
  await signUp(a, email("multi1"), pw());
  const addr2 = email("multi2");
  const pw2 = pw();
  await signUp(new Agent(), addr2, pw2);
  await a.post("/sign-in/email", { email: addr2, password: pw2 });
  const list = await a.get("/multi-session/list-device-sessions");
  check("two device sessions", list.status === 200 && list.json?.length === 2, list.json?.length);
});

await section("jwt plugin", async () => {
  const a = new Agent();
  await signUp(a, email("jwt"), pw());
  const tok = await a.get("/token");
  check("token", tok.status === 200 && !!tok.json?.token, tok.status);
  const jwks = await a.get("/jwks");
  const kid = JSON.parse(atob(tok.json.token.split(".")[0])).kid;
  check("jwks has signing key", jwks.json?.keys?.some((k: any) => k.kid === kid), jwks.json?.keys?.length);
});

await section("bearer", async () => {
  const a = new Agent();
  const addr = email("bearer");
  const password = pw();
  await signUp(a, addr, password);
  const signIn = await new Agent().post("/sign-in/email", { email: addr, password });
  const bearer = signIn.headers.get("set-auth-token");
  check("set-auth-token header", !!bearer);
  const s = await new Agent().get("/get-session", { authorization: `Bearer ${bearer}` });
  check("session from bearer token", s.json?.user?.email === addr, s.status);
});

await section("api key", async () => {
  const a = new Agent();
  await signUp(a, email("apikey"), pw());
  const created = await a.post("/api-key/create", { name: "ci" });
  check("create", created.status === 200 && !!created.json?.key, `${created.status} ${created.text.slice(0, 80)}`);
  const s = await new Agent().get("/get-session", { "x-api-key": created.json.key });
  check("session from api key", s.json?.user?.id === (await a.session())?.user?.id, `${s.status} ${s.text.slice(0, 80)}`);
  const list = await a.get("/api-key/list");
  check("list", list.status === 200, list.status);
});

await section("generic OAuth (mock provider)", async () => {
  const addr = email("oauth");
  const login = async () => {
    const a = new Agent();
    const start = await a.post("/sign-in/social", { provider: "mock", callbackURL: `${ORIGIN}/after` });
    if (start.status !== 200 || !start.json?.url) return { a, err: `start ${start.status} ${start.text.slice(0, 120)}` };
    const authorize = new URL(start.json.url);
    authorize.searchParams.set("login_hint", addr);
    const provider = await a.get(authorize.toString());
    const callback = provider.headers.get("location");
    if (!callback) return { a, err: `authorize ${provider.status}` };
    const back = await a.get(callback);
    return { a, back };
  };
  const first = await login();
  check("callback redirects to app", first.back?.status === 302 && first.back.headers.get("location") === `${ORIGIN}/after`, first.err ?? first.back?.headers.get("location"));
  const s1 = await first.a.session();
  check("signed in as provider user", s1?.user?.email === addr, s1?.user?.email);
  const second = await login();
  const s2 = await second.a.session();
  check("second login reuses user", !!s1 && s2?.user?.id === s1.user.id);
  const accounts = await first.a.get("/list-accounts");
  check("linked mock account", accounts.json?.some?.((x: any) => x.providerId === "mock"), accounts.json);
  const tok = await first.a.get("/convex/token");
  check("convex token for OAuth user", tok.status === 200, tok.status);
});

await section("passkey (software authenticator)", async () => {
  const a = new Agent();
  const addr = email("passkey");
  await signUp(a, addr, pw());
  const key = new SoftAuthenticator(new URL(SITE).hostname, SITE);
  const opts = await a.get("/passkey/generate-register-options");
  check("register options", opts.status === 200 && !!opts.json?.challenge, `${opts.status} ${opts.text.slice(0, 80)}`);
  const reg = await a.post("/passkey/verify-registration", { response: await key.register(opts.json), name: "soft key" });
  check("verify-registration", reg.status === 200, `${reg.status} ${reg.text.slice(0, 120)}`);
  const list = await a.get("/passkey/list-user-passkeys");
  check("listed", list.json?.length === 1, list.json?.length);

  const b = new Agent();
  const aopts = await b.get("/passkey/generate-authenticate-options");
  check("authenticate options", aopts.status === 200 && !!aopts.json?.challenge, aopts.status);
  const assertion = await key.authenticate(aopts.json);
  const signIn = await b.post("/passkey/verify-authentication", { response: assertion });
  check("passkey sign-in", signIn.status === 200 && (await b.session())?.user?.email === addr, `${signIn.status} ${signIn.text.slice(0, 120)}`);
  const c = new Agent();
  await c.get("/passkey/generate-authenticate-options");
  check("replayed assertion rejected", (await c.post("/passkey/verify-authentication", { response: assertion })).status >= 400);
});

await section("SSO over OIDC (Node runtime, mock IdP)", async () => {
  const addr = `sso+${run}@sso.example.com`;
  const login = async () => {
    const a = new Agent();
    const start = await a.post("/sign-in/sso", { email: addr, callbackURL: `${ORIGIN}/employee` });
    if (start.status !== 200) return { a, err: `start ${start.status} ${start.text.slice(0, 120)}` };
    const authorize = new URL(start.json.url);
    authorize.searchParams.set("login_hint", addr);
    const idp = await a.get(authorize.toString());
    const back = await a.get(idp.headers.get("location")!);
    return { a, back };
  };
  const first = await login();
  check("callback redirects to app", first.back?.status === 302 && first.back.headers.get("location") === `${ORIGIN}/employee`, first.err ?? first.back?.headers.get("location"));
  const s1 = await first.a.session();
  check("signed in as directory user", s1?.user?.email === addr, s1?.user?.email);
  const second = await login();
  check("returning SSO user keeps the same account", !!s1 && (await second.a.session())?.user?.id === s1.user.id);
  check("convex token for SSO user", (await first.a.get("/convex/token")).status === 200);
  const missing = await new Agent().post("/sign-in/sso", { email: `x+${run}@unknown-domain.example` , callbackURL: ORIGIN });
  check("unknown SSO domain refused", missing.status >= 400 && missing.status !== 500, missing.status);
  const nothing = await new Agent().get("/definitely-not-a-route");
  check("unknown route is a 404", nothing.status === 404, nothing.status);
});

await section("users mirror (triggers)", async () => {
  const mirror = (address: string) => convex.query(api.testing.mirrored, { email: address });
  const a = new Agent();
  const addr = email("mirror");
  const password = pw();
  // Sign-up checks Have I Been Pwned, so it runs as an action: triggers go
  // through ironlatchTrigger. Sign-in runs as a mutation: triggers run inline.
  const up = await signUp(a, addr, password);
  check("sign-up", up.status === 200, up.status);
  let rows = await mirror(addr);
  check("sign-up mirrored once", rows.length === 1 && rows[0]!.authId === up.json?.user?.id && rows[0]!.signIns === 1, rows);
  await a.post("/update-user", { name: "Mirror Renamed" });
  rows = await mirror(addr);
  check("update mirrored", rows[0]?.name === "Mirror Renamed", rows);
  const b = new Agent();
  await b.post("/sign-in/email", { email: addr, password });
  rows = await mirror(addr);
  check("session trigger counted the sign-in", rows[0]?.signIns === 2, rows);
  const boss = email("admin+mirror");
  await signUp(new Agent(), boss, pw());
  check("role from a create hook is mirrored", (await mirror(boss))[0]?.role === "admin", await mirror(boss));
  const del = await a.post("/delete-user", { password });
  check("delete-user", del.status === 200, del.status);
  check("delete mirrored", (await mirror(addr)).length === 0, await mirror(addr));
});

await section("SSO over SAML (Node runtime, mock IdP)", async () => {
  const idp = createMockIdp();
  const owner = new Agent();
  await signUp(owner, email("samlowner"), pw());
  const providerId = `saml-${run}`;
  const reg = await owner.post("/sso/register", {
    providerId,
    issuer: IDP_ENTITY,
    domain: `saml${run}.example.com`,
    samlConfig: {
      entryPoint: IDP_SSO,
      cert: idp.cert,
      idpMetadata: { metadata: idp.metadata },
      spMetadata: {},
      wantAssertionsSigned: false,
      signatureAlgorithm: "sha256",
      digestAlgorithm: "sha256",
      identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    },
  });
  check("register SAML provider", reg.status === 200, `${reg.status} ${reg.text.slice(0, 120)}`);
  const meta = await new Agent().get(`/sso/saml2/sp/metadata?providerId=${providerId}`);
  check("SP metadata names the ACS", meta.status === 200 && meta.text.includes(`/api/auth/sso/saml2/sp/acs/${providerId}`), meta.status);

  const addr = `saml+${run}@saml${run}.example.com`;
  const user = { email: addr, givenName: "Sam", surname: "Ell" };
  const login = async (opts: Parameters<typeof idp.respond>[3] = {}) => {
    const a = new Agent();
    const start = await a.post("/sign-in/sso", { providerId, callbackURL: `${ORIGIN}/saml-home` });
    if (start.status !== 200) return { a, err: `start ${start.status} ${start.text.slice(0, 120)}` };
    const { acs, form } = await idp.respond(start.json.url, meta.text, user, opts);
    // The IdP's page posts the form cross-site, as a browser would.
    const back = await a.fetch(acs, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://idp.saml.test" },
      body: new URLSearchParams(form).toString(),
    });
    return { a, back, acs, form };
  };
  const first = await login();
  check("ACS redirects to app", first.back?.status === 302 && first.back.headers.get("location") === `${ORIGIN}/saml-home`, first.err ?? `${first.back?.status} ${first.back?.headers.get("location")} ${first.back?.text.slice(0, 120)}`);
  const s1 = await first.a.session();
  check("signed in as SAML user", s1?.user?.email === addr && s1?.user?.name === "Sam Ell", s1?.user);
  check("convex token for SAML user", (await first.a.get("/convex/token")).status === 200);
  // Created inside the Node action, so the trigger ran through ironlatchTrigger.
  const mirrored = await convex.query(api.testing.mirrored, { email: addr });
  check("SAML user mirrored from the Node action", mirrored.length === 1 && mirrored[0]!.authId === s1?.user?.id, mirrored);
  const second = await login();
  check("returning SAML user keeps the same account", !!s1 && (await second.a.session())?.user?.id === s1.user.id);

  // The same signed response posted again: its AuthnRequest was consumed.
  const replay = new Agent();
  const again = await replay.fetch(first.acs!, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://idp.saml.test" },
    body: new URLSearchParams(first.form!).toString(),
  });
  // A refusal: the ACS received the response and redirected with an error.
  const refused = (r: Res | undefined) => r?.status === 302 && /error=/.test(r.headers.get("location") ?? "");
  check("replayed SAML response refused", refused(again) && !(await replay.session())?.user, `${again.status} ${again.headers.get("location")}`);

  const forged = await login({ tamper: (xml) => xml.replaceAll(addr, `boss+${run}@saml${run}.example.com`) });
  check("tampered assertion refused", !forged.err && refused(forged.back) && !(await forged.a.session())?.user, forged.err ?? `${forged.back?.status} ${forged.back?.headers.get("location")}`);
  const stranger = createMockIdp();
  const wrongKey = await (async () => {
    const a = new Agent();
    const start = await a.post("/sign-in/sso", { providerId, callbackURL: `${ORIGIN}/saml-home` });
    const { acs, form } = await stranger.respond(start.json.url, meta.text, user);
    const back = await a.fetch(acs, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://idp.saml.test" },
      body: new URLSearchParams(form).toString(),
    });
    return { a, back };
  })();
  check("response signed by another key refused", refused(wrongKey.back) && !(await wrongKey.a.session())?.user, `${wrongKey.back.status} ${wrongKey.back.headers.get("location")}`);
});

await section("stripe (mock Stripe API)", async () => {
  const a = new Agent();
  await signUp(a, email("stripe"), pw());
  const up = await a.post("/subscription/upgrade", { plan: "pro", successUrl: `${ORIGIN}/ok`, cancelUrl: `${ORIGIN}/cancel` });
  check("upgrade returns checkout url", up.status === 200 && String(up.json?.url).startsWith("https://checkout.stripe.test"), `${up.status} ${up.text.slice(0, 120)}`);
  const customer = (await a.session())?.user?.stripeCustomerId;
  check("customer created at upgrade", typeof customer === "string" && customer.startsWith("cus_"), customer);
  const pending = await a.get("/subscription/list");
  check(
    "subscription pending before payment",
    pending.status === 200 && Array.isArray(pending.json) && pending.json[0]?.status !== "active",
    `${pending.status} ${pending.json?.[0]?.status}`,
  );

  const session = JSON.parse((await outbox(customer, "stripe-checkout")).token!);
  const payload = JSON.stringify({
    id: `evt_${run}`,
    object: "event",
    type: "checkout.session.completed",
    api_version: "2025-01-01",
    created: Math.floor(Date.now() / 1000),
    livemode: false,
    data: { object: { ...session, subscription: `sub_${run}`, status: "complete", payment_status: "paid" } },
  });
  const secret = process.env.IRONLATCH_TEST_STRIPE_WHSEC;
  if (!secret) throw new Error("set IRONLATCH_TEST_STRIPE_WHSEC to the deployment's webhook secret");
  const signature = await new Stripe("sk_test_local").webhooks.generateTestHeaderStringAsync({ payload, secret });
  const forged = await fetch(`${SITE}/api/auth/stripe/webhook`, { method: "POST", headers: { "stripe-signature": "t=1,v1=bad", "content-type": "application/json" }, body: payload });
  check("forged webhook rejected", forged.status === 400, forged.status);
  const hook = await fetch(`${SITE}/api/auth/stripe/webhook`, { method: "POST", headers: { "stripe-signature": signature, "content-type": "application/json" }, body: payload });
  check("signed webhook accepted", hook.status === 200, `${hook.status} ${(await hook.text()).slice(0, 100)}`);
  const active = await a.get("/subscription/list");
  check("subscription active after webhook", active.json?.[0]?.status === "active" && active.json?.[0]?.plan === "pro", active.json?.[0]);
  const portal = await a.post("/subscription/billing-portal", { returnUrl: `${ORIGIN}/account` });
  check("billing portal url", portal.status === 200 && String(portal.json?.url).includes("billing.stripe.test"), `${portal.status} ${portal.text.slice(0, 100)}`);
});

await section("concurrency", async () => {
  const addr = email("race");
  const results = await Promise.all(
    Array.from({ length: 6 }, () => signUp(new Agent(), addr, pw())),
  );
  const codes = results.map((r) => r.status);
  check("parallel sign-ups create one account", codes.filter((c) => c === 200).length === 1, codes);
  const one = new Agent();
  const signIns = await Promise.all(
    Array.from({ length: 12 }, async () => {
      const a = new Agent();
      const ok = await a.post("/sign-in/anonymous");
      return ok.status;
    }),
  );
  // One IP, one path, all at once: each request either succeeds or is rate
  // limited; none may fail on the shared counter.
  check(
    "12 parallel sign-ins from one IP: no server errors",
    signIns.every((c) => c === 200 || c === 429) && signIns.filter((c) => c === 200).length >= 6,
    signIns,
  );
  void one;
});

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);

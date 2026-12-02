/**
 * Test-only helpers for the end-to-end suite. Every entry point refuses to run
 * unless IRONLATCH_TEST_MODE=on is set on the deployment.
 */
import { ConvexError, v } from "convex/values";
import { httpAction, internalMutation, query } from "./_generated/server";
import { internal } from "./_generated/api";

function assertTestMode() {
  if (process.env.IRONLATCH_TEST_MODE !== "on") {
    throw new ConvexError("test mode is off");
  }
}

const message = {
  to: v.string(),
  kind: v.string(),
  url: v.optional(v.string()),
  token: v.optional(v.string()),
  code: v.optional(v.string()),
};

export const record = internalMutation({
  args: message,
  returns: v.null(),
  handler: async (ctx, msg) => {
    await ctx.db.insert("outbox", msg);
    return null;
  },
});

/** Every mirrored `users` row for an email (more than one would be a bug). */
export const mirrored = query({
  args: { email: v.string() },
  returns: v.array(v.object({ authId: v.string(), name: v.string(), role: v.optional(v.string()), signIns: v.number() })),
  handler: async (ctx, { email }) => {
    assertTestMode();
    const rows = await ctx.db
      .query("users")
      .withIndex("by_email", (q) => q.eq("email", email))
      .collect();
    return rows.map((r) => ({ authId: r.authId, name: r.name, role: r.role, signIns: r.signIns }));
  },
});

export const latest = query({
  args: { to: v.string(), kind: v.string() },
  returns: v.union(v.null(), v.object({ url: v.optional(v.string()), token: v.optional(v.string()), code: v.optional(v.string()) })),
  handler: async (ctx, { to, kind }) => {
    assertTestMode();
    const row = await ctx.db
      .query("outbox")
      .withIndex("by_to_kind", (q) => q.eq("to", to).eq("kind", kind))
      .order("desc")
      .first();
    return row ? { url: row.url, token: row.token, code: row.code } : null;
  },
});

/** POST /test/outbox: the "mail provider" auth callbacks send to. */
export const outboxHttp = httpAction(async (ctx, request) => {
  assertTestMode();
  await ctx.runMutation(internal.testing.record, await request.json());
  return new Response(null, { status: 204 });
});

/** GET /test/headers: echoes request headers, to see what Convex forwards. */
export const headersHttp = httpAction(async (_ctx, request) => {
  assertTestMode();
  const out: Record<string, string> = {};
  request.headers.forEach((value, key) => (out[key] = value));
  return Response.json(out);
});

// ------------------------------------------------------------ mock OAuth

const b64 = (s: string) => btoa(s).replace(/=+$/, "");

/** GET /mock-oauth/authorize: approves at once; the email comes from login_hint. */
export const oauthAuthorize = httpAction(async (_ctx, request) => {
  assertTestMode();
  const url = new URL(request.url);
  const email = url.searchParams.get("login_hint") ?? "oauth@example.com";
  const back = new URL(url.searchParams.get("redirect_uri")!);
  back.searchParams.set("code", b64(email));
  back.searchParams.set("state", url.searchParams.get("state") ?? "");
  return new Response(null, { status: 302, headers: { location: back.toString() } });
});

/** POST /mock-oauth/token: the code is the access token. */
export const oauthToken = httpAction(async (_ctx, request) => {
  assertTestMode();
  const form = new URLSearchParams(await request.text());
  const code = form.get("code");
  if (!code) return Response.json({ error: "invalid_grant" }, { status: 400 });
  return Response.json({ access_token: code, token_type: "Bearer", expires_in: 3600 });
});

/** GET /mock-oauth/userinfo */
export const oauthUserinfo = httpAction(async (_ctx, request) => {
  assertTestMode();
  const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
  const email = atob(token);
  const sub = `mock_${email.replace(/[^a-zA-Z0-9]/g, "_")}`;
  return Response.json({ id: sub, sub, email, email_verified: true, name: "OAuth User" });
});

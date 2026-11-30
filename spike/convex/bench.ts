import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { components } from "./_generated/api";
import { hashPassword, verifyPassword } from "better-auth/crypto";
import { argon2id, argon2Verify } from "hash-wasm";
import { runHandler } from "./auth";

export const noopM = mutation({ args: {}, handler: async () => null });
export const noopQ = query({ args: {}, handler: async () => null });

// Better Auth handler inside one mutation.
export const signUp = mutation({
  args: { email: v.string(), password: v.string() },
  handler: async (ctx, a) =>
    runHandler(ctx.db as any, "POST", "/sign-up/email", {
      email: a.email,
      password: a.password,
      name: "Spike",
    }),
});

export const signIn = mutation({
  args: { email: v.string(), password: v.string() },
  handler: async (ctx, a) =>
    runHandler(ctx.db as any, "POST", "/sign-in/email", {
      email: a.email,
      password: a.password,
    }),
});

// get-session as a query (db is read only here).
export const getSession = query({
  args: { cookie: v.string() },
  handler: async (ctx, a) =>
    runHandler(ctx.db as any, "GET", "/get-session", undefined, a.cookie),
});

// Hashing costs.
export const scryptHash = mutation({
  args: { password: v.string() },
  handler: async (_ctx, a) => hashPassword(a.password),
});
export const scryptVerify = mutation({
  args: { password: v.string(), hash: v.string() },
  handler: async (_ctx, a) => verifyPassword({ password: a.password, hash: a.hash }),
});
export const argonHash = mutation({
  args: { password: v.string() },
  handler: async (_ctx, a) =>
    argon2id({
      password: a.password,
      salt: crypto.getRandomValues(new Uint8Array(16)),
      parallelism: 1,
      iterations: 3,
      memorySize: 16384,
      hashLength: 32,
      outputType: "encoded",
    }),
});
export const argonVerify = mutation({
  args: { password: v.string(), hash: v.string() },
  handler: async (_ctx, a) => argon2Verify({ password: a.password, hash: a.hash }),
});

// Component call overhead: n sequential calls into a trivial component.
export const componentCalls = mutation({
  args: { n: v.number() },
  handler: async (ctx, a) => {
    for (let i = 0; i < a.n; i++) await ctx.runQuery(components.noopc.lib.noop, {});
    return a.n;
  },
});

// Deployment-signed Convex token.
export const mint = mutation({
  args: {},
  handler: async (ctx) =>
    ctx.auth.signJwt({
      claims: { sub: "user_spike", sid: "session_spike", aud: "ironlatch-spike" },
      expiresInSeconds: 900,
    }),
});

export const whoami = query({
  args: {},
  handler: async (ctx) => {
    const id = await ctx.auth.getUserIdentity();
    return id ? { subject: id.subject, sid: id.sid, issuer: id.issuer } : null;
  },
});

import { v } from "convex/values";
import { query } from "./_generated/server";
import { ironlatch } from "./auth";

/**
 * Who the Convex token names, without checking the session row: what an app
 * reading `ctx.auth` directly would see. The examples show it to prove a
 * client never sends another user's token.
 */
export const tokenSubject = query({
  args: {},
  returns: v.union(v.null(), v.string()),
  handler: async (ctx) => (await ctx.auth.getUserIdentity())?.subject ?? null,
});

/** The signed-in user's ids, or null. Re-runs when the session is revoked. */
export const whoami = query({
  args: {},
  returns: v.union(v.null(), v.object({ userId: v.string(), sessionId: v.string() })),
  handler: async (ctx) => ironlatch.getSession(ctx),
});

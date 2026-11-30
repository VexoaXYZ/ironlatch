import { v } from "convex/values";
import { query } from "./_generated/server";
import { ironlatch } from "./auth";

/** The signed-in user's ids, or null. Re-runs when the session is revoked. */
export const whoami = query({
  args: {},
  returns: v.union(v.null(), v.object({ userId: v.string(), sessionId: v.string() })),
  handler: async (ctx) => ironlatch.getSession(ctx),
});

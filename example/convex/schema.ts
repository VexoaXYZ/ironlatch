import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export default defineSchema({
  // Test-only mailbox: auth emails and SMS from example/convex/auth.ts land here
  // so the end-to-end suite can read links, tokens and codes.
  outbox: defineTable({
    to: v.string(),
    kind: v.string(),
    url: v.optional(v.string()),
    token: v.optional(v.string()),
    code: v.optional(v.string()),
  }).index("by_to_kind", ["to", "kind"]),
});

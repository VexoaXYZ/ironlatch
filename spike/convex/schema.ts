import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

// Generic storage: one table for every Better Auth model. Indexed slots are
// mapped per model at runtime, so plugins need no schema changes.
export default defineSchema({
  rows: defineTable({
    model: v.string(),
    bid: v.string(),
    data: v.any(),
    s0: v.optional(v.string()),
    s1: v.optional(v.string()),
  })
    .index("by_bid", ["model", "bid"])
    .index("by_s0", ["model", "s0"])
    .index("by_s1", ["model", "s1"]),
});

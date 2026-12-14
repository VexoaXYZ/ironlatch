import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export const SLOT_COUNT = 8;
export const SLOTS = ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"] as const;
export type Slot = (typeof SLOTS)[number];

const slotValue = v.optional(v.union(v.string(), v.number(), v.boolean(), v.null()));

/**
 * Every Better Auth model lives in one generic table. A model's indexed and
 * unique fields are copied into slot fields `s0`..`s7`, assigned per model and
 * recorded in `slotMap`, so plugins and `additionalFields` get real indexes
 * without a schema change or codegen.
 */
export default defineSchema({
  rows: defineTable({
    model: v.string(),
    // Better Auth's own id for the record.
    rid: v.string(),
    data: v.any(),
    s0: slotValue,
    s1: slotValue,
    s2: slotValue,
    s3: slotValue,
    s4: slotValue,
    s5: slotValue,
    s6: slotValue,
    s7: slotValue,
  })
    .index("by_rid", ["model", "rid"])
    .index("by_s0", ["model", "s0"])
    .index("by_s1", ["model", "s1"])
    .index("by_s2", ["model", "s2"])
    .index("by_s3", ["model", "s3"])
    .index("by_s4", ["model", "s4"])
    .index("by_s5", ["model", "s5"])
    .index("by_s6", ["model", "s6"])
    .index("by_s7", ["model", "s7"]),

  // Field to slot assignments. Append-only per model so existing index data
  // never moves when a plugin adds fields. `ready` is false only while a
  // paginated backfill on a large table is still running (missing = true).
  slotMap: defineTable({
    model: v.string(),
    field: v.string(),
    slot: v.number(),
    ready: v.optional(v.boolean()),
    backfillUpdatedAt: v.optional(v.number()),
  }).index("by_model", ["model", "field"]),

  rateLimits: defineTable({
    key: v.string(),
    windowStart: v.number(),
    count: v.number(),
  })
    .index("by_key", ["key"])
    .index("by_windowStart", ["windowStart"]),
});

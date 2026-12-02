import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import {
  assertUnique,
  ensureSlots,
  findFirst,
  findRows,
  loadSlots,
  slotFields,
  stripUndefined,
  type Where,
} from "./lib";

const where = v.array(
  v.object({
    field: v.string(),
    operator: v.optional(v.string()),
    value: v.any(),
    connector: v.optional(v.string()),
    mode: v.optional(v.string()),
  }),
);
// Set when the app has triggers on this model: writes then also return the
// rows before and after, read inside the same write so they cannot drift.
const audit = v.optional(v.boolean());
const writeHints = {
  // Fields Better Auth declares as indexed, unique or referenced.
  indexed: v.array(v.string()),
  // Field groups that must be unique together; single fields are groups of one.
  unique: v.array(v.array(v.string())),
};

export const create = mutation({
  args: { model: v.string(), data: v.any(), ...writeHints },
  returns: v.any(),
  handler: async (ctx, a) => {
    const data = stripUndefined(a.data);
    if (typeof data.id !== "string") throw new Error("ironlatch: create needs a string id");
    const map = await ensureSlots(ctx.db, a.model, a.indexed);
    await assertUnique(ctx.db, a.model, data, [["id"], ...a.unique], map);
    await ctx.db.insert("rows", {
      model: a.model,
      rid: data.id,
      data,
      ...slotFields(map, data),
    });
    return data;
  },
});

export const findOne = query({
  args: { model: v.string(), where },
  returns: v.any(),
  handler: async (ctx, a) => {
    const row = await findFirst(ctx.db, a.model, a.where as Where[]);
    return row?.data ?? null;
  },
});

export const findMany = query({
  args: {
    model: v.string(),
    where: v.optional(where),
    limit: v.optional(v.number()),
    offset: v.optional(v.number()),
    sortBy: v.optional(v.object({ field: v.string(), direction: v.string() })),
  },
  returns: v.array(v.any()),
  handler: async (ctx, a) => {
    const offset = a.offset ?? 0;
    // Sorting needs every match before slicing; without it we stop early.
    const rows = await findRows(ctx.db, a.model, a.where as Where[], {
      limit: a.sortBy ? undefined : a.limit,
      offset,
    });
    let data = rows.map((r) => r.data as Record<string, any>);
    if (a.sortBy) {
      const { field, direction } = a.sortBy;
      const dir = direction === "desc" ? -1 : 1;
      data.sort((x, y) => {
        const p = x[field];
        const q = y[field];
        if (p === q) return 0;
        if (p === undefined || p === null) return -dir;
        if (q === undefined || q === null) return dir;
        return p < q ? -dir : dir;
      });
    }
    data = data.slice(offset, a.limit === undefined ? undefined : offset + a.limit);
    return data;
  },
});

export const count = query({
  args: { model: v.string(), where: v.optional(where) },
  returns: v.number(),
  handler: async (ctx, a) => (await findRows(ctx.db, a.model, a.where as Where[])).length,
});

export const update = mutation({
  args: { model: v.string(), where, update: v.any(), audit, ...writeHints },
  returns: v.any(),
  handler: async (ctx, a) => {
    const map = await ensureSlots(ctx.db, a.model, a.indexed);
    const row = await findFirst(ctx.db, a.model, a.where as Where[], map);
    if (!row) return null;
    const data = stripUndefined({ ...row.data, ...a.update });
    await assertUnique(ctx.db, a.model, data, a.unique, map, row._id);
    await ctx.db.patch(row._id, { data, rid: String(data.id), ...slotFields(map, data) });
    return a.audit ? { doc: data, prev: row.data } : data;
  },
});

export const updateMany = mutation({
  args: { model: v.string(), where, update: v.any(), audit, ...writeHints },
  returns: v.any(),
  handler: async (ctx, a) => {
    const map = await ensureSlots(ctx.db, a.model, a.indexed);
    const rows = await findRows(ctx.db, a.model, a.where as Where[], { map });
    const changes: { doc: unknown; prev: unknown }[] = [];
    for (const row of rows) {
      const data = stripUndefined({ ...row.data, ...a.update });
      await assertUnique(ctx.db, a.model, data, a.unique, map, row._id);
      await ctx.db.patch(row._id, { data, rid: String(data.id), ...slotFields(map, data) });
      if (a.audit) changes.push({ doc: data, prev: row.data });
    }
    return a.audit ? { count: rows.length, changes } : rows.length;
  },
});

export const deleteOne = mutation({
  args: { model: v.string(), where, audit },
  returns: v.any(),
  handler: async (ctx, a) => {
    const row = await findFirst(ctx.db, a.model, a.where as Where[]);
    if (row) await ctx.db.delete(row._id);
    return a.audit ? (row?.data ?? null) : null;
  },
});

export const deleteMany = mutation({
  args: { model: v.string(), where: v.optional(where), audit },
  returns: v.any(),
  handler: async (ctx, a) => {
    const rows = await findRows(ctx.db, a.model, a.where as Where[]);
    for (const row of rows) await ctx.db.delete(row._id);
    return a.audit ? { count: rows.length, changes: rows.map((r) => ({ prev: r.data })) } : rows.length;
  },
});

/** Atomic find-and-delete of one row. */
export const consumeOne = mutation({
  args: { model: v.string(), where },
  returns: v.any(),
  handler: async (ctx, a) => {
    const row = await findFirst(ctx.db, a.model, a.where as Where[]);
    if (!row) return null;
    await ctx.db.delete(row._id);
    return row.data;
  },
});

/** Atomic guarded counter update of one row. */
export const incrementOne = mutation({
  args: {
    model: v.string(),
    where,
    increment: v.record(v.string(), v.number()),
    set: v.optional(v.any()),
    audit,
    ...writeHints,
  },
  returns: v.any(),
  handler: async (ctx, a) => {
    const map = await ensureSlots(ctx.db, a.model, a.indexed);
    const row = await findFirst(ctx.db, a.model, a.where as Where[], map);
    if (!row) return null;
    const data: Record<string, any> = { ...row.data, ...(a.set ?? {}) };
    for (const [field, delta] of Object.entries(a.increment)) {
      data[field] = (typeof data[field] === "number" ? data[field] : 0) + delta;
    }
    const clean = stripUndefined(data);
    await assertUnique(ctx.db, a.model, clean, a.unique, map, row._id);
    await ctx.db.patch(row._id, { data: clean, ...slotFields(map, clean) });
    return a.audit ? { doc: clean, prev: row.data } : clean;
  },
});

/** Better Auth `rateLimit.customStorage.consume`: one atomic step. */
export const rateLimit = mutation({
  args: { key: v.string(), window: v.number(), max: v.number() },
  returns: v.object({ allowed: v.boolean(), retryAfter: v.union(v.number(), v.null()) }),
  handler: async (ctx, a) => {
    const now = Date.now();
    const windowMs = a.window * 1000;
    const row = await ctx.db
      .query("rateLimits")
      .withIndex("by_key", (q) => q.eq("key", a.key))
      .unique();
    if (!row || now - row.windowStart >= windowMs) {
      if (row) await ctx.db.patch(row._id, { windowStart: now, count: 1 });
      else await ctx.db.insert("rateLimits", { key: a.key, windowStart: now, count: 1 });
      return { allowed: true, retryAfter: null };
    }
    if (row.count >= a.max) {
      return {
        allowed: false,
        retryAfter: Math.ceil((row.windowStart + windowMs - now) / 1000),
      };
    }
    await ctx.db.patch(row._id, { count: row.count + 1 });
    return { allowed: true, retryAfter: null };
  },
});

/** Slot assignments, for the dashboard viewer and debugging. */
export const slots = query({
  args: { model: v.string() },
  returns: v.record(v.string(), v.string()),
  handler: async (ctx, a) => Object.fromEntries(await loadSlots(ctx.db, a.model)),
});

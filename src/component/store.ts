import { v } from "convex/values";
import { internal } from "./_generated/api.js";
import { internalMutation, mutation, query, type MutationCtx } from "./_generated/server.js";
import {
  assertUnique,
  BACKFILL_BATCH,
  ensureSlots,
  findFirst,
  findRows,
  loadAllSlots,
  loadSlots,
  slotFields,
  stripUndefined,
  type Where,
} from "./lib.js";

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

async function prepareSlots(ctx: MutationCtx, model: string, indexed: string[]) {
  const res = await ensureSlots(ctx.db, model, indexed);
  if (res.pending) {
    await ctx.scheduler.runAfter(0, internal.store.backfillSlots, {
      model,
      afterRid: res.pending.afterRid,
      slotIds: res.pending.slotIds,
    });
  }
  return res;
}

export const create = mutation({
  args: { model: v.string(), data: v.any(), ...writeHints },
  returns: v.any(),
  handler: async (ctx, a) => {
    const data = stripUndefined(a.data);
    if (typeof data.id !== "string") throw new Error("ironlatch: create needs a string id");
    const { writeMap, readMap } = await prepareSlots(ctx, a.model, a.indexed);
    await assertUnique(ctx.db, a.model, data, [["id"], ...a.unique], readMap);
    await ctx.db.insert("rows", {
      model: a.model,
      rid: data.id,
      data,
      ...slotFields(writeMap, data),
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
    const offset =
      a.offset !== undefined && Number.isFinite(a.offset) ? Math.max(0, Math.floor(a.offset)) : 0;
    const limit =
      a.limit === undefined || a.limit === Infinity
        ? undefined
        : Number.isFinite(a.limit)
          ? Math.max(0, Math.floor(a.limit))
          : 0;
    // Sorting needs every match before slicing; without it we stop early.
    const rows = await findRows(ctx.db, a.model, a.where as Where[], {
      limit: a.sortBy ? undefined : limit,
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
    data = data.slice(offset, limit === undefined ? undefined : offset + limit);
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
    const { writeMap, readMap } = await prepareSlots(ctx, a.model, a.indexed);
    const row = await findFirst(ctx.db, a.model, a.where as Where[], readMap);
    if (!row) return null;
    const data = stripUndefined({ ...row.data, ...stripUndefined(a.update ?? {}) });
    if (typeof data.id !== "string") throw new Error("ironlatch: update needs a string id");
    const unique = data.id !== row.rid ? [["id"], ...a.unique] : a.unique;
    await assertUnique(ctx.db, a.model, data, unique, readMap, row._id);
    await ctx.db.patch(row._id, { data, rid: data.id, ...slotFields(writeMap, data) });
    return a.audit ? { doc: data, prev: row.data } : data;
  },
});

export const updateMany = mutation({
  args: { model: v.string(), where, update: v.any(), audit, ...writeHints },
  returns: v.any(),
  handler: async (ctx, a) => {
    const { writeMap, readMap } = await prepareSlots(ctx, a.model, a.indexed);
    const rows = await findRows(ctx.db, a.model, a.where as Where[], { map: readMap });
    const patch = stripUndefined(a.update ?? {});
    const changes: { doc: unknown; prev: unknown }[] = [];
    for (const row of rows) {
      const data = stripUndefined({ ...row.data, ...patch });
      if (typeof data.id !== "string") throw new Error("ironlatch: update needs a string id");
      const unique = data.id !== row.rid ? [["id"], ...a.unique] : a.unique;
      await assertUnique(ctx.db, a.model, data, unique, readMap, row._id);
      await ctx.db.patch(row._id, { data, rid: data.id, ...slotFields(writeMap, data) });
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
    const { writeMap, readMap } = await prepareSlots(ctx, a.model, a.indexed);
    const row = await findFirst(ctx.db, a.model, a.where as Where[], readMap);
    if (!row) return null;
    const data: Record<string, any> = { ...row.data, ...stripUndefined(a.set ?? {}) };
    for (const [field, delta] of Object.entries(a.increment)) {
      data[field] = (typeof data[field] === "number" ? data[field] : 0) + delta;
    }
    const clean = stripUndefined(data);
    if (typeof clean.id !== "string") throw new Error("ironlatch: update needs a string id");
    const unique = clean.id !== row.rid ? [["id"], ...a.unique] : a.unique;
    await assertUnique(ctx.db, a.model, clean, unique, readMap, row._id);
    await ctx.db.patch(row._id, { data: clean, rid: clean.id, ...slotFields(writeMap, clean) });
    return a.audit ? { doc: clean, prev: row.data } : clean;
  },
});

/** Better Auth `rateLimit.customStorage.consume`: one atomic step. */
export const rateLimit = mutation({
  args: { key: v.string(), window: v.number(), max: v.number() },
  returns: v.object({ allowed: v.boolean(), retryAfter: v.union(v.number(), v.null()) }),
  handler: async (ctx, a) => {
    if (a.max <= 0) {
      return { allowed: false, retryAfter: Math.max(1, Math.ceil(a.window)) };
    }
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

/** Deletes old rate-limit buckets in bounded batches, for scheduled cleanup. */
export const pruneRateLimits = mutation({
  args: {
    olderThanMs: v.optional(v.number()),
    limit: v.optional(v.number()),
  },
  returns: v.object({ deleted: v.number(), hasMore: v.boolean() }),
  handler: async (ctx, a) => {
    const rawOlder = a.olderThanMs ?? 24 * 60 * 60 * 1000;
    const olderThanMs = Number.isFinite(rawOlder) ? Math.max(0, rawOlder) : 24 * 60 * 60 * 1000;
    const rawLimit = a.limit ?? 500;
    const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(1000, Math.floor(rawLimit))) : 500;
    const cutoff = Date.now() - olderThanMs;
    const rows = await ctx.db
      .query("rateLimits")
      .withIndex("by_windowStart", (q) => q.lt("windowStart", cutoff))
      .take(limit + 1);
    const hasMore = rows.length > limit;
    const batch = hasMore ? rows.slice(0, limit) : rows;
    for (const row of batch) await ctx.db.delete(row._id);
    return { deleted: batch.length, hasMore };
  },
});

/** Keyset-paginated slot backfill scheduled when a large table gains an indexed field. */
export const backfillSlots = internalMutation({
  args: {
    model: v.string(),
    afterRid: v.union(v.string(), v.null()),
    slotIds: v.array(v.id("slotMap")),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    const writeMap = await loadAllSlots(ctx.db, a.model);
    const rows = await ctx.db
      .query("rows")
      .withIndex("by_rid", (q) =>
        a.afterRid === null ? q.eq("model", a.model) : q.eq("model", a.model).gt("rid", a.afterRid),
      )
      .take(BACKFILL_BATCH + 1);
    const hasMore = rows.length > BACKFILL_BATCH;
    const page = hasMore ? rows.slice(0, BACKFILL_BATCH) : rows;
    for (const row of page) await ctx.db.patch(row._id, slotFields(writeMap, row.data));
    if (!hasMore) {
      for (const id of a.slotIds) {
        const doc = await ctx.db.get(id);
        if (doc) await ctx.db.patch(id, { ready: true, backfillUpdatedAt: undefined });
      }
    } else {
      // Refresh the heartbeat at most once a minute so concurrent writes on
      // hot models (like session) do not hit OCC conflicts on every batch.
      const now = Date.now();
      for (const id of a.slotIds) {
        const doc = await ctx.db.get(id);
        if (doc && now - (doc.backfillUpdatedAt ?? 0) >= 60_000) {
          await ctx.db.patch(id, { backfillUpdatedAt: now });
        }
      }
      await ctx.scheduler.runAfter(0, internal.store.backfillSlots, {
        model: a.model,
        afterRid: page.at(-1)!.rid,
        slotIds: a.slotIds,
      });
    }
    return null;
  },
});

/** Ready slot assignments, for the dashboard viewer and debugging. */
export const slots = query({
  args: { model: v.string() },
  returns: v.record(v.string(), v.string()),
  handler: async (ctx, a) => Object.fromEntries(await loadSlots(ctx.db, a.model)),
});

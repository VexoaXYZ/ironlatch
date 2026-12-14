import { anyApi, defineSchema } from "convex/server";
import { convexTest } from "convex-test";
import { hashPassword as scryptHash } from "better-auth/crypto";
import { describe, expect, it, vi } from "vitest";
import schema from "../src/component/schema";
import { BACKFILL_BATCH, BACKFILL_STALE_MS, ensureSlots } from "../src/component/lib";
import { hashPassword, needsRehash, verifyPassword } from "../src/server/password";
import ironlatchTest from "../src/test";

const modules = import.meta.glob("../src/component/**/*.ts");
const store = (anyApi as any).store;

describe("passwords", () => {
  it("hashes new passwords with Argon2id", async () => {
    const hash = await hashPassword("correct horse");
    expect(hash.startsWith("$argon2id$v=19$m=16384,t=3,p=1$")).toBe(true);
    expect(await verifyPassword({ hash, password: "correct horse" })).toBe(true);
    expect(await verifyPassword({ hash, password: "wrong horse" })).toBe(false);
    expect(needsRehash(hash)).toBe(false);
  });

  it("still verifies Better Auth scrypt hashes and flags them for rehash", async () => {
    const hash = await scryptHash("legacy password");
    expect(await verifyPassword({ hash, password: "legacy password" })).toBe(true);
    expect(await verifyPassword({ hash, password: "nope" })).toBe(false);
    expect(needsRehash(hash)).toBe(true);
  });
});

describe("slots", () => {
  it("backfills existing rows when a field gains an index", async () => {
    const t = convexTest(schema, modules);
    await t.mutation(store.create, {
      model: "widget",
      data: { id: "w1", tag: "red" },
      indexed: [],
      unique: [],
    });
    // A plugin upgrade starts indexing `tag`.
    await t.mutation(store.create, {
      model: "widget",
      data: { id: "w2", tag: "blue" },
      indexed: ["tag"],
      unique: [],
    });
    expect(await t.query(store.slots, { model: "widget" })).toEqual({ tag: "s0" });
    const rows = await t.run((ctx) => ctx.db.query("rows").collect());
    expect(rows.find((r) => r.rid === "w1")?.s0).toBe("red");
    const red = await t.query(store.findOne, {
      model: "widget",
      where: [{ field: "tag", operator: "eq", value: "red" }],
    });
    expect(red?.id).toBe("w1");
  });

  it("enforces unique fields inside the write", async () => {
    const t = convexTest(schema, modules);
    const hints = { indexed: ["email"], unique: [["email"]] };
    await t.mutation(store.create, { model: "user", data: { id: "u1", email: "a@x.com" }, ...hints });
    await expect(
      t.mutation(store.create, { model: "user", data: { id: "u2", email: "a@x.com" }, ...hints }),
    ).rejects.toThrow(/unique/);
  });

  it("enforces table-level unique indexes across fields", async () => {
    const t = convexTest(schema, modules);
    const hints = { indexed: ["a", "b"], unique: [["a", "b"]] };
    await t.mutation(store.create, { model: "pair", data: { id: "p1", a: "x", b: "1" }, ...hints });
    await t.mutation(store.create, { model: "pair", data: { id: "p2", a: "x", b: "2" }, ...hints });
    await expect(
      t.mutation(store.create, { model: "pair", data: { id: "p3", a: "x", b: "1" }, ...hints }),
    ).rejects.toThrow(/unique/);
  });

  it("rate limits atomically per key", async () => {
    const t = convexTest(schema, modules);
    const rule = { key: "ip:sign-in", window: 60, max: 2 };
    expect((await t.mutation(store.rateLimit, rule)).allowed).toBe(true);
    expect((await t.mutation(store.rateLimit, rule)).allowed).toBe(true);
    const third = await t.mutation(store.rateLimit, rule);
    expect(third.allowed).toBe(false);
    expect(third.retryAfter).toBeGreaterThan(0);

    // max <= 0 refuses immediately.
    const zero = await t.mutation(store.rateLimit, { key: "ip:blocked", window: 60, max: 0 });
    expect(zero.allowed).toBe(false);
    expect(zero.retryAfter).toBe(60);
  });

  it("prunes expired rate-limit buckets in bounded batches", async () => {
    const t = convexTest(schema, modules);
    const old = Date.now() - 10_000;
    const fresh = Date.now();
    await t.run(async (ctx) => {
      await ctx.db.insert("rateLimits", { key: "old-1", windowStart: old - 3, count: 1 });
      await ctx.db.insert("rateLimits", { key: "old-2", windowStart: old - 2, count: 1 });
      await ctx.db.insert("rateLimits", { key: "old-3", windowStart: old - 1, count: 1 });
      await ctx.db.insert("rateLimits", { key: "fresh", windowStart: fresh, count: 1 });
    });
    const first = await t.mutation(store.pruneRateLimits, { olderThanMs: 5_000, limit: 2 });
    expect(first).toEqual({ deleted: 2, hasMore: true });
    const second = await t.mutation(store.pruneRateLimits, { olderThanMs: 5_000, limit: 2 });
    expect(second).toEqual({ deleted: 1, hasMore: false });
    const remaining = await t.run((ctx) => ctx.db.query("rateLimits").collect());
    expect(remaining.map((r) => r.key)).toEqual(["fresh"]);
  });

  it("never drops null or missing rows when an indexed `in` clause includes null", async () => {
    const t = convexTest(schema, modules);
    const hints = { indexed: ["tag"], unique: [] };
    await t.mutation(store.create, { model: "item", data: { id: "i1", tag: "red" }, ...hints });
    await t.mutation(store.create, { model: "item", data: { id: "i2", tag: null }, ...hints });
    await t.mutation(store.create, { model: "item", data: { id: "i3" }, ...hints });
    await t.mutation(store.create, { model: "item", data: { id: "i4", tag: "blue" }, ...hints });

    const found = await t.query(store.findMany, {
      model: "item",
      where: [{ field: "tag", operator: "in", value: ["red", null] }],
    });
    expect(found.map((r: any) => r.id).sort()).toEqual(["i1", "i2"]);
  });

  it("does not coerce null in range comparisons", async () => {
    const t = convexTest(schema, modules);
    await t.mutation(store.create, { model: "num", data: { id: "n1", n: 5 }, indexed: [], unique: [] });
    for (const operator of ["gt", "gte", "lt", "lte"]) {
      const rows = await t.query(store.findMany, {
        model: "num",
        where: [{ field: "n", operator, value: null }],
      });
      expect(rows).toEqual([]);
    }
  });

  it("protects id uniqueness and ignores undefined keys on update and incrementOne", async () => {
    const t = convexTest(schema, modules);
    const hints = { indexed: ["email"], unique: [["email"]] };
    await t.mutation(store.create, { model: "user", data: { id: "u1", email: "a@x.com", name: "A", n: 1 }, ...hints });
    await t.mutation(store.create, { model: "user", data: { id: "u2", email: "b@x.com", name: "B", n: 1 }, ...hints });

    // Updating id to an existing row's id is refused.
    await expect(
      t.mutation(store.update, {
        model: "user",
        where: [{ field: "id", operator: "eq", value: "u1" }],
        update: { id: "u2" },
        ...hints,
      }),
    ).rejects.toThrow(/unique/);

    // Updating id to a new unique id updates rid too.
    const renamed = await t.mutation(store.update, {
      model: "user",
      where: [{ field: "id", operator: "eq", value: "u1" }],
      update: { id: "u1-new", name: undefined },
      ...hints,
    });
    expect(renamed).toMatchObject({ id: "u1-new", name: "A" });
    expect(
      await t.query(store.findOne, { model: "user", where: [{ field: "id", operator: "eq", value: "u1-new" }] }),
    ).toMatchObject({ id: "u1-new", name: "A" });

    // incrementOne also enforces id uniqueness and updates rid.
    await expect(
      t.mutation(store.incrementOne, {
        model: "user",
        where: [{ field: "id", operator: "eq", value: "u1-new" }],
        increment: { n: 1 },
        set: { id: "u2" },
        ...hints,
      }),
    ).rejects.toThrow(/unique/);
    const inc = await t.mutation(store.incrementOne, {
      model: "user",
      where: [{ field: "id", operator: "eq", value: "u1-new" }],
      increment: { n: 2 },
      set: { id: "u1-inc" },
      ...hints,
    });
    expect(inc).toMatchObject({ id: "u1-inc", n: 3 });
    expect(
      await t.query(store.findOne, { model: "user", where: [{ field: "id", operator: "eq", value: "u1-inc" }] }),
    ).toMatchObject({ id: "u1-inc", n: 3 });
  });

  it("handles limit 0, Infinity, negative offsets and NaN safely", async () => {
    const t = convexTest(schema, modules);
    await t.mutation(store.create, { model: "k", data: { id: "k1" }, indexed: [], unique: [] });
    expect(await t.query(store.findMany, { model: "k", limit: 0 })).toEqual([]);
    expect(await t.query(store.findMany, { model: "k", limit: Number.NaN })).toEqual([]);
    expect(await t.query(store.findMany, { model: "k", limit: Infinity })).toHaveLength(1);
    expect(await t.query(store.findMany, { model: "k", offset: -5, limit: 1 })).toHaveLength(1);
    expect(await t.query(store.findMany, { model: "k", offset: Number.NaN, limit: 1 })).toHaveLength(1);
    expect(await t.mutation(store.pruneRateLimits, { olderThanMs: Number.NaN, limit: Number.NaN })).toEqual({
      deleted: 0,
      hasMore: false,
    });
  });

  it("can start keyset slot backfills on two models in a single transaction", async () => {
    const t = convexTest(schema, modules);
    const res = await t.run(async (ctx) => {
      for (const model of ["m1", "m2"]) {
        for (let i = 0; i < 4; i++) {
          await ctx.db.insert("rows", { model, rid: `r${i}`, data: { id: `r${i}`, tag: `t${i}` } });
        }
      }
      const a = await ensureSlots(ctx.db, "m1", ["tag"], 2);
      const b = await ensureSlots(ctx.db, "m2", ["tag"], 2);
      return { a: !!a.pending, b: !!b.pending };
    });
    expect(res).toEqual({ a: true, b: true });
  });

  it("backfills new slots across pages on large tables without missing rows mid-flight", async () => {
    vi.useFakeTimers();
    try {
      const t = convexTest(schema, modules);
      const total = BACKFILL_BATCH + 15;
      await t.run(async (ctx) => {
        for (let i = 0; i < total; i++) {
          await ctx.db.insert("rows", {
            model: "big",
            rid: `r${String(i).padStart(4, "0")}`,
            data: { id: `r${String(i).padStart(4, "0")}`, tag: `t${i}` },
          });
        }
      });

      // Adding an indexed field triggers batch 1 inline and schedules the rest.
      await t.mutation(store.create, {
        model: "big",
        data: { id: "r9999", tag: "last" },
        indexed: ["tag"],
        unique: [],
      });

      // Before the scheduled backfill runs, the slot is not marked ready,
      // so queries fall back to scanning and still find every row.
      expect(await t.query(store.slots, { model: "big" })).toEqual({});
      const tailBefore = await t.query(store.findOne, {
        model: "big",
        where: [{ field: "tag", operator: "eq", value: `t${total - 1}` }],
      });
      expect(tailBefore?.id).toBe(`r${String(total - 1).padStart(4, "0")}`);

      await t.finishAllScheduledFunctions(vi.runAllTimers);

      // Once done, the slot is ready and every row has s0 populated.
      expect(await t.query(store.slots, { model: "big" })).toEqual({ tag: "s0" });
      const rows = await t.run((ctx) => ctx.db.query("rows").collect());
      expect(rows).toHaveLength(total + 1);
      expect(rows.every((r) => typeof r.s0 === "string")).toBe(true);
      const tailAfter = await t.query(store.findOne, {
        model: "big",
        where: [{ field: "tag", operator: "eq", value: `t${total - 1}` }],
      });
      expect(tailAfter?.id).toBe(`r${String(total - 1).padStart(4, "0")}`);
    } finally {
      vi.useRealTimers();
    }
  });

  it("restarts a stalled slot backfill on the next write", async () => {
    vi.useFakeTimers();
    try {
      const t = convexTest(schema, modules);
      await t.run(async (ctx) => {
        await ctx.db.insert("rows", { model: "stalled", rid: "a", data: { id: "a", tag: "old" } });
        await ctx.db.insert("slotMap", {
          model: "stalled",
          field: "tag",
          slot: 0,
          ready: false,
          backfillUpdatedAt: Date.now() - BACKFILL_STALE_MS - 1_000,
        });
      });

      expect(await t.query(store.slots, { model: "stalled" })).toEqual({});
      await t.mutation(store.create, {
        model: "stalled",
        data: { id: "b", tag: "new" },
        indexed: ["tag"],
        unique: [],
      });
      await t.finishAllScheduledFunctions(vi.runAllTimers);

      expect(await t.query(store.slots, { model: "stalled" })).toEqual({ tag: "s0" });
      const rows = await t.run((ctx) => ctx.db.query("rows").collect());
      expect(rows.find((r) => r.rid === "a")?.s0).toBe("old");
      expect(rows.find((r) => r.rid === "b")?.s0).toBe("new");
    } finally {
      vi.useRealTimers();
    }
  });

  it("registers cleanly in a parent app via ironlatch/test", async () => {
    const app = convexTest(defineSchema({}), { "./_generated/api.js": async () => ({}) });
    const comp = ironlatchTest.register(app);
    await app.mutation(comp.store.create, { model: "ping", data: { id: "p1" }, indexed: [], unique: [] });
    expect(await app.query(comp.store.count, { model: "ping" })).toBe(1);
  });
});

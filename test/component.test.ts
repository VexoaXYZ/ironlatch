import { anyApi } from "convex/server";
import { convexTest } from "convex-test";
import { hashPassword as scryptHash } from "better-auth/crypto";
import { describe, expect, it } from "vitest";
import schema from "../src/component/schema";
import { hashPassword, needsRehash, verifyPassword } from "../src/server/password";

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
  });
});

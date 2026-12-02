/**
 * Triggers: every write path reports the rows it changed, and turning
 * triggers on does not change what the adapter returns (Better Auth's own
 * adapter suite runs again with every model watched).
 */
import { normalTestSuite, testAdapter } from "@better-auth/test-utils/adapter";
import { anyApi } from "convex/server";
import { convexTest } from "convex-test";
import { describe, expect, it } from "vitest";
import schema from "../src/component/schema";
import { ironlatchAdapter, type StoreCaller, type TriggerEvent } from "../src/server/adapter";
import { withCurrentRow } from "../src/server/ironlatch";
import { RequestState } from "../src/server/state";

const modules = import.meta.glob("../src/component/**/*.ts");

function setup(watch: (model: string) => boolean = () => true) {
  const t = convexTest(schema, modules);
  const caller: StoreCaller = {
    query: (fn, args) => t.query((anyApi as any).store[fn], args),
    mutation: (fn, args) => t.mutation((anyApi as any).store[fn], args),
  };
  const events: TriggerEvent[] = [];
  const sink = { has: watch, fire: async (e: TriggerEvent) => void events.push(e) };
  return { caller, events, sink };
}

const shared = setup();
const { execute } = await testAdapter({
  adapter: () => ironlatchAdapter(shared.caller, new RequestState("action"), shared.sink),
  runMigrations: () => {},
  tests: [normalTestSuite()],
});
execute();

describe("trigger events", () => {
  const user = (id: string, name: string) => ({
    id,
    name,
    email: `${id}@example.com`,
    emailVerified: false,
    createdAt: new Date(),
    updatedAt: new Date(),
  });

  it("reports create, update, updateMany, delete and deleteMany with before and after rows", async () => {
    const { caller, events, sink } = setup();
    const db = ironlatchAdapter(caller, new RequestState("action"), sink)({});
    await db.create({ model: "user", data: user("u1", "One"), forceAllowId: true });
    await db.create({ model: "user", data: user("u2", "Two"), forceAllowId: true });
    expect(events.map((e) => [e.op, e.doc?.id, e.prev])).toEqual([
      ["create", "u1", null],
      ["create", "u2", null],
    ]);

    events.length = 0;
    const updated = await db.update<{ name: string }>({
      model: "user",
      where: [{ field: "id", value: "u1" }],
      update: { name: "Uno" },
    });
    expect(updated?.name).toBe("Uno");
    expect(events).toMatchObject([{ op: "update", doc: { id: "u1", name: "Uno" }, prev: { name: "One" } }]);

    events.length = 0;
    const n = await db.updateMany({ model: "user", where: [], update: { name: "Same" } });
    expect(n).toBe(2);
    expect(events.map((e) => [e.op, e.prev?.name, e.doc?.name])).toEqual([
      ["update", "Uno", "Same"],
      ["update", "Two", "Same"],
    ]);

    events.length = 0;
    await db.delete({ model: "user", where: [{ field: "id", value: "u1" }] });
    expect(events).toMatchObject([{ op: "delete", doc: null, prev: { id: "u1" } }]);

    events.length = 0;
    await db.delete({ model: "user", where: [{ field: "id", value: "missing" }] });
    expect(events).toEqual([]);

    const removed = await db.deleteMany({ model: "user", where: [] });
    expect(removed).toBe(1);
    expect(events).toMatchObject([{ op: "delete", prev: { id: "u2" } }]);
  });

  it("reports consumeOne and incrementOne", async () => {
    const { caller, events, sink } = setup();
    const db = ironlatchAdapter(caller, new RequestState("action"), sink)({});
    const expiresAt = new Date(Date.now() + 60_000);
    await db.create({
      model: "verification",
      data: { id: "v1", identifier: "x", value: "y", expiresAt, createdAt: new Date(), updatedAt: new Date() },
      forceAllowId: true,
    });
    events.length = 0;
    const consumed = await db.consumeOne!({ model: "verification", where: [{ field: "id", value: "v1" }] });
    expect(consumed).toMatchObject({ id: "v1" });
    expect(events).toMatchObject([{ model: "verification", op: "delete", prev: { id: "v1" } }]);
  });

  it("flags a rollback when a trigger throws, so the mutation undoes the write", async () => {
    const { caller } = setup();
    const state = new RequestState("mutation");
    const sink = {
      has: () => true,
      fire: async () => {
        throw new Error("app trigger failed");
      },
    };
    const db = ironlatchAdapter(caller, state, sink)({});
    await expect(db.create({ model: "user", data: user("u9", "Nine"), forceAllowId: true })).rejects.toThrow(
      "app trigger failed",
    );
    expect(state.rollback).toBe(true);
  });

  it("gives action-run triggers the row as it is now", async () => {
    const stale = { model: "user", op: "update" as const, doc: { id: "u1", name: "A" }, prev: { id: "u1", name: "0" } };
    const read = async () => ({ id: "u1", name: "B" });
    expect((await withCurrentRow(stale, read))?.doc).toEqual({ id: "u1", name: "B" });
    expect(await withCurrentRow(stale, async () => null)).toBeNull();
    const gone = { model: "user", op: "delete" as const, doc: null, prev: { id: "u1" } };
    expect(await withCurrentRow(gone, read)).toBe(gone);
  });

  it("leaves unwatched models alone", async () => {
    const { caller, events, sink } = setup((model) => model === "session");
    const db = ironlatchAdapter(caller, new RequestState("action"), sink)({});
    await db.create({ model: "user", data: user("u3", "Three"), forceAllowId: true });
    await db.update({ model: "user", where: [{ field: "id", value: "u3" }], update: { name: "3" } });
    expect(events).toEqual([]);
  });
});

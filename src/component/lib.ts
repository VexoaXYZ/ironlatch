import { ConvexError } from "convex/values";
import type {
  GenericDatabaseReader,
  GenericDatabaseWriter,
} from "convex/server";
import type { DataModel, Doc, Id } from "./_generated/dataModel.js";
import { SLOT_COUNT, SLOTS, type Slot } from "./schema.js";

export type Where = {
  field: string;
  operator?: string;
  value: unknown;
  connector?: string;
  mode?: string;
};

type Reader = GenericDatabaseReader<DataModel>;
type Writer = GenericDatabaseWriter<DataModel>;
type SlotMap = Map<string, Slot>;
type Row = Doc<"rows">;

export type SlotValue = string | number | boolean | null;

function isSlotValue(value: unknown): value is SlotValue {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  );
}

// ---------------------------------------------------------------- matching

function fold(value: unknown, insensitive: boolean) {
  return insensitive && typeof value === "string" ? value.toLowerCase() : value;
}

function matchClause(data: Record<string, unknown>, w: Where): boolean {
  const insensitive = w.mode === "insensitive";
  const a = fold(data[w.field], insensitive) as any;
  const raw = w.value as any;
  const b = Array.isArray(raw)
    ? raw.map((x) => fold(x, insensitive))
    : (fold(raw, insensitive) as any);
  switch (w.operator ?? "eq") {
    case "eq":
      return b === null ? a === null || a === undefined : a === b;
    case "ne":
      return b === null ? a !== null && a !== undefined : a !== b;
    case "lt":
      return a != null && b != null && a < b;
    case "lte":
      return a != null && b != null && a <= b;
    case "gt":
      return a != null && b != null && a > b;
    case "gte":
      return a != null && b != null && a >= b;
    case "in":
      return Array.isArray(b) && b.includes(a);
    case "not_in":
      return Array.isArray(b) && !b.includes(a);
    case "contains":
      return typeof a === "string" && typeof b === "string" && a.includes(b);
    case "starts_with":
      return typeof a === "string" && typeof b === "string" && a.startsWith(b);
    case "ends_with":
      return typeof a === "string" && typeof b === "string" && a.endsWith(b);
    default:
      throw new ConvexError({
        code: "UNSUPPORTED_OPERATOR",
        message: `ironlatch: unsupported where operator "${w.operator}"`,
      });
  }
}

/**
 * SQL semantics, matching Better Auth's Kysely and Drizzle adapters: every
 * AND clause must hold, and when OR clauses exist at least one must hold.
 */
export function matches(data: Record<string, unknown>, where: Where[] = []) {
  const ands = where.filter((w) => w.connector !== "OR");
  const ors = where.filter((w) => w.connector === "OR");
  if (!ands.every((w) => matchClause(data, w))) return false;
  return ors.length === 0 || ors.some((w) => matchClause(data, w));
}

// ---------------------------------------------------------------- slots

export const BACKFILL_BATCH = 500;
/** If a scheduled backfill stops making progress for this long, restart it. */
export const BACKFILL_STALE_MS = 5 * 60 * 1000;

/** Ready slot assignments: safe to use for indexed reads. */
export async function loadSlots(db: Reader, model: string): Promise<SlotMap> {
  const rows = await db
    .query("slotMap")
    .withIndex("by_model", (q) => q.eq("model", model))
    .collect();
  return new Map(rows.filter((r) => r.ready !== false).map((r) => [r.field, SLOTS[r.slot]!]));
}

/** All slot assignments, including any still backfilling, for populating writes. */
export async function loadAllSlots(db: Reader, model: string): Promise<SlotMap> {
  const rows = await db
    .query("slotMap")
    .withIndex("by_model", (q) => q.eq("model", model))
    .collect();
  return new Map(rows.map((r) => [r.field, SLOTS[r.slot]!]));
}

export function slotFields(map: SlotMap, data: Record<string, unknown>) {
  const out: Partial<Record<Slot, SlotValue | undefined>> = {};
  for (const slot of SLOTS) out[slot] = undefined;
  for (const [field, slot] of map) {
    const value = data[field];
    if (value !== undefined && isSlotValue(value)) out[slot] = value;
  }
  return out;
}

export type EnsureSlotsResult = {
  /** All assigned slots (use for `slotFields` on writes). */
  writeMap: SlotMap;
  /** Only backfilled slots (use for indexed reads / `assertUnique`). */
  readMap: SlotMap;
  /** Present when existing rows need a scheduled keyset backfill (or stale restart). */
  pending?: { afterRid: string | null; slotIds: Id<"slotMap">[] };
};

/**
 * Assigns slots to indexed fields that have none yet. Assignments are never
 * moved. Uses keyset pagination over `by_rid` (never `.paginate()`, so
 * multiple models can backfill in one transaction). When existing rows fit in
 * one batch, they are backfilled inline; on large tables, new slots stay
 * unread (`ready: false`) until a scheduled backfill finishes, and stalled
 * backfills are automatically restarted.
 */
export async function ensureSlots(
  db: Writer,
  model: string,
  fields: string[],
  batch = BACKFILL_BATCH,
): Promise<EnsureSlotsResult> {
  const now = Date.now();
  const existing = await db
    .query("slotMap")
    .withIndex("by_model", (q) => q.eq("model", model))
    .collect();
  const writeMap: SlotMap = new Map(existing.map((r) => [r.field, SLOTS[r.slot]!]));
  const readMap: SlotMap = new Map(
    existing.filter((r) => r.ready !== false).map((r) => [r.field, SLOTS[r.slot]!]),
  );
  const used = new Set(writeMap.values());
  const added: { field: string; slot: number }[] = [];
  for (const field of fields) {
    if (field === "id" || writeMap.has(field)) continue;
    const free = SLOTS.findIndex((s) => !used.has(s));
    if (free === -1 || free >= SLOT_COUNT) break;
    writeMap.set(field, SLOTS[free]!);
    used.add(SLOTS[free]!);
    added.push({ field, slot: free });
  }

  const stale = existing.filter(
    (r) => r.ready === false && now - (r.backfillUpdatedAt ?? 0) >= BACKFILL_STALE_MS,
  );
  if (added.length === 0) {
    if (stale.length === 0) return { writeMap, readMap };
    const slotIds = stale.map((r) => r._id);
    for (const id of slotIds) await db.patch(id, { backfillUpdatedAt: now });
    return { writeMap, readMap, pending: { afterRid: null, slotIds } };
  }

  const rows = await db
    .query("rows")
    .withIndex("by_rid", (q) => q.eq("model", model))
    .take(batch + 1);
  const hasMore = rows.length > batch;
  const page = hasMore ? rows.slice(0, batch) : rows;
  for (const row of page) await db.patch(row._id, slotFields(writeMap, row.data));

  const ready = !hasMore;
  const slotIds: Id<"slotMap">[] = [];
  for (const item of added) {
    const id = await db.insert("slotMap", {
      model,
      field: item.field,
      slot: item.slot,
      ready,
      backfillUpdatedAt: ready ? undefined : now,
    });
    slotIds.push(id);
    if (ready) readMap.set(item.field, SLOTS[item.slot]!);
  }
  if (stale.length > 0) {
    for (const r of stale) {
      if (ready) {
        await db.patch(r._id, { ready: true, backfillUpdatedAt: undefined });
        readMap.set(r.field, SLOTS[r.slot]!);
      } else {
        await db.patch(r._id, { backfillUpdatedAt: now });
        slotIds.push(r._id);
      }
    }
  }
  return {
    writeMap,
    readMap,
    pending: ready ? undefined : { afterRid: page.at(-1)?.rid ?? null, slotIds },
  };
}

// ---------------------------------------------------------------- planner

const RANGE = new Set(["gt", "gte", "lt", "lte"]);

function indexable(w: Where) {
  return w.connector !== "OR" && w.mode !== "insensitive";
}

/**
 * Picks the narrowest index for a where clause and yields candidate rows.
 * Every candidate is still checked with `matches`, so the index only narrows.
 */
export async function* candidates(
  db: Reader,
  model: string,
  where: Where[] = [],
  map?: SlotMap,
): AsyncGenerator<Row> {
  const usable = where.filter(indexable);

  // Check primary-key lookups before touching `slotMap`: saves a DB read and
  // avoids reactive `slotMap` subscriptions on hot paths like `getSession`.
  const idEq = usable.find(
    (w) => w.field === "id" && (w.operator ?? "eq") === "eq" && typeof w.value === "string",
  );
  if (idEq) {
    const row = await db
      .query("rows")
      .withIndex("by_rid", (q) => q.eq("model", model).eq("rid", idEq.value as string))
      .unique();
    if (row) yield row;
    return;
  }

  const idIn = usable.find((w) => w.field === "id" && w.operator === "in" && Array.isArray(w.value));
  if (idIn) {
    for (const id of new Set(idIn.value as unknown[])) {
      if (typeof id !== "string") continue;
      const row = await db
        .query("rows")
        .withIndex("by_rid", (q) => q.eq("model", model).eq("rid", id))
        .unique();
      if (row) yield row;
    }
    return;
  }

  const slots = map ?? (await loadSlots(db, model));

  const slotEq = usable.find(
    (w) => (w.operator ?? "eq") === "eq" && slots.has(w.field) && w.value !== null && isSlotValue(w.value),
  );
  if (slotEq) {
    const slot = slots.get(slotEq.field)!;
    yield* db
      .query("rows")
      .withIndex(`by_${slot}`, (q) => q.eq("model", model).eq(slot, slotEq.value as SlotValue));
    return;
  }

  const slotIn = usable.find(
    (w) =>
      w.operator === "in" &&
      slots.has(w.field) &&
      Array.isArray(w.value) &&
      w.value.every((v) => v !== null && isSlotValue(v)),
  );
  if (slotIn) {
    const slot = slots.get(slotIn.field)!;
    const seen = new Set<Id<"rows">>();
    for (const value of new Set(slotIn.value as SlotValue[])) {
      for await (const row of db
        .query("rows")
        .withIndex(`by_${slot}`, (q) => q.eq("model", model).eq(slot, value))) {
        if (seen.has(row._id)) continue;
        seen.add(row._id);
        yield row;
      }
    }
    return;
  }

  const range = usable.filter(
    (w) => RANGE.has(w.operator ?? "") && slots.has(w.field) && w.value !== null && isSlotValue(w.value),
  );
  if (range.length > 0) {
    const field = range[0]!.field;
    const slot = slots.get(field)!;
    const lower = range.find((w) => w.field === field && (w.operator === "gt" || w.operator === "gte"));
    const upper = range.find((w) => w.field === field && (w.operator === "lt" || w.operator === "lte"));
    yield* db.query("rows").withIndex(`by_${slot}`, (q) => {
      let r: any = q.eq("model", model);
      if (lower) r = lower.operator === "gt" ? r.gt(slot, lower.value) : r.gte(slot, lower.value);
      if (upper) r = upper.operator === "lt" ? r.lt(slot, upper.value) : r.lte(slot, upper.value);
      return r;
    });
    return;
  }

  // No usable index: scan the model.
  yield* db.query("rows").withIndex("by_rid", (q) => q.eq("model", model));
}

export async function findRows(
  db: Reader,
  model: string,
  where: Where[] = [],
  opts: { limit?: number; offset?: number; map?: SlotMap } = {},
): Promise<Row[]> {
  const stop = opts.limit === undefined ? Infinity : (opts.offset ?? 0) + opts.limit;
  if (stop <= 0) return [];
  const out: Row[] = [];
  for await (const row of candidates(db, model, where, opts.map)) {
    if (!matches(row.data, where)) continue;
    out.push(row);
    if (out.length >= stop) break;
  }
  return out;
}

export async function findFirst(db: Reader, model: string, where: Where[], map?: SlotMap) {
  const [row] = await findRows(db, model, where, { limit: 1, map });
  return row ?? null;
}

// ---------------------------------------------------------------- writes

export async function assertUnique(
  db: Reader,
  model: string,
  data: Record<string, unknown>,
  unique: string[][],
  map: SlotMap,
  self?: Id<"rows">,
) {
  for (const group of unique) {
    // SQL semantics: a constraint with any null member never clashes.
    if (group.some((field) => data[field] === undefined || data[field] === null)) continue;
    const where = group.map((field) => ({ field, operator: "eq", value: data[field] }));
    const clash = await findRows(db, model, where, { map });
    if (clash.some((r) => r._id !== self)) {
      throw new ConvexError({
        code: "UNIQUE_VIOLATION",
        message: `ironlatch: ${model}.${group.join("+")} must be unique`,
        model,
        fields: group,
      });
    }
  }
}

export function stripUndefined(data: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) if (v !== undefined) out[k] = v;
  return out;
}

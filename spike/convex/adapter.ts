import { createAdapterFactory } from "better-auth/adapters";
import type { GenericDatabaseReader, GenericDatabaseWriter } from "convex/server";

type Slot = "s0" | "s1";
const SLOTS: Record<string, Partial<Record<string, Slot>>> = {
  user: { email: "s0" },
  session: { token: "s0", userId: "s1" },
  account: { userId: "s0", accountId: "s1" },
  verification: { identifier: "s0" },
};

type Where = {
  field: string;
  value: unknown;
  operator: string;
  connector: "AND" | "OR";
};

function matchOne(row: Record<string, any>, w: Where): boolean {
  const a = row[w.field];
  const b = w.value as any;
  switch (w.operator) {
    case "eq":
      return a === b || (b === null && a == null);
    case "ne":
      return a !== b;
    case "lt":
      return a < b;
    case "lte":
      return a <= b;
    case "gt":
      return a > b;
    case "gte":
      return a >= b;
    case "in":
      return Array.isArray(b) && b.includes(a);
    case "not_in":
      return Array.isArray(b) && !b.includes(a);
    case "contains":
      return typeof a === "string" && a.includes(b);
    case "starts_with":
      return typeof a === "string" && a.startsWith(b);
    case "ends_with":
      return typeof a === "string" && a.endsWith(b);
    default:
      throw new Error(`unsupported operator ${w.operator}`);
  }
}

function matches(row: Record<string, any>, where: Where[] = []): boolean {
  let result = true;
  where.forEach((w, i) => {
    const m = matchOne(row, w);
    if (i === 0) result = m;
    else result = w.connector === "OR" ? result || m : result && m;
  });
  return result;
}

function slotsFor(model: string, data: Record<string, any>) {
  const out: Partial<Record<Slot, string>> = {};
  for (const [field, slot] of Object.entries(SLOTS[model] ?? {})) {
    if (slot && data[field] != null) out[slot] = String(data[field]);
  }
  return out;
}

async function candidates(
  db: GenericDatabaseReader<any>,
  model: string,
  where: Where[] = [],
) {
  const hasOr = where.some((w) => w.connector === "OR");
  const eq = hasOr ? undefined : where.find((w) => w.operator === "eq");
  if (eq?.field === "id") {
    return db
      .query("rows")
      .withIndex("by_bid", (q: any) => q.eq("model", model).eq("bid", eq.value))
      .collect();
  }
  const slot = eq ? SLOTS[model]?.[eq.field] : undefined;
  if (eq && slot) {
    return db
      .query("rows")
      .withIndex(`by_${slot}`, (q: any) =>
        q.eq("model", model).eq(slot, String(eq.value)),
      )
      .collect();
  }
  return db
    .query("rows")
    .withIndex("by_bid", (q: any) => q.eq("model", model))
    .collect();
}

export const genericAdapter = (db: GenericDatabaseWriter<any>) =>
  createAdapterFactory({
    config: {
      adapterId: "ironlatch-spike",
      supportsDates: false,
      supportsJSON: true,
      supportsBooleans: true,
      supportsNumericIds: false,
      transaction: false,
    },
    adapter: () => {
      const find = async (model: string, where?: Where[]) =>
        (await candidates(db, model, where)).filter((r) =>
          matches(r.data, where),
        );
      return {
        async create({ model, data }) {
          await db.insert("rows", {
            model,
            bid: String((data as any).id),
            data,
            ...slotsFor(model, data),
          });
          return data;
        },
        async findOne({ model, where }) {
          const [row] = await find(model, where as Where[]);
          return (row?.data ?? null) as any;
        },
        async findMany({ model, where, limit, sortBy, offset }) {
          let rows = (await find(model, where as Where[])).map((r) => r.data);
          if (sortBy) {
            const d = sortBy.direction === "asc" ? 1 : -1;
            rows.sort((a, b) =>
              a[sortBy.field] > b[sortBy.field] ? d : -d,
            );
          }
          rows = rows.slice(offset ?? 0, (offset ?? 0) + (limit ?? 100));
          return rows as any;
        },
        async update({ model, where, update }) {
          const [row] = await find(model, where as Where[]);
          if (!row) return null;
          const data = { ...row.data, ...(update as any) };
          await db.patch(row._id, { data, ...slotsFor(model, data) });
          return data as any;
        },
        async updateMany({ model, where, update }) {
          const rows = await find(model, where as Where[]);
          for (const row of rows) {
            const data = { ...row.data, ...update };
            await db.patch(row._id, { data, ...slotsFor(model, data) });
          }
          return rows.length;
        },
        async delete({ model, where }) {
          const [row] = await find(model, where as Where[]);
          if (row) await db.delete(row._id);
        },
        async deleteMany({ model, where }) {
          const rows = await find(model, where as Where[]);
          for (const row of rows) await db.delete(row._id);
          return rows.length;
        },
        async count({ model, where }) {
          return (await find(model, where as Where[])).length;
        },
      };
    },
  });

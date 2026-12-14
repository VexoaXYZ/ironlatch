import type { BetterAuthOptions } from "better-auth";
import {
  createAdapterFactory,
  type AdapterFactoryOptions,
  type AdapterFactoryCustomizeAdapterCreator,
  type DBAdapter,
} from "better-auth/adapters";
import { isAction, type RequestState } from "./state.js";

/** The component functions the adapter calls. */
export type StoreFunction =
  | "create"
  | "findOne"
  | "findMany"
  | "count"
  | "update"
  | "updateMany"
  | "deleteOne"
  | "deleteMany"
  | "consumeOne"
  | "incrementOne"
  | "rateLimit";

/** Runs one component function. In a mutation this joins the caller's transaction. */
export type StoreCaller = {
  query: (fn: StoreFunction, args: Record<string, unknown>) => Promise<any>;
  mutation: (fn: StoreFunction, args: Record<string, unknown>) => Promise<any>;
};

/** One write to a model the app has triggers on. */
export type TriggerEvent = {
  model: string;
  op: "create" | "update" | "delete";
  /** The row after the write; null for deletes. */
  doc: Record<string, any> | null;
  /** The row before the write; null for creates. */
  prev: Record<string, any> | null;
};

/** Where trigger events go. `has` keeps writes to other models free of extra work. */
export type TriggerSink = {
  has: (model: string) => boolean;
  fire: (event: TriggerEvent) => Promise<void>;
};

// `unique` holds field groups: a single-field constraint is a group of one,
// a table-level unique index is a group of its fields.
type Hints = Record<string, { indexed: string[]; unique: string[][] }>;

function buildHints(
  schema: Parameters<AdapterFactoryCustomizeAdapterCreator>[0]["schema"],
): Hints {
  const hints: Hints = {};
  for (const table of Object.values(schema)) {
    const indexed = new Set<string>();
    const unique: string[][] = [];
    for (const [key, attr] of Object.entries(table.fields)) {
      const name = attr.fieldName ?? key;
      if (attr.unique) unique.push([name]);
      if (attr.unique || attr.index || attr.references) indexed.add(name);
    }
    const indexes =
      (table as { indexes?: { fields: string[]; unique?: boolean }[] }).indexes ?? [];
    for (const index of indexes) {
      const names = index.fields.map((f) => table.fields[f]?.fieldName ?? f);
      for (const name of names) indexed.add(name);
      if (index.unique) unique.push(names);
    }
    hints[table.modelName] = { indexed: [...indexed], unique };
  }
  return hints;
}

function pick<T extends Record<string, any>>(data: T | null, select?: string[]) {
  if (!data || !select?.length) return data;
  const out: Record<string, any> = {};
  for (const key of select) if (key in data) out[key] = data[key];
  return out as T;
}

/**
 * The Better Auth adapter. Reads and writes go to the ironlatch component
 * through `caller`. In mutation mode every call shares one Convex transaction,
 * so `transaction` only has to run the callback and flag a rollback if it throws.
 */
export function ironlatchAdapter(
  caller: StoreCaller,
  state: RequestState,
  triggers?: TriggerSink,
): (options: BetterAuthOptions) => DBAdapter<BetterAuthOptions> {
  let lazyOptions: BetterAuthOptions | null = null;

  const write = async (fn: StoreFunction, args: Record<string, unknown>) => {
    if (state.mode === "query") state.escalate("mutation", `${fn} in a query`);
    return caller.mutation(fn, args);
  };

  const creator: AdapterFactoryCustomizeAdapterCreator = ({ schema, getFieldName }) => {
    const hints = buildHints(schema);
    const hintFor = (model: string) => hints[model] ?? { indexed: [], unique: [] };
    // `select` arrives with Better Auth field names; stored keys are database names.
    const dbSelect = (modelKey: string, select?: string[]) =>
      select?.map((field) => getFieldName({ model: modelKey, field }));
    // With triggers on a model, writes ask the store for the rows they changed
    // (read inside the same write) and hand each change to the app.
    const watched = (model: string) => !!triggers?.has(model);
    const fire = async (model: string, changes: { doc?: any; prev?: any }[]) => {
      for (const c of changes) {
        try {
          await triggers!.fire({
            model,
            op: c.prev ? (c.doc ? "update" : "delete") : "create",
            doc: c.doc ?? null,
            prev: c.prev ?? null,
          });
        } catch (error) {
          // Better Auth may turn this into an error response outside any
          // adapter transaction; the write and the trigger's own writes must
          // still roll back with the mutation.
          state.rollback = true;
          throw error;
        }
      }
    };
    return {
      async create({ model, modelKey, data, select }) {
        const row = await write("create", { model, data, ...hintFor(model) });
        if (watched(model)) await fire(model, [{ doc: row }]);
        return pick(row, dbSelect(modelKey ?? model, select)) as any;
      },
      async findOne({ model, modelKey, where, select }) {
        const row = await caller.query("findOne", { model, where });
        return pick(row, dbSelect(modelKey ?? model, select)) as any;
      },
      async findMany({ model, modelKey, where, limit, offset, sortBy, select }) {
        const rows: any[] = await caller.query("findMany", {
          model,
          where: where ?? [],
          limit,
          offset,
          sortBy,
        });
        const fields = dbSelect(modelKey ?? model, select);
        return rows.map((r) => pick(r, fields)) as any;
      },
      async count({ model, where }) {
        return caller.query("count", { model, where: where ?? [] });
      },
      async update({ model, where, update }) {
        if (!watched(model)) return write("update", { model, where, update, ...hintFor(model) });
        const out = await write("update", { model, where, update, audit: true, ...hintFor(model) });
        if (!out) return null;
        await fire(model, [out]);
        return out.doc;
      },
      async updateMany({ model, where, update }) {
        if (!watched(model)) return write("updateMany", { model, where, update, ...hintFor(model) });
        const out = await write("updateMany", { model, where, update, audit: true, ...hintFor(model) });
        await fire(model, out.changes);
        return out.count;
      },
      async delete({ model, where }) {
        if (!watched(model)) {
          await write("deleteOne", { model, where });
          return;
        }
        const prev = await write("deleteOne", { model, where, audit: true });
        if (prev) await fire(model, [{ prev }]);
      },
      async deleteMany({ model, where }) {
        if (!watched(model)) return write("deleteMany", { model, where });
        const out = await write("deleteMany", { model, where, audit: true });
        await fire(model, out.changes);
        return out.count;
      },
      async consumeOne({ model, where }) {
        const prev = await write("consumeOne", { model, where });
        if (prev && watched(model)) await fire(model, [{ prev }]);
        return prev;
      },
      async incrementOne({ model, where, increment, set }) {
        if (!watched(model)) {
          return write("incrementOne", { model, where, increment, set, ...hintFor(model) });
        }
        const out = await write("incrementOne", { model, where, increment, set, audit: true, ...hintFor(model) });
        if (!out) return null;
        await fire(model, [out]);
        return out.doc;
      },
    };
  };

  const factoryOptions: AdapterFactoryOptions = {
    config: {
      adapterId: "ironlatch",
      adapterName: "ironlatch",
      // Dates are stored as ISO strings, which sort in time order.
      supportsDates: false,
      // JSON stays a string: user JSON may hold keys Convex rejects ("$", "_").
      supportsJSON: false,
      supportsBooleans: true,
      supportsArrays: true,
      supportsNumericIds: false,
      transaction:
        isAction(state.mode)
          ? false
          : async (cb) => {
              const trx = createAdapterFactory({
                config: { ...factoryOptions.config, transaction: false },
                adapter: creator,
              })(lazyOptions!);
              try {
                return await cb(trx);
              } catch (error) {
                // Better Auth may turn this into an error response; the whole
                // Convex mutation must still roll back.
                state.rollback = true;
                throw error;
              }
            },
    },
    adapter: creator,
  };

  const factory = createAdapterFactory(factoryOptions);
  return (options) => {
    lazyOptions = options;
    return factory(options);
  };
}

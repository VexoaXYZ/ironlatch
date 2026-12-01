import type { BetterAuthOptions } from "better-auth";
import {
  createAdapterFactory,
  type AdapterFactoryOptions,
  type AdapterFactoryCustomizeAdapterCreator,
  type DBAdapter,
} from "better-auth/adapters";
import { isAction, type RequestState } from "./state";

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
    return {
      async create({ model, modelKey, data, select }) {
        const row = await write("create", { model, data, ...hintFor(model) });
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
        return write("update", { model, where, update, ...hintFor(model) });
      },
      async updateMany({ model, where, update }) {
        return write("updateMany", { model, where, update, ...hintFor(model) });
      },
      async delete({ model, where }) {
        await write("deleteOne", { model, where });
      },
      async deleteMany({ model, where }) {
        return write("deleteMany", { model, where });
      },
      async consumeOne({ model, where }) {
        return write("consumeOne", { model, where });
      },
      async incrementOne({ model, where, increment, set }) {
        return write("incrementOne", { model, where, increment, set, ...hintFor(model) });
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

import type { BetterAuthOptions } from "better-auth";
import {
  createAdapterFactory,
  type AdapterFactoryOptions,
  type AdapterFactoryCustomizeAdapterCreator,
  type DBAdapter,
} from "better-auth/adapters";
import { isAction, type Mode, type RequestState } from "./state.js";

/** Per-invocation bindings used by a cached Better Auth instance. */
export type ActiveAdapterEnv = {
  caller: StoreCaller;
  state: RequestState;
  triggers?: TriggerSink;
};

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

function clone<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  return structuredClone(value);
}

function safeKey(prefix: string, payload: unknown): string | null {
  try {
    return `${prefix}:${JSON.stringify(payload)}`;
  } catch {
    return null;
  }
}

function bumpModel(state: RequestState, model: string) {
  state.reads?.delete(model);
  if (!state.readGen) state.readGen = new Map();
  state.readGen.set(model, (state.readGen.get(model) ?? 0) + 1);
}

function bumpAll(state: RequestState) {
  state.reads?.clear();
  if (!state.readGen) return;
  for (const [m, g] of state.readGen) state.readGen.set(m, g + 1);
}

/**
 * Internal adapter builder that reads per-request bindings from `getEnv()`,
 * allowing one initialized `betterAuth` instance to be reused across requests
 * without rebuilding plugins, schemas or hints.
 */
export function createPooledAdapter(
  mode: Mode,
  getEnv: () => ActiveAdapterEnv,
): (options: BetterAuthOptions) => DBAdapter<BetterAuthOptions> {
  let lazyOptions: BetterAuthOptions | null = null;
  const cacheReads = !isAction(mode);

  const write = async (model: string, fn: StoreFunction, args: Record<string, unknown>) => {
    const { caller, state } = getEnv();
    if (state.mode === "query") state.escalate("mutation", `${fn} in a query`);
    bumpModel(state, model);
    return caller.mutation(fn, args);
  };

  const cachedRead = async <T>(
    model: string,
    key: string | null,
    load: (caller: StoreCaller) => Promise<T>,
  ): Promise<T> => {
    const { caller, state } = getEnv();
    if (!cacheReads || key === null) return load(caller);
    const byModel = state.reads?.get(model);
    if (byModel?.has(key)) return clone(byModel.get(key) as T);
    if (!state.readGen) state.readGen = new Map();
    const genBefore = state.readGen.get(model) ?? 0;
    state.readGen.set(model, genBefore);
    const val = await load(caller);
    // Only cache if no write to this model (or trigger) happened while awaiting.
    if ((state.readGen.get(model) ?? 0) === genBefore) {
      if (!state.reads) state.reads = new Map();
      let bucket = state.reads.get(model);
      if (!bucket) {
        bucket = new Map();
        state.reads.set(model, bucket);
      }
      bucket.set(key, clone(val));
    }
    return val;
  };

  const creator: AdapterFactoryCustomizeAdapterCreator = ({ schema, getFieldName }) => {
    const hints = buildHints(schema);
    const hintFor = (model: string) => hints[model] ?? { indexed: [], unique: [] };
    // `select` arrives with Better Auth field names; stored keys are database names.
    const dbSelect = (modelKey: string, select?: string[]) =>
      select?.map((field) => getFieldName({ model: modelKey, field }));
    // With triggers on a model, writes ask the store for the rows they changed
    // (read inside the same write) and hand each change to the app.
    const watched = (model: string) => !!getEnv().triggers?.has(model);
    const fire = async (model: string, changes: { doc?: any; prev?: any }[]) => {
      const { state, triggers } = getEnv();
      try {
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
      } finally {
        // Triggers run in the same transaction and could write component tables.
        bumpAll(state);
      }
    };
    return {
      async create({ model, modelKey, data, select }) {
        const row = await write(model, "create", { model, data, ...hintFor(model) });
        if (watched(model)) await fire(model, [{ doc: row }]);
        return pick(row, dbSelect(modelKey ?? model, select)) as any;
      },
      async findOne({ model, modelKey, where, select }) {
        const row = await cachedRead(model, safeKey("1", where), (caller) =>
          caller.query("findOne", { model, where }),
        );
        return pick(row, dbSelect(modelKey ?? model, select)) as any;
      },
      async findMany({ model, modelKey, where, limit, offset, sortBy, select }) {
        const w = where ?? [];
        const rows: any[] = await cachedRead(
          model,
          safeKey("m", [w, limit ?? null, offset ?? null, sortBy ?? null]),
          (caller) => caller.query("findMany", { model, where: w, limit, offset, sortBy }),
        );
        const fields = dbSelect(modelKey ?? model, select);
        return rows.map((r) => pick(r, fields)) as any;
      },
      async count({ model, where }) {
        const w = where ?? [];
        return cachedRead(model, safeKey("c", w), (caller) =>
          caller.query("count", { model, where: w }),
        );
      },
      async update({ model, where, update }) {
        if (!watched(model)) return write(model, "update", { model, where, update, ...hintFor(model) });
        const out = await write(model, "update", { model, where, update, audit: true, ...hintFor(model) });
        if (!out) return null;
        await fire(model, [out]);
        return out.doc;
      },
      async updateMany({ model, where, update }) {
        if (!watched(model)) return write(model, "updateMany", { model, where, update, ...hintFor(model) });
        const out = await write(model, "updateMany", { model, where, update, audit: true, ...hintFor(model) });
        await fire(model, out.changes);
        return out.count;
      },
      async delete({ model, where }) {
        if (!watched(model)) {
          await write(model, "deleteOne", { model, where });
          return;
        }
        const prev = await write(model, "deleteOne", { model, where, audit: true });
        if (prev) await fire(model, [{ prev }]);
      },
      async deleteMany({ model, where }) {
        if (!watched(model)) return write(model, "deleteMany", { model, where });
        const out = await write(model, "deleteMany", { model, where, audit: true });
        await fire(model, out.changes);
        return out.count;
      },
      async consumeOne({ model, where }) {
        const prev = await write(model, "consumeOne", { model, where });
        if (prev && watched(model)) await fire(model, [{ prev }]);
        return prev;
      },
      async incrementOne({ model, where, increment, set }) {
        if (!watched(model)) {
          return write(model, "incrementOne", { model, where, increment, set, ...hintFor(model) });
        }
        const out = await write(model, "incrementOne", {
          model,
          where,
          increment,
          set,
          audit: true,
          ...hintFor(model),
        });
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
      transaction: isAction(mode)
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
              getEnv().state.rollback = true;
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

/**
 * Real Better Auth adapter (full `adapterConfig` metadata) whose every DB
 * operation invokes `onTouch()` and throws `sentinel`. Used by `httpAction`
 * fast paths (`get-session` cookie-cache hit and rate-limit pre-probe).
 */
export function createSentinelAdapter(onTouch: () => void, sentinel: Error) {
  const fail = async (): Promise<any> => {
    onTouch();
    throw sentinel;
  };
  return createAdapterFactory({
    config: {
      adapterId: "ironlatch-sentinel",
      adapterName: "ironlatch-sentinel",
      supportsDates: false,
      supportsJSON: false,
      supportsBooleans: true,
      supportsArrays: true,
      supportsNumericIds: false,
      transaction: false,
    },
    adapter: () => ({
      create: fail,
      findOne: fail,
      findMany: fail,
      count: fail,
      update: fail,
      updateMany: fail,
      delete: fail,
      deleteMany: fail,
      consumeOne: fail,
      incrementOne: fail,
    }),
  });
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
  const env: ActiveAdapterEnv = { caller, state, triggers };
  return createPooledAdapter(state.mode, () => env);
}

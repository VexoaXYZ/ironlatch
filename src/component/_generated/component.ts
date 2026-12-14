/* eslint-disable */
/**
 * Generated `ComponentApi` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type { FunctionReference } from "convex/server";

/**
 * A utility for referencing a Convex component's exposed API.
 *
 * Useful when expecting a parameter like `components.myComponent`.
 * Usage:
 * ```ts
 * async function myFunction(ctx: QueryCtx, component: ComponentApi) {
 *   return ctx.runQuery(component.someFile.someQuery, { ...args });
 * }
 * ```
 */
export type ComponentApi<Name extends string | undefined = string | undefined> =
  {
    store: {
      consumeOne: FunctionReference<
        "mutation",
        "internal",
        {
          model: string;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      count: FunctionReference<
        "query",
        "internal",
        {
          model: string;
          where?: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        number,
        Name
      >;
      create: FunctionReference<
        "mutation",
        "internal",
        {
          data: any;
          indexed: Array<string>;
          model: string;
          unique: Array<Array<string>>;
        },
        any,
        Name
      >;
      deleteMany: FunctionReference<
        "mutation",
        "internal",
        {
          audit?: boolean;
          model: string;
          where?: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      deleteOne: FunctionReference<
        "mutation",
        "internal",
        {
          audit?: boolean;
          model: string;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      findMany: FunctionReference<
        "query",
        "internal",
        {
          limit?: number;
          model: string;
          offset?: number;
          sortBy?: { direction: string; field: string };
          where?: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        Array<any>,
        Name
      >;
      findOne: FunctionReference<
        "query",
        "internal",
        {
          model: string;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      incrementOne: FunctionReference<
        "mutation",
        "internal",
        {
          audit?: boolean;
          increment: Record<string, number>;
          indexed: Array<string>;
          model: string;
          set?: any;
          unique: Array<Array<string>>;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      pruneRateLimits: FunctionReference<
        "mutation",
        "internal",
        { limit?: number; olderThanMs?: number },
        { deleted: number; hasMore: boolean },
        Name
      >;
      rateLimit: FunctionReference<
        "mutation",
        "internal",
        { key: string; max: number; window: number },
        { allowed: boolean; retryAfter: number | null },
        Name
      >;
      slots: FunctionReference<
        "query",
        "internal",
        { model: string },
        Record<string, string>,
        Name
      >;
      update: FunctionReference<
        "mutation",
        "internal",
        {
          audit?: boolean;
          indexed: Array<string>;
          model: string;
          unique: Array<Array<string>>;
          update: any;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
      updateMany: FunctionReference<
        "mutation",
        "internal",
        {
          audit?: boolean;
          indexed: Array<string>;
          model: string;
          unique: Array<Array<string>>;
          update: any;
          where: Array<{
            connector?: string;
            field: string;
            mode?: string;
            operator?: string;
            value: any;
          }>;
        },
        any,
        Name
      >;
    };
  };

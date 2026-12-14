/// <reference types="vite/client" />
import type { GenericSchema, SchemaDefinition } from "convex/server";
import type { TestConvex } from "convex-test";
import type { ComponentApi } from "./component/_generated/component.js";
import schema from "./component/schema.js";

export const modules = import.meta.glob("./component/**/*.ts");

/**
 * Registers the ironlatch component with a `convex-test` instance.
 *
 * ```ts
 * import { convexTest } from "convex-test";
 * import ironlatchTest from "ironlatch/test";
 *
 * const t = convexTest(schema, modules);
 * ironlatchTest.register(t);
 * ```
 */
export function register(
  t: TestConvex<SchemaDefinition<GenericSchema, boolean>>,
  name = "ironlatch",
) {
  return t.registerComponent(name, schema, modules) as unknown as ComponentApi;
}

export { schema };
export default { register, schema, modules };

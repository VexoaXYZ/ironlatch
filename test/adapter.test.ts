/**
 * Better Auth's own adapter test suite, run against the real component
 * functions on convex-test's in-memory Convex backend. Each adapter call is a
 * separate Convex transaction here, as in action mode.
 */
import {
  authFlowTestSuite,
  caseInsensitiveTestSuite,
  joinsTestSuite,
  normalTestSuite,
  testAdapter,
} from "@better-auth/test-utils/adapter";
import { anyApi } from "convex/server";
import { convexTest } from "convex-test";
import schema from "../src/component/schema";
import { ironlatchAdapter, type StoreCaller } from "../src/server/adapter";
import { RequestState } from "../src/server/state";

const modules = import.meta.glob("../src/component/**/*.ts");
const t = convexTest(schema, modules);

const caller: StoreCaller = {
  query: (fn, args) => t.query((anyApi as any).store[fn], args),
  mutation: (fn, args) => t.mutation((anyApi as any).store[fn], args),
};

const { execute } = await testAdapter({
  adapter: () => ironlatchAdapter(caller, new RequestState("action")),
  runMigrations: () => {},
  tests: [
    normalTestSuite(),
    authFlowTestSuite(),
    caseInsensitiveTestSuite(),
    joinsTestSuite(),
  ],
});

execute();

import type { AuthConfig } from "convex/server";
import { ironlatchAuthProvider } from "../../src/server";

export default {
  providers: [ironlatchAuthProvider()],
} satisfies AuthConfig;

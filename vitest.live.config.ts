import { defineConfig } from "vitest/config";

// Tests that hit a real Convex deployment; not part of `bun run test`.
export default defineConfig({
  test: {
    environment: "node",
    include: ["test/live/**/*.test.ts"],
    testTimeout: 180000,
  },
});

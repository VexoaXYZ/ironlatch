// In an app this is `import { createIronlatch } from "ironlatch";`
import { createIronlatch } from "../../src/server";
import { components } from "./_generated/api";

export const ironlatch = createIronlatch(components.ironlatch, {
  options: () => ({
    secret: process.env.BETTER_AUTH_SECRET,
    trustedOrigins: ["http://localhost:5173", "https://*.ironlatch.dev"],
    emailAndPassword: { enabled: true },
    // Test hook: fail account creation mid sign-up to prove the rollback path.
    databaseHooks: {
      account: {
        create: {
          before: async () => {
            if (process.env.IRONLATCH_TEST_FAIL_ACCOUNT === "on") {
              throw new Error("test: account creation failed");
            }
          },
        },
      },
    },
  }),
  leakedPasswordCheck: process.env.IRONLATCH_LEAKED_CHECK !== "off",
  argon2: process.env.IRONLATCH_ARGON !== "off",
});

export const { ironlatchQuery, ironlatchMutation, ironlatchAction } = ironlatch.functions();

// In an app this is `import { createIronlatch } from "ironlatch";`
import { createIronlatch } from "../../src/server";
import { components } from "./_generated/api";

export const ironlatch = createIronlatch(components.ironlatch, {
  options: () => ({
    secret: process.env.BETTER_AUTH_SECRET,
    trustedOrigins: ["http://localhost:5173"],
    emailAndPassword: { enabled: true },
  }),
  leakedPasswordCheck: process.env.IRONLATCH_LEAKED_CHECK !== "off",
  argon2: process.env.IRONLATCH_ARGON !== "off",
});

export const { ironlatchQuery, ironlatchMutation, ironlatchAction } = ironlatch.functions();

/**
 * Better Auth's own SCIM lifecycle contract (users, groups, deactivation,
 * deletion, reprovisioning, Okta and Entra patch shapes), run over HTTP
 * against the live deployment. Run: bunx vitest run -c vitest.live.config.ts
 * Needs IRONLATCH_SCIM_TOKEN in the environment, matching the deployment.
 */
import { readFileSync } from "node:fs";
import { runSCIMLifecycle } from "@better-auth/test-utils/scim";
import { expect, it } from "vitest";

const env = readFileSync(new URL("../../.env.local", import.meta.url), "utf8");
const SITE = env.match(/CONVEX_SITE_URL=(\S+)/)![1]!;

it("passes the SCIM lifecycle contract", async () => {
  const token = process.env.IRONLATCH_SCIM_TOKEN;
  expect(token, "set IRONLATCH_SCIM_TOKEN").toBeTruthy();
  const seen: string[] = [];
  const result = await runSCIMLifecycle({
    baseURL: SITE,
    token: token!,
    testId: `live${Date.now()}`,
    onCheckpoint: (c) => {
      seen.push(c);
    },
  });
  console.log("checkpoints", seen.join(", "));
  expect(seen.at(-1)).toBe("lifecycle-complete");
  expect(result.userId).toBeTruthy();
}, 180_000);

# ironlatch

Better Auth for Convex apps, as one Convex component. Install it with `app.use()`. There is no local install and no schema codegen, and every Better Auth plugin can store its data.

> Early release. Server side only for now; client helpers for React, Next.js and TanStack Start come next.

## Why it's fast

- **One transaction per auth request.** The HTTP route runs the whole Better Auth request inside one Convex function. Reads like `get-session` run as a query. Writes like `sign-in` run as one mutation, so sign-up is atomic. A request that writes inside a query, or calls `fetch` inside a mutation (OAuth callbacks, the leaked password check), is retried one level up automatically, and the route remembers it.
- **Cookie cache on.** `get-session` usually reads nothing from the database.
- **Tokens signed by the deployment.** Convex tokens come from `ctx.auth.signJwt` (ES256, keys managed by Convex). There is no JWKS table and no key setup. Claims are lean: `sub` (user id), `sid` (session id), `aud`.
- **Argon2id.** New passwords use Argon2id (16 MiB, t=3), about 2x faster than scrypt inside Convex. Existing Better Auth scrypt hashes still verify and are upgraded on the next sign-in.

## Why it's safe

- Auth data lives in the component, out of reach of app code.
- `getSession(ctx)` checks the session row reactively: signing out ends every live query for that session at once.
- Unique fields are enforced inside the write. Rate limits are atomic and transactional.
- OAuth state stays bound to the browser (Better Auth's state cookie check is left on).
- New passwords are checked against Have I Been Pwned by default.

## Setup

```ts
// convex/convex.config.ts
import { defineApp } from "convex/server";
import ironlatch from "ironlatch/convex.config";

const app = defineApp();
app.use(ironlatch);
export default app;
```

```ts
// convex/auth.ts
import { createIronlatch } from "ironlatch";
import { components } from "./_generated/api";

export const ironlatch = createIronlatch(components.ironlatch, {
  options: () => ({
    secret: process.env.BETTER_AUTH_SECRET,
    trustedOrigins: [process.env.SITE_URL!],
    emailAndPassword: { enabled: true },
    // any Better Auth options and plugins, minus `database`
  }),
});

export const { ironlatchQuery, ironlatchMutation, ironlatchAction } = ironlatch.functions();
```

```ts
// convex/http.ts
import { httpRouter } from "convex/server";
import { internal } from "./_generated/api";
import { ironlatch } from "./auth";

const http = httpRouter();
ironlatch.registerRoutes(http, internal.auth);
export default http;
```

```ts
// convex/auth.config.ts
import { ironlatchAuthProvider } from "ironlatch";
export default { providers: [ironlatchAuthProvider()] };
```

Better Auth is served at `<CONVEX_SITE_URL>/api/auth/*`. The client fetches a Convex token from `GET /api/auth/convex/token` (15 minute lifetime) and passes it to `ConvexClient.setAuth`.

```ts
// in any query, mutation or action
const session = await ironlatch.getSession(ctx); // { userId, sessionId } | null
const { userId } = await ironlatch.requireSession(ctx);
```

## Mirror users into your own table

`triggers` run your code when Better Auth writes a model, with your mutation `ctx`. When the request runs as a mutation (most do), they share its transaction: a sign-up that fails halfway, or a trigger that throws, leaves nothing behind.

```ts
// convex/auth.ts
import type { DataModel } from "./_generated/dataModel";

export const ironlatch = createIronlatch<DataModel>(components.ironlatch, {
  options: () => ({ /* ... */ }),
  triggers: {
    user: {
      onCreate: async (ctx, user) => {
        await ctx.db.insert("users", { authId: user.id, email: user.email, name: user.name });
      },
      onUpdate: async (ctx, user, prev) => { /* patch your row */ },
      onDelete: async (ctx, prev) => { /* delete your row */ },
    },
  },
});

export const { ironlatchQuery, ironlatchMutation, ironlatchAction, ironlatchTrigger } =
  ironlatch.functions();
```

Triggers are keyed by model name (`user`, `session`, `organization`, any plugin model). Rows arrive as Better Auth stores them: dates are ISO strings. Requests that need the network run as actions, which have no transaction: there each write commits on its own and each trigger runs as its own mutation (`ironlatchTrigger`) right after it, so a failure part way is not rolled back. The trigger then gets the row as it is when the trigger runs, so concurrent requests cannot leave an older version mirrored.

## Plugins that need Node

`@better-auth/sso` bundles SAML support, which needs Node built-ins and cannot load in Convex's default runtime. Keep such plugins out of `options` and give them a `"use node"` action:

```ts
// convex/authNode.ts
"use node";
import { sso } from "@better-auth/sso";
import { ironlatch } from "./auth";

export const { ironlatchNode } = ironlatch.nodeFunctions({ plugins: () => [sso({ /* ... */ })] });
```

```ts
// convex/http.ts
ironlatch.registerRoutes(http, internal.auth, { node: internal.authNode.ironlatchNode });
```

Routes the default runtime does not know are retried in the Node action.

## Network inside a transaction

A request that needs the network (OAuth callbacks, sending mail, the Stripe SDK, the leaked password check) runs as an action, which has no transaction. Plugins that require one, such as SCIM provisioning, refuse with 501 in that case instead of writing half a change. So with SCIM, set Stripe's `createCustomerOnSignUp: false`; Stripe then creates the customer at the first upgrade.

## Storage

All models share one table. A model's indexed, unique and referenced fields are copied into indexed slot fields (`s0` to `s7`). The assignments are recorded per model and never move, and a new assignment backfills existing rows. Plugins and `additionalFields` therefore get real indexes with no schema change. Fields beyond eight per model are matched by scanning that model's rows.

## Tested end to end

`test/e2e-full.ts` runs these against a real Convex deployment (116 checks):

| Area | Covered |
|---|---|
| Accounts | sign-up, update user, email verification link, change password (revoking other sessions), password reset by mail, list and revoke sessions, change email with confirmation, delete user |
| Convex | token mint, `getSession` from a Convex query, sign-out seen by Convex at once |
| Plugins | username, two-factor (TOTP and backup codes), organization (create, invite by mail, accept, members), admin (list, ban, unban), anonymous, magic link, email OTP, phone number, device authorization, one-time token, multi-session, jwt, bearer, API keys, generic OAuth against a mock provider |
| Passkeys | registration, sign-in and replay rejection, with a software WebAuthn authenticator |
| SSO | OIDC sign-in through the Node action against a mock identity provider with signed id_tokens, returning user, unknown domain. SAML: provider registration, SP metadata, SP-initiated sign-in through the real ACS with a signed response, returning user, replayed response, tampered assertion and a response signed by another key all refused |
| Triggers | users mirrored on sign-up (action), sign-in (mutation) and SAML sign-in (Node action); updates, deletes and roles mirrored; a failed sign-up running as a mutation leaves no mirrored row |
| Stripe | customer at upgrade, checkout session, signed webhook activating the subscription, forged webhook rejected, billing portal, against a mock Stripe API |
| Safety | per-IP rate limiting, parallel sign-ups with one email create one account, rollback of a failed sign-up, CORS, leaked password check |

Also: Better Auth's SCIM lifecycle contract (`test/live/scim.test.ts`), and a browser page served by the deployment (`/test/app`) driven in headless Chromium: sign-up, live Convex identity, sign-out, reload, httpOnly cookies, token refresh past a 60 second lifetime.

The SAML identity provider is mocked in the test process (`test/saml-idp.ts`, samlify, a signing key generated per run with openssl): in SP-initiated SAML the browser carries both messages, so the deployment never has to reach it.

## Development

```sh
bun install
bun run test         # Better Auth's adapter test suite + component tests (convex-test)
bun run typecheck
bun test/e2e.ts      # core flow against the deployment in .env.local running example/convex
bun test/e2e-full.ts # every flow and plugin; needs IRONLATCH_TEST_MODE=on on that deployment
                     # and IRONLATCH_TEST_STRIPE_WHSEC set to its webhook secret
bunx vitest run -c vitest.live.config.ts  # SCIM contract; needs IRONLATCH_SCIM_TOKEN
```

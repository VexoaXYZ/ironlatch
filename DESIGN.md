# ironlatch: design decisions

Better Auth on Convex, shipped as one Convex component. No local install, no codegen.
Targets Better Auth 1.7.x and Convex Cloud.

## Decisions (2026-11-30)

| Area | Decision |
|---|---|
| Name | `ironlatch` (free on npm). No vendor names in the package name; README may say "for Better Auth on Convex". |
| Execution | Each Better Auth request runs inside one Convex mutation (or query for read-only GETs). Endpoints that call `fetch` fall back to an action automatically. SAML runs in a Node action. |
| Storage | Generic indexed table: `model`, `data`, indexed slot fields. Slots mapped at runtime from `getAuthTables(options)`. Uniqueness enforced inside the mutation. |
| Convex token | Minted with `ctx.auth.signJwt` (ES256, deployment-managed keys). No `jwks` table. |
| Token claims | Lean: `sub` = user id, `sid` = session id, roles only. No profile data. |
| Revocation | `requireSession` helper reads the session row reactively by default, so sign-out is instant everywhere. Stateless mode is opt-in. |
| Token TTL | 15 minutes. |
| Passwords | Argon2id (WASM) for new hashes. Existing Better Auth scrypt hashes verify and are rehashed on login. |
| Users table | Optional mirror into the app's own users table, in the same transaction. |
| SPA sessions | Default: custom auth domain so the cookie is httpOnly and same-site. localStorage only as opt-in fallback. |
| Frameworks at launch | React SPA (Vite), Next.js, TanStack Start. |
| Security defaults | OAuth state bound to the browser (state cookie check on), one-time-token verifier bound server-side, lean JWT claims, leaked password check (Have I Been Pwned). |
| Migration importer | None. New apps only. |
| Support | Peer range on the current Better Auth minor, CI against every release. Convex Cloud first; self-hosted later. |
| Isolation | Auth data stays in the component (about 6 ms per component call) rather than app tables. Chosen for security; the cookie cache keeps get-session at 0 reads. |
| Rate limits in queries | Skipped: a query cannot change state, so read-only GETs are not counted. Writes are counted atomically. |

## Spike results (2026-11-30, convex 1.51.0, better-auth 1.7.29, Convex Cloud dev deployment)

Client round trips from Windows over HTTP, medians. Network baseline: noop mutation 117 ms, noop query 100 ms.

| Measurement | Median | Net of baseline |
|---|---|---|
| Better Auth `handler` sign-up inside one mutation | 330 ms (n=1) | about 210 ms, mostly scrypt |
| Better Auth `handler` sign-in inside one mutation | 302 ms | 185 ms (about 160 ms scrypt, about 25 ms handler plus DB) |
| Better Auth `handler` get-session inside one query | 99 ms | about 0 ms |
| scrypt verify (Better Auth default) | 278 ms | about 160 ms |
| Argon2id verify, hash-wasm, 16 MiB, t=3 | 190 ms | about 73 ms |
| Component call from a mutation (`runQuery` noop) | | about 6.2 ms each |
| `ctx.auth.signJwt` mint | 112 ms | about 0 ms |
| Query with a `signJwt` token | 102 ms (first 192 ms) | about 2 ms warm, about 90 ms on first JWKS fetch |

Findings:
- Better Auth 1.7.29 bundles and runs unmodified in the default Convex runtime, in mutations and queries. No polyfills were needed.
- `signJwt` tokens verify against the customJwt provider (`issuer` = CONVEX_CLOUD_URL, ES256). Custom claims such as `sid` come through on the identity.
- Argon2id is about 2x faster than scrypt here and uses half the memory.
- Component calls cost about 6 ms each. With one call per DB operation, a sign-in (about 4 operations) adds about 25 ms. This is why storage should be batched per request or live in app tables (open question).

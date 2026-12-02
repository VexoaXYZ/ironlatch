/**
 * Browser side: turns a Better Auth session into Convex tokens.
 *
 * Use it with any Better Auth client (`better-auth/client`, `better-auth/react`)
 * whose `baseURL` is your app's own origin, with `/api/auth` proxied to the
 * Convex deployment (see `ironlatch/proxy`), so session cookies stay
 * first-party and httpOnly.
 */

/** The part of a Better Auth client this needs. */
export type AuthClientLike = {
  $fetch: (path: string, options?: { method?: string }) => Promise<{ data: unknown; error: unknown }>;
};

/** Convex's `fetchAccessToken` shape, as taken by `ConvexClient.setAuth`. */
export type TokenFetcher = (args?: { forceRefreshToken?: boolean }) => Promise<string | null>;

type Cached = { token: string; sid: string | null; exp: number };

function decode(token: string): Cached | null {
  try {
    const part = token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/");
    const claims = JSON.parse(atob(part.padEnd(part.length + ((4 - (part.length % 4)) % 4), "=")));
    return {
      token,
      sid: typeof claims.sid === "string" ? claims.sid : null,
      exp: typeof claims.exp === "number" ? claims.exp * 1000 : 0,
    };
  } catch {
    return null;
  }
}

// Convex refreshes a token shortly before it expires; never hand out one
// closer to expiry than this.
const MARGIN_MS = 30_000;

/**
 * A token source shared by every fetcher it makes. `forSession(sessionId)`
 * returns a `fetchAccessToken` that only reuses a cached token minted for that
 * session, so switching accounts never leaks the previous user's token.
 * `initialToken` (from server rendering) is used while the session is still
 * loading (`sessionId` null) and for the session it was minted for.
 */
export function createConvexTokens(authClient: AuthClientLike, opts: { initialToken?: string | null } = {}) {
  let cached: Cached | null = opts.initialToken ? decode(opts.initialToken) : null;
  let inflight: Promise<Cached | null> | null = null;

  const fresh = () =>
    (inflight ??= authClient
      .$fetch("/convex/token", { method: "GET" })
      .then(({ data }) => {
        const token = (data as { token?: unknown } | null)?.token;
        return (cached = typeof token === "string" ? decode(token) : null);
      })
      .catch(() => (cached = null))
      .finally(() => {
        inflight = null;
      }));

  return {
    forSession(sessionId: string | null): TokenFetcher {
      return async ({ forceRefreshToken = false } = {}) => {
        const hit = cached;
        if (
          !forceRefreshToken &&
          hit &&
          (sessionId === null || hit.sid === sessionId) &&
          hit.exp - MARGIN_MS > Date.now()
        ) {
          return hit.token;
        }
        return (await fresh())?.token ?? null;
      };
    },
    /** Forget the cached token, for example after signing out. */
    clear() {
      cached = null;
    },
  };
}

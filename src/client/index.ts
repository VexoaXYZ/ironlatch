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
    const raw = token.split(".")[1];
    if (!raw) return null;
    const part = raw.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(part.padEnd(part.length + ((4 - (part.length % 4)) % 4), "="));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const claims = JSON.parse(new TextDecoder().decode(bytes));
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

const usable = (c: Cached | null): c is Cached => !!c && c.exp - MARGIN_MS > Date.now();

/**
 * A token source shared by every fetcher it makes. `forSession(sessionId)`
 * returns a `fetchAccessToken` that only reuses a cached token minted for that
 * session, so switching accounts never hands Convex the previous user's token.
 * `initialToken` (from server rendering) stands in only while the session
 * has not loaded yet (`sessionId` null) until `dropSeed()` is called.
 */
export function createConvexTokens(authClient: AuthClientLike, opts: { initialToken?: string | null } = {}) {
  let seed: Cached | null = opts.initialToken ? decode(opts.initialToken) : null;
  let cached: Cached | null = seed;
  let inflight: Promise<Cached | null> | null = null;

  // The token for whatever session the cookie holds right now. `join` shares a
  // request already in flight; a caller that needs a specific session and got
  // another one asks again without joining, since that request may have been
  // sent with the previous session's cookie.
  const fresh = (join: boolean): Promise<Cached | null> => {
    if (join && inflight) return inflight;
    const request: Promise<Cached | null> = authClient
      .$fetch("/convex/token", { method: "GET" })
      .then(({ data }) => {
        const token = (data as { token?: unknown } | null)?.token;
        return typeof token === "string" ? decode(token) : null;
      })
      .catch(() => null)
      .then((result) => {
        if (inflight === request) {
          cached = result;
          inflight = null;
        }
        return result;
      });
    inflight = request;
    return request;
  };

  return {
    forSession(sessionId: string | null): TokenFetcher {
      return async ({ forceRefreshToken = false } = {}) => {
        if (sessionId === null) {
          if (!forceRefreshToken && usable(seed)) return seed.token;
          return (await fresh(false))?.token ?? null;
        }
        const hit = cached;
        if (!forceRefreshToken && usable(hit) && hit.sid === sessionId) return hit.token;
        let result = await fresh(true);
        if (result && result.sid !== sessionId) result = await fresh(false);
        // Still another session (another tab switched accounts): no token
        // until this tab's session catches up.
        return result?.sid === sessionId ? result.token : null;
      };
    },
    /**
     * True when a structurally valid server-rendered seed token is present.
     * Deliberately independent of `Date.now()` so SSR and client hydration
     * compute the same initial loading state; `forSession(null)` still checks
     * expiry before handing the token to Convex.
     */
    hasSeed() {
      return seed !== null && seed.exp > 0;
    },
    /** Stop standing in with the server-rendered token: the session has loaded. */
    dropSeed() {
      seed = null;
    },
    /** Forget every token, for example once signed out. */
    clear() {
      seed = null;
      cached = null;
      inflight = null; // a late answer to an earlier request is discarded
    },
  };
}

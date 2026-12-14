"use client";
/**
 * React: `IronlatchProvider` replaces `ConvexProvider`. Convex queries run as
 * the signed-in Better Auth user, and signing in or out switches them at once.
 */
import { ConvexProviderWithAuth, type ConvexReactClient } from "convex/react";
import { useMemo, useRef, type ReactNode } from "react";
import { createConvexTokens, type AuthClientLike } from "../client/index.js";

/** A Better Auth React client (`createAuthClient` from `better-auth/react`). */
export type ReactAuthClientLike = AuthClientLike & {
  useSession: () => { data: { session: { id: string } } | null | undefined; isPending: boolean };
};

const signedOutFetch = () => Promise.resolve(null);

export function IronlatchProvider({
  client,
  authClient,
  initialToken,
  children,
}: {
  client: ConvexReactClient;
  authClient: ReactAuthClientLike;
  /**
   * A Convex token minted while server rendering (`getToken()` from
   * `ironlatch/next` or `ironlatch/tanstack-start`). Convex queries then start
   * authenticated instead of waiting for the session to load. Read once, when
   * the provider mounts.
   */
  initialToken?: string | null;
  children: ReactNode;
}) {
  // One token source per auth client. initialToken only matters before the
  // first session load, so later values are ignored on purpose.
  const seedRef = useRef(initialToken);
  const tokens = useMemo(
    () => createConvexTokens(authClient, { initialToken: seedRef.current }),
    [authClient],
  );

  // ConvexProviderWithAuth needs this hook to keep its identity.
  const useAuth = useMemo(
    () =>
      function useIronlatchAuth() {
        const { data, isPending } = authClient.useSession();
        // Better Auth reports isPending again on every refetch while signed
        // out, so only the very first load counts as loading.
        const loaded = useRef(false);
        if (!isPending) loaded.current = true;
        const isLoaded = loaded.current;
        const firstLoad = isPending && !isLoaded;
        const sessionId = data?.session?.id ?? null;
        if (isLoaded) {
          seedRef.current = null;
          tokens.dropSeed();
          if (sessionId === null) tokens.clear();
        }
        // During the first load, a valid server-rendered token stands in for the session.
        const seeded = firstLoad && tokens.hasSeed();
        const fetchAccessToken = useMemo(
          () => (isLoaded && sessionId === null ? signedOutFetch : tokens.forSession(sessionId)),
          [tokens, sessionId, isLoaded],
        );
        return useMemo(
          () => ({
            isLoading: firstLoad && !seeded,
            isAuthenticated: sessionId !== null || seeded,
            fetchAccessToken,
          }),
          [firstLoad, sessionId, seeded, fetchAccessToken],
        );
      },
    [authClient, tokens],
  );

  return (
    <ConvexProviderWithAuth client={client} useAuth={useAuth}>
      {children}
    </ConvexProviderWithAuth>
  );
}

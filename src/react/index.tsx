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
   * authenticated instead of waiting for the session to load.
   */
  initialToken?: string | null;
  children: ReactNode;
}) {
  // One token source per provider. The hook below must keep its identity, so
  // it is built once per auth client.
  const tokens = useRef<ReturnType<typeof createConvexTokens> | null>(null);
  tokens.current ??= createConvexTokens(authClient, { initialToken });
  const seeded = !!initialToken;

  const useAuth = useMemo(
    () =>
      function useIronlatchAuth() {
        const { data, isPending } = authClient.useSession();
        const sessionId = data?.session?.id ?? null;
        // While the session loads, a server-rendered token stands in for it.
        const assumeSignedIn = isPending && seeded;
        const fetchAccessToken = useMemo(
          () => tokens.current!.forSession(sessionId),
          [sessionId],
        );
        return useMemo(
          () => ({
            isLoading: isPending && !seeded,
            isAuthenticated: sessionId !== null || assumeSignedIn,
            fetchAccessToken,
          }),
          [isPending, sessionId, assumeSignedIn, fetchAccessToken],
        );
      },
    [authClient, seeded],
  );

  return (
    <ConvexProviderWithAuth client={client} useAuth={useAuth}>
      {children}
    </ConvexProviderWithAuth>
  );
}
